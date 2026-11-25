package monitor_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

// gst0 is the UI's clock in these tests; the example file is written 0 s
// before it.
var gst0 = time.Unix(1795583161, 0)

// The example from spikes/formats.md.
const goodStatus = "version 1\n" +
	"time 1795583161\n" +
	"wg0_up 1\n" +
	"firewall 1\n" +
	"handshake 1795583120\n" +
	"rx_bytes 1048576\n" +
	"tx_bytes 20971520\n" +
	"agents_time 1795583100\n" +
	"agent_51821 1\n" +
	"agent_51822 0\n"

func TestParseGatewayStatusExample(t *testing.T) {
	got, err := monitor.ParseGatewayStatus([]byte(goodStatus), gst0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := monitor.GatewaySample{
		At:             gst0,
		Written:        gst0,
		WG0Up:          true,
		FirewallLoaded: true,
		HasHandshake:   true,
		HandshakeAge:   41 * time.Second,
		RxBytes:        1048576,
		TxBytes:        20971520,
		AgentsAt:       time.Unix(1795583100, 0),
		Agents:         []monitor.AgentPort{{Port: 51821, Open: true}, {Port: 51822, Open: false}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

// edit returns goodStatus with the line for key replaced by repl (whole
// lines, newline included; "" deletes it).
func edit(key, repl string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(goodStatus, "\n") {
		if strings.HasPrefix(l, key+" ") {
			b.WriteString(repl)
			continue
		}
		b.WriteString(l)
	}
	return b.String()
}

func TestParseGatewayStatusValues(t *testing.T) {
	t.Run("down, never handshaken, no agents", func(t *testing.T) {
		in := "version 1\ntime 1795583161\nwg0_up 0\nfirewall 0\nhandshake 0\nrx_bytes 0\ntx_bytes 0\nagents_time 0\n"
		s, err := monitor.ParseGatewayStatus([]byte(in), gst0, nil)
		if err != nil {
			t.Fatal(err)
		}
		if s.WG0Up || s.FirewallLoaded || s.HasHandshake || s.HandshakeAge != 0 || !s.AgentsAt.IsZero() || s.Agents != nil {
			t.Fatalf("got %+v", s)
		}
	})
	t.Run("handshake after time is age 0", func(t *testing.T) {
		s, err := monitor.ParseGatewayStatus([]byte(edit("handshake", "handshake 1795583999\n")), gst0, nil)
		if err != nil || !s.HasHandshake || s.HandshakeAge != 0 {
			t.Fatalf("got %+v, %v", s, err)
		}
	})
	t.Run("agents_time is optional", func(t *testing.T) {
		s, err := monitor.ParseGatewayStatus([]byte(edit("agents_time", "")), gst0, nil)
		if err != nil || !s.AgentsAt.IsZero() {
			t.Fatalf("got %+v, %v", s, err)
		}
	})
	t.Run("rx and tx up to int64 max", func(t *testing.T) {
		in := edit("rx_bytes", "rx_bytes 9223372036854775807\n")
		s, err := monitor.ParseGatewayStatus([]byte(in), gst0, nil)
		if err != nil || s.RxBytes != 1<<63-1 {
			t.Fatalf("got %+v, %v", s, err)
		}
	})
	t.Run("leading zeros in a value", func(t *testing.T) {
		s, err := monitor.ParseGatewayStatus([]byte(edit("wg0_up", "wg0_up 0001\n")), gst0, nil)
		if err != nil || !s.WG0Up {
			t.Fatalf("got %+v, %v", s, err)
		}
	})
	t.Run("agents sorted by port", func(t *testing.T) {
		in := edit("agent_51821", "") + "agent_80 1\nagent_51821 1\n"
		s, err := monitor.ParseGatewayStatus([]byte(in), gst0, nil)
		want := []monitor.AgentPort{{80, true}, {51821, true}, {51822, false}}
		if err != nil || !reflect.DeepEqual(s.Agents, want) {
			t.Fatalf("got %+v, %v", s.Agents, err)
		}
	})
	t.Run("agent ports not in config ignored", func(t *testing.T) {
		s, err := monitor.ParseGatewayStatus([]byte(goodStatus), gst0, []int{51822, 9})
		want := []monitor.AgentPort{{51822, false}}
		if err != nil || !reflect.DeepEqual(s.Agents, want) {
			t.Fatalf("got %+v, %v", s.Agents, err)
		}
		s, err = monitor.ParseGatewayStatus([]byte(goodStatus), gst0, []int{})
		if err != nil || s.Agents != nil {
			t.Fatalf("no agents configured: got %+v, %v", s.Agents, err)
		}
	})
	t.Run("unknown keys ignored", func(t *testing.T) {
		in := goodStatus + "peers 3\nfuture_key_2 12345\n"
		if _, err := monitor.ParseGatewayStatus([]byte(in), gst0, nil); err != nil {
			t.Fatal(err)
		}
	})
}

func TestParseGatewayStatusStale(t *testing.T) {
	limit := monitor.StaleAfter * monitor.GatewayStatusInterval
	for _, c := range []struct {
		name  string
		now   time.Time
		stale bool
	}{
		{"fresh", gst0.Add(10 * time.Second), false},
		{"at the limit", gst0.Add(limit), false},
		{"just past the limit", gst0.Add(limit + time.Second), true},
		{"a day old", gst0.Add(24 * time.Hour), true},
		{"slightly ahead", gst0.Add(-monitor.StatusFileMaxSkew), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, err := monitor.ParseGatewayStatus([]byte(goodStatus), c.now, nil)
			if err != nil {
				t.Fatal(err)
			}
			if s.Stale != c.stale {
				t.Fatalf("Stale = %v, want %v", s.Stale, c.stale)
			}
			if !s.At.Equal(c.now) || !s.Written.Equal(gst0) {
				t.Fatalf("At %v Written %v", s.At, s.Written)
			}
		})
	}
}

// A private key from `wg genkey`'s alphabet: 44 base64 characters ending in =.
const keyShaped = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

func TestParseGatewayStatusHostile(t *testing.T) {
	cases := map[string]string{
		"empty":                     "",
		"only newline":              "\n",
		"no version":                edit("version", ""),
		"version 2":                 edit("version", "version 2\n"),
		"version 0":                 edit("version", "version 0\n"),
		"version not first":         strings.Replace(goodStatus, "version 1\n", "", 1) + "version 1\n",
		"missing time":              edit("time", ""),
		"missing wg0_up":            edit("wg0_up", ""),
		"missing firewall":          edit("firewall", ""),
		"missing handshake":         edit("handshake", ""),
		"missing rx_bytes":          edit("rx_bytes", ""),
		"missing tx_bytes":          edit("tx_bytes", ""),
		"time 0":                    edit("time", "time 0\n"),
		"time too far ahead":        edit("time", "time 1795583192\n"),
		"negative number":           edit("rx_bytes", "rx_bytes -1\n"),
		"plus sign":                 edit("rx_bytes", "rx_bytes +1\n"),
		"hex":                       edit("rx_bytes", "rx_bytes 0x10\n"),
		"overflows int64":           edit("rx_bytes", "rx_bytes 9223372036854775808\n"),
		"20 digits":                 edit("tx_bytes", "tx_bytes 00000000000000000001\n"),
		"huge number":               edit("tx_bytes", "tx_bytes 99999999999999999999999999999999999999\n"),
		"flag 2":                    edit("wg0_up", "wg0_up 2\n"),
		"firewall flag 10":          edit("firewall", "firewall 10\n"),
		"agent flag 2":              edit("agent_51821", "agent_51821 2\n"),
		"agent port 0":              goodStatus + "agent_0 1\n",
		"agent port 65536":          goodStatus + "agent_65536 1\n",
		"agent port leading zero":   goodStatus + "agent_080 1\n",
		"agent port not digits":     goodStatus + "agent_ssh 1\n",
		"agent port empty":          goodStatus + "agent_ 1\n",
		"repeated key":              goodStatus + "wg0_up 0\n",
		"repeated unknown key":      goodStatus + "peers 1\npeers 2\n",
		"repeated agent":            goodStatus + "agent_51821 0\n",
		"empty value":               edit("wg0_up", "wg0_up \n"),
		"no value":                  edit("wg0_up", "wg0_up\n"),
		"two spaces":                edit("wg0_up", "wg0_up  1\n"),
		"tab":                       edit("wg0_up", "wg0_up\t1\n"),
		"leading space":             edit("wg0_up", " wg0_up 1\n"),
		"trailing space":            edit("wg0_up", "wg0_up 1 \n"),
		"three fields":              edit("wg0_up", "wg0_up 1 1\n"),
		"CRLF":                      strings.ReplaceAll(goodStatus, "\n", "\r\n"),
		"blank line":                goodStatus + "\n",
		"comment":                   goodStatus + "# note\n",
		"no final newline":          strings.TrimSuffix(goodStatus, "\n"),
		"NUL in value":              edit("rx_bytes", "rx_bytes 1\x002\n"),
		"NUL line":                  goodStatus + "\x00\n",
		"NUL after newline":         goodStatus + "\x00",
		"escape sequence":           goodStatus + "\x1b[31m 1\n",
		"DEL":                       goodStatus + "peers\x7f 1\n",
		"high byte":                 goodStatus + "p\xc3\xa9ers 1\n",
		"upper-case key":            goodStatus + "Peers 1\n",
		"key-shaped value":          goodStatus + "peer " + keyShaped + "\n",
		"key-shaped key":            goodStatus + keyShaped + " 1\n",
		"key-shaped value in field": edit("handshake", "handshake "+keyShaped+"\n"),
		"wg dump line":              goodStatus + keyShaped + "\t(none)\t203.0.113.1:51820\t10.0.0.1/32\t1795583120\t1048576\t20971520\toff\n",
		"HTML":                      goodStatus + "<script>alert(1)</script> 1\n",
		"line over 64 bytes":        goodStatus + "x" + strings.Repeat("a", 60) + " 1234\n",
		"oversized line":            goodStatus + strings.Repeat("a", 4000) + " 1\n",
		"over the size cap":         goodStatus + strings.Repeat("pad 1\n", monitor.StatusFileMaxSize/6+1),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			s, err := monitor.ParseGatewayStatus([]byte(in), gst0, nil)
			if err == nil {
				t.Fatalf("accepted: %+v", s)
			}
			if !errors.Is(err, monitor.ErrInvalidStatusFile) {
				t.Fatalf("error %v doesn't wrap ErrInvalidStatusFile", err)
			}
			if !reflect.DeepEqual(s, monitor.GatewaySample{}) {
				t.Fatalf("a sample with the error: %+v", s)
			}
			if strings.Contains(err.Error(), keyShaped) || strings.Contains(err.Error(), "script") ||
				strings.ContainsAny(err.Error(), "\x00\x1b\r") {
				t.Fatalf("error echoes the content: %q", err)
			}
		})
	}
}

func TestParseGatewayStatusAtLimits(t *testing.T) {
	// A 64-byte line, and a file of exactly StatusFileMaxSize, are fine.
	line := "x" + strings.Repeat("a", 58) + " 1234\n" // 64 bytes + newline
	if len(line) != monitor.StatusFileMaxLine+1 {
		t.Fatalf("line is %d bytes", len(line))
	}
	if _, err := monitor.ParseGatewayStatus([]byte(goodStatus+line), gst0, nil); err != nil {
		t.Fatalf("64-byte line: %v", err)
	}
	in := goodStatus
	for i := 0; len(in) < monitor.StatusFileMaxSize-20; i++ {
		in += fmt.Sprintf("k%06d 1\n", i)
	}
	in += "z" + strings.Repeat("z", monitor.StatusFileMaxSize-len(in)-4) + " 1\n"
	if len(in) != monitor.StatusFileMaxSize {
		t.Fatalf("file is %d bytes", len(in))
	}
	if _, err := monitor.ParseGatewayStatus([]byte(in), gst0, nil); err != nil {
		t.Fatalf("file at the cap: %v", err)
	}
}

func writeStatus(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "status")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGatewayStatusFileRead(t *testing.T) {
	clk := fake.NewClock(gst0.Add(5 * time.Second))
	ports := []int{51821}
	g := monitor.NewGatewayStatusFile(monitor.GatewayStatusOptions{
		Path:       writeStatus(t, goodStatus),
		Clock:      clk,
		AgentPorts: func() []int { return ports },
	})
	s, err := g.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !s.At.Equal(clk.Now()) || s.Stale || !reflect.DeepEqual(s.Agents, []monitor.AgentPort{{51821, true}}) {
		t.Fatalf("got %+v", s)
	}

	// The watcher stops: the same file goes stale as the clock moves on.
	clk.Advance(time.Minute)
	s, err = g.Read(context.Background())
	if err != nil || !s.Stale {
		t.Fatalf("after a minute: %+v, %v", s, err)
	}

	// Config changes: no agents now.
	ports = nil
	s, err = g.Read(context.Background())
	if err != nil || s.Agents != nil {
		t.Fatalf("no agents in config: %+v, %v", s.Agents, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Read(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

func TestGatewayStatusFileReadRejects(t *testing.T) {
	read := func(path string) error {
		g := monitor.NewGatewayStatusFile(monitor.GatewayStatusOptions{Path: path, Clock: fake.NewClock(gst0)})
		s, err := g.Read(context.Background())
		if err == nil {
			t.Errorf("%s: accepted %+v", path, s)
		}
		return err
	}

	t.Run("missing", func(t *testing.T) {
		if err := read(filepath.Join(t.TempDir(), "status")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		if err := read(writeStatus(t, edit("version", "version 9\n"))); !errors.Is(err, monitor.ErrInvalidStatusFile) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("huge file", func(t *testing.T) {
		p := writeStatus(t, goodStatus)
		if err := os.Truncate(p, 1<<30); err != nil { // sparse: 1 GiB of NULs
			t.Fatal(err)
		}
		err := read(p)
		if err == nil || !strings.Contains(err.Error(), "over") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("one byte over", func(t *testing.T) {
		read(writeStatus(t, goodStatus+strings.Repeat("a", monitor.StatusFileMaxSize-len(goodStatus)-2)+" 1\n"))
	})
	t.Run("directory", func(t *testing.T) {
		read(t.TempDir())
	})
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := writeStatus(t, goodStatus)
		link := filepath.Join(dir, "status")
		if err := os.Symlink(target, link); err != nil {
			t.Skip("no symlinks here:", err)
		}
		read(link)
	})
	t.Run("FIFO", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no FIFOs")
		}
		p := filepath.Join(t.TempDir(), "status")
		if err := mkfifo(p); err != nil {
			t.Skip("mkfifo:", err)
		}
		done := make(chan error, 1)
		go func() { done <- read(p) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Read blocked on a FIFO")
		}
	})
	t.Run("device", func(t *testing.T) {
		if _, err := os.Stat("/dev/zero"); err != nil {
			t.Skip("no /dev/zero")
		}
		read("/dev/zero")
	})
}
