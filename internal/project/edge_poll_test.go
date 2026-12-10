package project

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

// A well-behaved edge's answer to EdgePollScript.
const edgePollOutput = `::files
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  docker-compose.yml
::running
wireguard
nginx
::tunnel
KEY=	1700000000
now
1700000042
::containers
wireguard true 2026-11-20T10:00:00.123456789Z 2 linuxserver/wireguard:1.0.20260223
nginx false 0001-01-01T00:00:00Z 0 nginx:1.30-alpine
::loadavg
0.12 0.34 0.56 1/234 5678
::meminfo
MemTotal:        2000000 kB
MemAvailable:    1500000 kB
::df
Filesystem     1024-blocks    Used Available Capacity Mounted on
/dev/vda1         40000000 10000000  30000000      25% /
`

func TestParseEdgePoll(t *testing.T) {
	st := ParseEdgeState(edgePollOutput)
	if !st.Installed || !st.Running["wireguard"] || len(st.Files) != 1 {
		t.Fatalf("base sections = %+v", st)
	}
	want := []EdgeContainer{
		{Service: "wireguard", Running: true, Started: time.Date(2026, 11, 20, 10, 0, 0, 123456789, time.UTC), Restarts: 2, Image: "linuxserver/wireguard:1.0.20260223"},
		{Service: "nginx", Image: "nginx:1.30-alpine"},
	}
	if len(st.Containers) != 2 || st.Containers[0] != want[0] || st.Containers[1] != want[1] {
		t.Errorf("containers = %+v", st.Containers)
	}
	if !st.HasLoad || st.Load != [3]float64{0.12, 0.34, 0.56} {
		t.Errorf("load = %v %v", st.HasLoad, st.Load)
	}
	if !st.HasMem || st.MemTotal != 2000000*1024 || st.MemAvailable != 1500000*1024 {
		t.Errorf("mem = %v %d %d", st.HasMem, st.MemTotal, st.MemAvailable)
	}
	if !st.HasDisk || st.DiskTotal != 40000000*1024 || st.DiskAvailable != 30000000*1024 {
		t.Errorf("disk = %v %d %d", st.HasDisk, st.DiskTotal, st.DiskAvailable)
	}
	if age, err := st.HandshakeAge(); err != nil || age != 42*time.Second {
		t.Errorf("handshake = %v %v", age, err)
	}
}

// The edge is not trusted: whatever it prints, only well-formed numbers and
// known enums come out, and nothing of its text is kept.
func TestParseEdgePollHostile(t *testing.T) {
	huge := strings.Repeat("A", 1<<20)
	out := "::containers\n" +
		"<script>alert(1)</script> true 2026-11-20T10:00:00Z 0 nginx:1\n" + // unknown service
		"wireguard yes 2026-11-20T10:00:00Z 0 nginx:1\n" + // not a boolean
		"wireguard true 2026-11-20T10:00:00Z -3 nginx:1\n" + // negative count
		"wireguard true 2026-11-20T10:00:00Z 99999999999999999999 nginx:1\n" + // overflow
		"wireguard true 2026-11-20T10:00:00Z +4 nginx:1\n" + // not plain digits
		"wireguard true 2026-11-20T10:00:00Z 1 extra nginx:1\n" + // too many fields
		"wireguard true \x1b[31mnot-a-time\x1b[0m 1 \x1b]0;pwned\x07evil<b>:1\n" + // escapes: time and image dropped
		"wireguard false 2026-11-20T10:00:00Z 5 other:1\n" + // a second wireguard is ignored
		"nginx true 2026-11-20T10:00:00Z 0 " + huge + "\n" + // huge image
		"::loadavg\nNaN 1 1\n" +
		"::loadavg\n-1 0 0\n::loadavg\n1e400 0 0\n::loadavg\nInf 0 0\n" +
		"::meminfo\nMemTotal: 18446744073709551615 kB\nMemAvailable: 10 kB\n" +
		"::df\nFilesystem 512-blocks Used Available Capacity Mounted on\n/dev/x 100 50 50 50% /\n"
	st := ParseEdgeState(out)
	if len(st.Containers) != 2 {
		t.Fatalf("containers = %+v", st.Containers)
	}
	tun, proxy := st.Containers[0], st.Containers[1]
	if tun.Service != "wireguard" || !tun.Running || !tun.Started.IsZero() || tun.Restarts != 1 || tun.Image != "" {
		t.Errorf("tunnel = %+v", tun)
	}
	if proxy.Service != "nginx" || proxy.Image != "" {
		t.Errorf("proxy kept image of %d bytes", len(proxy.Image))
	}
	if st.HasLoad || st.HasMem || st.HasDisk {
		t.Errorf("accepted load %v %v, mem %v %d, disk %v", st.HasLoad, st.Load, st.HasMem, st.MemTotal, st.HasDisk)
	}

	// Available above total is not a reading either.
	st = ParseEdgeState("::meminfo\nMemTotal: 10 kB\nMemAvailable: 20 kB\n::df\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 10 0 20 0% /\n")
	if st.HasMem || st.HasDisk {
		t.Errorf("available above total accepted: %+v", st)
	}
	// A mount point with a space still parses; a filesystem name with one does not.
	st = ParseEdgeState("::df\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 10 5 5 50% /mnt/my disk\n")
	if !st.HasDisk || st.DiskTotal != 10240 {
		t.Errorf("disk = %+v", st)
	}
	st = ParseEdgeState("::df\nFilesystem 1024-blocks Used Available Capacity Mounted on\nmy disk 10 5 5 50% /\n")
	if st.HasDisk {
		t.Errorf("misaligned df line accepted: %+v", st)
	}
}

// The edge's image names pass the check home's own do: nothing that could
// be markup or a terminal escape.
func TestEdgeImageKept(t *testing.T) {
	for image, keep := range map[string]bool{
		"nginx:1.30-alpine": true, "linuxserver/wireguard:1.0.20260223": true, "ghcr.io/xrvo/hearthgate:0.2.0": true,
		"Nginx": false, "<b>x</b>": false, "a;b": false, "nginx:1[0m": false, strings.Repeat("a", 300): false,
	} {
		c, ok := parseContainer("nginx true 2026-11-20T10:00:00Z 0 " + image)
		if !ok || (c.Image != "") != keep {
			t.Errorf("image %.40q: kept %q, ok %v", image, c.Image, ok)
		}
	}
}

func TestEdgePollScript(t *testing.T) {
	paths := []string{"compose.yml", "wireguard/wg0.conf"}
	s, err1 := EdgePollScript("hearthgate", paths)
	base, err2 := EdgeStateScript("hearthgate", paths)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if !strings.HasPrefix(s, strings.TrimSuffix(base, "exit 0")) || !strings.HasSuffix(s, "\nexit 0") {
		t.Errorf("poll script does not extend the state script:\n%s", s)
	}
	for _, want := range []string{"echo ::containers\n", "cat /proc/loadavg", "MemAvailable", "df -Pk ."} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// EdgeStateScript is unchanged: no poll sections.
	if strings.Contains(base, "::containers") || !strings.HasSuffix(base, "2>/dev/null\nexit 0") {
		t.Errorf("state script changed:\n%s", base)
	}

	f := &fakeEdge{out: edgePollOutput}
	st, err := PollEdge(context.Background(), f, &config.Settings{Edge: config.EdgeSettings{Address: "h", SSH: &config.SSHSettings{User: "me", Dir: "hearthgate"}}}, paths)
	if err != nil || !st.HasDisk || len(f.scripts) != 1 || f.scripts[0] != s {
		t.Errorf("PollEdge = %+v, %v, ran %q", st, err, f.scripts)
	}
	f = &fakeEdge{}
	if _, err := PollEdge(context.Background(), f, &config.Settings{Edge: config.EdgeSettings{Address: "h"}}, nil); err == nil || len(f.scripts) != 0 {
		t.Errorf("PollEdge without edge.ssh: %v, ran %q", err, f.scripts)
	}
}
