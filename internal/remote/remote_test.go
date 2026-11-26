package remote

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/render"
)

func TestArchiveRoundTrip(t *testing.T) {
	bundle := render.Files{
		"docker-compose.yml": {Content: []byte("services: {}\n"), Mode: 0o644},
		"tunnel/wg0.conf":    {Content: []byte("[Interface]\n"), Mode: 0o600},
	}
	data, err := Archive(bundle, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}

	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		want, ok := bundle[hdr.Name]
		if !ok {
			t.Fatalf("unexpected entry %q", hdr.Name)
		}
		body, _ := io.ReadAll(tr)
		if !bytes.Equal(body, want.Content) {
			t.Errorf("%s content = %q", hdr.Name, body)
		}
		if hdr.Mode != int64(want.Mode) {
			t.Errorf("%s mode = %o, want %o", hdr.Name, hdr.Mode, want.Mode)
		}
		seen[hdr.Name] = true
	}
	if len(seen) != len(bundle) {
		t.Errorf("archive has %d entries, want %d", len(seen), len(bundle))
	}
}

// fakeSSH puts an ssh on PATH that runs body, a shell script. It records its
// arguments in the file it returns.
func fakeSSH(t *testing.T, body string) (argsFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\n' \"$@\" > " + argsFile + "\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return argsFile
}

// A first connection saves the host key in known_hosts. The web UI's
// connection test runs a client without Stderr, so announcing the key must
// not write to a nil writer (it panicked, and the test never finished).
func TestRunAnnouncesANewHostKeyWithoutStderr(t *testing.T) {
	fakeSSH(t, `for a in "$@"; do case "$a" in UserKnownHostsFile=*) kh="${a#UserKnownHostsFile=}";; esac; done
echo '203.0.113.5 ssh-ed25519 YWJj' >> "$kh"
echo "Warning: Permanently added '203.0.113.5' (ED25519) to the list of known hosts." >&2
echo hello`)
	known := filepath.Join(t.TempDir(), "known_hosts")
	c := &Client{Target: "ubuntu@203.0.113.5", Port: 22, KnownHosts: known}
	t.Cleanup(c.Close)
	out, err := c.Run(context.Background(), "true", nil)
	if err != nil || string(out) != "hello\n" {
		t.Fatalf("Run = %q, %v", out, err)
	}
	if data, _ := os.ReadFile(known); !strings.Contains(string(data), "ssh-ed25519 YWJj") {
		t.Errorf("known_hosts: %q", data)
	}
	// The streaming path announces too.
	os.Remove(known)
	if err := c.ComposeStream(context.Background(), "ps", func(string) {}); err != nil {
		t.Fatal(err)
	}
	// And with a writer, the announcement arrives.
	os.Remove(known)
	var buf bytes.Buffer
	c.Stderr = &buf
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "First connection to 203.0.113.5") || strings.Contains(buf.String(), "Permanently added") {
		t.Errorf("stderr: %q", buf.String())
	}
}

func TestAnnounceHostKeysNilStderr(t *testing.T) {
	known := filepath.Join(t.TempDir(), "known_hosts")
	os.WriteFile(known, []byte("203.0.113.5 ssh-ed25519 YWJj\n"), 0o600)
	(&Client{Target: "ubuntu@203.0.113.5", Port: 22, KnownHosts: known}).announceHostKeys(nil)
}

func TestStrictHostKeys(t *testing.T) {
	argsFile := fakeSSH(t, `echo "No ED25519 host key is known for [203.0.113.5]:2222 and you have requested strict checking." >&2
echo "Host key verification failed." >&2
exit 255`)
	for _, strict := range []bool{false, true} {
		policy := HostKeysAcceptNew
		if strict {
			policy = HostKeysStrict
		}
		c := &Client{Target: "ubuntu@203.0.113.5", Port: 2222, KnownHosts: filepath.Join(t.TempDir(), "kh"), HostKeys: policy}
		_, err := c.Run(context.Background(), "true", nil)
		c.Close()
		args, _ := os.ReadFile(argsFile)
		want, other := "StrictHostKeyChecking=accept-new", "StrictHostKeyChecking=yes"
		if strict {
			want, other = other, want
		}
		if !strings.Contains(string(args), want+"\n") || strings.Contains(string(args), other) {
			t.Errorf("strict=%v: ssh got\n%s", strict, args)
		}
		if err == nil || !strings.Contains(err.Error(), "connection test on the Edge page") {
			t.Errorf("strict=%v: an unknown host key said %v", strict, err)
		}
	}

	fakeSSH(t, `echo "@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @" >&2
echo "Host key verification failed." >&2
exit 255`)
	c := &Client{Target: "ubuntu@203.0.113.5", Port: 22, KnownHosts: filepath.Join(t.TempDir(), "kh"), HostKeys: HostKeysStrict}
	defer c.Close()
	if _, err := c.Run(context.Background(), "true", nil); err == nil || !strings.Contains(err.Error(), "connection test on the Edge page") || strings.Contains(err.Error(), "ctl") {
		t.Errorf("a changed host key said %v", err)
	}
}

func TestDefaultHostKeysApplies(t *testing.T) {
	check := func(c *Client) string {
		args, err := c.args()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		for i, a := range args {
			if a == "-o" && strings.HasPrefix(args[i+1], "StrictHostKeyChecking=") {
				return args[i+1]
			}
		}
		return ""
	}
	if got := check(&Client{Target: "u@h", Port: 22}); got != "StrictHostKeyChecking=accept-new" {
		t.Errorf("ctl's default: %s", got)
	}
	old := DefaultHostKeys
	DefaultHostKeys = HostKeysStrict
	defer func() { DefaultHostKeys = old }()
	if got := check(&Client{Target: "u@h", Port: 22}); got != "StrictHostKeyChecking=yes" {
		t.Errorf("web default: %s", got)
	}
	if got := check(&Client{Target: "u@h", Port: 22, HostKeys: HostKeysAcceptNew}); got != "StrictHostKeyChecking=accept-new" {
		t.Errorf("explicit accept-new: %s", got)
	}
}
