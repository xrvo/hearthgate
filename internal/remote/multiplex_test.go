package remote

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// argsWithKey returns c.args() with a key in KeyDir, the private copy's
// folder shown as <tmp>.
func argsWithKey(t *testing.T, c *Client) []string {
	t.Helper()
	c.KeyDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(c.KeyDir, "id_ed25519"), []byte("not really a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	args, err := c.args()
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range args {
		if c.tmp != "" && strings.HasPrefix(a, c.tmp) {
			args[i] = "<tmp>" + strings.TrimPrefix(a, c.tmp)
		}
	}
	return args
}

// ctl's ssh command stays byte for byte what it was before the edge poll's
// options existed.
func TestArgsWithoutMultiplexUnchanged(t *testing.T) {
	c := &Client{Target: "me@198.51.100.7", Port: 2222, KnownHosts: "/p/generated/known_hosts"}
	want := []string{
		"-F", "/dev/null",
		"-p", "2222",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=/p/generated/known_hosts",
		"-o", "ConnectTimeout=15",
		"-i", "<tmp>/id_ed25519",
		"me@198.51.100.7",
	}
	if got := argsWithKey(t, c); !slices.Equal(got, want) {
		t.Errorf("args =\n%q\nwant\n%q", got, want)
	}
}

func TestArgsWithMultiplex(t *testing.T) {
	c := &Client{Target: "me@198.51.100.7", Port: 22, KnownHosts: "/p/kh", ControlDir: "/tmp/hg-ssh"}
	want := []string{
		"-F", "/dev/null",
		"-p", "22",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=/p/kh",
		"-o", "ConnectTimeout=15",
		"-o", "ControlMaster=auto",
		"-o", "ControlPath=/tmp/hg-ssh/%C",
		"-o", "ControlPersist=20m",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-o", "BatchMode=yes",
		"-i", "<tmp>/id_ed25519",
		"me@198.51.100.7",
	}
	if got := argsWithKey(t, c); !slices.Equal(got, want) {
		t.Errorf("args =\n%q\nwant\n%q", got, want)
	}
	exit := []string{"-F", "/dev/null", "-p", "22", "-o", "ControlPath=/tmp/hg-ssh/%C", "-O", "exit", "me@198.51.100.7"}
	if got := c.exitArgs(); !slices.Equal(got, exit) {
		t.Errorf("exit args = %q", got)
	}
}

// ssh expands % and ~ in ControlPath, and a long path cannot be bound, so
// the directory is checked before it reaches the command line.
func TestControlDirRejected(t *testing.T) {
	for _, dir := range []string{
		"tmp/hg", "/", "/tmp/%h", "/tmp/~x", "/tmp/a b", "/tmp/../etc", "/tmp/x\n-oProxyCommand=x",
		"/" + strings.Repeat("a", MaxControlDir),
	} {
		if _, err := MultiplexOptions(dir); err == nil {
			t.Errorf("MultiplexOptions(%q) accepted", dir)
		}
		c := &Client{Target: "me@h", Port: 22, ControlDir: dir}
		if _, err := c.args(); err == nil {
			t.Errorf("args with ControlDir %q accepted", dir)
		}
	}
	if _, err := MultiplexOptions("/" + strings.Repeat("a", MaxControlDir-1)); err != nil {
		t.Errorf("longest directory refused: %v", err)
	}
}

func TestMultiplexFailed(t *testing.T) {
	for out, want := range map[string]bool{
		"unix_listener: cannot bind to path /tmp/hg/abc.XYZ: Read-only file system":              true,
		`unix_listener: path "/tmp/x/abc" too long for Unix domain socket`:                       true,
		"ControlSocket /tmp/hg/abc already exists, disabling multiplexing":                       false,
		"mux_client_request_session: read from master failed: Broken pipe\nConnection timed out": false,
	} {
		if got := multiplexFailed(out); got != want {
			t.Errorf("multiplexFailed(%q) = %v", out, got)
		}
	}
}

func TestCapWriter(t *testing.T) {
	var b strings.Builder
	w := &capWriter{w: &b, max: 5}
	if _, err := w.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("def")); !errors.Is(err, ErrTooMuchOutput) || !w.over {
		t.Errorf("write past the cap: %v", err)
	}
	if b.String() != "abc" {
		t.Errorf("passed on %q", b.String())
	}
}
