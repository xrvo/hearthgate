package project

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

// renderTestFiles renders the test project, as Init would write it.
func renderTestFiles(t *testing.T) (*Project, render.Files) {
	t.Helper()
	p, cfg := applyTestProject(t)
	st, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	files, err := p.Render(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	return p, files
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func mustNotExist(t *testing.T, path, why string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("%s exists: %s", path, why)
	}
}

// The links spike S3 planted from the web UI's side: none may carry a write
// out of generated/.
func TestWriteStaysInGenerated(t *testing.T) {
	t.Run("file link to compose.override.yaml", func(t *testing.T) {
		p, files := renderTestFiles(t)
		symlink(t, "../../compose.override.yaml", filepath.Join(p.Dir, "generated/edge/docker-compose.yml"))
		if err := p.Write(files); err == nil {
			t.Error("Write followed a link out of generated/")
		}
		mustNotExist(t, filepath.Join(p.Dir, "compose.override.yaml"), "a write left generated/")
	})
	t.Run("directory link out of generated", func(t *testing.T) {
		p, files := renderTestFiles(t)
		outside := t.TempDir()
		symlink(t, outside, filepath.Join(p.Dir, "generated/home"))
		if err := p.Write(files); err == nil {
			t.Error("Write followed a directory link out of generated/")
		}
		if entries, _ := os.ReadDir(outside); len(entries) != 0 {
			t.Errorf("a write left generated/: %v", entries)
		}
	})
	t.Run("link at compose.override.yaml", func(t *testing.T) {
		p, files := renderTestFiles(t)
		target := filepath.Join(t.TempDir(), "evil.yml")
		symlink(t, target, filepath.Join(p.Dir, "compose.override.yaml"))
		if err := p.Write(files); err != nil {
			t.Fatal(err)
		}
		mustNotExist(t, target, "ctl wrote through a top-level link")
	})
	t.Run(".env link", func(t *testing.T) {
		p, files := renderTestFiles(t)
		target := filepath.Join(t.TempDir(), "env")
		symlink(t, target, filepath.Join(p.Dir, ".env"))
		if err := p.Write(files); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("Write with .env a link: %v", err)
		}
		mustNotExist(t, target, "ctl wrote .env through a link")
	})
	t.Run("generated itself a link", func(t *testing.T) {
		p, files := renderTestFiles(t)
		gen := filepath.Join(p.Dir, "generated")
		outside := t.TempDir()
		if err := os.Rename(gen, filepath.Join(outside, "was")); err != nil {
			t.Fatal(err)
		}
		symlink(t, outside, gen)
		if err := p.Write(files); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Errorf("Write with generated/ a link: %v", err)
		}
		mustNotExist(t, filepath.Join(outside, "home"), "a write left generated/")
	})
	t.Run("a path outside generated", func(t *testing.T) {
		p, _ := renderTestFiles(t)
		files := render.Files{"compose.override.yaml": {Content: []byte("x"), Mode: 0o644}}
		if err := p.Write(files); err == nil {
			t.Error("Write wrote a top-level file other than .env")
		}
		mustNotExist(t, filepath.Join(p.Dir, "compose.override.yaml"), "a write left generated/")
	})
}

// Reads are confined too: a planted state.json or hearthgate.yml link must
// not let ctl, as root, read a file outside generated/.
func TestReadsStayInGenerated(t *testing.T) {
	p, _ := applyTestProject(t)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, secret, filepath.Join(p.Dir, "generated/state.json"))
	if _, err := p.LoadState(); err == nil || strings.Contains(err.Error(), "corrupt") {
		t.Errorf("LoadState read through a link out of generated/: %v", err)
	}
	if _, err := loadStateAt(p.StatePath()); err == nil || strings.Contains(err.Error(), "corrupt") {
		t.Errorf("loadStateAt read through a link out of generated/: %v", err)
	}
	if err := os.Remove(filepath.Join(p.Dir, "generated/hearthgate.yml")); err != nil {
		t.Fatal(err)
	}
	symlink(t, secret, filepath.Join(p.Dir, "generated/hearthgate.yml"))
	if data, err := p.ReadConfig(); err == nil {
		t.Errorf("ReadConfig read through a link out of generated/: %q", data)
	}
}

func TestCheckKnownHosts(t *testing.T) {
	p := &Project{Dir: t.TempDir()}
	if err := p.CheckKnownHosts(); err != nil {
		t.Errorf("no generated/: %v", err)
	}
	kh := filepath.Join(p.Dir, "generated/known_hosts")
	symlink(t, "../compose.override.yaml", kh)
	if err := p.CheckKnownHosts(); err == nil {
		t.Error("a known_hosts link was accepted: ssh, run as root, would append through it")
	}
	os.Remove(kh)
	if err := p.CheckKnownHosts(); err != nil {
		t.Errorf("no known_hosts: %v", err)
	}
	if err := os.WriteFile(kh, []byte("host ssh-ed25519 AAAA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckKnownHosts(); err != nil {
		t.Errorf("a regular known_hosts: %v", err)
	}
}

func TestSettleConfig(t *testing.T) {
	const a, b = "edge: {address: a}\n", "edge: {address: b}\n"
	top := func(p *Project) string { return filepath.Join(p.Dir, ConfigName) }
	gen := func(p *Project) string { return filepath.Join(p.Dir, ConfigLink) }
	write := func(t *testing.T, path, content string, age time.Duration) {
		t.Helper()
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	linked := func(t *testing.T, p *Project, want string) {
		t.Helper()
		if target, err := os.Readlink(top(p)); err != nil || target != ConfigLink {
			t.Errorf("top-level hearthgate.yml is not the link: %q, %v", target, err)
		}
		if data, _ := os.ReadFile(gen(p)); string(data) != want {
			t.Errorf("generated/hearthgate.yml = %q, want %q", data, want)
		}
	}

	t.Run("nothing yet", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		if err := p.SettleConfig(); err != nil {
			t.Fatal(err)
		}
		if entries, _ := os.ReadDir(p.Dir); len(entries) != 0 {
			t.Errorf("wrote %v", entries)
		}
	})
	t.Run("set up by the web UI", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		write(t, gen(p), a, 0)
		if err := p.SettleConfig(); err != nil {
			t.Fatal(err)
		}
		linked(t, p, a)
		if err := p.SettleConfig(); err != nil {
			t.Errorf("second run: %v", err)
		}
	})
	t.Run("0.1.x file is moved", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		write(t, top(p), a, 0)
		if err := p.SettleConfig(); err != nil {
			t.Fatal(err)
		}
		linked(t, p, a)
	})
	t.Run("link replaced by the same content", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		write(t, gen(p), a, 0)
		write(t, top(p), a, time.Hour)
		if err := p.SettleConfig(); err != nil {
			t.Fatal(err)
		}
		linked(t, p, a)
	})
	t.Run("newer edit at the top level is moved back", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		write(t, gen(p), a, time.Hour)
		write(t, top(p), b, 0)
		if err := p.SettleConfig(); err != nil {
			t.Fatal(err)
		}
		linked(t, p, b)
	})
	t.Run("newer web UI edit is not overwritten", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		write(t, top(p), a, time.Hour)
		write(t, gen(p), b, 0)
		err := p.SettleConfig()
		if err == nil || !strings.Contains(err.Error(), "differ") {
			t.Fatalf("both differ, generated newer: %v", err)
		}
		if data, _ := os.ReadFile(gen(p)); string(data) != b {
			t.Errorf("generated/hearthgate.yml was overwritten: %q", data)
		}
		if info, _ := os.Lstat(top(p)); info == nil || !info.Mode().IsRegular() {
			t.Error("the top-level file was replaced")
		}
	})
	t.Run("a link elsewhere is refused", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		write(t, gen(p), a, 0)
		symlink(t, "generated/other.yml", top(p))
		if err := p.SettleConfig(); err == nil || !strings.Contains(err.Error(), "is a link to") {
			t.Errorf("a foreign link: %v", err)
		}
	})
	t.Run("a directory is refused", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		os.Mkdir(top(p), 0o755)
		if err := p.SettleConfig(); err == nil {
			t.Error("a directory at hearthgate.yml was accepted")
		}
	})
	t.Run("-config is left alone", func(t *testing.T) {
		p := &Project{Dir: t.TempDir()}
		write(t, top(p), a, 0)
		p.ConfigPath = top(p)
		if err := p.SettleConfig(); err != nil {
			t.Fatal(err)
		}
		if info, _ := os.Lstat(top(p)); info == nil || !info.Mode().IsRegular() {
			t.Error("SettleConfig moved a -config file")
		}
		mustNotExist(t, gen(p), "SettleConfig wrote generated/ with -config")
		if data, err := p.ReadConfig(); err != nil || !bytes.Equal(data, []byte(a)) {
			t.Errorf("ReadConfig with -config: %q, %v", data, err)
		}
	})
}

// caddy and stream reload themselves when the files in their directories
// change, so ctl replaces those files by rename, never leaving one
// half-written. Other files keep their inode (writeIn).
func TestWriteRenamesWatchedFiles(t *testing.T) {
	p, files := renderTestFiles(t)
	if err := p.Write(files); err != nil {
		t.Fatal(err)
	}
	renamed := []string{render.HomeDir + "caddy/Caddyfile", render.HomeDir + "stream/nginx.conf", render.HomeDir + "tunnel/wg0.conf"}
	inPlace := render.HomeDir + "tunnel/firewall.rules"
	before := map[string]os.FileInfo{}
	for _, rel := range append(renamed, inPlace) {
		// Keep the old file open: once its last link is gone the filesystem
		// may hand its inode number to the replacement, and SameFile would
		// then call a renamed file "the same".
		old, err := os.Open(filepath.Join(p.Dir, rel))
		if err != nil {
			t.Fatal(err)
		}
		defer old.Close()
		info, err := old.Stat()
		if err != nil {
			t.Fatal(err)
		}
		before[rel] = info
		f := files[rel]
		f.Content = append(bytes.Clone(f.Content), "\n# changed\n"...)
		files[rel] = f
	}
	outside := filepath.Join(t.TempDir(), "outside")
	os.Remove(filepath.Join(p.Dir, renamed[0]))
	symlink(t, outside, filepath.Join(p.Dir, renamed[0]))

	if err := p.Write(files); err != nil {
		t.Fatal(err)
	}
	mustNotExist(t, outside, "the rename followed a link out of generated/")
	for _, rel := range append(renamed, inPlace) {
		full := filepath.Join(p.Dir, rel)
		info, err := os.Lstat(full)
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != files[rel].Mode {
			t.Errorf("%s is %v; want a regular file with mode %v", rel, info.Mode(), files[rel].Mode)
		}
		if got, _ := os.ReadFile(full); !bytes.Equal(got, files[rel].Content) {
			t.Errorf("%s does not hold the new content", rel)
		}
		if same := os.SameFile(before[rel], info); same != (rel == inPlace) {
			t.Errorf("%s: same file after Write is %v", rel, same)
		}
	}
	for _, dir := range []string{"caddy", "stream"} {
		entries, err := os.ReadDir(filepath.Join(p.Dir, render.HomeDir+dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp-") {
				t.Errorf("Write left %s in %s", e.Name(), dir)
			}
		}
	}
}
