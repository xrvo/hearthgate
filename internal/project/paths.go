package project

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/xrvo/hearthgate/internal/state"
)

// Where the configuration lives (spike S3). hearthgate.yml is
// generated/hearthgate.yml, the one file of the project the web UI can
// write. The top-level hearthgate.yml is a relative link to it that only ctl
// makes, so the file stays where users and the docs expect it.
const (
	ConfigName = "hearthgate.yml"
	// ConfigLink is the only link ctl accepts at the top-level hearthgate.yml.
	ConfigLink = GeneratedDir + "/" + ConfigName
	stateName  = "state.json"
)

// CC1: where things are inside the S3 hearthgate container (plan C decision
// 4; spikes/formats.md, "/data" and "Rendered files"). CB6 moves the code
// above from /work to these; until then nothing uses them.
const (
	// DataDir is the hearthgate volume: Hearthgate's own files, never
	// mounted by another container. The image owns it 65532:0 0750.
	DataDir = "/data"
	// OutWireGuardDir and OutCaddyDir are the volumes home WireGuard and
	// Caddy mount read-only (at /config/wg_confs and /etc/hearthgate). The
	// image owns them 65532:0 0750; files in them are 0640.
	OutWireGuardDir = "/out/wireguard"
	OutCaddyDir     = "/out/caddy"

	// Files in DataDir. Plan B's web data keeps its own names there too.
	SettingsFile     = "hearthgate.yml" // config.Settings
	StateFile        = "state.json"     // state.State: both WireGuard key pairs and the preshared key
	ResolvedEdgeFile = "vps-ip.json"    // config.ResolvedEdge: the IP in home's Endpoint
	SSHKeyFile       = "id_ed25519"     // Hearthgate's SSH key (OpenSSH PEM)
	SSHPublicKeyFile = "id_ed25519.pub" // its authorized_keys line
	KnownHostsFile   = "known_hosts"    // the pinned VPS host key
	// DataFileMode is the mode of every file in DataDir except the two
	// public ones (SSHPublicKeyFile and the UI's tls.crt), which are 0644.
	DataFileMode fs.FileMode = 0o600
)

// Config returns the path of hearthgate.yml as messages name it: the -config
// path, or the top-level link.
func (p *Project) Config() string {
	if p.ConfigPath == "" {
		return filepath.Join(p.Dir, ConfigName)
	}
	return p.ConfigPath
}

// ReadConfig reads hearthgate.yml: the -config path as given, or else
// generated/hearthgate.yml, confined to generated/.
func (p *Project) ReadConfig() ([]byte, error) {
	if p.ConfigPath != "" {
		return os.ReadFile(p.ConfigPath)
	}
	return p.ReadGenerated(ConfigName)
}

// HasConfig reports whether there is a hearthgate.yml to read.
func (p *Project) HasConfig() bool {
	if p.ConfigPath != "" {
		_, err := os.Stat(p.ConfigPath)
		return err == nil
	}
	_, err := p.statGenerated(ConfigName)
	return err == nil
}

// WriteConfig stores a new hearthgate.yml, owned like the project directory:
// the -config path as given, or else generated/hearthgate.yml. It does not
// make the top-level link: ctl calls SettleConfig for that. It does not check
// content: write only a document that config.Parse accepts.
func (p *Project) WriteConfig(content []byte) error {
	if p.ConfigPath == "" {
		return p.WriteGenerated(ConfigName, content, 0o644)
	}
	if err := os.WriteFile(p.ConfigPath, content, 0o644); err != nil {
		return err
	}
	if uid, gid, ok := DirOwner(p.Dir); ok && uid != 0 && os.Geteuid() == 0 {
		os.Lchown(p.ConfigPath, uid, gid)
	}
	return nil
}

// SettleConfig puts hearthgate.yml in its place before ctl runs a command.
// Only ctl calls it: the web UI can't write the top level. With -config it
// does nothing. Otherwise the top-level hearthgate.yml must be missing, a
// regular file, or exactly the link to generated/hearthgate.yml:
//   - missing, with a generated/hearthgate.yml (the web UI set it up): ctl
//     makes the link.
//   - a regular file and no generated/hearthgate.yml (0.1.x): ctl moves it
//     there and leaves the link.
//   - a regular file, and generated/hearthgate.yml too (an editor replaced
//     the link with a file): if they match, or the top-level one is newer,
//     ctl moves it there and leaves the link; if generated/hearthgate.yml is
//     newer, ctl refuses and says which is which.
//   - any other link, or anything else: ctl refuses.
//
// It takes the project lock (Lock) while it may change anything, and not when
// the top-level file is a link, which it only checks.
func (p *Project) SettleConfig() error {
	if p.ConfigPath != "" {
		return nil
	}
	top := filepath.Join(p.Dir, ConfigName)
	info, err := os.Lstat(top)
	topMissing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !topMissing {
		return err
	}
	if topMissing {
		if _, err := os.Lstat(filepath.Join(p.Dir, GeneratedDir)); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
	}
	if info == nil || info.Mode()&fs.ModeSymlink == 0 {
		// A link is only checked, never changed: no lock for it.
		unlock, err := p.Lock(context.Background())
		if err != nil {
			return err
		}
		defer unlock()
		// Look again under the lock: another command may have settled it.
		info, err = os.Lstat(top)
		topMissing = errors.Is(err, fs.ErrNotExist)
		if err != nil && !topMissing {
			return err
		}
	}
	gen, err := p.ReadGenerated(ConfigName)
	genMissing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !genMissing {
		return err
	}
	switch {
	case topMissing && genMissing:
		return nil
	case topMissing:
		return p.linkConfig()
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := os.Readlink(top)
		if err != nil {
			return err
		}
		if filepath.ToSlash(target) != ConfigLink {
			return fmt.Errorf("%s is a link to %q. ctl accepts it only as a regular file or as the link to %s that ctl makes: remove the link and run ctl again", top, target, ConfigLink)
		}
		return nil
	case !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file: remove it and run ctl again", top)
	}

	data, err := os.ReadFile(top)
	if err != nil {
		return err
	}
	if !genMissing && !bytes.Equal(data, gen) {
		genInfo, err := p.statGenerated(ConfigName)
		if err != nil {
			return err
		}
		if !info.ModTime().After(genInfo.ModTime()) {
			return fmt.Errorf("%s and %s are both files, and they differ.\n"+
				"%s is newer: the web UI saves there. %s is older, probably edited by an editor that replaced the link with a file.\n"+
				"Keep the one you want: copy it to %s, delete %s, and run ctl again", top, ConfigLink, ConfigLink, top, ConfigLink, top)
		}
	}
	if genMissing || !bytes.Equal(data, gen) {
		if !genMissing {
			// The top-level file is newer and wins; keep what it replaces.
			bak := ConfigName + ".bak"
			mode := fs.FileMode(0o644)
			if genInfo, err := p.statGenerated(ConfigName); err == nil {
				mode = genInfo.Mode().Perm()
			}
			if err := p.WriteGenerated(bak, gen, mode); err != nil {
				return fmt.Errorf("keeping the old %s as %s/%s: %w", ConfigLink, GeneratedDir, bak, err)
			}
			SettleNotice(fmt.Sprintf("%s was replaced by the newer %s; the old one is kept as %s/%s.", ConfigLink, top, GeneratedDir, bak))
		}
		if err := p.WriteGenerated(ConfigName, data, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return p.linkConfig()
}

// SettleNotice reports something SettleConfig did that the user should know:
// it prints to standard error. Tests replace it.
var SettleNotice = func(msg string) { fmt.Fprintln(os.Stderr, "note: "+msg) }

// linkConfig replaces the top-level hearthgate.yml with the link to
// generated/hearthgate.yml in one rename, so there is no moment without it.
func (p *Project) linkConfig() error {
	top := filepath.Join(p.Dir, ConfigName)
	tmp := filepath.Join(p.Dir, "."+ConfigName+".link")
	os.Remove(tmp)
	if err := os.Symlink(ConfigLink, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, top); err != nil {
		os.Remove(tmp)
		return err
	}
	if uid, gid, ok := DirOwner(p.Dir); ok && uid != 0 && os.Geteuid() == 0 {
		os.Lchown(top, uid, gid)
	}
	return nil
}

// StatePath returns the path of the saved keys, generated/state.json, as
// messages name it.
func (p *Project) StatePath() string { return filepath.Join(p.Dir, GeneratedDir, stateName) }

// HasState reports whether the keys are saved.
func (p *Project) HasState() bool {
	_, err := p.statGenerated(stateName)
	return err == nil
}

// LoadState reads and checks the saved keys, confined to generated/.
func (p *Project) LoadState() (*state.State, error) {
	data, err := p.ReadGenerated(stateName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, state.NotFound(p.StatePath())
	}
	if err != nil {
		return nil, err
	}
	return state.Parse(data, p.StatePath())
}

// SaveState saves the keys, readable by their owner only. The file is
// replaced by rename, so a crash or a full disk leaves the old keys whole;
// the keys it replaces are kept as generated/state.json.bak (same mode) until
// RemoveStateBackup, which runs once the new keys are in use.
func (p *Project) SaveState(st *state.State) error {
	data, err := st.Encode()
	if err != nil {
		return err
	}
	if old, err := p.ReadGenerated(stateName); err == nil && !bytes.Equal(old, data) {
		if err := p.WriteGenerated(stateName+".bak", old, state.Mode); err != nil {
			return fmt.Errorf("keeping the previous keys as %s.bak: %w", stateName, err)
		}
	}
	return p.WriteGenerated(stateName, data, state.Mode)
}

// RemoveStateBackup deletes generated/state.json.bak, the keys a rotation
// replaced. It is kept only so a failed push can be retried or undone; once
// the edge runs the new keys it would leave the old private keys on disk
// after a rotation meant to retire them. A missing file is not an error, and
// a link is removed, not followed.
func (p *Project) RemoveStateBackup() error {
	root, err := p.openGenerated(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(stateName + ".bak"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// loadStateAt is LoadState for a state file named by its path, confined to
// its directory.
func loadStateAt(path string) (*state.State, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, state.NotFound(path)
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := root.ReadFile(filepath.Base(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, state.NotFound(path)
	}
	if err != nil {
		return nil, err
	}
	return state.Parse(data, path)
}
