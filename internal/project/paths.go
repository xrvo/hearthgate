package project

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"

	"github.com/xrvo/hearthgate/internal/state"
)

// Where the settings and the keys live: flat in the project's data
// directory (Project.Dir; DataDir in the container), each written atomically
// (WriteAtomic) at DataFileMode. There is no top-level link any more.
const (
	ConfigName = SettingsFile
	stateName  = StateFile
)

// CC1: where things are inside the S3 hearthgate container (plan C decision
// 4; spikes/formats.md, "/data" and "Rendered files").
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
// path, or Dir/hearthgate.yml.
func (p *Project) Config() string {
	if p.ConfigPath == "" {
		return filepath.Join(p.Dir, ConfigName)
	}
	return p.ConfigPath
}

// openData opens the data directory, Dir, as an os.Root, so no name or link
// leads a read or a write out of it. With create, a missing Dir is made
// (0700; in the container the image owns it).
func (p *Project) openData(create bool) (*os.Root, error) {
	if create {
		if _, err := os.Lstat(p.Dir); errors.Is(err, fs.ErrNotExist) {
			if err := os.MkdirAll(p.Dir, 0o700); err != nil {
				return nil, err
			}
		}
	}
	return openDir(p.Dir)
}

// readData reads name in Dir, which must be a regular file.
func (p *Project) readData(name string) ([]byte, error) {
	root, err := p.openData(false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Join(p.Dir, name))
	}
	return root.ReadFile(name)
}

// writeData writes name in Dir at mode, atomically (WriteAtomic).
func (p *Project) writeData(name string, data []byte, mode fs.FileMode) error {
	root, err := p.openData(true)
	if err != nil {
		return err
	}
	defer root.Close()
	return WriteAtomic(root, name, data, mode)
}

// ReadConfig reads hearthgate.yml: the -config path as given, or else
// Dir/hearthgate.yml, confined to Dir.
func (p *Project) ReadConfig() ([]byte, error) {
	if p.ConfigPath != "" {
		return os.ReadFile(p.ConfigPath)
	}
	return p.readData(ConfigName)
}

// HasConfig reports whether there is a hearthgate.yml to read.
func (p *Project) HasConfig() bool {
	if p.ConfigPath != "" {
		_, err := os.Stat(p.ConfigPath)
		return err == nil
	}
	_, err := p.readData(ConfigName)
	return err == nil
}

// WriteConfig stores a new hearthgate.yml: the -config path as given, or else
// Dir/hearthgate.yml, atomically at DataFileMode. It does not check content:
// write only a document the parser accepts.
func (p *Project) WriteConfig(content []byte) error {
	if p.ConfigPath == "" {
		return p.writeData(ConfigName, content, DataFileMode)
	}
	return os.WriteFile(p.ConfigPath, content, 0o644)
}

// StatePath returns the path of the saved keys, Dir/state.json, as messages
// name it.
func (p *Project) StatePath() string { return filepath.Join(p.Dir, stateName) }

// HasState reports whether the keys are saved.
func (p *Project) HasState() bool {
	_, err := p.readData(stateName)
	return err == nil
}

// LoadState reads and checks the saved keys, confined to Dir.
func (p *Project) LoadState() (*state.State, error) {
	data, err := p.readData(stateName)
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
// the keys it replaces are kept as state.json.bak (same mode) until
// RemoveStateBackup, which runs once the new keys are in use.
func (p *Project) SaveState(st *state.State) error {
	data, err := st.Encode()
	if err != nil {
		return err
	}
	if old, err := p.readData(stateName); err == nil && !bytes.Equal(old, data) {
		if err := p.writeData(stateName+".bak", old, state.Mode); err != nil {
			return fmt.Errorf("keeping the previous keys as %s.bak: %w", stateName, err)
		}
	}
	return p.writeData(stateName, data, state.Mode)
}

// preflightState checks, before Apply writes anything, that state.json and
// its backup can be replaced: neither is a directory, and Dir takes a new
// file.
func (p *Project) preflightState() error {
	root, err := p.openData(true)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range []string{stateName, stateName + ".bak"} {
		if info, err := root.Lstat(name); err == nil && !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("%s is not a regular file: remove it and try again", filepath.Join(p.Dir, name))
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	probe := ".probe-" + strconv.FormatUint(rand.Uint64(), 36)
	f, err := root.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	return root.Remove(probe)
}

// RemoveStateBackup deletes state.json.bak, the keys a rotation replaced.
// It is kept only so a failed push can be retried or undone; once the edge
// runs the new keys it would leave the old private keys on disk. A missing
// file is not an error, and a link is removed, not followed.
func (p *Project) RemoveStateBackup() error {
	root, err := p.openData(false)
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
