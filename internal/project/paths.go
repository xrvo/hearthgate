package project

import (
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

// Config returns the path of hearthgate.yml as messages name it:
// Dir/hearthgate.yml.
func (p *Project) Config() string { return filepath.Join(p.Dir, ConfigName) }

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

// ReadConfig reads Dir/hearthgate.yml, confined to Dir.
func (p *Project) ReadConfig() ([]byte, error) { return p.readData(ConfigName) }

// HasConfig reports whether there is a hearthgate.yml to read.
func (p *Project) HasConfig() bool {
	_, err := p.readData(ConfigName)
	return err == nil
}

// WriteConfig stores a new Dir/hearthgate.yml, atomically at DataFileMode.
// It does not check content: write only a document the parser accepts.
func (p *Project) WriteConfig(content []byte) error {
	return p.writeData(ConfigName, content, DataFileMode)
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
// replaced by rename, so a crash or a full disk leaves the old keys whole.
func (p *Project) SaveState(st *state.State) error {
	data, err := st.Encode()
	if err != nil {
		return err
	}
	return p.writeData(stateName, data, state.Mode)
}

// preflightState checks, before ApplyPlan writes anything, that state.json
// can be replaced: it is not a directory, and Dir takes a new file.
func (p *Project) preflightState() error {
	root, err := p.openData(true)
	if err != nil {
		return err
	}
	defer root.Close()
	if info, err := root.Lstat(stateName); err == nil && !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
		return fmt.Errorf("%s is not a regular file: remove it and try again", filepath.Join(p.Dir, stateName))
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	probe := ".probe-" + strconv.FormatUint(rand.Uint64(), 36)
	f, err := root.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	return root.Remove(probe)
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
