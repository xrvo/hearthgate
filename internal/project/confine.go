package project

// The project lock's directory. Everything Hearthgate writes stays in its
// volumes: the data directory (Project.Dir, DataDir in the container) and the
// /out volumes (volume.go). The lock file (lock.go) lives in Dir/generated/,
// opened through an os.Root, which refuses any path or link that leaves it.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// GeneratedDir is the directory, relative to the project, that holds the
// project lock.
const GeneratedDir = "generated"

// openGenerated opens generated/ as an os.Root. With create, a missing
// generated/ is made first. It refuses a generated/ that is a link or not a
// directory: an os.Root confines what is below it, not its own path.
func (p *Project) openGenerated(create bool) (*os.Root, error) {
	dir := filepath.Join(p.Dir, GeneratedDir)
	info, err := os.Lstat(dir)
	if create && errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory: Hearthgate keeps its lock only in a real directory", dir)
	}
	return os.OpenRoot(dir)
}
