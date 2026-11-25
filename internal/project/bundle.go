package project

import (
	"time"

	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// Bundle is the edge bundle as a gzipped tarball: what `ctl bundle` writes
// and the web UI's download serves (P4), to unpack in edge.dir on the VPS.
// files are the generated files; only those under render.EdgeDir go in, at
// their paths relative to it. modTime is every entry's time.
func Bundle(files render.Files, modTime time.Time) ([]byte, error) {
	return remote.Archive(files.WithPrefix(render.EdgeDir), modTime)
}
