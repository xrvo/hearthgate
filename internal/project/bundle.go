package project

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"path"
	"sort"
	"strings"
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

// BundleEdge (CB7) is the S3 edge files as a gzipped tarball, for the manual
// path: the web UI's download, to unpack in the edge directory on the VPS (tar -xpzf).
// Only the keys under render.EdgePrefix go in, at their paths below it, each
// at its rendered mode (render.EdgeFileMode); each directory they need comes
// first, at render.EdgeSubdirMode. modTime is every entry's time.
func BundleEdge(files render.Files, modTime time.Time) ([]byte, error) {
	edge := files.WithPrefix(render.EdgePrefix)
	dirs := map[string]bool{}
	for _, p := range edge.Paths() {
		for d := path.Dir(p); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	var entries []string
	for d := range dirs {
		entries = append(entries, d+"/")
	}
	entries = append(entries, edge.Paths()...)
	sort.Strings(entries)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range entries {
		hdr := &tar.Header{Name: name, ModTime: modTime, Format: tar.FormatPAX}
		if strings.HasSuffix(name, "/") {
			hdr.Typeflag, hdr.Mode = tar.TypeDir, int64(render.EdgeSubdirMode)
		} else {
			f := edge[name]
			hdr.Typeflag, hdr.Mode, hdr.Size = tar.TypeReg, int64(f.Mode.Perm()), int64(len(f.Content))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write(edge[name].Content); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
