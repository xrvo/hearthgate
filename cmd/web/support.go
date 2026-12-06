// Ticket CX3: the support bundle (plan C § Web UI "Added", step 5). The
// image has no shell, so this is how a user hands over what a bug report
// needs: one .tar.gz with the version, the settings, the rendered home and
// edge files, the last probe and edge-poll results and recent activity.
//
//	GET /settings/support          lists what the bundle holds, then links to it
//	GET /settings/support/bundle   the archive
//
// Secrets never go in. The secret files (supportSecrets) are not copied: the
// bundle holds a marker in their place. Everything else passes scrubSupport,
// which replaces with the marker every value read from the secret files
// (state.json's keys, the password and setup-code hashes, the PEM bodies),
// every PrivateKey/PresharedKey value, every PEM private key block, every
// pbkdf2 password hash, and the asking session's token. Sessions live only in
// memory and are never read.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/state"
)

func init() {
	addRoute("GET", "/settings/support", (*server).supportPage)
	addRoute("GET", "/settings/support/bundle", (*server).supportDownload)
}

const (
	// supportMarker stands in for every secret the bundle leaves out.
	supportMarker = "<redacted>"
	// supportMaxFile caps what is read of one file; a larger one is cut.
	supportMaxFile = 1 << 20
	// supportMaxFiles caps the rendered files taken from each directory.
	supportMaxFiles = 64
	// supportDays and supportMaxEvents bound the activity: the newest
	// supportMaxEvents of the last supportDays days.
	supportDays      = 30
	supportMaxEvents = 1000
)

// supportFile is a file of web-data (or of the project's data directory) by
// name, and what it holds.
type supportFile struct{ Name, What string }

// supportSecrets are never copied into the bundle (spikes/formats.md, "For
// CX2/CX3"). Each one present gets a marker under data/, and its contents
// are only read to scrub them from everything else.
var supportSecrets = []supportFile{
	{project.StateFile, "both WireGuard private keys and the preshared key"},
	{project.SSHKeyFile, "Hearthgate's SSH key"},
	{filePassword, "the UI password's hash"},
	{fileSetupCode, "the setup code's hash"},
	{fileTLSKey, "the UI certificate's private key"},
}

// supportData are the web-data files the bundle copies (scrubbed). None
// holds a secret; edge-onedge.json holds wg0.conf's keys only as SHA-256.
var supportData = []supportFile{
	{updateFile, "Whether the update check is on"},
	{monitor.SettingsName, "The monitoring settings"},
	{project.ResolvedEdgeFile, "The VPS's IP in home's Endpoint, and the address it came from"},
	{project.KnownHostsFile, "The VPS's pinned SSH host key"},
	{project.SSHPublicKeyFile, "Hearthgate's public SSH key"},
	{fileEdgeCopied, "What Hearthgate last knew the edge to have, as hashes"},
	{fileEdgeOnEdge, "The edge files at their last mark, keys as SHA-256"},
	{fileWizardRun, "Whether the setup wizard has run"},
	{lastWriteName, "The hash of the config editor's last write"},
	{fileTLSCert, "The UI's certificate (public)"},
}

// supportOutDirs are the S3 home files' directories (formats.md "Rendered
// files"), by their place in the bundle. Missing ones are skipped. Tests
// point them elsewhere.
var supportOutDirs = []supportDir{
	{"files/home/wireguard/", project.OutWireGuardDir},
	{"files/home/caddy/", project.OutCaddyDir},
}

// supportDir is a directory of rendered files and their place in the bundle.
type supportDir struct{ Prefix, Dir string }

// supportEntry is one file of the bundle, under its top directory.
type supportEntry struct {
	Path    string
	What    string
	Content []byte
	Marker  bool // a secret left out: Content is the marker
}

// Size is the entry's size as the page shows it.
func (e supportEntry) Size() string { return supportSize(len(e.Content)) }

func supportSize(n int) string {
	switch {
	case n < 1<<10:
		return fmt.Sprintf("%d bytes", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}

type supportView struct {
	Entries []supportEntry
	Secrets []supportFile // every secret kind, present or not
	Total   string
}

func (s *server) supportPage(w http.ResponseWriter, r *http.Request) {
	entries := s.supportEntries(r)
	n := 0
	for _, e := range entries {
		n += len(e.Content)
	}
	secrets := append(append([]supportFile(nil), supportSecrets...), supportFile{"sessions", "who is signed in: kept in memory, never read"})
	d := &supportView{Entries: entries, Secrets: secrets, Total: supportSize(n)}
	s.render(w, r, http.StatusOK, "support/index", page{Title: "Support bundle", Nav: "settings", Data: d})
}

func (s *server) supportDownload(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	top := "hearthgate-support-" + now.Format("20060102-150405")
	archive, err := supportArchive(top, s.supportEntries(r), now)
	if err != nil {
		s.log.Printf("packing the support bundle: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+top+`.tar.gz"`)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(archive))
}

// supportEntries gathers the bundle, every entry scrubbed. The page lists
// exactly these, and the download packs them.
func (s *server) supportEntries(r *http.Request) []supportEntry {
	roots := s.supportRoots()
	defer func() {
		for _, rt := range roots {
			if rt != s.state {
				rt.Close()
			}
		}
	}()
	needles := s.supportNeedles(roots, r)
	var out []supportEntry
	add := func(p, what string, content []byte) {
		out = append(out, supportEntry{Path: p, What: what, Content: scrubSupport(content, needles)})
	}

	now := s.now().UTC()
	add("version.txt", "Hearthgate's version, and when the bundle was made",
		fmt.Appendf(nil, "Hearthgate %s\n%s %s/%s\nMade %s\n", s.supportVersion(), runtime.Version(), runtime.GOOS, runtime.GOARCH, now.Format(time.RFC3339)))

	var hostnames []string
	if f, err := s.configEdit().load(); err != nil {
		add("settings/hearthgate.yml.error", "Why hearthgate.yml couldn't be read", []byte(err.Error()+"\n"))
	} else if f.Raw != nil {
		add("settings/hearthgate.yml", "The settings", f.Raw)
		if f.Cfg != nil {
			for _, p := range f.Cfg.Publish {
				hostnames = append(hostnames, p.Hostname)
			}
		}
	}

	for _, f := range supportData {
		if b, ok := readSupportFile(roots, f.Name); ok {
			add("data/"+f.Name, f.What, b)
		}
	}
	for _, f := range supportSecrets {
		if supportFileExists(roots, f.Name) {
			out = append(out, supportEntry{Path: "data/" + f.Name, What: "Left out: " + f.What, Content: []byte(supportMarker + "\n"), Marker: true})
		}
	}

	for _, d := range s.supportFileDirs() {
		for _, e := range readSupportDir(d.Dir) {
			add(d.Prefix+e.Path, "A rendered file", e.Content)
		}
	}

	add("status.json", "The last tunnel, edge-poll and hostname probe results", s.supportStatus(hostnames))
	add("activity.json", fmt.Sprintf("Activity of the last %d days, newest last", supportDays), s.supportActivity(now))
	return out
}

func (s *server) supportVersion() string {
	if s.updates != nil {
		return s.updates.version
	}
	return "dev"
}

// supportRoots are the directories the data and secret files are looked up
// in, first hit winning: web-data, then the project's data directory (CB6:
// state.json and known_hosts are flat there; in the container both are
// /data).
func (s *server) supportRoots() []*os.Root {
	roots := []*os.Root{s.state}
	if s.dir != "" {
		if rt, err := os.OpenRoot(s.dir); err == nil {
			roots = append(roots, rt)
		}
	}
	return roots
}

// supportFileDirs are the directories whose files are the rendered ones:
// plan B's generated/home and generated/edge (until CB7 renders into /out),
// and S3's /out. CB7: drop the generated/ entries, and when the
// edge files are no longer on disk, add RenderAll's edge files as entries
// under files/edge/; scrubSupport takes their keys out.
func (s *server) supportFileDirs() []supportDir {
	var dirs []supportDir
	if s.dir != "" {
		dirs = append(dirs,
			supportDir{"files/home/", filepath.Join(s.dir, project.GeneratedDir, "home")},
			supportDir{"files/edge/", filepath.Join(s.dir, project.GeneratedDir, "edge")})
	}
	return append(dirs, supportOutDirs...)
}

func readSupportFile(roots []*os.Root, name string) ([]byte, bool) {
	for _, rt := range roots {
		f, err := rt.Open(name)
		if err != nil {
			continue
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			continue
		}
		b, err := io.ReadAll(io.LimitReader(f, supportMaxFile))
		f.Close()
		if err == nil {
			return b, true
		}
	}
	return nil, false
}

func supportFileExists(roots []*os.Root, name string) bool {
	for _, rt := range roots {
		if _, err := rt.Lstat(name); err == nil {
			return true
		}
	}
	return false
}

// isSupportSecret reports whether a file by this base name is never copied,
// wherever it is found: the secrets, and state.json's old backups.
func isSupportSecret(name string) bool {
	for _, f := range supportSecrets {
		if name == f.Name || strings.HasPrefix(name, f.Name+".") {
			return true
		}
	}
	return strings.HasSuffix(name, ".key") || strings.HasPrefix(name, "id_")
}

// readSupportDir returns the regular files under dir, by slash path, sorted,
// at most supportMaxFiles; it follows no link out of dir and skips secrets.
func readSupportDir(dir string) []supportEntry {
	rt, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	defer rt.Close()
	var out []supportEntry
	fs.WalkDir(rt.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if len(out) >= supportMaxFiles {
			return fs.SkipAll
		}
		if err != nil {
			return nil
		}
		if !d.Type().IsRegular() || isSupportSecret(path.Base(p)) {
			return nil
		}
		f, err := rt.Open(p)
		if err != nil {
			return nil
		}
		b, err := io.ReadAll(io.LimitReader(f, supportMaxFile))
		f.Close()
		if err == nil {
			out = append(out, supportEntry{Path: p, Content: b})
		}
		return nil
	})
	return out
}

// supportNeedles are the secret values to scrub wherever they appear: the
// keys in state.json, the password and setup-code hashes, each line of the
// PEM files' bodies, and the asking session's token.
func (s *server) supportNeedles(roots []*os.Root, r *http.Request) []string {
	var out []string
	if b, ok := readSupportFile(roots, project.StateFile); ok {
		if st, err := state.Parse(b, project.StateFile); err == nil {
			out = append(out, st.HomePrivate, st.EdgePrivate, st.Preshared)
		}
	}
	for _, name := range []string{filePassword, fileSetupCode} {
		if b, ok := readSupportFile(roots, name); ok {
			out = append(out, strings.TrimSpace(string(b)))
		}
	}
	for _, name := range []string{project.SSHKeyFile, fileTLSKey} {
		b, _ := readSupportFile(roots, name)
		for len(b) > 0 {
			var blk *pem.Block
			if blk, b = pem.Decode(b); blk == nil {
				break
			}
			enc := string(pem.EncodeToMemory(&pem.Block{Type: blk.Type, Bytes: blk.Bytes}))
			for _, line := range strings.Split(enc, "\n") {
				if !strings.HasPrefix(line, "-----") {
					out = append(out, line)
				}
			}
		}
	}
	if c, err := r.Cookie(cookieName); err == nil {
		out = append(out, c.Value)
	}
	// Longest first, so a needle inside another doesn't leave a remainder;
	// short ones would only mark harmless text.
	keep := out[:0]
	for _, n := range out {
		if len(n) >= 16 {
			keep = append(keep, n)
		}
	}
	sort.Slice(keep, func(i, j int) bool { return len(keep[i]) > len(keep[j]) })
	return keep
}

var (
	// supportKeyValue is a WireGuard key line's value, also inside a JSON
	// string (it stops at the backslash of an escaped newline).
	supportKeyValue = regexp.MustCompile(`(?i)\b((?:Private|Preshared)Key[ \t]*=[ \t]*)[^\s"\\]+`)
	// supportKeyField is state.json's fields, should a copy turn up.
	supportKeyField = regexp.MustCompile(`("(?:home_private_key|edge_private_key|preshared_key|private_key)"\s*:\s*)"[^"]*"`)
	// supportPEM is any PEM private key block.
	supportPEM = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	// supportHash is a password hash as auth.go writes it.
	supportHash = regexp.MustCompile(hashScheme + `\$[0-9]+\$[A-Za-z0-9+/=_-]+\$[A-Za-z0-9+/=_-]+`)
)

// scrubSupport replaces every secret in b with supportMarker.
func scrubSupport(b []byte, needles []string) []byte {
	for _, n := range needles {
		b = bytes.ReplaceAll(b, []byte(n), []byte(supportMarker))
	}
	b = supportPEM.ReplaceAll(b, []byte(supportMarker))
	b = supportKeyValue.ReplaceAll(b, []byte("${1}"+supportMarker))
	b = supportKeyField.ReplaceAll(b, []byte(`${1}"`+supportMarker+`"`))
	return supportHash.ReplaceAll(b, []byte(supportMarker))
}

// supportStatus is the last results the monitor holds, as JSON.
func (s *server) supportStatus(hostnames []string) []byte {
	rd := s.reader()
	st := struct {
		Gateway *monitor.GatewaySample         `json:"tunnel,omitempty"`
		Edge    *monitor.EdgeSample            `json:"edge_poll,omitempty"`
		Probes  map[string]monitor.ProbeSample `json:"probes,omitempty"`
	}{Probes: map[string]monitor.ProbeSample{}}
	if g, ok := rd.LatestGateway(); ok {
		st.Gateway = &g
	}
	if e, ok := rd.LatestEdge(); ok {
		st.Edge = &e
	}
	for _, h := range hostnames {
		if p, ok := rd.LatestProbe(h); ok {
			st.Probes[h] = p
		}
	}
	return supportJSON(st)
}

func (s *server) supportActivity(now time.Time) []byte {
	events := s.reader().Events(now.AddDate(0, 0, -supportDays), now.Add(time.Minute))
	if len(events) > supportMaxEvents {
		events = events[len(events)-supportMaxEvents:]
	}
	if events == nil {
		events = []monitor.Event{}
	}
	return supportJSON(events)
}

func supportJSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte(`{"error":` + fmt.Sprintf("%q", err.Error()) + "}\n")
	}
	return append(b, '\n')
}

// supportArchive packs entries under top/ as a gzipped tarball, every file
// 0644, with a README listing them first.
func supportArchive(top string, entries []supportEntry, now time.Time) ([]byte, error) {
	var readme strings.Builder
	readme.WriteString("Hearthgate support bundle\n\nSecrets are left out: each one, and every value that holds one, reads " + supportMarker + ".\nRead the files before you share them: they hold your hostnames, the VPS's address and recent activity.\n\n")
	for _, e := range entries {
		fmt.Fprintf(&readme, "%-40s %s\n", e.Path, e.What)
	}
	all := append([]supportEntry{{Path: "README.txt", Content: []byte(readme.String())}}, entries...)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	dirs := map[string]bool{}
	for _, e := range all {
		if strings.Contains(e.Path, "..") || strings.HasPrefix(e.Path, "/") {
			return nil, errors.New("bad path " + e.Path)
		}
		for d := path.Dir(e.Path); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	names := []string{""}
	for d := range dirs {
		names = append(names, d)
	}
	sort.Strings(names)
	for _, d := range names {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: path.Join(top, d) + "/", Mode: 0o755, ModTime: now}); err != nil {
			return nil, err
		}
	}
	for _, e := range all {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: path.Join(top, e.Path), Mode: 0o644, Size: int64(len(e.Content)), ModTime: now}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(e.Content); err != nil {
			return nil, err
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
