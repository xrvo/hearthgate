// The support bundle. The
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
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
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

// supportFile is a file in Hearthgate's data volume by name, and what it
// holds.
type supportFile struct{ Name, What string }

// supportSecrets are never copied into the bundle (the backup and
// support bundle's secrets). Each one present gets a marker under data/, and its contents
// are only read to scrub them from everything else.
var supportSecrets = []supportFile{
	{project.StateFile, "both WireGuard private keys and the preshared key"},
	{project.SSHKeyFile, "Hearthgate's SSH key"},
	{filePassword, "the UI password's hash"},
	{fileSetupCode, "the setup code's hash"},
	{fileTLSKey, "the UI certificate's private key"},
}

// supportData are the data-volume files the bundle copies (scrubbed). None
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
	{project.CaddyHoldFile, "Whether caddy.json holds certificates back until the wizard sees the path"},
	{project.CaddyKickFile, "When Caddy was last asked to try for its certificates again"},
	{project.CaddyRequestsFile, "Whether Caddy logs requests for Hearthgate to count"},
	{lastWriteName, "The hash of the config editor's last write"},
	{fileTLSCert, "The UI's certificate (public)"},
}

// supportOutDirs are the home files' directories (formats.md "Rendered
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
	nav := "settings"
	if !s.setupDone() {
		nav = "support"
	}
	s.render(w, r, http.StatusOK, "support/index", page{Title: "Support bundle", Nav: nav, Data: d})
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
			if f.Name == fileEdgeOnEdge {
				out = append(out, supportEntry{Path: "data/" + f.Name, What: f.What, Content: scrubEdgeOnEdge(b, needles)})
				continue
			}
			add("data/"+f.Name, f.What, b)
		}
	}
	for _, f := range supportSecrets {
		if supportFileExists(roots, f.Name) {
			out = append(out, supportEntry{Path: "data/" + f.Name, What: "Left out: " + f.What, Content: []byte(supportMarker + "\n"), Marker: true})
		}
	}

	for _, d := range supportOutDirs {
		for _, e := range readSupportDir(d.Dir) {
			add(d.Prefix+e.Path, "A rendered file", e.Content)
		}
	}
	// The edge files are kept in edge-applied.json, not on disk.
	if edge, err := s.readEdgeFiles(); err == nil {
		for _, p := range edge.Paths() {
			add("files/edge/"+p, "A rendered edge file, as the last Apply made it", edge[p].Content)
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
// in, first hit winning: s.state, then s.dir (in the container both are
// /data).
func (s *server) supportRoots() []*os.Root {
	roots := []*os.Root{s.state}
	if s.dir != "" {
		if rt, err := os.OpenRoot(s.dir); err == nil {
			// Deduplicate when s.state and s.dir are the same directory (/data).
			si, err1 := s.state.Stat(".")
			di, err2 := rt.Stat(".")
			if err1 == nil && err2 == nil && os.SameFile(si, di) {
				rt.Close()
			} else {
				roots = append(roots, rt)
			}
		}
	}
	return roots
}

// readRegularSupport reads name from rt only when it is a regular file (never
// following symlinks).
func readRegularSupport(rt *os.Root, name string) ([]byte, bool) {
	linfo, err := rt.Lstat(name)
	if err != nil || !linfo.Mode().IsRegular() {
		return nil, false
	}
	f, err := rt.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, supportMaxFile))
	if err != nil {
		return nil, false
	}
	return b, true
}

func readSupportFile(roots []*os.Root, name string) ([]byte, bool) {
	for _, rt := range roots {
		if b, ok := readRegularSupport(rt, name); ok {
			return b, true
		}
	}
	return nil, false
}

// readAllSupportFiles returns regular-file contents for name across every
// root so a secondary root's secrets are never shadowed.
func readAllSupportFiles(roots []*os.Root, name string) [][]byte {
	var out [][]byte
	for _, rt := range roots {
		if b, ok := readRegularSupport(rt, name); ok {
			out = append(out, b)
		}
	}
	return out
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
// wherever it is found: the secrets, edge-applied.json (holds edge wg0.conf),
// and state.json's old backups.
func isSupportSecret(name string) bool {
	if name == fileEdgeApplied || strings.HasPrefix(name, fileEdgeApplied+".") {
		return true
	}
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
		if b, ok := readRegularSupport(rt, p); ok {
			out = append(out, supportEntry{Path: p, Content: b})
		}
		return nil
	})
	return out
}

// supportNeedles are the secret values to scrub wherever they appear: the
// keys in state.json (across all roots, with fallback extraction if corrupt),
// edge-applied.json WireGuard keys, the password and setup-code hashes,
// PEM key lines and overlapping base64 windows, and the asking session's
// token and CSRF token.
func (s *server) supportNeedles(roots []*os.Root, r *http.Request) []string {
	var raw, pemNeedles []string
	for _, b := range readAllSupportFiles(roots, project.StateFile) {
		if st, err := state.Parse(b, project.StateFile); err == nil {
			raw = append(raw, st.HomePrivate, st.EdgePrivate, st.Preshared)
		} else {
			for _, m := range supportCorruptStateKey.FindAllSubmatch(b, -1) {
				raw = append(raw, string(m[1]))
			}
		}
	}
	// Also extract any PrivateKey/PresharedKey values from kept edge files.
	if edge, err := s.readEdgeFiles(); err == nil {
		for _, f := range edge {
			for _, m := range supportKeyValueExtract.FindAllSubmatch(f.Content, -1) {
				raw = append(raw, string(m[1]))
			}
		}
	}
	for _, name := range []string{filePassword, fileSetupCode} {
		for _, b := range readAllSupportFiles(roots, name) {
			raw = append(raw, strings.TrimSpace(string(b)))
		}
	}
	for _, name := range []string{project.SSHKeyFile, fileTLSKey} {
		for _, b := range readAllSupportFiles(roots, name) {
			pemNeedles = appendPEMNeedles(pemNeedles, b)
		}
	}
	if r != nil {
		for _, name := range []string{cookieName, deviceCookieName} {
			if c, err := r.Cookie(name); err == nil {
				raw = append(raw, c.Value)
			}
		}
		if sess, ok := r.Context().Value(sessionKey{}).(session); ok && sess.csrf != "" {
			raw = append(raw, sess.csrf)
		}
	}
	return expandSupportNeedles(raw, pemNeedles)
}

func appendPEMNeedles(out []string, raw []byte) []string {
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		if len(line) >= 12 {
			out = append(out, line)
		}
	}
	rest := raw
	for len(rest) > 0 {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		b64Full := base64.StdEncoding.EncodeToString(blk.Bytes)
		if len(b64Full) >= 12 {
			out = append(out, b64Full)
		}
		for _, width := range []int{64, 76} {
			for i := 0; i < len(b64Full); i += width {
				chunk := b64Full[i:min(i+width, len(b64Full))]
				if len(chunk) >= 12 {
					out = append(out, chunk)
				}
			}
		}
		const win, step = 24, 12
		if len(b64Full) >= win {
			for i := 0; i+win <= len(b64Full); i += step {
				out = append(out, b64Full[i:i+win])
			}
			out = append(out, b64Full[len(b64Full)-win:])
		}
		if len(b64Full) >= 12 {
			out = append(out, b64Full[len(b64Full)-12:])
		}
	}
	return out
}

func expandSupportNeedles(general, pemNeedles []string) []string {
	seen := map[string]bool{}
	add := func(s string, minLen int) {
		if len(s) < minLen || seen[s] {
			return
		}
		seen[s] = true
	}
	addWithVariants := func(n string, minLen int) {
		if len(n) < minLen {
			return
		}
		add(n, minLen)
		unpadded := strings.TrimRight(n, "=")
		add(unpadded, minLen)
		add(url.QueryEscape(n), minLen)
		add(url.QueryEscape(unpadded), minLen)
		escaped := html.EscapeString(n)
		add(escaped, minLen)
		add(strings.ReplaceAll(escaped, "+", "&#43;"), minLen)
		// Base64url form (+ -> -, / -> _) in case a key was re-encoded as URL-safe base64.
		if strings.ContainsAny(n, "+/") {
			b64url := strings.NewReplacer("+", "-", "/", "_").Replace(n)
			add(b64url, minLen)
			add(strings.TrimRight(b64url, "="), minLen)
		}
	}
	for _, n := range general {
		addWithVariants(n, 16)
	}
	for _, n := range pemNeedles {
		addWithVariants(n, 12)
	}
	keep := make([]string, 0, len(seen))
	for n := range seen {
		keep = append(keep, n)
	}
	// Longest first, so a needle inside another doesn't leave a remainder.
	sort.Slice(keep, func(i, j int) bool {
		if len(keep[i]) != len(keep[j]) {
			return len(keep[i]) > len(keep[j])
		}
		return keep[i] < keep[j]
	})
	return keep
}

var (
	// supportKeyValue is a WireGuard key line's value, including JSON-escaped
	// tabs (\t) and stopping at the backslash of an escaped newline.
	supportKeyValue        = regexp.MustCompile(`(?i)\b((?:Private|Preshared)Key(?:[ \t]|\\t)*=(?:[ \t]|\\t)*)[^\s"\\]+`)
	supportKeyValueExtract = regexp.MustCompile(`(?i)\b(?:Private|Preshared)Key[ \t]*=[ \t]*([^\s"\\]{16,})`)
	// supportKeyField and supportKeyFieldEscaped match state.json's key fields,
	// both raw JSON and JSON-escaped strings inside activity.json/status.json.
	supportKeyField        = regexp.MustCompile(`("(?:home_private_key|edge_private_key|preshared_key|private_key)"\s*:\s*)"(?:[^"\\]|\\.)*"`)
	supportKeyFieldEscaped = regexp.MustCompile(`(\\"(?:home_private_key|edge_private_key|preshared_key|private_key)\\"(?:\s|\\[tnr])*:(?:\s|\\[tnr])*\\")(?:[^"\\]|\\[^"])*\\"`)
	supportCorruptStateKey = regexp.MustCompile(`"(?:home_private_key|edge_private_key|preshared_key|private_key)"\s*:\s*"([^"\\]{16,})"`)
	// supportPEM is any complete PEM private key block; supportPEMTruncated
	// catches a PEM private key whose END marker was truncated.
	supportPEM          = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	supportPEMTruncated = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r|\n|\\r|\\n|[ \t])*[A-Za-z0-9+/=]{12,}(?:\\r|\\n|[A-Za-z0-9+/=\r\n \t])*`)
	// supportHash is a password hash as auth.go writes it.
	supportHash = regexp.MustCompile(hashScheme + `\$[0-9]+\$[A-Za-z0-9+/=_-]+\$[A-Za-z0-9+/=_-]+`)
)

// scrubSupport replaces every secret in b with supportMarker. Regexes run
// before needles so a needle match inside a PEM block cannot break
// supportPEMTruncated.
func scrubSupport(b []byte, needles []string) []byte {
	b = supportPEM.ReplaceAll(b, []byte(supportMarker))
	b = supportPEMTruncated.ReplaceAll(b, []byte(supportMarker))
	b = supportKeyValue.ReplaceAll(b, []byte("${1}"+supportMarker))
	b = supportKeyField.ReplaceAll(b, []byte(`${1}"`+supportMarker+`"`))
	b = supportKeyFieldEscaped.ReplaceAll(b, []byte(`${1}`+supportMarker+`\"`))
	b = supportHash.ReplaceAll(b, []byte(supportMarker))
	for _, n := range needles {
		b = bytes.ReplaceAll(b, []byte(n), []byte(supportMarker))
	}
	return b
}

// scrubEdgeOnEdge decodes edge-onedge.json's base64-marshaled Files map,
// scrubs each decoded file's plaintext bytes, re-marshals, and scrubs the
// resulting JSON. Falls back to scrubSupport on non-standard JSON.
func scrubEdgeOnEdge(raw []byte, needles []string) []byte {
	var rec edgeOnEdgeRecord
	if err := json.Unmarshal(raw, &rec); err == nil && rec.Files != nil {
		for k, content := range rec.Files {
			rec.Files[k] = scrubSupport(content, needles)
		}
		return scrubSupport(supportJSON(rec), needles)
	}
	return scrubSupport(raw, needles)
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
