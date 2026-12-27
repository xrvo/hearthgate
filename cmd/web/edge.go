// The Edge page: the edge files with their download, edge-applied.json (the
// edge files the last Apply rendered) and edge-copied.json. SSH setup is in
// edge_ssh.go; the operations (start, stop, restart, install, logs, checks)
// are in edge_ops.go.
//
// The page, top to bottom: "What Hearthgate sees from home" tiles
// (edge_monitoring.go), the Remote control panel (live with SSH, locked and
// offering "Set up SSH access" without), the edge files (without SSH), and
// the tunnel keys.
//
// Security: wireguard/wg0.conf holds the edge's private key and the preshared
// key. The page hides them unless the request asks for them (keys=1); every
// response is no-store, and the bundle download needs a session like every
// other route. Nothing from the edge is shown but as escaped, cleaned, capped
// text.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/diff"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

func init() {
	addRoute("GET", "/edge", (*server).edgePage)
	addRoute("GET", "/edge/bundle", (*server).edgeBundle)
	addRoute("POST", "/edge/copied", (*server).edgeCopiedPost)
}

// edgeFile is one of the four edge files, as the page lists it. The paths
// are render's keys minus render.EdgePrefix, each at render.EdgeFileMode
// (TestEdgeFilesMatchTheRenderer checks them).
type edgeFile struct {
	Path   string // relative to the edge directory on the VPS
	What   string
	Mode   fs.FileMode
	Secret bool // holds the edge's keys: hidden until "Show the keys"
}

var edgeFiles = []edgeFile{
	{"compose.yml", "The two containers, their images, ports and network", render.EdgeFileMode, false},
	{"wireguard/wg0.conf", "The edge’s WireGuard key, home’s public key and the preshared key", render.EdgeFileMode, true},
	{"wireguard/edge-noflush.rules", "Forwards 443, 80 and the agent ports through edge nginx", render.EdgeFileMode, false},
	{"nginx/nginx.conf", "Passes 443 and 80 through to home with the visitor’s address, and relays each agent’s port", render.EdgeFileMode, false},
}

func edgeFileByPath(p string) (edgeFile, bool) {
	for _, f := range edgeFiles {
		if f.Path == p {
			return f, true
		}
	}
	return edgeFile{}, false
}

// ---------------------------------------------------------------------------
// edge-applied.json: the edge files the last Apply, or the wizard,
// rendered. Hearthgate writes edge files nowhere else at home: this is what
// the Edge page shows and packs, what the next render's edge files are
// compared with (Compare's edgeHas), and, with their edge hash, what the
// probe compares 45899's answer with. 0600: wg0.conf holds the edge's key.

const fileEdgeApplied = "edge-applied.json"

// maxEdgeApplied caps what is read of edge-applied.json.
const maxEdgeApplied = 1 << 20

type edgeAppliedRecord struct {
	EdgeHash string            `json:"edge_hash"`   // render.EdgeHash, as nginx.conf returns it on 45899
	Files    map[string]string `json:"files"`       // by path in the edge directory
	At       time.Time         `json:"at,omitzero"` // when it was written
}

// errNoEdgeFiles: there is no edge-applied.json yet; the project isn't set
// up yet.
var errNoEdgeFiles = errors.New("the edge files haven't been generated yet")

// errEdgeAppliedDamaged: edge-applied.json can't be read back.
var errEdgeAppliedDamaged = errors.New("the kept edge files (edge-applied.json) are damaged: apply again, or, during the setup, press Continue on its Certificates step")

// loadEdgeApplied reads edge-applied.json: the four edge files, keyed by path
// in the edge directory at render.EdgeFileMode, and their edge hash.
func (s *server) loadEdgeApplied() (render.Files, string, error) {
	if s.state == nil {
		return nil, "", errNoEdgeFiles
	}
	f, err := s.state.Open(fileEdgeApplied)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", errNoEdgeFiles
	}
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEdgeApplied+1))
	if err != nil {
		return nil, "", err
	}
	var rec edgeAppliedRecord
	if len(data) > maxEdgeApplied || json.Unmarshal(data, &rec) != nil || !reSHA256.MatchString(rec.EdgeHash) ||
		len(rec.Files) != len(edgeFiles) {
		return nil, "", errEdgeAppliedDamaged
	}
	out := render.Files{}
	for _, ef := range edgeFiles {
		c, ok := rec.Files[ef.Path]
		if !ok {
			return nil, "", errEdgeAppliedDamaged
		}
		out[ef.Path] = render.File{Content: []byte(c), Mode: ef.Mode}
	}
	return out, rec.EdgeHash, nil
}

// readEdgeFiles returns the edge files as the last Apply rendered them (what
// the VPS should run and the user copies), keyed by path in the edge
// directory, at render's modes.
func (s *server) readEdgeFiles() (render.Files, error) {
	files, _, err := s.loadEdgeApplied()
	return files, err
}

// saveEdgeApplied keeps the edge files of files (render's keys) and their
// edge hash in edge-applied.json.
func (s *server) saveEdgeApplied(files render.Files) error {
	edge := files.WithPrefix(render.EdgePrefix)
	hash := edgeHashOf(edge)
	if hash == "" {
		return errors.New("nginx.conf carries no edge hash")
	}
	rec := edgeAppliedRecord{EdgeHash: hash, Files: map[string]string{}, At: s.now().UTC()}
	for _, ef := range edgeFiles {
		f, ok := edge[ef.Path]
		if !ok {
			return fmt.Errorf("no %s was rendered", ef.Path)
		}
		rec.Files[ef.Path] = string(f.Content)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.state, fileEdgeApplied, append(data, '\n'), 0o600)
}

// edgeHas is Compare's edgeHas: the edge files as last applied, by render's
// keys. Without edge-applied.json it is empty, so every edge file is pending.
func (s *server) edgeHas() map[string][]byte {
	out := map[string][]byte{}
	if files, err := s.readEdgeFiles(); err == nil {
		for p, f := range files {
			out[render.EdgePrefix+p] = f.Content
		}
	}
	return out
}

// edgeHashOf is the edge hash edge's nginx.conf (by path in the edge
// directory) returns on 45899: the one RenderAll computed, or "".
func edgeHashOf(edge render.Files) string {
	conf := edge[strings.TrimPrefix(render.EdgeNginxConf, render.EdgePrefix)].Content
	_, rest, ok := bytes.Cut(conf, []byte(render.EdgeAnswerPrefix))
	if !ok || len(rest) < 64 || !reSHA256.Match(rest[:64]) {
		return ""
	}
	return string(rest[:64])
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// edge-copied.json: which version of each edge file the VPS has, as far as
// Hearthgate can tell. A file is marked with the SHA-256 of its content when
// the user says they copied it, when an SSH push installs it, when a check
// finds it on the edge, or when home observes its effect. A file whose
// content no longer matches its mark is changed: it waits to be copied.

const fileEdgeCopied = "edge-copied.json"

// maxEdgeCopied caps what is read of edge-copied.json.
const maxEdgeCopied = 64 << 10

// Who marked a file copied (monitor.Event.By).
const (
	markedByUser = "user"
	markedByPush = "push"
	markedByPoll = "poll"
)

type edgeCopied struct {
	Files map[string]copiedMark `json:"files"`
}

type copiedMark struct {
	SHA256 string    `json:"sha256"`
	At     time.Time `json:"at"`
	By     string    `json:"by"`
}

var reSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// edgeCopiedMu serialises reading and writing edge-copied.json.
var edgeCopiedMu sync.Mutex

// loadEdgeCopied reads edge-copied.json from Hearthgate's data volume. A missing, oversized
// or unreadable file is an empty record; entries for unknown paths or
// without a SHA-256 are dropped.
func (s *server) loadEdgeCopied() edgeCopied {
	rec := edgeCopied{Files: map[string]copiedMark{}}
	f, err := s.state.Open(fileEdgeCopied)
	if err != nil {
		return rec
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEdgeCopied+1))
	if err != nil || len(data) > maxEdgeCopied {
		return rec
	}
	var raw edgeCopied
	if json.Unmarshal(data, &raw) != nil {
		return rec
	}
	for p, m := range raw.Files {
		if _, ok := edgeFileByPath(p); ok && reSHA256.MatchString(m.SHA256) {
			rec.Files[p] = m
		}
	}
	return rec
}

// edgeCopiedMarks is loadEdgeCopied's marks, for a caller without the lock (SE4).
func (s *server) edgeCopiedMarks() map[string]copiedMark {
	edgeCopiedMu.Lock()
	defer edgeCopiedMu.Unlock()
	return s.loadEdgeCopied().Files
}

func (s *server) saveEdgeCopied(rec edgeCopied) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.state, fileEdgeCopied, append(data, '\n'), 0o600)
}

// markEdgeCopied marks paths of bundle (relative to the edge directory) as on
// the VPS, with their content in bundle, and records the event. It returns
// the paths it marked: those whose mark changed. edgemarks.go calls it too.
func (s *server) markEdgeCopied(bundle render.Files, paths []string, by string) ([]string, error) {
	edgeCopiedMu.Lock()
	rec := s.loadEdgeCopied()
	var marked []string
	for _, p := range paths {
		f, ok := bundle[p]
		if _, known := edgeFileByPath(p); !ok || !known {
			continue
		}
		sum := sha256Hex(f.Content)
		if rec.Files[p].SHA256 == sum {
			continue
		}
		rec.Files[p] = copiedMark{SHA256: sum, At: s.now().UTC(), By: by}
		marked = append(marked, p)
	}
	var err error
	if len(marked) > 0 {
		err = s.saveEdgeCopied(rec)
	}
	edgeCopiedMu.Unlock()
	if err != nil {
		return nil, err
	}
	if len(marked) > 0 {
		s.ops.record(monitor.Event{At: s.now(), Kind: edgeMarkKind(by), Files: marked, By: by}) // "seen" when home observed it
		s.ops.notify(view.TopicPending)
	}
	return marked, nil
}

// edgeStale lists the files of bundle the VPS doesn't have, as far as
// Hearthgate can tell, in edgeFiles order: the edge needs updating until
// they are marked (by the user, a push, the poll or what home observes).
func (s *server) edgeStale(bundle render.Files) []string {
	edgeCopiedMu.Lock()
	rec := s.loadEdgeCopied()
	edgeCopiedMu.Unlock()
	var out []string
	for _, f := range edgeFiles {
		if b, ok := bundle[f.Path]; ok && rec.Files[f.Path].SHA256 != sha256Hex(b.Content) {
			out = append(out, f.Path)
		}
	}
	return out
}

// staleEdgeCount is how many edge files wait for the user to copy them: the
// stale-files banner's and the nav badge's number. Zero with edge.ssh set
// (a push installs them), without files, or without a readable config.
func (s *server) staleEdgeCount(cfg *config.Settings) int {
	if cfg == nil || cfg.Edge.SSH != nil {
		return 0
	}
	// A render asks several times (the banner, the nav badge) and every live
	// client re-renders on each store change, so the answer is kept for up to
	// staleCountTTL, and dropped at once when the applied or the copied
	// record changes (size or mtime).
	sig := s.edgeSignature()
	staleCountMu.Lock()
	c, ok := staleCountCache[s.dir]
	staleCountMu.Unlock()
	if ok && c.sig == sig && time.Since(c.at) < staleCountTTL {
		return c.n
	}
	n := 0
	if bundle, err := s.readEdgeFiles(); err == nil {
		n = len(s.edgeStale(bundle))
	}
	staleCountMu.Lock()
	staleCountCache[s.dir] = staleCount{sig: sig, at: time.Now(), n: n}
	staleCountMu.Unlock()
	return n
}

const staleCountTTL = 5 * time.Second

type staleCount struct {
	sig string
	at  time.Time
	n   int
}

var (
	staleCountMu    sync.Mutex
	staleCountCache = map[string]staleCount{} // by data directory
)

// reset drops cached test, status and log results (on backup restore) while
// keeping steps (which tests may override).
func (es *edgeState) reset() {
	es.mu.Lock()
	es.test = nil
	es.status = nil
	es.logs = nil
	es.mu.Unlock()
}

// edgeSignature is the size and mtime of what staleEdgeCount depends on.
func (s *server) edgeSignature() string {
	var b strings.Builder
	for _, name := range []string{fileEdgeApplied, fileEdgeCopied} {
		if s.state == nil {
			break
		}
		fi, err := s.state.Stat(name)
		if err != nil {
			fmt.Fprintf(&b, "%s:-;", name)
			continue
		}
		fmt.Fprintf(&b, "%s:%d:%d;", name, fi.Size(), fi.ModTime().UnixNano())
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// The page

// edgeMessages are the notes a redirect back to /edge may show (?msg=):
// only these, never text from the request.
var edgeMessages = map[string]struct{ Class, Text string }{
	"copied":       {"ok", "Marked the edge updated."},
	"moved":        {"warn", "The edge files changed since you opened this page, so nothing was marked: here they are as they stand now."},
	"ssh-on":       {"ok", "SSH access is on: Hearthgate saved edge.ssh to hearthgate.yml."},
	"ssh-off":      {"ok", "SSH access is off: Hearthgate no longer connects to the VPS, and keeps its key for a new test."},
	"trusted":      {"ok", "Saved the VPS’s host key: Hearthgate checks it on every connection."},
	"test-first":   {"warn", "Test the connection first, then turn SSH access on."},
	"stale-test":   {"warn", "The key you were shown isn’t the one from the latest test, so nothing was trusted: compare the key shown now."},
	"bad-user":     {"warn", "That isn’t a user name the VPS can have: letters, digits, “.”, “_” and “-”, starting with a letter or “_”."},
	"bad-host":     {"warn", "That isn’t an address SSH can reach: use a hostname or IP address without a port."},
	"bad-port":     {"warn", "That isn’t an SSH port: use a number from 1 to 65535."},
	"stop-first":   {"warn", "Confirm stopping the edge first. Nothing was changed."},
	"follow-other": {"warn", "Another session is following the edge’s logs, for 10 minutes at most."},
	"no-service":   {"warn", "Pick the wireguard or the nginx container."},
}

type edgeNote struct{ Class, Text string }

// edgeView is the Edge page's data.
type edgeView struct {
	CSRF string
	Err  string // the project isn't set up; nothing else is shown
	Note *edgeNote
	Busy bool // an operation runs: actions wait

	Address string // edge.address
	SSH     string // edge.ssh, when SSH access is on
	SSHOn   bool
	Hosts   []string // the published hostnames

	// The Remote control panel, with SSH.
	Remote *remoteView
	// The locked panel and SSH setup, without SSH.
	Setup *setupView

	// Edge files (without SSH) and the stale banner (either way).
	FilesErr string
	Files    []edgeFileView
	Stale    []string
	Hash     string // of the files shown, for "Mark it done"
	Commands edgeCommands

	// Monitoring slots (edge_monitoring.go).
	Mon     *edgeMon
	History *edgeHistory // traffic.go
}

type edgeFileView struct {
	Path, VPSPath, What string
	Secret              bool
	Changed             bool
	Open                bool
	ShowKeys            bool
	Content             string
}

// edgeCommands are the manual path's commands, run on the VPS.
type edgeCommands struct {
	Dir     string   // the edge directory: ~/edge.ssh.dir, or edge.ssh.dir when absolute
	Mkdir   string   // the directories at their modes, before copying by hand
	Chmod   string   // the modes again, after copying by hand
	Extract string   // with the download
	Run     []string // in Dir: what the files waiting need, or the install's `up -d`
}

func (v edgeView) HasStale() bool { return len(v.Stale) > 0 }

func (s *server) edgePage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	csrf := mustSession(r).csrf
	cfg, err := readConfig(s.dir)
	if err != nil {
		v := edgeView{CSRF: csrf, Busy: s.ops.running(), Err: edgeConfigError(err)}
		if m, ok := edgeMessages[q.Get("msg")]; ok {
			v.Note = &edgeNote{m.Class, m.Text}
		}
		s.render(w, r, http.StatusOK, "edge/index", page{Title: "Edge", Nav: "edge", Data: v})
		return
	}
	v := s.edgeData(cfg, q, csrf)
	if m, ok := edgeMessages[q.Get("msg")]; ok {
		v.Note = &edgeNote{m.Class, m.Text}
	}
	// Monitoring slots and live view.
	v.Mon = s.edgeMon(cfg, v.CSRF)
	rg := parseRange(q.Get("range"))
	v.History = &edgeHistory{Ranges: rangeLinks(rg), Body: s.edgeHistoryBody(cfg, rg, s.nowFor(r))}
	s.render(w, r, http.StatusOK, "edge/index", page{Title: "Edge", Nav: "edge", Data: v, Live: s.liveOn(edgeLiveName, edgeLiveParams(q))})
}

// edgeData is the page's data but for the monitoring, for the query q. Only
// a q that asks for a file has its content, and its keys only with keys=1.
func (s *server) edgeData(cfg *config.Settings, q url.Values, csrf string) edgeView {
	v := edgeView{CSRF: csrf, Busy: s.ops.running()}
	v.Address, v.SSH, v.SSHOn = cfg.Edge.Address, cfg.SSHTarget(), cfg.Edge.SSH != nil
	for _, p := range cfg.Publish {
		v.Hosts = append(v.Hosts, p.Hostname)
	}
	bundle, err := s.readEdgeFiles()
	if err != nil {
		v.FilesErr = edgeFilesError(err)
	} else {
		v.Stale = s.edgeStale(bundle)
		v.Commands = manualCommands(cfg.SSHDir(), v.Stale)
		v.Hash = bundle.Hash()
		open := q.Get("file")
		showKeys := q.Get("keys") == "1"
		for _, f := range edgeFiles {
			fv := edgeFileView{Path: f.Path, VPSPath: edgeDirShown(cfg.SSHDir()) + "/" + f.Path, What: f.What, Secret: f.Secret}
			fv.Changed = contains(v.Stale, f.Path)
			if open == f.Path {
				fv.Open = true
				fv.ShowKeys = f.Secret && showKeys
				text := string(bundle[f.Path].Content)
				if f.Secret && !fv.ShowKeys {
					text = diff.Redact(text)
				}
				fv.Content = text
			}
			v.Files = append(v.Files, fv)
		}
	}
	if v.SSHOn {
		v.Remote = s.remoteView(cfg, q, bundle)
	} else {
		v.Setup = s.setupView(cfg, q)
	}
	return v
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

func edgeConfigError(err error) string {
	return sentence("hearthgate.yml can't be read: " + err.Error())
}

func edgeFilesError(err error) string {
	return sentence("the edge files can't be read: " + err.Error())
}

// edgeDirShown is the edge directory as the commands on the VPS name it:
// dir under the user's home, or as is when absolute. dir is validated by
// config.ParseSettings / ValidSSHDir; it is only shown, never run.
func edgeDirShown(dir string) string {
	if dir == "" {
		dir = config.DefaultSSHDir
	}
	if strings.HasPrefix(dir, "/") {
		return dir
	}
	return "~/" + dir
}

// manualCommands are the commands for the manual path, run on the VPS, with
// stale the files waiting (edgeStale): Run is what their changes need
// (render.FileAction, each action once), or `up -d` when none waits, as for
// an install, which `up -d` covers whole. The modes are render's: the
// directory 0700, its subdirectories 0755, every file 0644.
func manualCommands(dir string, stale []string) edgeCommands {
	dir = edgeDirShown(dir)
	var cs project.Changes
	for _, p := range stale {
		cs = append(cs, project.Change{Path: render.EdgePrefix + p, Action: render.FileAction[render.EdgePrefix+p]})
	}
	if len(cs) == 0 {
		cs = project.Changes{{Path: render.EdgeCompose, Action: render.FileAction[render.EdgeCompose]}}
	}
	var files []string
	for _, f := range edgeFiles {
		files = append(files, f.Path)
	}
	return edgeCommands{
		Dir:     dir,
		Mkdir:   fmt.Sprintf("mkdir -p %[1]s && chmod 700 %[1]s && mkdir -p -m 755 %[1]s/wireguard %[1]s/nginx", dir),
		Chmod:   "cd " + dir + " && chmod 644 " + strings.Join(files, " "),
		Extract: fmt.Sprintf("mkdir -p %[1]s && chmod 700 %[1]s && tar -xpzf hearthgate-edge.tar.gz -C %[1]s", dir),
		Run:     commands(cs),
	}
}

// edgeBundle is the download: the edge files as one gzipped tarball
// (project.BundleEdge), at their modes, to unpack in the edge directory.
func (s *server) edgeBundle(w http.ResponseWriter, r *http.Request) {
	bundle, err := s.readEdgeFiles()
	if errors.Is(err, errNoEdgeFiles) { // reachable before Generate: the wizard makes them
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.message(w, r, http.StatusConflict, "No edge files", edgeFilesError(err))
		return
	}
	files := render.Files{}
	for p, f := range bundle {
		files[render.EdgePrefix+p] = f
	}
	archive, err := project.BundleEdge(files, s.now())
	if err != nil {
		s.log.Printf("packing the edge files: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="hearthgate-edge.tar.gz"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(archive))
}

// edgeCopiedPost is "Mark it done" (and, with check=1, "Mark it done and
// run the checks"): the user has updated the edge. It marks the files the
// page showed, by their hash: when they changed since, nothing is marked.
func (s *server) edgeCopiedPost(w http.ResponseWriter, r *http.Request) {
	bundle, err := s.readEdgeFiles()
	if err != nil {
		s.message(w, r, http.StatusConflict, "No edge files", edgeFilesError(err))
		return
	}
	if r.PostFormValue("hash") != bundle.Hash() {
		http.Redirect(w, r, "/edge?msg=moved", http.StatusSeeOther)
		return
	}
	if _, err := s.markEdgeCopied(bundle, bundle.Paths(), markedByUser); err != nil {
		s.log.Printf("saving %s: %v", fileEdgeCopied, err)
		s.message(w, r, http.StatusInternalServerError, "Not saved", "The mark couldn't be saved in Hearthgate's data volume.")
		return
	}
	if r.PostFormValue("check") == "1" {
		s.startEdgeOp(w, r, s.checksSpec())
		return
	}
	http.Redirect(w, r, "/edge?msg=copied", http.StatusSeeOther)
}

// edgeLiveParams are the Edge page's query values its live view needs: the
// SSH setup's, so the edge-ssh region shows what the page shows, and the
// History section's range.
func edgeLiveParams(q url.Values) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"setup", "user", "host", "port", "range"} {
		if q.Has(k) {
			out[k] = q.Get(k)
		}
	}
	return out
}
