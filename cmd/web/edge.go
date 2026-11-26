// Ticket P4: the Edge page (plan A § Steps 4 and Decisions 17, 18, 23; plan
// B Decision 23). This file holds the page itself, the edge files with their
// download, and edge-copied.json. SSH setup is in edge_ssh.go; the
// operations (start, stop, restart, install, logs, checks, rotate) are in
// edge_ops.go, each one a P1 operation.
//
// The page, top to bottom: P7's "What Hearthgate sees from home" tiles (a
// slot, filled by templates/edge/ when P7 lands), the Remote control panel
// (live with SSH, locked and offering "Set up SSH access" without), the edge
// files (without SSH), and the tunnel keys.
//
// Security (plan A § Security model changes): tunnel/wg0.conf holds the
// edge's private key and the preshared key. The page hides them unless the
// request asks for them (keys=1); every response is no-store (W2), and the
// bundle download needs a session like every other route. Nothing from the
// edge is shown but as escaped, cleaned, capped text.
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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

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

// edgeFile is one file of the edge bundle, as the page lists it. The paths
// and modes are render's (TestEdgeFilesMatchTheRenderer checks them).
type edgeFile struct {
	Path   string // relative to generated/edge/ and to edge.dir on the VPS
	What   string
	Mode   fs.FileMode
	Secret bool // holds the edge's keys: hidden until "Show the keys"
}

var edgeFiles = []edgeFile{
	{"docker-compose.yml", "The two containers, their images and ports", 0o644, false},
	{"proxy/nginx.conf", "Passes 443 through to home, untouched", 0o644, false},
	{"tunnel/firewall.sh", "Default-deny firewall, loaded before the tunnel comes up", 0o644, false},
	// E1: the script the tunnel runs at each start to tell the proxy.
	{"tunnel-init/90-hearthgate-boot", "Tells the proxy each time the tunnel restarts", 0o755, false},
	{"tunnel/wg0.conf", "The edge’s WireGuard key and the preshared key", 0o600, true},
}

func edgeFileByPath(p string) (edgeFile, bool) {
	for _, f := range edgeFiles {
		if f.Path == p {
			return f, true
		}
	}
	return edgeFile{}, false
}

// maxEdgeFile caps what is read of one generated edge file.
const maxEdgeFile = 1 << 20

// errNoEdgeFiles: generated/edge/ is missing a file; the project isn't set
// up (or not applied) yet.
var errNoEdgeFiles = errors.New("the edge files haven't been generated yet")

// readEdgeFiles returns the edge bundle as it is on disk in generated/edge/
// (what home runs against and what the user copies), keyed by path relative
// to generated/edge/, with render's modes. It reads through an os.Root, so no
// link leads it out of generated/edge/.
func (s *server) readEdgeFiles() (render.Files, error) {
	root, err := os.OpenRoot(filepath.Join(s.dir, filepath.FromSlash(render.EdgeDir)))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errNoEdgeFiles
		}
		return nil, err
	}
	defer root.Close()
	out := render.Files{}
	for _, f := range edgeFiles {
		h, err := root.Open(f.Path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errNoEdgeFiles
		}
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(h, maxEdgeFile+1))
		h.Close()
		if err != nil {
			return nil, err
		}
		if len(data) > maxEdgeFile {
			return nil, errors.New("generated/edge/" + f.Path + " is too large")
		}
		out[f.Path] = render.File{Content: data, Mode: f.Mode}
	}
	return out, nil
}

// withEdgePrefix returns bundle (paths relative to generated/edge/) as
// generated files, the form project.Push and markPushed take.
func withEdgePrefix(bundle render.Files) render.Files {
	out := render.Files{}
	for p, f := range bundle {
		out[render.EdgeDir+p] = f
	}
	return out
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// edge-copied.json (plan A § Steps 4): which version of each edge file the
// VPS has, as far as Hearthgate can tell. A file is marked with the SHA-256
// of its content when the user says they copied it, when an SSH push
// installs it, when a check finds it on the edge, or (P8) when home observes
// its effect. A file whose content no longer matches its mark is changed:
// it waits to be copied.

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

// loadEdgeCopied reads edge-copied.json from web-data. A missing, oversized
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

func (s *server) saveEdgeCopied(rec edgeCopied) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.state, fileEdgeCopied, append(data, '\n'), 0o600)
}

// markEdgeCopied marks paths of bundle (relative to generated/edge/) as on
// the VPS, with their content in bundle, and records the event. It returns
// the paths it marked: those whose mark changed. P8 calls it too.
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
		s.ops.record(monitor.Event{At: s.now(), Kind: edgeMarkKind(by), Files: marked, By: by}) // P8: "seen" when home observed it
	}
	return marked, nil
}

// edgeStale lists the files of bundle the VPS doesn't have, as far as
// Hearthgate can tell, in edgeFiles order. When generated/edge.pushed names
// this very bundle (an SSH push, P1's or ctl's, installed it), every file
// is on the VPS, and the marks are brought up to date.
func (s *server) edgeStale(bundle render.Files) []string {
	if s.pushedHash() == bundle.Hash() {
		s.markEdgeCopied(bundle, bundle.Paths(), markedByPush)
		return nil
	}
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
func (s *server) staleEdgeCount(cfg *config.Config) int {
	if cfg == nil || cfg.SSH != "" {
		return 0
	}
	// A render asks several times (the banner, the nav badge) and every live
	// client re-renders on each store change, so the answer is kept for up to
	// staleCountTTL, and dropped at once when an edge file, edge.pushed or the
	// copied record changes (size or mtime).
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

// edgeSignature is the size and mtime of what staleEdgeCount depends on.
func (s *server) edgeSignature() string {
	var b strings.Builder
	add := func(name string, fi os.FileInfo, err error) {
		if err != nil {
			fmt.Fprintf(&b, "%s:-;", name)
			return
		}
		fmt.Fprintf(&b, "%s:%d:%d;", name, fi.Size(), fi.ModTime().UnixNano())
	}
	gen := filepath.Join(s.dir, "generated")
	for _, f := range edgeFiles {
		fi, err := os.Stat(filepath.Join(s.dir, filepath.FromSlash(render.EdgeDir), filepath.FromSlash(f.Path)))
		add(f.Path, fi, err)
	}
	fi, err := os.Stat(filepath.Join(gen, "edge.pushed"))
	add("pushed", fi, err)
	if s.state != nil {
		fi, err := s.state.Stat(fileEdgeCopied)
		add("copied", fi, err)
	}
	return b.String()
}

// pushedHash reads generated/edge.pushed: the hash of the bundle the last
// SSH push installed, or "".
func (s *server) pushedHash() string {
	f, err := os.OpenInRoot(filepath.Join(s.dir, "generated"), "edge.pushed")
	if err != nil {
		return ""
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 256))
	return strings.TrimSpace(string(data))
}

// ---------------------------------------------------------------------------
// The page

// edgeMessages are the notes a redirect back to /edge may show (?msg=):
// only these, never text from the request.
var edgeMessages = map[string]struct{ Class, Text string }{
	"copied":       {"ok", "Marked the edge files copied."},
	"moved":        {"warn", "The edge files changed since you opened this page, so nothing was marked. Here they are as they stand now."},
	"ssh-on":       {"ok", "SSH access is on: saved edge.ssh to hearthgate.yml. The remote control panel is live."},
	"ssh-off":      {"ok", "SSH access is off: removed edge.ssh from hearthgate.yml. Hearthgate no longer connects to the VPS; the key stays, so turning it back on needs only a new test."},
	"trusted":      {"ok", "Saved the VPS’s host key in generated/known_hosts, the same file ctl uses."},
	"test-first":   {"warn", "Test the connection first, and trust the VPS’s host key, then turn SSH access on."},
	"stale-test":   {"warn", "The key you were shown is not the one from the latest test, so nothing was trusted. Compare the key shown now, then trust it or test again."},
	"bad-user":     {"warn", "That isn’t a user name the VPS can have: letters, digits, “.”, “_” and “-”, starting with a letter or “_”."},
	"rotate-typo":  {"warn", "Type rotate to confirm. Nothing was changed."},
	"stop-first":   {"warn", "Confirm stopping the edge first. Nothing was changed."},
	"follow-other": {"warn", "Another session is following the edge’s logs. It stops when that session stops it, signs out, or after 10 minutes."},
	"no-service":   {"warn", "Pick the tunnel or the proxy container."},
}

type edgeNote struct{ Class, Text string }

// edgeView is the Edge page's data.
type edgeView struct {
	CSRF string
	Err  string // the project isn't set up; nothing else is shown
	Note *edgeNote
	Busy bool // an operation runs: actions wait

	Address string // edge.address
	Dir     string // edge.dir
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
	Hash     string // of the files shown, for "I've copied them"
	Commands edgeCommands

	// Tunnel keys.
	RotateOpen bool

	// P7: what the monitoring slots show.
	Mon *edgeMon
}

type edgeFileView struct {
	Path, VPSPath, What string
	Secret              bool
	Changed             bool
	Open                bool
	ShowKeys            bool
	Content             string
}

// edgeCommands is the manual install, on the VPS.
type edgeCommands struct {
	Mkdir   string
	Chmod   string
	Env     string
	Up      string
	Extract string
}

func (v edgeView) HasStale() bool { return len(v.Stale) > 0 }

func (s *server) edgePage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	v := edgeView{CSRF: mustSession(r).csrf, Busy: s.ops.running()}
	if m, ok := edgeMessages[q.Get("msg")]; ok {
		v.Note = &edgeNote{m.Class, m.Text}
	}
	cfg, err := readConfig(s.dir)
	if err != nil {
		v.Err = edgeConfigError(err)
		s.render(w, r, http.StatusOK, "edge/index", page{Title: "Edge", Nav: "edge", Data: v})
		return
	}
	v.Address, v.Dir, v.SSH, v.SSHOn = cfg.EdgeAddress, cfg.EdgeDir, cfg.SSH, cfg.SSH != ""
	for _, p := range cfg.Publish {
		v.Hosts = append(v.Hosts, p.Hostname)
	}
	v.Commands = manualCommands(cfg)
	v.RotateOpen = q.Get("rotate") == "1"

	bundle, err := s.readEdgeFiles()
	if err != nil {
		v.FilesErr = edgeFilesError(err)
	} else {
		v.Stale = s.edgeStale(bundle)
		v.Hash = bundle.Hash()
		open := q.Get("file")
		showKeys := q.Get("keys") == "1"
		for _, f := range edgeFiles {
			fv := edgeFileView{Path: f.Path, VPSPath: "~/" + cfg.EdgeDir + "/" + f.Path, What: f.What, Secret: f.Secret}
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
	// P7: the monitoring slots, and the live view.
	v.Mon = s.edgeMon(cfg, v.CSRF)
	s.render(w, r, http.StatusOK, "edge/index", page{Title: "Edge", Nav: "edge", Data: v, Live: s.liveOn(edgeLiveName, nil)})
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
	if errors.Is(err, fs.ErrNotExist) {
		return "There is no generated/hearthgate.yml yet. Finish the setup first."
	}
	return sentence("hearthgate.yml can't be read: " + err.Error())
}

func edgeFilesError(err error) string {
	if errors.Is(err, errNoEdgeFiles) {
		return "The edge files haven't been generated yet. Finish the setup, or apply the pending changes."
	}
	return sentence("the edge files can't be read: " + err.Error())
}

// manualCommands are the commands to install the edge by hand, run on the
// VPS: edge.dir is validated by config.Parse.
func manualCommands(cfg *config.Config) edgeCommands {
	dir := "~/" + cfg.EdgeDir
	return edgeCommands{
		Mkdir:   "mkdir -p " + dir + "/tunnel " + dir + "/proxy",
		Chmod:   "cd " + dir + " && chmod 600 tunnel/wg0.conf",
		Env:     "{ echo HEARTHGATE_PUID=$(id -u); echo HEARTHGATE_PGID=$(id -g); } > .env",
		Up:      "docker compose up -d --remove-orphans",
		Extract: "mkdir -p " + dir + " && tar -xzf hearthgate-edge.tar.gz -C " + dir,
	}
}

// edgeBundle is the download: the edge files as a gzipped tarball, the same
// bytes `ctl bundle` writes for the same files and time.
func (s *server) edgeBundle(w http.ResponseWriter, r *http.Request) {
	bundle, err := s.readEdgeFiles()
	if err != nil {
		s.message(w, r, http.StatusConflict, "No edge files", edgeFilesError(err))
		return
	}
	archive, err := project.Bundle(withEdgePrefix(bundle), s.now())
	if err != nil {
		s.log.Printf("packing the edge bundle: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="hearthgate-edge.tar.gz"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(archive))
}

// edgeCopiedPost is "I've copied them" (and, with check=1, "I've installed
// it: run the checks"). It marks the files the page showed, by their hash:
// when they changed since, nothing is marked.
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
		s.message(w, r, http.StatusInternalServerError, "Not saved", "The mark couldn't be saved in the web-data volume.")
		return
	}
	if r.PostFormValue("check") == "1" {
		s.startEdgeOp(w, r, s.checksSpec())
		return
	}
	http.Redirect(w, r, "/edge?msg=copied", http.StatusSeeOther)
}
