// Encrypted backup and restore. Settings → Backup downloads
// one file holding the settings and the keys, sealed with a passphrase
// (internal/backup). The wizard offers to restore one before setup, so a
// rebuilt home comes back without reinstalling the edge: the restore writes
// the keys and settings, then the home files rendered from them (project's
// Prepare and ApplyPlan).
//
//	GET  /settings/backup   what a backup holds, and the passphrase form
//	POST /settings/backup   passphrase, confirm: the file itself
//	GET  /setup/restore     the upload form
//	POST /setup/restore     backup (file), passphrase: open it and hold it
//	GET  /setup/restore/confirm   what the held backup is and what it replaces
//	POST /setup/restore/confirm   held, current: restore it
//	POST /setup/restore/cancel    forget it
//
// The passphrase is read from the form and handed to internal/backup only:
// it is never logged, stored or echoed back into a page.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/backup"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/state"
)

func init() {
	addRoute("GET", "/settings/backup", (*server).backupPage)
	addRoute("POST", "/settings/backup", (*server).backupDownload)
	addRoute("GET", "/setup/restore", (*server).restorePage)
	addRoute("POST", "/setup/restore", (*server).restorePost)
	addRoute("GET", "/setup/restore/confirm", (*server).restoreConfirmPage)
	addRoute("POST", "/setup/restore/confirm", (*server).restoreConfirmed)
	addRoute("POST", "/setup/restore/cancel", (*server).restoreCancel)
}

// minPassphrase is the shortest passphrase a backup takes, in characters.
const minPassphrase = 12

// restoreWait bounds the wait for a running operation or the edge poll.
const restoreWait = 15 * time.Second

// backupCryptoSem serializes PBKDF2-heavy Seal and Open calls so concurrent
// requests cannot multiply CPU usage.
var backupCryptoSem = make(chan struct{}, 1)

func acquireBackupCrypto(ctx context.Context) (func(), error) {
	select {
	case backupCryptoSem <- struct{}{}:
		return func() { <-backupCryptoSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// backupOut, when set, is where a restore writes the home files in place of
// project.OutDir (tests).
var backupOut string

// backupFile is a file a backup holds. Web files live under s.state, the
// others under s.dir; in the container both are /data.
type backupFile struct {
	Name, What    string
	Web, Required bool
}

// backupFiles is everything a backup holds (spikes/formats.md, "/data"). The
// SSH public key is made again from the private one; the UI's password,
// certificate and setup code belong to the install, not the backup; the
// home files and vps-ip.json are rendered again on restore.
var backupFiles = []backupFile{
	{project.SettingsFile, "The settings", false, true},
	{project.StateFile, "Both WireGuard private keys and the preshared key", false, true},
	{project.SSHKeyFile, "Hearthgate's SSH key (if it has one)", true, false},
	{project.KnownHostsFile, "The VPS's pinned SSH host key (if one is pinned)", true, false},
}

type backupView struct {
	Files   []backupFile
	Missing string // why there's nothing to back up yet, or ""
	Err     string
}

func (s *server) backupPage(w http.ResponseWriter, r *http.Request) {
	s.renderBackup(w, r, http.StatusOK, "")
}

func (s *server) renderBackup(w http.ResponseWriter, r *http.Request, status int, problem string) {
	d := &backupView{Files: backupFiles, Err: problem}
	if _, err := s.backupContents(); err != nil {
		d.Missing = sentence(err.Error())
	}
	nav := "settings"
	if !s.setupDone() {
		nav = "backup"
	}
	s.render(w, r, status, "settings/backup", page{Title: "Backup", Nav: nav, Data: d})
}

// readBackupFiles reads the files a backup holds as they are here now, under
// the editor, deploy-key and known_hosts locks so the snapshot cannot span a
// concurrent edit. A file that can't be read is in errs instead of files.
func (s *server) readBackupFiles() (files map[string][]byte, errs map[string]error) {
	ed := s.configEdit()
	ed.mu.Lock()
	defer ed.mu.Unlock()
	deployKeyMu.Lock()
	defer deployKeyMu.Unlock()
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	files, errs = map[string][]byte{}, map[string]error{}
	data, dataErr := os.OpenRoot(s.dir)
	if dataErr == nil {
		defer data.Close()
	}
	for _, f := range backupFiles {
		root, err := data, dataErr
		if f.Web {
			root, err = s.state, nil
		}
		var b []byte
		if err == nil {
			b, err = readRegular(root, f.Name)
		}
		if err != nil {
			errs[f.Name] = err
		} else {
			files[f.Name] = b
		}
	}
	return files, errs
}

// backupContents is what a backup made now holds. A missing required file is
// an error that says the setup isn't finished.
func (s *server) backupContents() (map[string][]byte, error) {
	files, errs := s.readBackupFiles()
	for _, f := range backupFiles {
		switch err := errs[f.Name]; {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist) && f.Required:
			return nil, fmt.Errorf("there is no %s yet: finish the setup first", f.Name)
		case !errors.Is(err, fs.ErrNotExist):
			return nil, fmt.Errorf("%s can't be read: %w", f.Name, err)
		}
	}
	return files, nil
}

// passphraseProblem says what's wrong with a new backup's passphrase.
func passphraseProblem(pass, confirm string) string {
	switch {
	case utf8.RuneCountInString(pass) < minPassphrase:
		return fmt.Sprintf("Use a passphrase of at least %d characters.", minPassphrase)
	case pass != confirm:
		return "The two passphrases differ."
	}
	return ""
}

func (s *server) backupDownload(w http.ResponseWriter, r *http.Request) {
	pass := r.PostFormValue("passphrase")
	if p := passphraseProblem(pass, r.PostFormValue("confirm")); p != "" {
		s.renderBackup(w, r, http.StatusUnprocessableEntity, p)
		return
	}
	files, err := s.backupContents()
	if err != nil {
		s.renderBackup(w, r, http.StatusConflict, sentence(err.Error()))
		return
	}
	now := s.now().UTC()
	releaseCrypto, err := acquireBackupCrypto(r.Context())
	if err != nil {
		s.renderBackup(w, r, http.StatusServiceUnavailable, "Another backup or restore is busy. Try again in a moment.")
		return
	}
	out, err := backup.Seal(backup.Contents{Created: now, Hearth: s.supportVersion(), Files: files}, pass)
	releaseCrypto()
	if err != nil {
		s.log.Printf("backup: %v", err)
		s.renderBackup(w, r, http.StatusInternalServerError, sentence("The backup couldn't be made: "+err.Error()))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="hearthgate-`+now.In(zoneOf(r)).Format("20060102-1504")+backup.FileExt+`"`)
	h.Set("Cache-Control", "no-store")
	w.Write(out)
	s.log.Printf("backup: made a backup of %d files", len(files))
}

// ---------------------------------------------------------------------------
// Restore

type restoreView struct {
	Existing bool // settings or keys are there: where Back leads
	Err      string
	Files    []backupFile
	Max      string
	Keep     string          // how long an opened backup is held
	Confirm  *restoreConfirm // set: the page that asks before anything is written
}

// restoreExisting reports whether a restore would replace settings or keys.
func (s *server) restoreExisting() bool {
	p := s.ops.project()
	return p.HasConfig() || p.HasState()
}

func (s *server) restorePage(w http.ResponseWriter, r *http.Request) {
	s.renderRestore(w, r, http.StatusOK, "")
}

func (s *server) renderRestore(w http.ResponseWriter, r *http.Request, status int, problem string) {
	s.renderRestoreView(w, r, status, &restoreView{Err: problem, Files: backupFiles, Max: supportSize(backup.MaxSize)})
}

func (s *server) renderRestoreView(w http.ResponseWriter, r *http.Request, status int, d *restoreView) {
	d.Existing, d.Keep = s.restoreExisting(), plural(int(restoreKeep/time.Minute), "minute")
	nav := "setup"
	if d.Existing {
		nav = "settings"
	}
	s.render(w, r, status, "wizard/restore", page{Title: "Restore from a backup", Nav: nav, Data: d})
}

// restored is a backup's contents, each file checked.
type restored struct {
	Created  time.Time
	Settings []byte
	parsed   *config.Settings
	State    *state.State
	Key, Pub []byte // nil when the backup has no SSH key
	Known    []byte // nil when it pins no host key
}

// checkRestore checks every file of a backup before anything is written.
func checkRestore(c *backup.Contents) (*restored, error) {
	rs := &restored{Created: c.Created}
	known := map[string]bool{}
	for _, f := range backupFiles {
		known[f.Name] = true
		if _, ok := c.Files[f.Name]; f.Required && !ok {
			return nil, fmt.Errorf("the backup holds no %s", f.Name)
		}
	}
	for name := range c.Files {
		if !known[name] {
			return nil, fmt.Errorf("the backup holds %q, which Hearthgate doesn't restore", name)
		}
	}
	var err error
	rs.Settings = c.Files[project.SettingsFile]
	rs.parsed, err = config.ParseSettings(rs.Settings)
	if err != nil {
		return nil, fmt.Errorf("the backup's settings aren't valid: %w", err)
	}
	if rs.State, err = state.Parse(c.Files[project.StateFile], "the backup's "+project.StateFile); err != nil {
		return nil, err
	}
	if key, ok := c.Files[project.SSHKeyFile]; ok {
		raw, err := ssh.ParseRawPrivateKey(key)
		priv, isEd := raw.(*ed25519.PrivateKey)
		if err != nil || !isEd {
			return nil, errors.New("the backup's SSH key is not an ed25519 private key")
		}
		pub, err := ssh.NewPublicKey(priv.Public())
		if err != nil {
			return nil, err
		}
		rs.Key = key
		rs.Pub = []byte(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + deployKeyComment + "\n")
	}
	if kh, ok := c.Files[project.KnownHostsFile]; ok {
		if err := checkKnownHosts(kh); err != nil {
			return nil, err
		}
		rs.Known = kh
	}
	return rs, nil
}

// checkKnownHosts accepts only known_hosts lines (and blank ones).
func checkKnownHosts(b []byte) error {
	for n, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if _, _, _, _, _, err := ssh.ParseKnownHosts([]byte(line)); err != nil {
			return fmt.Errorf("the backup's %s isn't valid (line %d)", project.KnownHostsFile, n+1)
		}
	}
	return nil
}

const nothingWritten = " Nothing was written."

// restorePost opens an uploaded backup and holds it for the session, then
// sends the browser to the page that asks. It writes nothing.
func (s *server) restorePost(w http.ResponseWriter, r *http.Request) {
	file, hdr, err := r.FormFile("backup")
	if err != nil {
		s.renderRestore(w, r, http.StatusUnprocessableEntity, "Choose the backup file."+nothingWritten)
		return
	}
	defer file.Close()
	if hdr.Size > backup.MaxSize {
		s.renderRestore(w, r, http.StatusRequestEntityTooLarge, sentence(backup.ErrTooLarge.Error())+nothingWritten)
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, backup.MaxSize+1))
	if err != nil {
		s.renderRestore(w, r, http.StatusUnprocessableEntity, "The file couldn't be read."+nothingWritten)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), restoreWait)
	defer cancel()
	releaseCrypto, err := acquireBackupCrypto(ctx)
	if err != nil {
		s.renderRestore(w, r, http.StatusConflict, "Another backup or restore is running: wait for it to finish, then restore again."+nothingWritten)
		return
	}
	c, err := backup.Open(data, r.PostFormValue("passphrase"))
	releaseCrypto()
	if err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, backup.ErrTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		s.renderRestore(w, r, status, sentence(err.Error())+nothingWritten)
		return
	}
	rs, err := checkRestore(c)
	if err != nil {
		s.renderRestore(w, r, http.StatusUnprocessableEntity, sentence(err.Error())+nothingWritten)
		return
	}
	s.holdBackup(mustSession(r).id, rs)
	http.Redirect(w, r, "/setup/restore/confirm", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// The opened backup, held until the user confirms

// restoreKeep is how long an opened backup waits for the user's answer.
const restoreKeep = 5 * time.Minute

// heldBackup is an opened and checked backup. It holds private keys: it stays
// in memory, and only its ID, date, addresses and hostnames reach a page.
type heldBackup struct {
	ID      string // names it in the confirm form
	session view.SessionID
	rs      *restored
	expires time.Time
	macKey  []byte // keys fingerprint, so the page's value says nothing about the files
	stop    func() // stops its timer and its session listener
}

// restoreHold holds at most one opened backup for the whole server.
type restoreHold struct {
	mu  sync.Mutex
	cur *heldBackup
}

func (s *server) restoreHold() *restoreHold {
	return part(s, &s.parts.hold, func() *restoreHold { return &restoreHold{} })
}

// holdBackup holds rs for session, in place of any backup held before, until
// forget, restoreKeep or the session's end, whatever ends it.
func (s *server) holdBackup(session view.SessionID, rs *restored) *heldBackup {
	rh := s.restoreHold()
	h := &heldBackup{ID: randomToken(), session: session, rs: rs, expires: s.now().Add(restoreKeep), macKey: []byte(randomToken())}
	rh.mu.Lock()
	old := rh.cur
	rh.cur = h
	stopListen := s.ends.Listen(func(id view.SessionID, _ view.EndReason) {
		if id == session {
			rh.forget(h)
		}
	})
	timer := time.AfterFunc(restoreKeep, func() { rh.forget(h) })
	h.stop = func() { stopListen(); timer.Stop() }
	rh.mu.Unlock()
	if old != nil {
		old.stop()
	}
	// Listen first, then check: a session that ends in between is caught by
	// the listener (live.go's serveStream does the same).
	if !s.sessionAlive(session) {
		rh.forget(h)
	}
	return h
}

// forget drops h, if it is still the one held.
func (rh *restoreHold) forget(h *heldBackup) {
	rh.mu.Lock()
	held := h != nil && rh.cur == h
	if held {
		rh.cur = nil
	}
	rh.mu.Unlock()
	if held {
		h.stop()
	}
}

// heldFor returns the backup held for session, or nil.
func (s *server) heldFor(session view.SessionID) *heldBackup {
	rh := s.restoreHold()
	rh.mu.Lock()
	h := rh.cur
	rh.mu.Unlock()
	if h == nil || h.session != session {
		return nil
	}
	if !s.now().Before(h.expires) {
		rh.forget(h)
		return nil
	}
	return h
}

// ---------------------------------------------------------------------------
// The page that asks

// restoreHostsShown caps the hostnames the page lists from one file.
const restoreHostsShown = 50

// restoreConfirm is what the page says about the held backup and about what
// restoring it replaces here.
type restoreConfirm struct {
	ID      string
	Current string // fingerprint of the files the page describes
	Made    string
	Backup  settingsSummary
	Rows    []restoreRow
}

// settingsSummary is what the page shows of a settings file.
type settingsSummary struct {
	Address string
	Hosts   []string
	More    int // hostnames not listed
}

// restoreRow is one thing a restore writes, and what happens to the one here.
type restoreRow struct {
	What, Text string
	Now        *settingsSummary // the settings being replaced
}

func summarize(c *config.Settings) settingsSummary {
	sum := settingsSummary{Address: c.Edge.Address}
	for _, p := range c.Publish {
		if len(sum.Hosts) == restoreHostsShown {
			sum.More = len(c.Publish) - restoreHostsShown
			break
		}
		sum.Hosts = append(sum.Hosts, p.Hostname)
	}
	return sum
}

// madeText is when a backup was made and how long ago. The date comes from
// the backup.
func madeText(made, now time.Time) string {
	text := stamp(made.In(now.Location()))
	switch d := now.Sub(made); {
	case d < -5*time.Minute:
		return text + " (later than the clock here)"
	case d < 24*time.Hour:
		return text + " (" + ago(d) + ")"
	default:
		return text + " (" + plural(int(d/(24*time.Hour)), "day") + " ago)"
	}
}

// fingerprint is a keyed hash of the files here that h would replace.
func (h *heldBackup) fingerprint(files map[string][]byte, errs map[string]error) string {
	m := hmac.New(sha256.New, h.macKey)
	for _, f := range backupFiles {
		b, ok := files[f.Name]
		fmt.Fprintf(m, "%s %t %v %d\n", f.Name, ok, errs[f.Name], len(b))
		m.Write(b)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// confirmView describes h and what it replaces, from the files as they are.
func (s *server) confirmView(h *heldBackup, now time.Time) *restoreConfirm {
	files, errs := s.readBackupFiles()
	c := &restoreConfirm{ID: h.ID, Current: h.fingerprint(files, errs), Made: madeText(h.rs.Created, now), Backup: summarize(h.rs.parsed)}
	// change says what happens to the file here called name when the backup
	// has want (nil: it has none).
	change := func(name string, want []byte, replaced string) string {
		here, ok := files[name]
		missing := errors.Is(errs[name], fs.ErrNotExist)
		switch {
		case missing && want == nil:
			return "None here, and none in the backup."
		case missing:
			return "None here now: the backup’s is written."
		case want == nil:
			return "Removed: the backup has none."
		case ok && bytes.Equal(here, want):
			return "The same as the one here now."
		}
		return replaced
	}

	settings := restoreRow{What: "Settings", Text: change(project.SettingsFile, h.rs.Settings, "Replaced by the backup’s. Changes saved here since are lost.")}
	if b, ok := files[project.SettingsFile]; ok && !bytes.Equal(b, h.rs.Settings) {
		if now, err := config.ParseSettings(b); err == nil {
			sum := summarize(now)
			settings.Now = &sum
		}
	}
	keys := restoreRow{What: "Tunnel keys", Text: "Replaced by different keys. The tunnel works again only if the VPS’s edge files hold the backup’s keys; if they don’t, install the edge again."}
	if errors.Is(errs[project.StateFile], fs.ErrNotExist) {
		keys.Text = "None here now: the backup’s are written."
	} else if now, err := state.Parse(files[project.StateFile], project.StateFile); err == nil && *now == *h.rs.State {
		keys.Text = "The same as the ones here now."
	}
	c.Rows = []restoreRow{
		settings, keys,
		{What: "Hearthgate’s SSH key", Text: change(project.SSHKeyFile, h.rs.Key, "Replaced by the backup’s. The VPS has to accept that key.")},
		{What: "The VPS’s pinned SSH host key", Text: change(project.KnownHostsFile, h.rs.Known, "Replaced by the backup’s. If the VPS’s key changed after the backup was made, SSH stops until you compare the two.")},
		{What: "Home’s WireGuard and Caddy files", Text: "Written again from the backup’s settings and keys."},
	}
	return c
}

func (s *server) renderConfirm(w http.ResponseWriter, r *http.Request, status int, h *heldBackup, problem string) {
	s.renderRestoreView(w, r, status, &restoreView{Err: problem, Confirm: s.confirmView(h, s.nowFor(r))})
}

// restoreGone answers when the session has no opened backup.
func (s *server) restoreGone(w http.ResponseWriter, r *http.Request) {
	s.renderRestore(w, r, http.StatusGone, "No opened backup is waiting for you here: it was restored, cancelled or replaced by another, or its "+
		plural(int(restoreKeep/time.Minute), "minute")+" were over. Choose the file again.")
}

func (s *server) restoreConfirmPage(w http.ResponseWriter, r *http.Request) {
	h := s.heldFor(mustSession(r).id)
	if h == nil {
		s.restoreGone(w, r)
		return
	}
	s.renderConfirm(w, r, http.StatusOK, h, "")
}

func (s *server) restoreCancel(w http.ResponseWriter, r *http.Request) {
	s.restoreHold().forget(s.heldFor(mustSession(r).id))
	http.Redirect(w, r, "/setup/restore", http.StatusSeeOther)
}

// errRestoreStale: what the user agreed to replace isn't what is here now.
var errRestoreStale = errors.New("the settings or keys here changed after this page was shown")

// restoreConfirmed restores the held backup the form names, if the files here
// are still the ones its page described.
func (s *server) restoreConfirmed(w http.ResponseWriter, r *http.Request) {
	sess := mustSession(r).id
	ctx, cancel := context.WithTimeout(r.Context(), restoreWait)
	defer cancel()
	// Reserve the operation runner + OpLock exclusively so neither Apply
	// nor a concurrent restore can interleave. The held backup is looked up
	// under it, so a second click finds it gone.
	releaseOp, busy := s.ops.beginExclusive(ctx)
	if busy == nil {
		defer releaseOp()
	}
	h := s.heldFor(sess)
	switch {
	case h == nil:
		s.restoreGone(w, r)
		return
	case r.PostFormValue("held") != h.ID:
		s.renderConfirm(w, r, http.StatusConflict, h, "Another backup was opened after that page was shown. This is the one opened last: check it before you restore."+nothingWritten)
		return
	case busy != nil:
		s.renderConfirm(w, r, http.StatusConflict, h, "Another operation is running: wait for it to finish, then restore again."+nothingWritten)
		return
	}
	seen := r.PostFormValue("current")
	_, err := s.restore(ctx, h.rs, func() error {
		if h.fingerprint(s.readBackupFiles()) != seen {
			return errRestoreStale
		}
		return nil
	})
	if errors.Is(err, errRestoreStale) {
		s.renderConfirm(w, r, http.StatusConflict, h, sentence(err.Error())+" Check again what is replaced, then restore."+nothingWritten)
		return
	}
	if err != nil {
		s.log.Printf("restore: %v", err)
		s.renderConfirm(w, r, http.StatusConflict, h, sentence(err.Error()))
		return
	}
	s.restoreHold().forget(h)
	rs := h.rs
	s.log.Printf("restore: restored a backup made %s", rs.Created.Format(time.RFC3339))
	if s.control != nil {
		s.control.Kick(monitor.SourceProbe)
	}
	topics.Notify(monitorChanges)

	text := "The settings and keys of the backup made " + stamp(rs.Created.In(zoneOf(r))) +
		" are back, and the home files were written again from them. Home’s WireGuard and Caddy pick them up by themselves within a few seconds."
	s.message(w, r, http.StatusOK, "Restored", text)
}

// restore renders the home files from rs (nothing is written if that
// fails), then writes the keys and home files (ApplyPlan), keeps the
// rendered edge files, writes the settings, updates or clears the SSH key
// and known_hosts, and drops stale edge/SSH tracking state. check runs once
// the slow part is over, right before the first write, and can refuse it.
func (s *server) restore(ctx context.Context, rs *restored, check func() error) (project.Changes, error) {
	if err := s.configEdit().canRestore(); err != nil {
		return nil, fmt.Errorf("%w. Nothing was written", err)
	}
	p := s.ops.project()
	if backupOut != "" {
		p.Out = backupOut
	}
	// A restore ends the wizard, so its caddy.json holds no certificate
	// back, while leaving any active wizard's caddy-hold intact if Prepare or
	// ApplyPlan fails.
	p.WizardOpen = func() bool { return false }
	plan, err := p.Prepare(ctx, rs.parsed, rs.State)
	if err != nil {
		return nil, fmt.Errorf("%w. Nothing was written", err)
	}
	if err := check(); err != nil {
		return nil, err
	}
	hadKick := !p.LastCaddyKick().IsZero()
	if err := removeInDir(p.Dir, project.CaddyKickFile); err != nil {
		s.log.Printf("restore: %v", err)
	} else if hadKick {
		if plan2, err := p.Prepare(ctx, rs.parsed, rs.State); err == nil {
			plan = plan2
		}
	}
	changes, err := p.ApplyPlan(plan, nil, true, nil)
	if err != nil {
		return nil, fmt.Errorf("the home files couldn't be written: %w", err)
	}
	if err := p.DropCaddyHold(); err != nil {
		s.log.Printf("restore: %v", err)
	}
	if err := s.saveEdgeApplied(plan.Files); err != nil { // fail rather than leave stale edge-applied.json
		return nil, fmt.Errorf("the home files were written, but the edge files couldn't be kept: %w", err)
	}
	if err := s.configEdit().restore(rs.Settings); err != nil {
		return nil, fmt.Errorf("the keys are restored, but the settings couldn't be written: %w", err)
	}
	// Update or clear the SSH deploy key and known_hosts so pre-existing
	// credentials (including the key newServer created at start) never survive
	// a restore whose backup omits them.
	deployKeyMu.Lock()
	var keyErr error
	if rs.Key != nil {
		keyErr = writeFileAtomic(s.state, fileDeployPublic, rs.Pub, 0o644)
		if keyErr == nil {
			keyErr = writeFileAtomic(s.state, fileDeployKey, rs.Key, project.DataFileMode)
			if keyErr != nil {
				s.state.Remove(fileDeployPublic)
			}
		}
	} else {
		keyErr = removeIfExists(s.state, fileDeployKey)
		if err := removeIfExists(s.state, fileDeployPublic); keyErr == nil {
			keyErr = err
		}
	}
	deployKeyMu.Unlock()
	if keyErr != nil {
		return nil, fmt.Errorf("the keys are restored, but the SSH key couldn't be updated: %w", keyErr)
	}
	knownHostsMu.Lock()
	var khErr error
	if rs.Known != nil {
		khErr = writeFileAtomic(s.state, fileKnownHosts, rs.Known, project.DataFileMode)
	} else {
		khErr = removeIfExists(s.state, fileKnownHosts)
	}
	knownHostsMu.Unlock()
	if khErr != nil {
		return nil, fmt.Errorf("the keys are restored, but %s couldn't be updated: %w", fileKnownHosts, khErr)
	}
	// Clear stale edge marks, DNS cache, wizard marker and any cached SSH
	// connection test from before the restore.
	edgeCopiedMu.Lock()
	if err := removeIfExists(s.state, fileEdgeCopied); err != nil {
		s.log.Printf("restore: %v", err)
	}
	edgeCopiedMu.Unlock()
	staleCountMu.Lock()
	delete(staleCountCache, s.dir)
	staleCountMu.Unlock()
	if err := s.resetEdgeMarks(); err != nil {
		s.log.Printf("restore: %v", err)
	}
	if err := removeIfExists(s.state, fileWizardRun); err != nil {
		s.log.Printf("restore: %v", err)
	}
	s.parts.mu.Lock()
	s.parts.kicks, s.parts.wizard = nil, nil
	follow := s.parts.follow
	s.parts.mu.Unlock()
	s.ops.dropResolveCache()
	s.edge().reset()
	if follow != nil {
		follow.reset()
	}
	s.startWatching() // setup is done
	return changes, nil
}

func removeIfExists(root *os.Root, name string) error {
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func removeInDir(dir, name string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return removeIfExists(root, name)
}

// canRestore checks, before ApplyPlan writes anything, that hearthgate.yml
// is absent or a regular file.
func (e *configEditor) canRestore() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	root, err := os.OpenRoot(e.s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if info, err := root.Lstat(project.ConfigName); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", project.ConfigName)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// restore replaces hearthgate.yml with out, a restored file, as the UI's
// own write; the edits waiting for Apply are dropped.
func (e *configEditor) restore(out []byte) error {
	e.mu.Lock()
	err := func() error {
		root, err := os.OpenRoot(e.s.dir)
		if err != nil {
			return err
		}
		defer root.Close()
		if info, err := root.Lstat(project.ConfigName); err == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", project.ConfigName)
		}
		if err := project.WriteAtomic(root, project.ConfigName, out, project.DataFileMode); err != nil {
			return err
		}
		return e.record(out)
	}()
	e.edits = nil
	e.mu.Unlock()
	e.changed()
	return err
}
