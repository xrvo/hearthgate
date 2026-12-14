// Ticket CX2: encrypted backup and restore (plan C step 5, § Web UI
// "Added"; S3-step5 proposal 5 and decision 4). Settings → Backup downloads
// one file holding the settings and the keys, sealed with a passphrase
// (internal/backup). The wizard offers to restore one before setup, so a
// rebuilt home comes back without reinstalling the edge: the restore writes
// the keys and settings, then the home files rendered from them (CB7's
// Prepare and ApplyPlan).
//
//	GET  /settings/backup   what a backup holds, and the passphrase form
//	POST /settings/backup   passphrase, confirm: the file itself
//	GET  /setup/restore     the upload form
//	POST /setup/restore     backup (file), passphrase, replace: restore
//
// The passphrase is read from the form and handed to internal/backup only:
// it is never logged, stored or echoed back into a page.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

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
}

// minPassphrase is the shortest passphrase a backup takes, in characters.
const minPassphrase = 12

// restoreWait bounds the wait for a running operation or the edge poll.
const restoreWait = 15 * time.Second

// backupCryptoSem serializes PBKDF2-heavy Seal and Open calls so concurrent
// requests cannot multiply CPU usage (SR2).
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

// backupContents reads the files a backup holds under the editor, deploy-key
// and known_hosts locks so the snapshot cannot span a concurrent edit (SR2).
// A missing required file is an error that says the setup isn't finished.
func (s *server) backupContents() (map[string][]byte, error) {
	ed := s.configEdit()
	ed.mu.Lock()
	defer ed.mu.Unlock()
	deployKeyMu.Lock()
	defer deployKeyMu.Unlock()
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	data, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	files := map[string][]byte{}
	for _, f := range backupFiles {
		root := data
		if f.Web {
			root = s.state
		}
		b, err := readRegular(root, f.Name)
		switch {
		case errors.Is(err, fs.ErrNotExist) && f.Required:
			return nil, fmt.Errorf("there is no %s yet: finish the setup first", f.Name)
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, fmt.Errorf("%s can't be read: %w", f.Name, err)
		}
		files[f.Name] = b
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
	h.Set("Content-Disposition", `attachment; filename="hearthgate-`+now.Format("20060102-1504")+backup.FileExt+`"`)
	h.Set("Cache-Control", "no-store")
	w.Write(out)
	s.log.Printf("backup: made a backup of %d files", len(files))
}

// ---------------------------------------------------------------------------
// Restore

type restoreView struct {
	Existing bool // settings or keys are there: the form asks before replacing them
	Err      string
	Files    []backupFile
	Max      string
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
	d := &restoreView{Existing: s.restoreExisting(), Err: problem, Files: backupFiles, Max: supportSize(backup.MaxSize)}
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

func (s *server) restorePost(w http.ResponseWriter, r *http.Request) {
	nothing := " Nothing was written."
	replace := r.PostFormValue("replace") == "yes"
	if s.restoreExisting() && !replace {
		s.renderRestore(w, r, http.StatusConflict,
			"This Hearthgate already has settings or keys. Tick the box to replace them with the backup’s, then restore again."+nothing)
		return
	}
	file, hdr, err := r.FormFile("backup")
	if err != nil {
		s.renderRestore(w, r, http.StatusUnprocessableEntity, "Choose the backup file."+nothing)
		return
	}
	defer file.Close()
	if hdr.Size > backup.MaxSize {
		s.renderRestore(w, r, http.StatusRequestEntityTooLarge, sentence(backup.ErrTooLarge.Error())+nothing)
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, backup.MaxSize+1))
	if err != nil {
		s.renderRestore(w, r, http.StatusUnprocessableEntity, "The file couldn't be read."+nothing)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), restoreWait)
	defer cancel()
	releaseCrypto, err := acquireBackupCrypto(ctx)
	if err != nil {
		s.renderRestore(w, r, http.StatusConflict, "Another backup or restore is running: wait for it to finish, then restore again."+nothing)
		return
	}
	c, err := backup.Open(data, r.PostFormValue("passphrase"))
	releaseCrypto()
	if err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, backup.ErrTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		s.renderRestore(w, r, status, sentence(err.Error())+nothing)
		return
	}
	rs, err := checkRestore(c)
	if err != nil {
		s.renderRestore(w, r, http.StatusUnprocessableEntity, sentence(err.Error())+nothing)
		return
	}

	// SR2: reserve the operation runner + OpLock exclusively so neither Apply
	// nor a concurrent restore can interleave, and re-check restoreExisting
	// under the lock.
	releaseOp, err := s.ops.beginExclusive(ctx)
	if err != nil {
		s.renderRestore(w, r, http.StatusConflict, "Another operation is running: wait for it to finish, then restore again."+nothing)
		return
	}
	defer releaseOp()
	if s.restoreExisting() && !replace {
		s.renderRestore(w, r, http.StatusConflict,
			"This Hearthgate already has settings or keys. Tick the box to replace them with the backup’s, then restore again."+nothing)
		return
	}
	if _, err := s.restore(ctx, rs); err != nil {
		s.log.Printf("restore: %v", err)
		s.renderRestore(w, r, http.StatusConflict, sentence(err.Error()))
		return
	}
	s.log.Printf("restore: restored a backup made %s", rs.Created.Format(time.RFC3339))
	if s.control != nil {
		s.control.Kick(monitor.SourceProbe)
	}
	topics.Notify(monitorChanges)

	text := "The settings and keys of the backup made " + rs.Created.Format("2 Jan 2006, 15:04") +
		" UTC are back, and the home files were written again from them. Home’s WireGuard and Caddy pick them up by themselves within a few seconds."
	s.message(w, r, http.StatusOK, "Restored", text)
}

// restore renders the home files from rs (nothing is written if that
// fails), then writes the keys and home files (ApplyPlan), keeps the
// rendered edge files, writes the settings, updates or clears the SSH key
// and known_hosts, and drops stale edge/SSH tracking state (SR2).
func (s *server) restore(ctx context.Context, rs *restored) (project.Changes, error) {
	if err := s.configEdit().canRestore(); err != nil {
		return nil, fmt.Errorf("%w. Nothing was written", err)
	}
	p := s.ops.project()
	if backupOut != "" {
		p.Out = backupOut
	}
	// UX14: a restore ends the wizard, so its caddy.json holds no certificate
	// back, while leaving any active wizard's caddy-hold intact if Prepare or
	// ApplyPlan fails.
	p.WizardOpen = func() bool { return false }
	plan, err := p.Prepare(ctx, rs.parsed, rs.State)
	if err != nil {
		return nil, fmt.Errorf("%w. Nothing was written", err)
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
	if err := s.saveEdgeApplied(plan.Files); err != nil { // CB8/SR2: fail rather than leave stale edge-applied.json
		return nil, fmt.Errorf("the home files were written, but the edge files couldn't be kept: %w", err)
	}
	if err := s.configEdit().restore(rs.Settings); err != nil {
		return nil, fmt.Errorf("the keys are restored, but the settings couldn't be written: %w", err)
	}
	// SR2: update or clear the SSH deploy key and known_hosts so pre-existing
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
	// SR2: clear stale edge marks, DNS cache, wizard marker and any cached SSH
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
	kickStates.Delete(s)
	wizards.Delete(s)
	resolveCaches.Delete(s.ops)
	s.edge().reset()
	if v, ok := followStates.Load(s); ok {
		v.(*followState).reset()
	}
	s.startWatching() // UX3: setup is done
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
// is absent or a regular file (SR2).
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
