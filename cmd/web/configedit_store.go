// Ticket P0: where hearthgate.yml is read and written (spikes/S3.md; R5).
//
// The file is /work/generated/hearthgate.yml, reached through an os.Root on
// generated/ so no link leads anywhere else, and written in place, so it
// keeps its inode, owner and mode, and R5's top-level link keeps pointing at
// it. Every write records the file's SHA-256 in web-data's
// last-write.sha256. A file that doesn't match it was changed outside
// Hearthgate: nothing saves over it until it is adopted (validated, then
// rewritten in the UI's form).
//
// The top-level hearthgate.yml must be R5's link (or missing, until ctl makes
// it). When it is a regular file, an editor replaced the link and ctl hasn't
// moved the file back yet: the UI shows that file read-only and asks for
// `ctl apply` once.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

func init() {
	newPendingSource = func(s *server) PendingSource { return configPending{s} }
}

const (
	// lastWriteName, in web-data, holds the hash of the UI's last write.
	lastWriteName = "last-write.sha256"
	// configMax caps what is read of hearthgate.yml.
	configMax = 1 << 20
)

// Why a save or adoption is refused. Pages show configRefusal's text.
var (
	errConfigStale    = errors.New("hearthgate.yml changed since this page was shown")
	errConfigOutside  = errors.New("hearthgate.yml was changed outside Hearthgate and must be adopted first")
	errConfigReadOnly = errors.New("the top-level hearthgate.yml is not the link ctl makes: run `docker compose run --rm ctl apply` once")
	errConfigMissing  = fmt.Errorf("there is no generated/hearthgate.yml yet: %w", fs.ErrNotExist)
	// errConfigInvalid: the form has problems, in its Errs.
	errConfigInvalid = errors.New("the change has problems")
	// errConfigNoUndo: the last change (an adoption, a new file, SSH on or
	// off) can't be undone.
	errConfigNoUndo = errors.New("the last change can't be undone")
	// errConfigSSH: only the SSH setup, after a passed test, sets edge.ssh.
	errConfigSSH = errors.New("edge.ssh is set only by the SSH setup on the Edge page, after a passed test")
)

type configStatus int

const (
	configMissing  configStatus = iota + 1 // no generated/hearthgate.yml yet (the wizard writes it)
	configManaged                          // as the UI last wrote it
	configOutside                          // changed outside Hearthgate: adopt it to edit it here
	configReadOnly                         // the top-level file isn't R5's link: ctl apply once
)

// configFile is hearthgate.yml as it is now.
type configFile struct {
	Status configStatus
	// Raw is the file. For configReadOnly it is the top-level file, the one
	// ctl will keep.
	Raw []byte
	// Hash is Raw's SHA-256, the form hash; "" when there is no file, and
	// for configReadOnly, where nothing saves.
	Hash string
	Cfg  *config.Config // nil when Raw doesn't parse
	Err  error          // why it doesn't parse
	Doc  configDoc      // docOf(Cfg)
	// Why says what is wrong with the top-level file (configReadOnly).
	Why string
}

func (f *configFile) Missing() bool  { return f.Status == configMissing }
func (f *configFile) Managed() bool  { return f.Status == configManaged }
func (f *configFile) Outside() bool  { return f.Status == configOutside }
func (f *configFile) ReadOnly() bool { return f.Status == configReadOnly }

// Editable reports whether a form may save: the file is the UI's, or the
// wizard is making it.
func (f *configFile) Editable() bool { return f.Status == configManaged || f.Status == configMissing }

// configEdit is one save not yet applied.
type configEdit struct {
	title  string
	before []byte // the file before it; nil when it can't be undone
	hash   string // of the file after it
	cfg    *config.Config
}

// configEditor edits one server's hearthgate.yml. Every read-check-write is
// under mu.
type configEditor struct {
	s     *server
	mu    sync.Mutex
	edits []configEdit // since the last apply, oldest first; in memory only
}

var configEditors sync.Map // *server -> *configEditor

func (s *server) configEdit() *configEditor {
	if v, ok := configEditors.Load(s); ok {
		return v.(*configEditor)
	}
	v, _ := configEditors.LoadOrStore(s, &configEditor{s: s})
	return v.(*configEditor)
}

func hashOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// load reads hearthgate.yml for a page.
func (e *configEditor) load() (*configFile, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.read()
}

func (e *configEditor) read() (*configFile, error) {
	if e.s.dir == "" {
		return nil, errors.New("there is no project directory")
	}
	f := &configFile{}
	if why, top, err := e.readTop(); err != nil {
		return nil, err
	} else if why != "" {
		f.Status, f.Why, f.Raw = configReadOnly, why, top
		if top != nil {
			f.Cfg, f.Err = config.Parse(top)
		}
		return f.parsed(), nil
	}
	raw, err := e.readGenerated()
	if errors.Is(err, fs.ErrNotExist) {
		f.Status = configMissing
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	f.Raw, f.Hash = raw, hashOf(raw)
	f.Status = configOutside
	if last, err := e.s.state.ReadFile(lastWriteName); err == nil && strings.TrimSpace(string(last)) == f.Hash {
		f.Status = configManaged
	}
	f.Cfg, f.Err = config.Parse(raw)
	return f.parsed(), nil
}

func (f *configFile) parsed() *configFile {
	if f.Cfg != nil {
		f.Doc = docOf(f.Cfg)
	}
	return f
}

// readTop checks the top-level hearthgate.yml. why is "" when it is R5's
// link or missing; otherwise it says what it is, and top is its content
// when it is a regular file.
func (e *configEditor) readTop() (why string, top []byte, err error) {
	path := filepath.Join(e.s.dir, project.ConfigName)
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil, nil
	case err != nil:
		return "", nil, err
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := os.Readlink(path)
		if err != nil {
			return "", nil, err
		}
		if filepath.ToSlash(target) == project.ConfigLink {
			return "", nil, nil
		}
		return fmt.Sprintf("The top-level hearthgate.yml is a link to %q, not the link to %s that ctl makes.", target, project.ConfigLink), nil, nil
	case !info.Mode().IsRegular():
		return "The top-level hearthgate.yml is not a regular file.", nil, nil
	}
	why = "The top-level hearthgate.yml is a file, not the link to " + project.ConfigLink +
		" that ctl makes: an editor probably replaced the link when it saved."
	root, err := os.OpenRoot(e.s.dir)
	if err != nil {
		return why, nil, nil
	}
	defer root.Close()
	top, err = readRegular(root, project.ConfigName)
	if err != nil {
		return why, nil, nil
	}
	return why, top, nil
}

// readGenerated reads generated/hearthgate.yml.
func (e *configEditor) readGenerated() ([]byte, error) {
	root, err := e.openGenerated(false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRegular(root, project.ConfigName)
}

// openGenerated opens generated/, which must be a real directory: an
// os.Root confines what is below it, not its own path. With create, a
// missing one is made.
func (e *configEditor) openGenerated(create bool) (*os.Root, error) {
	dir := filepath.Join(e.s.dir, project.GeneratedDir)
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
		return nil, errors.New("generated/ is not a directory")
	}
	return os.OpenRoot(dir)
}

// readRegular reads name in root, which must be a regular file of at most
// configMax bytes, and the file opened must be the one looked at.
func readRegular(root *os.Root, name string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !os.SameFile(info, fi) {
		return nil, fmt.Errorf("%s changed while it was read", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, configMax+1))
	if err != nil {
		return nil, err
	}
	if len(data) > configMax {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, configMax)
	}
	return data, nil
}

// write writes out as generated/hearthgate.yml. An existing file is overwritten in place; a new one (create) is made
// owned like the project.
func (e *configEditor) write(out []byte, create bool) error {
	root, err := e.openGenerated(create)
	if err != nil {
		return err
	}
	defer root.Close()
	name := project.ConfigName
	var f *os.File
	if create {
		f, err = root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		// web runs as the project's owner (W1's becomeOwner); still root
		// only in a user namespace, where this keeps the host user's.
		if uid, gid, ok := project.DirOwner(e.s.dir); ok && uid != 0 && os.Geteuid() == 0 {
			f.Chown(uid, gid)
		}
	} else {
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("generated/%s is not a regular file", name)
		}
		// Not O_TRUNC: the file must first prove to be the one looked at.
		f, err = root.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		if fi, err := f.Stat(); err != nil || !os.SameFile(info, fi) {
			f.Close()
			return fmt.Errorf("generated/%s changed while it was written", name)
		}
	}
	_, err = f.WriteAt(out, 0)
	if err == nil {
		err = f.Truncate(int64(len(out)))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// record notes out as the UI's own write.
func (e *configEditor) record(out []byte) error {
	return e.s.state.WriteFile(lastWriteName, []byte(hashOf(out)+"\n"), 0o600)
}

// put writes out and records it.
func (e *configEditor) put(out []byte, create bool) error {
	if err := e.write(out, create); err != nil {
		return err
	}
	return e.record(out)
}

// ---------------------------------------------------------------------------
// Saving, adopting, undoing

// save applies edit to the doc of the hearthgate.yml form f came from and
// writes the result, recording it as an edit called title ("Publish
// wiki.example.com") for Review and the tray. With no file yet, the edit
// starts from an empty doc and f's hash must be "" (the wizard).
//
// It returns errConfigInvalid when f.Errs has problems, those f had and
// config.Parse's, by field, and writes nothing; errConfigStale,
// errConfigOutside or errConfigReadOnly when the file can't be saved over
// (configRefusal says why); or edit's own error. It refuses a new edge.ssh
// on an existing file (errConfigSSH): only the SSH setup sets it.
func (e *configEditor) save(f *configForm, title string, edit func(d *configDoc) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur, err := e.read()
	if err != nil {
		return err
	}
	switch {
	case cur.ReadOnly():
		return errConfigReadOnly
	case f.Hash() != cur.Hash:
		return errConfigStale
	case cur.Outside():
		return errConfigOutside
	}
	doc := cur.Doc
	if err := edit(&doc); err != nil {
		return err
	}
	if !cur.Missing() && doc.SSH != "" && doc.SSH != cur.Doc.SSH {
		return errConfigSSH
	}
	out, cfg, fe, err := checkDoc(doc)
	if err != nil {
		return err
	}
	for _, p := range fe {
		if p.Key == "" || !f.Errs.Has(p.Key) {
			f.Errs = append(f.Errs, p)
		}
	}
	if len(f.Errs) > 0 {
		return errConfigInvalid
	}
	if bytes.Equal(out, cur.Raw) {
		return nil
	}
	if err := e.put(out, cur.Missing()); err != nil {
		return err
	}
	e.edits = append(e.edits, configEdit{title: title, before: cur.Raw, hash: hashOf(out), cfg: cfg})
	e.changed()
	return nil
}

// adoption returns what adopting cur writes: its config in the UI's form,
// which must parse to exactly the same config.
func adoption(cur *configFile) ([]byte, *config.Config, error) {
	if cur.Cfg == nil {
		return nil, nil, cur.Err
	}
	out, cfg, fe, err := checkDoc(cur.Doc)
	if err == nil && fe != nil {
		err = errors.New(strings.Join(fe.Except(), "\n"))
	}
	if err != nil {
		return nil, nil, err
	}
	if !reflect.DeepEqual(cfg, cur.Cfg) {
		return nil, nil, errors.New("hearthgate.yml holds a setting this version of the web UI can't write")
	}
	return out, cfg, nil
}

// adopt takes a hearthgate.yml changed outside Hearthgate as the UI's: when
// it is still the file the page showed (hash) and valid, it is rewritten in
// the UI's form. The edits saved before it can no longer be undone.
func (e *configEditor) adopt(hash string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur, err := e.read()
	if err != nil {
		return err
	}
	switch {
	case cur.ReadOnly():
		return errConfigReadOnly
	case cur.Missing():
		return errConfigMissing
	case hash != cur.Hash:
		return errConfigStale
	case !cur.Outside():
		return nil
	}
	out, cfg, err := adoption(cur)
	if err != nil {
		return err
	}
	if err := e.put(out, false); err != nil {
		return err
	}
	e.edits = []configEdit{{title: "Adopt hearthgate.yml as edited outside Hearthgate", hash: hashOf(out), cfg: cfg}}
	e.changed()
	return nil
}

// undo puts back the file as it was before the last edit, which must have
// given the file the page showed (hash).
func (e *configEditor) undo(hash string) error { return e.revert(hash, false) }

// discard puts back the file as it was before every edit since the last
// apply that can be undone.
func (e *configEditor) discard(hash string) error { return e.revert(hash, true) }

func (e *configEditor) revert(hash string, all bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur, err := e.read()
	if err != nil {
		return err
	}
	n := len(e.edits)
	switch {
	case cur.ReadOnly():
		return errConfigReadOnly
	case cur.Outside():
		return errConfigOutside
	case hash != cur.Hash || n == 0 || e.edits[n-1].hash != cur.Hash:
		return errConfigStale
	}
	k := n - 1
	if e.edits[k].before == nil {
		return errConfigNoUndo
	}
	for all && k > 0 && e.edits[k-1].before != nil {
		k--
	}
	before := e.edits[k].before
	if before == nil {
		return errConfigNoUndo
	}
	cfg, err := config.Parse(before)
	if err != nil {
		return err
	}
	if cfg.SSH != cur.Doc.SSH {
		return errConfigSSH
	}
	if err := e.put(before, false); err != nil {
		return err
	}
	e.edits = e.edits[:k]
	e.changed()
	return nil
}

// rewrite changes hearthgate.yml with change, given the file as it is, for
// an edit that keeps the file's own layout (P4's edge.ssh). The result must
// parse. A file the UI wrote stays the UI's; one changed outside stays so.
// It records no edit: such a change is in effect at once, and isn't undone.
func (e *configEditor) rewrite(change func(doc []byte) ([]byte, error)) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur, err := e.read()
	if err != nil {
		return err
	}
	switch {
	case cur.ReadOnly():
		return errConfigReadOnly
	case cur.Missing():
		return errConfigMissing
	}
	out, err := change(cur.Raw)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(out)
	if err != nil {
		return err
	}
	if err := e.write(out, false); err != nil {
		return err
	}
	if !cur.Outside() {
		if err := e.record(out); err != nil {
			return err
		}
		if n := len(e.edits); n > 0 && e.edits[n-1].hash == cur.Hash {
			// The edits still lead here, but can't be undone past this.
			e.edits = append(e.edits, configEdit{hash: hashOf(out), cfg: cfg})
		}
	}
	e.changed()
	return nil
}

func (e *configEditor) changed() { e.s.ops.notify(view.TopicPending) }

// configRefusal is what a page says when save, adopt or undo is refused, or
// "" when err is none of those.
func configRefusal(err error) string {
	switch {
	case errors.Is(err, errConfigStale):
		return "hearthgate.yml changed since this page was shown, so nothing was saved. Here it is as it is now."
	case errors.Is(err, errConfigOutside):
		return "hearthgate.yml was changed outside Hearthgate, so nothing was saved. Review the change and adopt it first."
	case errors.Is(err, errConfigReadOnly):
		return "hearthgate.yml can't be edited here until `docker compose run --rm ctl apply` has run once."
	case errors.Is(err, errConfigMissing):
		return "There is no hearthgate.yml yet. Finish the setup first."
	case errors.Is(err, errConfigNoUndo):
		return "The last change can't be undone from here: it adopted the file, set Hearthgate up, or turned SSH access on or off."
	case errors.Is(err, errConfigSSH):
		return "SSH access is turned on only from the Edge page, after a passed connection test."
	}
	return ""
}

// ---------------------------------------------------------------------------
// P1's PendingSource

// configPending is the PendingSource P1's Review, Apply and the tray use.
type configPending struct{ s *server }

// Config is hearthgate.yml as saved. While the top-level file is not R5's
// link, it is an error: that file wins once ctl runs.
func (c configPending) Config() (*config.Config, error) {
	f, err := c.s.configEdit().load()
	switch {
	case err != nil:
		return nil, err
	case f.ReadOnly():
		return nil, errConfigReadOnly
	case f.Missing():
		return nil, errConfigMissing
	case f.Cfg == nil:
		return nil, f.Err
	}
	return f.Cfg, nil
}

// Edits lists the saves since the last apply, while the file is still the
// one the last of them wrote.
func (c configPending) Edits() []PendingEdit {
	e := c.s.configEdit()
	e.mu.Lock()
	defer e.mu.Unlock()
	n := len(e.edits)
	if n == 0 {
		return nil
	}
	cur, err := e.read()
	if err != nil || cur.Hash != e.edits[n-1].hash {
		return nil
	}
	var out []PendingEdit
	for _, ed := range e.edits {
		if ed.title != "" {
			out = append(out, PendingEdit{Title: ed.title})
		}
	}
	if len(out) == 0 {
		return nil
	}
	out[len(out)-1].Hash = cur.Hash
	out[len(out)-1].Undo = e.edits[n-1].before != nil
	return out
}

// Applied drops the edits up to the one that made cfg: all of them when cfg
// is the file as it is now.
func (c configPending) Applied(cfg *config.Config) {
	e := c.s.configEdit()
	e.mu.Lock()
	defer e.mu.Unlock()
	if cur, err := e.read(); err == nil && cur.Cfg != nil && reflect.DeepEqual(cur.Cfg, cfg) {
		e.edits = nil
		return
	}
	for i := len(e.edits) - 1; i >= 0; i-- {
		if e.edits[i].cfg != nil && reflect.DeepEqual(e.edits[i].cfg, cfg) {
			e.edits = e.edits[i+1:]
			return
		}
	}
}
