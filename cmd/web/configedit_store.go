// Where hearthgate.yml is read and written.
//
// The file is /data/hearthgate.yml, reached through an os.Root on the data
// directory so no link leads anywhere else, and written atomically at 0600
// (project.WriteAtomic). Every write records the file's SHA-256 in
// last-write.sha256. A file that doesn't match it was changed outside
// Hearthgate: nothing saves over it until it is adopted (validated, then
// rewritten in the UI's form).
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
	// lastWriteName, in Hearthgate's data volume, holds the hash of the UI's last write.
	lastWriteName = "last-write.sha256"
	// lastWriteMax caps what is read of last-write.sha256.
	lastWriteMax = 4096
	// configMax caps what is read of hearthgate.yml.
	configMax = 1 << 20
)

// Why a save or adoption is refused. Pages show configRefusal's text.
var (
	errConfigStale   = errors.New("hearthgate.yml changed since this page was shown")
	errConfigOutside = errors.New("hearthgate.yml was changed outside Hearthgate and must be adopted first")
	errConfigMissing = fmt.Errorf("there is no hearthgate.yml yet: %w", fs.ErrNotExist)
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
	configMissing configStatus = iota + 1 // no hearthgate.yml yet (the wizard writes it)
	configManaged                         // as the UI last wrote it
	configOutside                         // changed outside Hearthgate: adopt it to edit it here
)

// configFile is hearthgate.yml as it is now.
type configFile struct {
	Status configStatus
	// Raw is the file.
	Raw []byte
	// Hash is Raw's SHA-256, the form hash; "" when there is no file.
	Hash string
	Cfg  *config.Settings // nil when Raw doesn't parse
	Err  error            // why it doesn't parse
	Doc  configDoc        // docOf(Cfg)
}

func (f *configFile) Missing() bool { return f.Status == configMissing }
func (f *configFile) Managed() bool { return f.Status == configManaged }
func (f *configFile) Outside() bool { return f.Status == configOutside }

// Editable reports whether a form may save: the file is the UI's, or the
// wizard is making it.
func (f *configFile) Editable() bool { return f.Status == configManaged || f.Status == configMissing }

// configEdit is one save not yet applied.
type configEdit struct {
	title  string
	before []byte // the file before it; nil when it can't be undone
	hash   string // of the file after it
	cfg    *config.Settings
}

// configEditor edits one server's hearthgate.yml. Every read-check-write is
// under mu.
type configEditor struct {
	s     *server
	mu    sync.Mutex
	edits []configEdit // since the last apply, oldest first; in memory only
}

func (s *server) configEdit() *configEditor {
	return part(s, &s.parts.config, func() *configEditor { return &configEditor{s: s} })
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
	raw, err := e.readConfigFile()
	if errors.Is(err, fs.ErrNotExist) {
		f.Status = configMissing
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	f.Raw, f.Hash = raw, hashOf(raw)
	f.Status = configOutside
	if last, err := readRegularLimit(e.s.state, lastWriteName, lastWriteMax); err == nil && strings.TrimSpace(string(last)) == f.Hash {
		f.Status = configManaged
	}
	f.Cfg, f.Err = config.ParseSettings(raw)
	return f.parsed(), nil
}

func (f *configFile) parsed() *configFile {
	if f.Cfg != nil {
		f.Doc = docOf(f.Cfg)
	}
	return f
}

// readConfigFile reads hearthgate.yml in the data directory.
func (e *configEditor) readConfigFile() ([]byte, error) {
	root, err := os.OpenRoot(e.s.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRegular(root, project.ConfigName)
}

// readRegularLimit reads name in root, which must be a regular file of at most
// maxBytes bytes, and the file opened must be the one Lstat inspected.
func readRegularLimit(root *os.Root, name string, maxBytes int64) ([]byte, error) {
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
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !os.SameFile(info, fi) {
		return nil, fmt.Errorf("%s changed while it was read", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxBytes)
	}
	return data, nil
}

// readRegular reads name in root, which must be a regular file of at most
// configMax bytes, and the file opened must be the one looked at.
func readRegular(root *os.Root, name string) ([]byte, error) {
	return readRegularLimit(root, name, configMax)
}

// write writes out as hearthgate.yml in the data directory, atomically at
// project.DataFileMode. With create, an existing file is refused: the wizard
// makes the first one, and must not replace one written meanwhile.
func (e *configEditor) write(out []byte, create bool) error {
	root, err := os.OpenRoot(e.s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	name := project.ConfigName
	info, err := root.Lstat(name)
	switch {
	case create && err == nil:
		return fmt.Errorf("%s already exists: %w", name, fs.ErrExist)
	case !create && err != nil:
		return err
	case !create && !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", name)
	}
	return project.WriteAtomic(root, name, out, project.DataFileMode)
}

// record notes out as the UI's own write.
func (e *configEditor) record(out []byte) error {
	return writeFileAtomic(e.s.state, lastWriteName, []byte(hashOf(out)+"\n"), 0o600)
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
// config.ParseSettings's, by field, and writes nothing; errConfigStale,
// errConfigOutside when the file can't be saved over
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
	case f.Hash() != cur.Hash:
		return errConfigStale
	case cur.Outside():
		return errConfigOutside
	}
	doc := cur.Doc
	if cur.Doc.SSH != nil {
		cp := *cur.Doc.SSH
		doc.SSH = &cp
	}
	if err := edit(&doc); err != nil {
		return err
	}
	if !cur.Missing() && doc.SSH != nil {
		if cur.Doc.SSH == nil || doc.SSH.User != cur.Doc.SSH.User || doc.SSH.Host != cur.Doc.SSH.Host {
			return errConfigSSH
		}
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
func adoption(cur *configFile) ([]byte, *config.Settings, error) {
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
	cfg, err := config.ParseSettings(before)
	if err != nil {
		return err
	}
	if cur.Cfg == nil || cfg.SSHTarget() != cur.Cfg.SSHTarget() {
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
// an edit that keeps the file's own layout (edge.ssh). The result must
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
	case cur.Missing():
		return errConfigMissing
	}
	out, err := change(cur.Raw)
	if err != nil {
		return err
	}
	cfg, err := config.ParseSettings(out)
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
	case errors.Is(err, errConfigNoUndo):
		return "The last change can't be undone from here: it adopted the file, set Hearthgate up, or turned SSH access on or off."
	case errors.Is(err, errConfigSSH):
		return "SSH access is turned on only from the Edge page, after a passed connection test."
	}
	return ""
}

// ---------------------------------------------------------------------------
// PendingSource

// configPending is the PendingSource Review, Apply and the tray use.
type configPending struct{ s *server }

// Config is hearthgate.yml as saved.
func (c configPending) Config() (*config.Settings, error) {
	f, err := c.s.configEdit().load()
	switch {
	case err != nil:
		return nil, err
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
func (c configPending) Applied(cfg *config.Settings) {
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

// HomeApplied hides the edits up to the one that made cfg that changed only
// what home serves: they are in effect, while a later or earlier one still
// waits for the edge. They can't be undone from the list any more, as an
// applied edit can't (SE4).
func (c configPending) HomeApplied(cfg *config.Settings) {
	e := c.s.configEdit()
	e.mu.Lock()
	defer e.mu.Unlock()
	last := -1
	for i, ed := range e.edits {
		if ed.cfg != nil && reflect.DeepEqual(ed.cfg, cfg) {
			last = i
		}
	}
	// The settings before each edit are read before any is hidden.
	var hide []int
	for i := 0; i <= last; i++ {
		before, err := config.ParseSettings(e.edits[i].before)
		if err == nil && homeOnlyEdit(before, e.edits[i].cfg) {
			hide = append(hide, i)
		}
	}
	for _, i := range hide {
		e.edits[i].title, e.edits[i].before = "", nil
	}
}

// homeOnlyEdit reports whether going from a to b changes neither the edge's
// files nor home's half of the tunnel: both come from edge and agents alone.
func homeOnlyEdit(a, b *config.Settings) bool {
	return b != nil && reflect.DeepEqual(a.Edge, b.Edge) && reflect.DeepEqual(a.Agents, b.Agents)
}
