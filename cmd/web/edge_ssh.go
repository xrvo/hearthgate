// Ticket P4: SSH access to the VPS (plan A § Steps 4, SSH path, and the
// defaults: "SSH on/off is edge.ssh in hearthgate.yml, set only after a
// successful Test connection. Turning it off removes edge.ssh and keeps the
// key, so turning it back on needs only a new test.")
//
// Setup: "Set up SSH access" makes Hearthgate's own key (an ed25519 deploy
// key in web-data, where P1's operations look for it) → the user authorises
// it on the VPS with the one-line command shown → "Test connection" runs as
// an operation against a copy of generated/known_hosts → a host key seen
// for the first time is shown and must be confirmed ("It matches: trust
// it"), which saves it to generated/known_hosts, the file ctl uses → "Turn
// on SSH access" writes edge.ssh. The server refuses that last step unless
// a test of this very target passed, and its host key is trusted, within
// sshTestValid.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
)

func init() {
	// Every SSH client the web UI makes refuses a host it has no saved key
	// for; only the connection test, working on a copy of known_hosts,
	// accepts a new one, and the user confirms that key before it is saved.
	remote.DefaultHostKeys = remote.HostKeysStrict

	addRoute("POST", "/edge/ssh/setup", (*server).sshSetup)
	addRoute("POST", "/edge/ssh/test", (*server).sshTestPost)
	addRoute("POST", "/edge/ssh/trust", (*server).sshTrust)
	addRoute("POST", "/edge/ssh/cancel", (*server).sshCancel)
	addRoute("POST", "/edge/ssh/on", (*server).sshOn)
	addSSHRoute("POST", "/edge/ssh/off", (*server).sshOff)
}

// The deploy key's files in web-data. remote.Client offers id_ed25519 from
// its KeyDir, which P1 sets to web-data.
const (
	fileDeployKey    = "id_ed25519"
	fileDeployPublic = "id_ed25519.pub"
	deployKeyComment = "hearthgate-web"
)

// sshTestValid is how long a passed test lets SSH be turned on.
const sshTestValid = 30 * time.Minute

// ---------------------------------------------------------------------------
// The deploy key

// sshString is the SSH wire encoding of a string.
func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func ed25519Blob(pub ed25519.PublicKey) []byte {
	return append(sshString([]byte("ssh-ed25519")), sshString(pub)...)
}

// marshalDeployKey returns priv in OpenSSH's private key format,
// unencrypted, and its public key line.
func marshalDeployKey(priv ed25519.PrivateKey, comment string) (private, public []byte, err error) {
	pub := priv.Public().(ed25519.PublicKey)
	var check [4]byte
	if _, err := rand.Read(check[:]); err != nil {
		return nil, nil, err
	}
	var body []byte
	body = append(body, check[:]...)
	body = append(body, check[:]...)
	body = append(body, sshString([]byte("ssh-ed25519"))...)
	body = append(body, sshString(pub)...)
	body = append(body, sshString(priv)...)
	body = append(body, sshString([]byte(comment))...)
	for i := byte(1); len(body)%8 != 0; i++ {
		body = append(body, i)
	}
	var out []byte
	out = append(out, "openssh-key-v1\x00"...)
	out = append(out, sshString([]byte("none"))...)
	out = append(out, sshString([]byte("none"))...)
	out = append(out, sshString(nil)...)
	out = binary.BigEndian.AppendUint32(out, 1)
	out = append(out, sshString(ed25519Blob(pub))...)
	out = append(out, sshString(body)...)
	private = pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: out})
	public = []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(ed25519Blob(pub)) + " " + comment + "\n")
	return private, public, nil
}

// deployKey is Hearthgate's own key, as the page shows it.
type deployKey struct {
	Line        string // "ssh-ed25519 AAAA... hearthgate-web", for authorized_keys
	Fingerprint string // "ED25519 SHA256:..."
}

// readDeployKey reads the public half of the deploy key from web-data. It
// accepts only an ed25519 key line and rebuilds it from the decoded key.
func (s *server) readDeployKey() (deployKey, error) {
	f, err := s.state.Open(fileDeployPublic)
	if err != nil {
		return deployKey{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return deployKey{}, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 || fields[0] != "ssh-ed25519" {
		return deployKey{}, errors.New("web-data/" + fileDeployPublic + " is not an ed25519 public key")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(blob) != 51 || !bytes.Equal(blob[:15], sshString([]byte("ssh-ed25519"))) {
		return deployKey{}, errors.New("web-data/" + fileDeployPublic + " is not an ed25519 public key")
	}
	return deployKey{
		Line:        "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " " + deployKeyComment,
		Fingerprint: "ED25519 " + sha256Fingerprint(blob),
	}, nil
}

func sha256Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ensureDeployKey makes the deploy key unless web-data has one.
func (s *server) ensureDeployKey() (deployKey, error) {
	if k, err := s.readDeployKey(); err == nil {
		return k, nil
	}
	if _, err := s.state.Stat(fileDeployKey); err == nil {
		return deployKey{}, errors.New("web-data holds " + fileDeployKey + " without a readable " + fileDeployPublic +
			"; remove both from the web-data volume to make a new key")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return deployKey{}, err
	}
	private, public, err := marshalDeployKey(priv, deployKeyComment)
	if err != nil {
		return deployKey{}, err
	}
	if err := writeFileAtomic(s.state, fileDeployKey, private, 0o600); err != nil {
		return deployKey{}, err
	}
	if err := writeFileAtomic(s.state, fileDeployPublic, public, 0o644); err != nil {
		return deployKey{}, err
	}
	return s.readDeployKey()
}

// ---------------------------------------------------------------------------
// Host keys

// knownHostsName is how known_hosts names the edge: host, or [host]:port.
func knownHostsName(host string, port int) string {
	if port == config.DefaultSSHPort {
		return host
	}
	return "[" + host + "]:" + strconv.Itoa(port)
}

var hostKeyTypes = map[string]string{
	"ssh-ed25519": "ED25519", "ssh-rsa": "RSA",
	"ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA", "ecdsa-sha2-nistp521": "ECDSA",
}

// hostKeyLine checks one known_hosts line for name: exactly the name, a
// known key type and a key that decodes. It returns the line rebuilt from
// its parts, and its fingerprint as "ED25519 SHA256:...".
func hostKeyLine(line, name string) (clean, fp string, ok bool) {
	f := strings.Fields(line)
	if len(f) != 3 || f[0] != name {
		return "", "", false
	}
	kind, known := hostKeyTypes[f[1]]
	if !known {
		return "", "", false
	}
	blob, err := base64.StdEncoding.DecodeString(f[2])
	if err != nil || len(blob) < 4 || len(blob) > 4096 {
		return "", "", false
	}
	return f[0] + " " + f[1] + " " + base64.StdEncoding.EncodeToString(blob), kind + " " + sha256Fingerprint(blob), true
}

// hostKeys returns the lines of a known_hosts file (data) for name, cleaned.
func hostKeys(data []byte, name string) (lines, fps []string) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 8192), 8192)
	for sc.Scan() {
		if l, fp, ok := hostKeyLine(sc.Text(), name); ok && !contains(lines, l) {
			lines, fps = append(lines, l), append(fps, fp)
		}
	}
	return lines, fps
}

// knownHostsMu serialises writes to generated/known_hosts.
var knownHostsMu sync.Mutex

// readKnownHosts reads generated/known_hosts through generated/; a missing
// file is empty.
func (s *server) readKnownHosts() ([]byte, error) {
	f, err := os.OpenInRoot(filepath.Join(s.dir, "generated"), "known_hosts")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// trustHostKeys appends lines (already cleaned by hostKeyLine) to
// generated/known_hosts, skipping those it holds.
func (s *server) trustHostKeys(lines []string) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	old, err := s.readKnownHosts()
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, l := range strings.Split(string(old), "\n") {
		have[strings.Join(strings.Fields(l), " ")] = true
	}
	var add bytes.Buffer
	if len(old) > 0 && !bytes.HasSuffix(old, []byte("\n")) {
		add.WriteByte('\n')
	}
	for _, l := range lines {
		if !have[l] {
			add.WriteString(l + "\n")
		}
	}
	if add.Len() == 0 {
		return nil
	}
	root, err := os.OpenRoot(filepath.Join(s.dir, "generated"))
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile("known_hosts", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(add.Bytes()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ---------------------------------------------------------------------------
// edge.ssh in hearthgate.yml

// readConfigDoc reads generated/hearthgate.yml as written.
func (s *server) readConfigDoc() ([]byte, error) {
	f, err := os.OpenInRoot(filepath.Join(s.dir, "generated"), "hearthgate.yml")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// withEdgeSSH returns doc with edge.ssh set to target, or removed when
// target is "", and the config it parses to. The result is validated by
// config.Parse, and edge.ssh must come out as target, so nothing the user
// typed reaches the file or a command unchecked.
func withEdgeSSH(doc []byte, target string) ([]byte, *config.Config, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(doc, &root); err != nil {
		return nil, nil, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("hearthgate.yml is not a mapping")
	}
	var edge *yaml.Node
	top := root.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "edge" {
			edge = top.Content[i+1]
		}
	}
	if edge == nil || edge.Kind != yaml.MappingNode {
		return nil, nil, errors.New("hearthgate.yml has no edge section")
	}
	edge.Style = 0 // block style, so the new key reads like the others
	found := false
	for i := 0; i+1 < len(edge.Content); i += 2 {
		if edge.Content[i].Value != "ssh" {
			continue
		}
		found = true
		if target == "" {
			edge.Content = append(edge.Content[:i], edge.Content[i+2:]...)
		} else {
			edge.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: target}
		}
		break
	}
	if !found && target != "" {
		// After address, where ctl's example puts it.
		at := len(edge.Content)
		for i := 0; i+1 < len(edge.Content); i += 2 {
			if edge.Content[i].Value == "address" {
				at = i + 2
			}
		}
		kv := []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "ssh"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: target}}
		edge.Content = append(edge.Content[:at], append(kv, edge.Content[at:]...)...)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
		return nil, nil, err
	}
	enc.Close()
	cfg, err := config.Parse(buf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	if cfg.SSH != target {
		return nil, nil, errors.New("edge.ssh didn't come out as written")
	}
	return buf.Bytes(), cfg, nil
}

// setEdgeSSH writes edge.ssh (or removes it, with "") in
// generated/hearthgate.yml through P0's editor, which writes it in place, so
// the file keeps its owner and the top-level link keeps pointing at it, and
// keeps it the UI's when it was.
func (s *server) setEdgeSSH(target string) error {
	return s.configEdit().rewrite(func(doc []byte) ([]byte, error) {
		out, _, err := withEdgeSSH(doc, target)
		return out, err
	})
}

// candidate returns the config with edge.ssh set for user: a user name, or
// user@host. It is how the setup validates what was typed.
func (s *server) candidate(user string) (*config.Config, error) {
	user = strings.TrimSpace(user)
	cfg, err := readConfig(s.dir)
	if err != nil {
		return nil, err
	}
	target := user
	if !strings.Contains(user, "@") {
		target = user + "@" + cfg.EdgeAddress
	}
	if hostOf(target) != cfg.EdgeAddress {
		return nil, errors.New("edge.ssh must name the edge's address")
	}
	doc, err := s.readConfigDoc()
	if err != nil {
		return nil, err
	}
	_, cand, err := withEdgeSSH(doc, target)
	return cand, err
}

// ---------------------------------------------------------------------------
// The connection test

// sshTest is the last connection test.
type sshTest struct {
	// ID tells one test from the next: a test that finishes after it was
	// cancelled or replaced must not put its result back.
	ID     uint64
	Target string // user@host, as validated
	Port   int
	At     time.Time
	Done   bool   // the test finished
	Passed bool   // ssh worked and the VPS can run the edge
	Err    string // why a test that stopped early did not pass
	// NewKeys are host key lines seen for the first time, cleaned; they
	// wait for the user's confirmation. Known are the fingerprints of the
	// keys generated/known_hosts already trusts for the host.
	NewKeys, NewFPs []string
	KnownFPs        []string
	Trusted         bool // NewKeys were confirmed and saved, or there were none

	token string // see Token
}

// sshTestIDs numbers the tests.
var sshTestIDs atomic.Uint64

// seal fixes the test's Token from what it found. Call it once, when the
// test is finished.
func (t *sshTest) seal() {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%d|%d", t.ID, t.Target, t.Port, t.At.UnixNano())
	for _, fp := range t.NewFPs {
		fmt.Fprintf(h, "|%s", fp)
	}
	t.token = base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16])
}

// Token names this test and the host keys it shows. The trust form posts it,
// so a click on a page that showed other keys, or an earlier test, trusts
// nothing. It stays the same when the keys are trusted.
func (t *sshTest) Token() string { return t.token }

// ready reports whether t lets SSH be turned on for cfg's edge now.
func (t *sshTest) ready(cfg *config.Config, now time.Time) bool {
	if t == nil || !t.Done || !t.Passed || !t.Trusted || now.Sub(t.At) > sshTestValid {
		return false
	}
	_, host, _ := strings.Cut(t.Target, "@")
	return host == cfg.EdgeAddress && t.Port == cfg.SSHPort
}

// sshSetup makes the deploy key if needed and opens the setup.
func (s *server) sshSetup(w http.ResponseWriter, r *http.Request) {
	if _, err := s.ensureDeployKey(); err != nil {
		s.log.Printf("making the deploy key: %v", err)
		s.message(w, r, http.StatusInternalServerError, "No key", sentence("Hearthgate couldn't make its SSH key: "+err.Error()))
		return
	}
	http.Redirect(w, r, "/edge?setup=1", http.StatusSeeOther)
}

func (s *server) sshTestPost(w http.ResponseWriter, r *http.Request) {
	user := r.PostFormValue("user")
	cand, err := s.candidate(user)
	if err != nil || cand.SSH == "" {
		http.Redirect(w, r, "/edge?setup=1&msg=bad-user", http.StatusSeeOther)
		return
	}
	if _, err := s.ensureDeployKey(); err != nil {
		s.message(w, r, http.StatusInternalServerError, "No key", sentence("Hearthgate couldn't make its SSH key: "+err.Error()))
		return
	}
	s.startEdgeOpTo(w, r, s.sshTestSpec(cand), "/edge?setup=1&user="+url.QueryEscape(strings.TrimSpace(user)))
}

// sshTestSpec connects as cand.SSH with the deploy key and checks the VPS
// can run the edge (R2's preflight), against a copy of known_hosts: a new
// host key is kept aside until the user confirms it.
func (s *server) sshTestSpec(cand *config.Config) opSpec {
	es := s.edge()
	name := knownHostsName(hostOf(cand.SSH), cand.SSHPort)
	return opSpec{
		Kind: "ssh-test", Title: "Testing SSH to " + cand.SSH, Done: "Tested SSH to " + cand.SSH,
		Steps: []opStep{{Key: "ssh-test", Title: "Connect as " + cand.SSH}},
		Run: func(ctx context.Context, p project.Progress) (_ opResult, err error) {
			t := &sshTest{ID: sshTestIDs.Add(1), Target: cand.SSH, Port: cand.SSHPort, At: s.now()}
			es.setTest(t)
			// However this ends, an error, a cancel or a panic included, the
			// test finishes as not passed, so the page stops saying it runs.
			// It does nothing to a test that finished, or that was cancelled
			// or replaced meanwhile.
			finished := false
			defer func() {
				msg := "The test stopped before it finished."
				switch {
				case err != nil:
					msg = sentence(err.Error())
				case !finished:
					msg = "The test hit an internal error before it finished."
				}
				es.abortTest(t.ID, msg)
			}()
			p.Emit(project.Event{Kind: project.EventStep, Step: "ssh-test", Title: "Connect as " + cand.SSH})
			known, err := s.readKnownHosts()
			if err != nil {
				return opResult{}, err
			}
			dir, err := os.MkdirTemp("", "hg-hostkeys-")
			if err != nil {
				return opResult{}, err
			}
			defer os.RemoveAll(dir)
			tmp := filepath.Join(dir, "known_hosts")
			if err := os.WriteFile(tmp, known, 0o600); err != nil {
				return opResult{}, err
			}
			c := s.ops.project().Client(cand, s.ops.keys(), io.Discard)
			defer c.Close()
			c.KnownHosts = tmp
			// The copy is where a new key may land; the real file never is.
			c.HostKeys = remote.HostKeysAcceptNew

			fails := 0
			es.steps.preflight(ctx, c, cand, func(f project.Finding) {
				if f.Status == project.StatusFail {
					fails++
				}
				project.FindingsTo(p, "ssh-test")(f)
			})
			if ctx.Err() != nil {
				return opResult{}, ctx.Err()
			}
			after, _ := os.ReadFile(tmp)
			oldLines, oldFPs := hostKeys(known, name)
			newLines, newFPs := hostKeys(after, name)
			res := sshTest{ID: t.ID, Target: t.Target, Port: t.Port, At: t.At, Done: true, KnownFPs: oldFPs}
			for i, l := range newLines {
				if !contains(oldLines, l) {
					res.NewKeys, res.NewFPs = append(res.NewKeys, l), append(res.NewFPs, newFPs[i])
				}
			}
			res.Trusted = len(res.NewKeys) == 0
			res.Passed = fails == 0 && len(oldLines)+len(res.NewKeys) > 0
			res.seal()
			finished = true
			es.finishTest(&res)
			switch {
			case !res.Passed:
				return opResult{Failed: true, FailTitle: "SSH to " + cand.SSH + " didn't work",
					Text: "See the output for why, fix that, and test again.", Link: "/edge?setup=1"}, nil
			case !res.Trusted:
				return opResult{Text: "Connected. Compare the VPS’s host key on the Edge page before you trust it.", Link: "/edge?setup=1"}, nil
			}
			return opResult{Text: "Connected, and Docker with the compose plugin runs there. You can turn on SSH access.", Link: "/edge?setup=1"}, nil
		},
	}
}

func hostOf(target string) string {
	_, host, _ := strings.Cut(target, "@")
	return host
}

// errNoPassedTest: there is no passed connection test whose host keys could
// be trusted.
var errNoPassedTest = errors.New("there is no passed connection test")

// errStaleTest: the trust form was for another test, or for other host keys,
// than the current one.
var errStaleTest = errors.New("the host keys shown are not those of the current test")

// trustTest saves the new host keys of the last passed test and marks the
// test trusted. P2: the wizard's install step shares it with sshTrust.
func (s *server) trustTest(token string) error {
	es := s.edge()
	t := es.getTest()
	if t == nil || !t.Done || !t.Passed {
		return errNoPassedTest
	}
	if token == "" || token != t.Token() {
		return errStaleTest
	}
	if err := s.trustHostKeys(t.NewKeys); err != nil {
		return err
	}
	es.mu.Lock()
	if es.test == t {
		trusted := *t
		trusted.Trusted = true
		trusted.KnownFPs = append(append([]string(nil), t.KnownFPs...), t.NewFPs...)
		trusted.NewKeys, trusted.NewFPs = nil, nil
		es.test = &trusted
	}
	es.mu.Unlock()
	return nil
}

// sshTrust saves the new host keys of the last passed test.
func (s *server) sshTrust(w http.ResponseWriter, r *http.Request) {
	switch err := s.trustTest(r.PostFormValue("test")); {
	case errors.Is(err, errNoPassedTest):
		http.Redirect(w, r, "/edge?setup=1&msg=test-first", http.StatusSeeOther)
	case errors.Is(err, errStaleTest):
		http.Redirect(w, r, "/edge?setup=1&msg=stale-test", http.StatusSeeOther)
	case err != nil:
		s.log.Printf("saving the host key: %v", err)
		s.message(w, r, http.StatusInternalServerError, "Not saved", "The host key couldn't be saved in generated/known_hosts.")
	default:
		http.Redirect(w, r, "/edge?setup=1&msg=trusted", http.StatusSeeOther)
	}
}

// sshCancel forgets the test and closes the setup ("It doesn't match",
// "Cancel").
func (s *server) sshCancel(w http.ResponseWriter, r *http.Request) {
	s.edge().setTest(nil)
	http.Redirect(w, r, "/edge", http.StatusSeeOther)
}

// sshOn writes edge.ssh, only after a passed, trusted test of that target.
func (s *server) sshOn(w http.ResponseWriter, r *http.Request) {
	cfg, err := readConfig(s.dir)
	if err != nil {
		s.message(w, r, http.StatusConflict, "SSH access is still off", edgeConfigError(err))
		return
	}
	es := s.edge()
	t := es.getTest()
	if !t.ready(cfg, s.now()) {
		http.Redirect(w, r, "/edge?setup=1&msg=test-first", http.StatusSeeOther)
		return
	}
	if err := s.setEdgeSSH(t.Target); err != nil {
		s.log.Printf("writing edge.ssh: %v", err)
		s.message(w, r, http.StatusInternalServerError, "SSH access is still off", sentence("hearthgate.yml couldn't be written: "+err.Error()))
		return
	}
	es.setTest(nil)
	http.Redirect(w, r, "/edge?msg=ssh-on", http.StatusSeeOther)
}

// sshOff removes edge.ssh and keeps the key.
func (s *server) sshOff(w http.ResponseWriter, r *http.Request) {
	if err := s.setEdgeSSH(""); err != nil {
		s.log.Printf("removing edge.ssh: %v", err)
		s.message(w, r, http.StatusInternalServerError, "SSH access is still on", sentence("hearthgate.yml couldn't be written: "+err.Error()))
		return
	}
	s.edge().setTest(nil)
	http.Redirect(w, r, "/edge?msg=ssh-off", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// What the page shows

// setupView is the locked Remote control panel and the SSH setup.
type setupView struct {
	Open      bool   // the setup is open
	KeyErr    string // the deploy key can't be read
	Key       deployKey
	User      string // as typed, validated; "" before
	Target    string // user@host, or "<user>@host"
	AuthCmd   string
	Test      *sshTest
	Running   bool // the test runs
	Ready     bool // Turn on SSH access is allowed
	TestedFor bool // the test is of the user shown
}

func (s *server) setupView(cfg *config.Config, q url.Values) *setupView {
	v := &setupView{}
	t := s.edge().getTest()
	v.Open = q.Get("setup") == "1" || t != nil
	if !v.Open {
		return v
	}
	k, err := s.readDeployKey()
	if err != nil {
		v.KeyErr = "Hearthgate has no SSH key yet. Open the setup again to make one."
	}
	v.Key = k
	user := strings.TrimSpace(q.Get("user"))
	if user == "" && t != nil {
		user, _, _ = strings.Cut(t.Target, "@")
	}
	target := "<user>@" + cfg.EdgeAddress
	if cand, err := s.candidate(user); user != "" && err == nil && cand.SSH != "" {
		v.User, target = user, cand.SSH
	}
	v.Target = target
	port := ""
	if cfg.SSHPort != config.DefaultSSHPort {
		port = "-p " + strconv.Itoa(cfg.SSHPort) + " "
	}
	if k.Line != "" {
		v.AuthCmd = "ssh " + port + target + ` 'umask 077; mkdir -p ~/.ssh; echo "` + k.Line + `" >> ~/.ssh/authorized_keys'`
	}
	if t != nil {
		v.Test = t
		v.Running = !t.Done
		v.TestedFor = t.Target == target
		v.Ready = t.ready(cfg, s.now())
	}
	return v
}

// sshAccessView is the SSH access part of the Remote control panel.
type sshAccessView struct {
	KeyFP    string
	HostFPs  []string
	KnownErr string
}

func (s *server) sshAccessView(cfg *config.Config) sshAccessView {
	var v sshAccessView
	if k, err := s.readDeployKey(); err == nil {
		v.KeyFP = k.Fingerprint + " " + deployKeyComment
	} else {
		v.KeyFP = "none in web-data: Hearthgate uses no key of its own"
	}
	data, err := s.readKnownHosts()
	if err != nil {
		v.KnownErr = "generated/known_hosts can't be read."
		return v
	}
	_, v.HostFPs = hostKeys(data, knownHostsName(hostOf(cfg.SSH), cfg.SSHPort))
	return v
}
