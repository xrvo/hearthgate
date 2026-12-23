// SSH access to the VPS, spoken by Hearthgate itself with
// golang.org/x/crypto/ssh.
//
// Hearthgate makes its ed25519 key at first start, in its data folder
// (/data), and shows its authorized_keys line. "Test connection"
// takes a user, host (default edge.address) and port (default 22): it first
// captures the VPS's host key without signing in. With no key pinned for the
// address, it pins that one in known_hosts in the data folder (trust on first
// use: the VPS is not trusted anyway) and goes on. A key that differs from a
// pinned one is shown beside it, with its SHA256 fingerprint and the
// ssh-keygen command that prints it on the VPS, until the user trusts it ("It
// matches: trust it"); the next test then goes on. Going on is signing in,
// strictly, and running the preflight. "Turn on SSH access" writes the
// tested user@host and port to hearthgate.yml, only after a passed test
// within sshTestValid.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
)

func init() {
	addRoute("POST", "/edge/ssh/setup", (*server).sshSetup)
	addRoute("POST", "/edge/ssh/test", (*server).sshTestPost)
	addRoute("POST", "/edge/ssh/trust", (*server).sshTrust)
	addRoute("POST", "/edge/ssh/cancel", (*server).sshCancel)
	addRoute("POST", "/edge/ssh/on", (*server).sshOn)
	addSSHRoute("POST", "/edge/ssh/off", (*server).sshOff)
}

// The SSH files in the data folder (formats.md, "/data").
const (
	fileDeployKey    = project.SSHKeyFile
	fileDeployPublic = project.SSHPublicKeyFile
	fileKnownHosts   = project.KnownHostsFile
	deployKeyComment = "hearthgate-web"
)

// sshTestValid is how long a passed test lets SSH be turned on.
const sshTestValid = 30 * time.Minute

// ---------------------------------------------------------------------------
// Hearthgate's key

// deployKey is Hearthgate's own key, as the page shows it.
type deployKey struct {
	Line        string // "ssh-ed25519 AAAA... hearthgate-web", for authorized_keys
	Fingerprint string // "ED25519 SHA256:..."
}

// deployKeyMu serialises making the key: first start and the setup may race.
var deployKeyMu sync.Mutex

// readDeployKey reads the public half of the key from the data folder. It
// accepts only an ed25519 key and rebuilds the line from the parsed key.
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
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 {
		return deployKey{}, errors.New(fileDeployPublic + " is not an ed25519 public key")
	}
	return deployKey{
		Line:        strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + deployKeyComment,
		Fingerprint: "ED25519 " + ssh.FingerprintSHA256(pub),
	}, nil
}

// ensureDeployKey makes the key unless the data folder has one. newServer
// calls it at first start.
func (s *server) ensureDeployKey() (deployKey, error) {
	deployKeyMu.Lock()
	defer deployKeyMu.Unlock()
	if k, err := s.readDeployKey(); err == nil {
		info, err := s.state.Lstat(fileDeployKey)
		if err == nil && info.Mode().IsRegular() {
			return k, nil
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return deployKey{}, err
		}
		return deployKey{}, errors.New("the data folder holds " + fileDeployPublic + " without a regular " + fileDeployKey +
			"; remove both to make a new key")
	}
	if _, err := s.state.Lstat(fileDeployKey); err == nil {
		return deployKey{}, errors.New("the data folder holds " + fileDeployKey + " without a readable " + fileDeployPublic +
			"; remove both to make a new key")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return deployKey{}, err
	}
	block, err := ssh.MarshalPrivateKey(priv, deployKeyComment)
	if err != nil {
		return deployKey{}, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return deployKey{}, err
	}
	public := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + deployKeyComment + "\n"
	if err := writeFileAtomic(s.state, fileDeployKey, pem.EncodeToMemory(block), project.DataFileMode); err != nil {
		return deployKey{}, err
	}
	if err := writeFileAtomic(s.state, fileDeployPublic, []byte(public), 0o644); err != nil {
		return deployKey{}, err
	}
	return s.readDeployKey()
}

// ---------------------------------------------------------------------------
// Host keys

// knownHostsMu serialises writes to known_hosts.
var knownHostsMu sync.Mutex

// knownHostsPath is known_hosts in the data folder, as remote.Client reads it.
func (s *server) knownHostsPath() string {
	return filepath.Join(s.state.Name(), fileKnownHosts)
}

// readKnownHosts reads known_hosts; a missing file is empty.
func (s *server) readKnownHosts() ([]byte, error) {
	f, err := s.state.Open(fileKnownHosts)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// keyFP is a host key as the page shows it: "ED25519 SHA256:...".
func keyFP(host string, port int, k ssh.PublicKey) string {
	hk := remote.DescribeHostKey(host, port, k)
	return hk.Type + " " + hk.Fingerprint
}

// pinnedFPs are the fingerprints of the keys known_hosts pins for host and
// port.
func pinnedFPs(known []byte, host string, port int) []string {
	var fps []string
	for _, k := range remote.PinnedKeys(known, host, port) {
		fps = append(fps, keyFP(host, port, k))
	}
	return fps
}

// normalizeKnownHostName normalizes one host entry from known_hosts so
// pinHostKey matches [host]:22 and non-canonical IPv6 literals identically
// to remote.KnownHostsName.
func normalizeKnownHostName(h string) string {
	if host, portStr, err := net.SplitHostPort(h); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p >= 1 && p <= 65535 {
			return remote.KnownHostsName(host, p)
		}
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return h
}

// pinHostKey makes key the one key known_hosts pins for host and port: the
// entries naming that address go (keeping any other hosts co-listed on a
// comma-separated line, plus comments and @marker lines), and the new
// line is added. The file is replaced whole, which also ends a shared
// connection made from the old one.
func (s *server) pinHostKey(host string, port int, key ssh.PublicKey) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	old, err := s.readKnownHosts()
	if err != nil {
		return err
	}
	return s.pinHostKeyLocked(old, host, port, key)
}

// pinHostKeyLocked is pinHostKey on known_hosts as read (old), with
// knownHostsMu held.
func (s *server) pinHostKeyLocked(old []byte, host string, port int, key ssh.PublicKey) error {
	name := remote.KnownHostsName(host, port)
	var out bytes.Buffer
	for _, line := range strings.Split(string(old), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") {
			out.WriteString(line + "\n")
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		hosts := strings.Split(f[0], ",")
		var kept []string
		for _, h := range hosts {
			if !strings.EqualFold(normalizeKnownHostName(h), name) {
				kept = append(kept, h)
			}
		}
		switch len(kept) {
		case 0:
			continue
		case len(hosts):
			out.WriteString(line + "\n")
		default:
			// Strip only the matching host from a multi-host line so
			// co-listed hosts stay pinned.
			idx := strings.Index(line, f[0])
			out.WriteString(line[:idx] + strings.Join(kept, ",") + line[idx+len(f[0]):] + "\n")
		}
	}
	out.WriteString(remote.HostKeyLine(host, port, key) + "\n")
	return writeFileAtomic(s.state, fileKnownHosts, out.Bytes(), project.DataFileMode)
}

// ---------------------------------------------------------------------------
// edge.ssh in hearthgate.yml

// readConfigDoc reads hearthgate.yml as written.
func (s *server) readConfigDoc() ([]byte, error) {
	f, err := os.OpenInRoot(s.dir, "hearthgate.yml") // in the data directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// withEdgeSSH returns doc with edge.ssh set to ssh (removed when ssh is nil)
// and the settings it parses to. config.ParseSettings validates the result
// (the user, host, port and dir grammars), and everything must come out as
// written, so nothing the user typed reaches the file or a connection
// unchecked.
func withEdgeSSH(doc []byte, ssh *config.SSHSettings) ([]byte, *config.Settings, error) {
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
	var sshNode *yaml.Node
	if ssh != nil {
		sshNode = ymap()
		if ssh.Host != "" {
			yadd(sshNode, "host", ystr(ssh.Host))
		}
		if ssh.Port != 0 && ssh.Port != config.DefaultSSHPort {
			yadd(sshNode, "port", yint(ssh.Port))
		}
		yadd(sshNode, "user", ystr(ssh.User))
		if ssh.Dir != "" && ssh.Dir != config.DefaultSSHDir {
			yadd(sshNode, "dir", ystr(ssh.Dir))
		}
	}
	replaced := false
	for i := 0; i+1 < len(edge.Content); i += 2 {
		if edge.Content[i].Value != "ssh" {
			continue
		}
		if sshNode == nil {
			edge.Content = append(edge.Content[:i], edge.Content[i+2:]...)
		} else {
			edge.Content[i+1] = sshNode
		}
		replaced = true
		break
	}
	if !replaced && sshNode != nil {
		at := len(edge.Content)
		for i := 0; i+1 < len(edge.Content); i += 2 {
			if edge.Content[i].Value == "address" {
				at = i + 2
			}
		}
		kv := []*yaml.Node{ystr("ssh"), sshNode}
		edge.Content = append(edge.Content[:at], append(kv, edge.Content[at:]...)...)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
		return nil, nil, err
	}
	enc.Close()
	cfg, err := config.ParseSettings(buf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	if ssh == nil {
		if cfg.Edge.SSH != nil {
			return nil, nil, errors.New("edge.ssh didn't come out as written")
		}
		return buf.Bytes(), cfg, nil
	}
	if cfg.Edge.SSH == nil || cfg.Edge.SSH.User != ssh.User || cfg.Edge.SSH.Host != ssh.Host ||
		(ssh.Port != 0 && cfg.SSHPort() != ssh.Port) || (ssh.Dir != "" && cfg.SSHDir() != ssh.Dir) {
		return nil, nil, errors.New("edge.ssh didn't come out as written")
	}
	return buf.Bytes(), cfg, nil
}

// setEdgeSSH writes edge.ssh (or removes it when ssh is nil) in hearthgate.yml
// through configedit_store.go, which writes it in place.
func (s *server) setEdgeSSH(ssh *config.SSHSettings) error {
	return s.configEdit().rewrite(func(doc []byte) ([]byte, error) {
		out, _, err := withEdgeSSH(doc, ssh)
		return out, err
	})
}

// candidate returns the settings with edge.ssh set to user, host, port and
// dir: host "" or equal to edge.address defaults to edge.address, port 0 keeps
// the current SSH port, dir "" keeps the current edge directory. It is how the
// setup validates what was typed: user must be a bare user name, and all fields
// pass config.ParseSettings's grammar.
func (s *server) candidate(user, host string, port int, dir string) (*config.Settings, error) {
	user, host, dir = strings.TrimSpace(user), strings.TrimSpace(host), strings.TrimSpace(dir)
	if user == "" || strings.Contains(user, "@") {
		return nil, errors.New("the SSH user is a user name")
	}
	cfg, err := readConfig(s.dir)
	if err != nil {
		return nil, err
	}
	if host == cfg.Edge.Address {
		host = ""
	}
	if port == 0 {
		port = cfg.SSHPort()
	}
	if dir == "" {
		dir = cfg.SSHDir()
	}
	doc, err := s.readConfigDoc()
	if err != nil {
		return nil, err
	}
	_, cand, err := withEdgeSSH(doc, &config.SSHSettings{Host: host, Port: port, User: user, Dir: dir})
	return cand, err
}

// formPort reads an SSH port field: "" is 0 (keep edge.ssh.port), anything
// else must be a valid port in 1..65535.
func formPort(v string) (int, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// ---------------------------------------------------------------------------
// The connection test

// sshTest is the last connection test.
type sshTest struct {
	// ID tells one test from the next: a test that finishes after it was
	// cancelled or replaced must not put its result back.
	ID     uint64
	Target string // user@host, as validated
	User   string
	Host   string // "" when equal to edge.address
	Port   int
	Dir    string
	At     time.Time
	Done   bool   // the test finished
	Passed bool   // Hearthgate signed in, with the pinned host key, and the VPS can run the edge
	Err    string // the cause found, one sentence, when the test didn't pass
	// NewFPs is the host key the VPS presented when it differs from the
	// keys known_hosts pins for the address (KnownFPs), waiting for the
	// user to compare and trust it; KeygenCmd prints its fingerprint on
	// the VPS. With no key pinned, the test pins the one presented itself
	// (PinnedFP) and goes on: the VPS is not trusted anyway, so comparing a
	// first key buys nothing.
	NewFPs    []string
	KeygenCmd string
	KnownFPs  []string
	PinnedFP  string // the key this test pinned on first contact
	// JustTrusted: the user trusted the key this test showed; the next test
	// signs in with it.
	JustTrusted bool

	newKey ssh.PublicKey // the key behind NewFPs
	token  string        // see Token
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

// Token names this test and the host key it shows. The trust form posts it,
// so a click on a page that showed another key, or an earlier test, trusts
// nothing. It stays the same when the key is trusted.
func (t *sshTest) Token() string { return t.token }

// ready reports whether t lets SSH be turned on now, for the target and
// port it tested.
func (t *sshTest) ready(now time.Time) bool {
	return t != nil && t.Done && t.Passed && now.Sub(t.At) <= sshTestValid
}

// sshSetup makes the key if needed and opens the setup.
func (s *server) sshSetup(w http.ResponseWriter, r *http.Request) {
	if _, err := s.ensureDeployKey(); err != nil {
		s.log.Printf("making the SSH key: %v", err)
		s.message(w, r, http.StatusInternalServerError, "No key", sentence("Hearthgate couldn't make its SSH key: "+err.Error()))
		return
	}
	http.Redirect(w, r, "/edge?setup=1", http.StatusSeeOther)
}

func (s *server) sshTestPost(w http.ResponseWriter, r *http.Request) {
	user, host := r.PostFormValue("user"), r.PostFormValue("host")
	port, ok := formPort(r.PostFormValue("port"))
	var cand *config.Settings
	var err error
	if ok {
		cand, err = s.candidate(user, host, port, "")
	}
	if !ok || err != nil || cand.Edge.SSH == nil {
		msg := "bad-user"
		switch {
		case !config.ValidSSHUser(strings.TrimSpace(user)):
			msg = "bad-user"
		case strings.TrimSpace(host) != "" && !config.ValidAddress(strings.TrimSpace(host)):
			msg = "bad-host"
		case !ok:
			msg = "bad-port"
		}
		http.Redirect(w, r, "/edge?setup=1&msg="+msg, http.StatusSeeOther)
		return
	}
	if _, err := s.ensureDeployKey(); err != nil {
		s.message(w, r, http.StatusInternalServerError, "No key", sentence("Hearthgate couldn't make its SSH key: "+err.Error()))
		return
	}
	q := url.Values{"setup": {"1"}, "user": {strings.TrimSpace(user)}, "host": {cand.SSHHost()}, "port": {strconv.Itoa(cand.SSHPort())}}
	s.startEdgeOpTo(w, r, s.sshTestSpec(cand), "/edge?"+q.Encode())
}

// sshTestSpec tests SSH as cand.SSHTarget() on cand.SSHPort(). It first captures the
// host key without signing in. With no key pinned for the address, it pins
// that one (trust on first use); a key that differs from a pinned one is kept
// for the user to compare, and the test ends there. With the key pinned, it
// signs in strictly and checks the VPS can run the edge (the preflight).
func (s *server) sshTestSpec(cand *config.Settings) opSpec {
	es := s.edge()
	target := cand.SSHTarget()
	host := cand.SSHHost()
	port := cand.SSHPort()
	user := cand.Edge.SSH.User
	sshHost := cand.Edge.SSH.Host
	dir := cand.SSHDir()
	return opSpec{
		Kind: "ssh-test", Title: "Testing SSH to " + target, Done: "Tested SSH to " + target,
		Steps: []opStep{{Key: "ssh-test", Title: "Connect as " + target}}, SSH: true,
		Run: func(ctx context.Context, p project.Progress) (_ opResult, err error) {
			t := &sshTest{ID: sshTestIDs.Add(1), Target: target, User: user, Host: sshHost, Port: port, Dir: dir, At: s.now()}
			es.setTest(t)
			// However this ends, an error, a cancel or a panic included, the
			// test finishes as not passed, so the page stops saying it runs.
			// It does nothing to a test that finished, or that was cancelled
			// or replaced meanwhile.
			finished := false
			defer func() {
				msg := "The test stopped before it finished."
				switch {
				case errors.Is(err, context.Canceled):
				case err != nil:
					msg, _ = splitCause(err.Error())
				case !finished:
					msg = "The test hit an internal error before it finished."
				}
				es.abortTest(t.ID, msg)
			}()
			p.Emit(project.Event{Kind: project.EventStep, Step: "ssh-test", Title: "Connect as " + target})
			known, err := s.readKnownHosts()
			if err != nil {
				return opResult{}, err
			}
			c := s.ops.project().Client(cand, s.ops.keys(), io.Discard)
			res := sshTest{ID: t.ID, Target: t.Target, User: t.User, Host: t.Host, Port: t.Port, Dir: t.Dir, At: t.At, Done: true, KnownFPs: pinnedFPs(known, host, port)}

			hk, err := es.steps.capture(ctx, c)
			if err != nil {
				if ctx.Err() != nil {
					return opResult{}, ctx.Err()
				}
				project.FindingsTo(p, "ssh-test")(project.Finding{Status: project.StatusFail, Message: err.Error()})
				res.Err, _ = splitCause(err.Error())
				res.seal()
				finished = true
				es.finishTest(&res)
				return opResult{Failed: true, FailTitle: "SSH to " + target + " didn't work",
					Text: res.Err, More: "The output says what to check. Fix that, and test again.", Link: "/edge?setup=1"}, nil
			}
			if !hk.Pinned && len(res.KnownFPs) == 0 {
				switch pinned, err := s.pinFirstKey(t.ID, host, port, hk.Key); {
				case err != nil:
					return opResult{}, fmt.Errorf("saving the host key in known_hosts: %w", err)
				case pinned:
					hk.Pinned = true
					res.PinnedFP = hk.Type + " " + hk.Fingerprint
					res.KnownFPs = []string{res.PinnedFP}
					p.Emit(project.Event{Kind: project.EventLog, Step: "ssh-test", Text: "Pinned the VPS’s host key " + res.PinnedFP + "."})
				default:
					// Cancelled or replaced, or a key was pinned meanwhile.
					if known, err = s.readKnownHosts(); err != nil {
						return opResult{}, err
					}
					res.KnownFPs = pinnedFPs(known, host, port)
				}
			}
			if !hk.Pinned {
				res.NewFPs, res.KeygenCmd, res.newKey = []string{hk.Type + " " + hk.Fingerprint}, hk.KeygenCmd, hk.Key
				res.seal()
				finished = true
				es.finishTest(&res)
				return opResult{Text: "The VPS presented a different host key from the one pinned: compare it on the page before you trust it.", Link: "/edge?setup=1"}, nil
			}
			fails := 0
			es.steps.preflight(ctx, c, cand, func(f project.Finding) {
				if f.Status == project.StatusFail {
					fails++
					if res.Err == "" {
						res.Err = findingCause(f)
					}
				}
				project.FindingsTo(p, "ssh-test")(f)
			})
			if ctx.Err() != nil {
				return opResult{}, ctx.Err()
			}
			res.Passed = fails == 0
			res.seal()
			finished = true
			es.finishTest(&res)
			if !res.Passed {
				return opResult{Failed: true, FailTitle: "SSH to " + target + " didn't work",
					Text: res.Err, More: "The output says what to check. Fix that, and test again.", Link: "/edge?setup=1"}, nil
			}
			return opResult{Text: "Connected, and Docker with the compose plugin runs there.", Link: "/edge?setup=1"}, nil
		},
	}
}

// findingCause is a failed check as one sentence: the first line of its
// detail, which names what was found, or else its message. It is cleaned and
// capped: both can quote the edge.
func findingCause(f project.Finding) string {
	if f.Detail != "" {
		c, _ := splitCause(f.Detail)
		return c
	}
	return sentence(headline(f.Message))
}

// pinFirstKey pins key for host and port when the test id is still the
// current, unfinished one and known_hosts pins no key for the address yet. It
// reports whether it pinned. Lock order as trustTest: es.mu -> knownHostsMu.
func (s *server) pinFirstKey(id uint64, host string, port int, key ssh.PublicKey) (bool, error) {
	es := s.edge()
	es.mu.Lock()
	defer es.mu.Unlock()
	if t := es.test; t == nil || t.ID != id || t.Done {
		return false, nil
	}
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	known, err := s.readKnownHosts()
	if err != nil {
		return false, err
	}
	if len(remote.PinnedKeys(known, host, port)) > 0 {
		return false, nil
	}
	return true, s.pinHostKeyLocked(known, host, port, key)
}

func hostOf(target string) string {
	_, host, _ := strings.Cut(target, "@")
	return host
}

// errNoPassedTest: there is no finished test with a host key to trust.
var errNoPassedTest = errors.New("there is no connection test with a host key to trust")

// errStaleTest: the trust form was for another test, or for another host
// key, than the current one.
var errStaleTest = errors.New("the host key shown is not that of the current test")

// trustTest pins the host key the last test showed and marks the test
// trusted; the next test signs in with it. A second click on the same form
// does nothing. The wizard's install step shares it with sshTrust.
// Holds es.mu across pinHostKey (lock order: es.mu -> knownHostsMu) so
// a concurrently cancelled or replaced test can never pin its key.
func (s *server) trustTest(token string) error {
	es := s.edge()
	es.mu.Lock()
	defer es.mu.Unlock()
	t := es.test
	if t == nil || !t.Done || (t.newKey == nil && !t.JustTrusted) {
		return errNoPassedTest
	}
	if token == "" || token != t.Token() {
		return errStaleTest
	}
	if t.newKey == nil {
		return nil // already trusted
	}
	if err := s.pinHostKey(hostOf(t.Target), t.Port, t.newKey); err != nil {
		return err
	}
	trusted := *t
	trusted.JustTrusted = true
	trusted.KnownFPs = t.NewFPs
	trusted.NewFPs, trusted.KeygenCmd, trusted.newKey = nil, "", nil
	es.test = &trusted
	return nil
}

// sshTrust pins the host key of the last test.
func (s *server) sshTrust(w http.ResponseWriter, r *http.Request) {
	switch err := s.trustTest(r.PostFormValue("test")); {
	case errors.Is(err, errNoPassedTest):
		http.Redirect(w, r, "/edge?setup=1&msg=test-first", http.StatusSeeOther)
	case errors.Is(err, errStaleTest):
		http.Redirect(w, r, "/edge?setup=1&msg=stale-test", http.StatusSeeOther)
	case err != nil:
		s.log.Printf("saving the host key: %v", err)
		s.message(w, r, http.StatusInternalServerError, "Not saved", "The host key couldn't be saved in known_hosts.")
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

// sshOn writes the tested SSH settings, only after a passed test.
func (s *server) sshOn(w http.ResponseWriter, r *http.Request) {
	es := s.edge()
	t := es.getTest()
	if !t.ready(s.now()) {
		http.Redirect(w, r, "/edge?setup=1&msg=test-first", http.StatusSeeOther)
		return
	}
	if t.Host == "" {
		if cfg, err := readConfig(s.dir); err == nil && hostOf(t.Target) != cfg.Edge.Address {
			http.Redirect(w, r, "/edge?setup=1&msg=test-first", http.StatusSeeOther)
			return
		}
	}
	if err := s.setEdgeSSH(&config.SSHSettings{Host: t.Host, Port: t.Port, User: t.User, Dir: t.Dir}); err != nil {
		s.log.Printf("writing edge.ssh: %v", err)
		s.message(w, r, http.StatusInternalServerError, "SSH access is still off", sentence("hearthgate.yml couldn't be written: "+err.Error()))
		return
	}
	es.setTest(nil)
	http.Redirect(w, r, "/edge?msg=ssh-on", http.StatusSeeOther)
}

// sshOff removes edge.ssh and keeps the key and known_hosts. That is in
// effect at once: no new operation gets a client, a running one that uses
// SSH is cancelled, and the connection is closed. None of it takes the
// OpLock, which that operation holds.
func (s *server) sshOff(w http.ResponseWriter, r *http.Request) {
	if err := s.setEdgeSSH(nil); err != nil {
		s.log.Printf("removing edge.ssh: %v", err)
		s.message(w, r, http.StatusInternalServerError, "SSH access is still on", sentence("hearthgate.yml couldn't be written: "+err.Error()))
		return
	}
	s.ops.stopSSH()
	remote.DisconnectAll()
	s.edge().setTest(nil)
	http.Redirect(w, r, "/edge?msg=ssh-off", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// What the page shows

// setupView is the locked Remote control panel and the SSH setup.
type setupView struct {
	Open      bool   // the setup is open
	KeyErr    string // the key can't be read
	Key       deployKey
	User      string // as typed, validated; "" before
	Host      string // as typed; edge.address by default
	Port      int    // edge.ssh.port by default
	Target    string // user@host, or "<user>@host"
	AuthCmd   string
	Test      *sshTest
	Running   bool // the test runs
	Ready     bool // Turn on SSH access is allowed
	TestedFor bool // the test is of the user, host and port shown

	// The target and the command in parts, so the page marks the user,
	// the host and the port for app.js to follow as they are typed: TUser
	// is User or "<user>", THost the host SSH dials, AuthTail what runs on
	// the VPS. DefHost and DefPort are what an empty field means.
	TUser, THost, AuthTail string
	DefHost                string
	DefPort                int
}

// setupView builds the setup from the query (user, host, port), or else from
// the last test, or else the defaults: edge.address and edge.ssh.port.
func (s *server) setupView(cfg *config.Settings, q url.Values) *setupView {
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
	user, host := strings.TrimSpace(q.Get("user")), strings.TrimSpace(q.Get("host"))
	port, ok := formPort(q.Get("port"))
	if !ok {
		port = 0
	}
	if t != nil {
		tu, th, _ := strings.Cut(t.Target, "@")
		if user == "" {
			user = tu
		}
		if host == "" {
			host = th
		}
		if port == 0 {
			port = t.Port
		}
	}
	if host == "" {
		host = cfg.Edge.Address
	}
	if port == 0 {
		port = cfg.SSHPort()
	}
	v.Host, v.Port = host, port
	v.DefHost, v.DefPort = cfg.Edge.Address, cfg.SSHPort()
	v.TUser, v.THost = "<user>", cfg.Edge.Address
	if cand, err := s.candidate(user, host, port, ""); user != "" && err == nil && cand.Edge.SSH != nil {
		v.User, v.TUser, v.THost = user, user, cand.SSHHost()
	} else if hc, err := s.candidate("user", host, port, ""); err == nil {
		v.THost = hc.SSHHost()
	}
	target := v.TUser + "@" + v.THost
	v.Target = target
	portFlag := ""
	if port != config.DefaultSSHPort {
		portFlag = "-p " + strconv.Itoa(port) + " "
	}
	if k.Line != "" {
		v.AuthTail = ` 'umask 077; mkdir -p ~/.ssh; echo "` + k.Line + `" >> ~/.ssh/authorized_keys'`
		v.AuthCmd = "ssh " + portFlag + target + v.AuthTail
	}
	if t != nil {
		v.Test = t
		v.Running = !t.Done
		v.TestedFor = t.Target == target && t.Port == port
		v.Ready = v.TestedFor && t.ready(s.now()) && (t.Host != "" || hostOf(t.Target) == cfg.Edge.Address)
	}
	return v
}

// sshAccessView is the SSH access part of the Remote control panel.
type sshAccessView struct {
	KeyFP    string
	KeyLine  string // the authorized_keys line
	HostFPs  []string
	KnownErr string
}

func (s *server) sshAccessView(cfg *config.Settings) sshAccessView {
	var v sshAccessView
	if k, err := s.readDeployKey(); err == nil {
		v.KeyFP, v.KeyLine = k.Fingerprint+" "+deployKeyComment, k.Line
	} else {
		v.KeyFP = "none: Hearthgate makes it at start, so restart it to make one"
	}
	data, err := s.readKnownHosts()
	if err != nil {
		v.KnownErr = "known_hosts can't be read."
		return v
	}
	v.HostFPs = pinnedFPs(data, cfg.SSHHost(), cfg.SSHPort())
	return v
}
