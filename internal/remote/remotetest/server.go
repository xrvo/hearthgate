// Package remotetest is an SSH server in the test process, standing in for
// the VPS in tests of code that uses internal/remote. Only tests import it.
package remotetest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/xrvo/hearthgate/internal/remote"
)

// Handler runs one command. It reads standard input, writes the command's
// output, and returns its exit status.
type Handler func(cmd string, stdin io.Reader, stdout, stderr io.Writer) int

// Options shape a Server.
type Options struct {
	// RSA makes the server offer an RSA host key besides its ED25519 one.
	RSA bool
	// Silent accepts TCP connections and never says anything.
	Silent bool
	// NoExec signs clients in, answers their keep-alives and opens sessions,
	// but never answers a command (Commands still lists it).
	NoExec bool
	// Authorized, when set, is the only client key accepted; otherwise any
	// public key is.
	Authorized ssh.PublicKey
}

// Server is the fake VPS. Its fields are fixed once New returns.
type Server struct {
	Host    string // 127.0.0.1
	Port    int
	HostKey ssh.PublicKey // the ED25519 host key
	RSAKey  ssh.PublicKey // the RSA host key, with Options.RSA

	ln      net.Listener
	mu      sync.Mutex
	handler Handler
	noExec  bool
	cmds    []string
	logins  int
	conns   []net.Conn
}

// New starts a server answering every command with h, and stops it when the
// test ends.
func New(t testing.TB, h Handler, opt Options) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, ln: ln, handler: h, noExec: opt.NoExec}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if opt.Authorized != nil && !bytes.Equal(key.Marshal(), opt.Authorized.Marshal()) {
				return nil, errors.New("not authorised")
			}
			return nil, nil
		},
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddHostKey(signer)
	s.HostKey = signer.PublicKey()
	if opt.RSA {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(rs)
		s.RSAKey = rs.PublicKey()
	}
	go s.serve(cfg, opt.Silent)
	srvAddr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	prev := remote.DialContext
	remote.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == srvAddr {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		return prev(ctx, network, addr)
	}
	t.Cleanup(func() {
		s.Close()
		remote.DialContext = prev
	})
	return s
}

// SetHandler replaces the handler for later commands.
func (s *Server) SetHandler(h Handler) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

// Commands returns the commands run so far and forgets them.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cmds
	s.cmds = nil
	return c
}

// Logins is how many SSH logins the server has accepted.
func (s *Server) Logins() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

// DropConnections closes every open connection, as a VPS that rebooted.
func (s *Server) DropConnections() {
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// Close stops the server and drops its connections.
func (s *Server) Close() {
	s.ln.Close()
	s.DropConnections()
}

// Target is user@127.0.0.1.
func (s *Server) Target(user string) string { return user + "@" + s.Host }

// KnownHostsLine pins key (HostKey when nil) for this server, as
// known_hosts names it: [127.0.0.1]:port.
func (s *Server) KnownHostsLine(key ssh.PublicKey) string {
	if key == nil {
		key = s.HostKey
	}
	return "[" + s.Host + "]:" + strconv.Itoa(s.Port) + " " + string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(key)))
}

// WriteKnownHosts writes a known_hosts file at path pinning key (HostKey
// when nil).
func (s *Server) WriteKnownHosts(t testing.TB, path string, key ssh.PublicKey) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s.KnownHostsLine(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// WriteClientKey writes a new ed25519 private key as dir/id_ed25519 and
// returns its public half.
func WriteClientKey(t testing.TB, dir string) ssh.PublicKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_ed25519"), pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func (s *Server) serve(cfg *ssh.ServerConfig, silent bool) {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		if silent {
			continue // never answer
		}
		go s.handle(c, cfg)
	}
}

func (s *Server) handle(c net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	defer sc.Close()
	s.mu.Lock()
	s.logins++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs) // keepalive@openssh.com is answered "no"
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, creqs)
	}
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			req.Reply(req.Type == "env", nil)
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			req.Reply(false, nil)
			return
		}
		if !s.noExec {
			req.Reply(true, nil)
		}
		s.mu.Lock()
		s.cmds = append(s.cmds, payload.Command)
		h := s.handler
		s.mu.Unlock()
		if s.noExec {
			continue // until the client closes the session
		}
		go func() {
			for range reqs { // signals and the like
			}
		}()
		code := 0
		if h != nil {
			code = h(payload.Command, ch, ch, ch.Stderr())
		}
		ch.CloseWrite()
		status := binary.BigEndian.AppendUint32(nil, uint32(code))
		ch.SendRequest("exit-status", false, status)
		return
	}
}
