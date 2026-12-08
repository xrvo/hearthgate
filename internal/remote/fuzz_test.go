package remote

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/xrvo/hearthgate/internal/config"
)

func fuzzPublicKeys(f *testing.F) (edPub, ecdsaPub, rsaPub ssh.PublicKey) {
	f.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	edPub, err = ssh.NewPublicKey(pub)
	if err != nil {
		f.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	ecdsaPub, err = ssh.NewPublicKey(&ecKey.PublicKey)
	if err != nil {
		f.Fatal(err)
	}
	rKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	rsaPub, err = ssh.NewPublicKey(&rKey.PublicKey)
	if err != nil {
		f.Fatal(err)
	}
	return edPub, ecdsaPub, rsaPub
}

func FuzzPinnedKeys(f *testing.F) {
	edPub, ecdsaPub, rsaPub := fuzzPublicKeys(f)

	edLine := HostKeyLine("198.51.100.7", 22, edPub)
	ecLine := HostKeyLine("198.51.100.7", 2222, ecdsaPub)
	rsaLine := "[example.com]:22 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaPub)))
	ipv6Line := "[::1]:22 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edPub)))
	ipv6PortLine := HostKeyLine("2001:db8::1", 2222, ecdsaPub)

	f.Add([]byte(edLine+"\n"), "198.51.100.7", 22)
	f.Add([]byte(ecLine+"\n"), "198.51.100.7", 2222)
	f.Add([]byte(rsaLine+"\n"), "example.com", 22)
	f.Add([]byte(ipv6Line+"\n"), "::1", 22)
	f.Add([]byte(ipv6PortLine+"\n"), "2001:0db8::1", 2222)
	f.Add([]byte(edLine+"\n@revoked "+edLine+"\n"), "198.51.100.7", 22)
	f.Add([]byte("@revoked "+edLine+"\n"+edLine+"\n"), "198.51.100.7", 22)
	f.Add([]byte("@cert-authority "+edLine+"\n"), "198.51.100.7", 22)
	f.Add([]byte("# comment\nnot valid line\n\n"+edLine+"\nbroken ssh-ed25519 !!!\n"), "198.51.100.7", 22)
	f.Add([]byte("other.example,198.51.100.7 "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edPub)))+"\n"), "198.51.100.7", 22)
	f.Add([]byte{}, "198.51.100.7", 22)
	f.Add([]byte("\x00\xff\n@revoked\n[::1]:99999 bad\n"), "::1", 22)

	f.Fuzz(func(t *testing.T, data []byte, host string, port int) {
		_ = KnownHostsName(host, port)
		_ = normalizeKnownHost(host)

		got := PinnedKeys(data, host, port)
		for _, k := range got {
			if k == nil {
				t.Fatal("PinnedKeys returned nil key")
			}
			if len(k.Marshal()) == 0 {
				t.Fatal("PinnedKeys returned key with empty marshalled bytes")
			}
		}

		// Independent invariant: no key marked @revoked for (host, port) may be returned.
		want := KnownHostsName(host, port)
		rest := data
		for len(rest) > 0 {
			marker, hosts, key, _, next, err := ssh.ParseKnownHosts(rest)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
					rest = rest[nl+1:]
					continue
				}
				break
			}
			rest = next
			if marker != "revoked" && marker != "@revoked" {
				continue
			}
			matched := false
			for _, h := range hosts {
				if strings.EqualFold(normalizeKnownHost(h), want) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			rm := key.Marshal()
			for _, k := range got {
				if bytes.Equal(k.Marshal(), rm) {
					t.Fatalf("PinnedKeys returned @revoked key for %s:%d", host, port)
				}
			}
		}

		// Differential invariant: appending @revoked for any returned key must exclude it.
		if len(got) > 0 && config.ValidAddress(host) && port >= 1 && port <= 65535 {
			revokedKey := got[0]
			withRevoked := append(append(bytes.Clone(data), '\n'), []byte("@revoked "+HostKeyLine(host, port, revokedKey)+"\n")...)
			got2 := PinnedKeys(withRevoked, host, port)
			rm := revokedKey.Marshal()
			for _, k := range got2 {
				if bytes.Equal(k.Marshal(), rm) {
					t.Fatalf("appended @revoked line failed to exclude key for %s:%d", host, port)
				}
			}
		}
	})
}
