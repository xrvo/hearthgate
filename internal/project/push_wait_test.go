package project

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

type errRemote struct {
	err   error
	calls int
}

func (f *errRemote) Run(context.Context, string, io.Reader) ([]byte, error) {
	f.calls++
	return nil, f.err
}

func (f *errRemote) Compose(context.Context, string) ([]byte, error) { return nil, f.err }

func TestWaitForTunnelSaysWhyTheEdgeWasUnreachable(t *testing.T) {
	old := tunnelPoll
	tunnelPoll = time.Millisecond
	defer func() { tunnelPoll = old }()
	cfg := &config.Config{SSH: "me@198.51.100.7", EdgeDir: "hearthgate"}

	f := &errRemote{err: errors.New("Could not reach 198.51.100.7 on port 22: no answer.")}
	err := waitForTunnel(context.Background(), f, cfg, 20*time.Millisecond)
	if !errors.Is(err, ErrNotConnected) || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("err = %v", err)
	}

	// A refusal that waiting cannot fix returns at once, with its own text.
	f = &errRemote{err: errors.New("198.51.100.7 presented a different host key from the one Hearthgate trusts.")}
	err = waitForTunnel(context.Background(), f, cfg, time.Minute)
	if err == nil || errors.Is(err, ErrNotConnected) || f.calls != 1 || !strings.Contains(err.Error(), "different host key") {
		t.Errorf("host key change: err = %v after %d calls", err, f.calls)
	}
	f = &errRemote{err: errors.New("198.51.100.7 refused the sign-in as \"me\".")}
	if err = waitForTunnel(context.Background(), f, cfg, time.Minute); f.calls != 1 || err == nil {
		t.Errorf("auth refusal: err = %v after %d calls", err, f.calls)
	}
}
