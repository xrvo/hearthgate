package project

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote"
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
	cfg := &config.Settings{Edge: config.EdgeSettings{Address: "198.51.100.7", SSH: &config.SSHSettings{User: "me", Dir: "hearthgate"}}}

	f := &errRemote{err: errors.New("Could not reach 198.51.100.7 on port 22: no answer.")}
	err := waitForTunnel(context.Background(), f, cfg, 20*time.Millisecond)
	if !errors.Is(err, ErrNotConnected) || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("err = %v", err)
	}

	// A refusal that waiting cannot fix returns at once, with its own text.
	f = &errRemote{err: fmt.Errorf("198.51.100.7 presented a different host key from the one Hearthgate trusts.: %w", remote.ErrHostKeyChanged)}
	err = waitForTunnel(context.Background(), f, cfg, time.Minute)
	if err == nil || errors.Is(err, ErrNotConnected) || f.calls != 1 || !strings.Contains(err.Error(), "different host key") {
		t.Errorf("host key change: err = %v after %d calls", err, f.calls)
	}
	f = &errRemote{err: fmt.Errorf("198.51.100.7 refused the sign-in as \"me\".: %w", remote.ErrAuthRefused)}
	if err = waitForTunnel(context.Background(), f, cfg, time.Minute); f.calls != 1 || err == nil {
		t.Errorf("auth refusal: err = %v after %d calls", err, f.calls)
	}
}

func TestPermanentEdgeError(t *testing.T) {
	for name, sentinel := range map[string]error{
		"auth":    remote.ErrAuthRefused,
		"changed": remote.ErrHostKeyChanged,
		"unknown": remote.ErrHostKeyUnknown,
	} {
		if !permanentEdgeError(sentinel) || !permanentEdgeError(fmt.Errorf("query: %w", sentinel)) {
			t.Errorf("%s: not permanent", name)
		}
	}
	transient := errors.New("Could not reach 198.51.100.7 on port 22: no answer.")
	if permanentEdgeError(transient) || permanentEdgeError(fmt.Errorf("query: %w", transient)) {
		t.Error("transient error reported permanent")
	}
	// Wording alone no longer decides it.
	if permanentEdgeError(errors.New("x presented a different host key")) {
		t.Error("matched on wording")
	}
}

// slowRemote answers nothing until the caller's context ends.
type slowRemote struct{ errRemote }

func (f *slowRemote) Run(ctx context.Context, _ string, _ io.Reader) ([]byte, error) {
	f.calls++
	<-ctx.Done()
	return nil, ctx.Err()
}

// The wait ends on time while a question is still unanswered, and a cancel
// is still a cancel.
func TestWaitForTunnelEndsOnTime(t *testing.T) {
	cfg := &config.Settings{Edge: config.EdgeSettings{Address: "198.51.100.7", SSH: &config.SSHSettings{User: "me", Dir: "hearthgate"}}}
	f := &slowRemote{}
	err := waitForTunnel(context.Background(), f, cfg, 50*time.Millisecond)
	if !errors.Is(err, ErrNotConnected) || !strings.Contains(err.Error(), "it didn't answer in time") || f.calls != 1 {
		t.Errorf("err = %v after %d calls", err, f.calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if err := waitForTunnel(ctx, f, cfg, time.Minute); !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotConnected) {
		t.Errorf("cancelled: %v", err)
	}
}

// The error for an answer that can't be read quotes a short piece of it.
func TestParseHandshakeAgeQuotesLittle(t *testing.T) {
	_, err := ParseHandshakeAge("no\x1b[2J\n" + strings.Repeat("x\n", 1<<20))
	if err == nil || len(err.Error()) > 500 || !strings.Contains(err.Error(), `"no[2J x x `) {
		t.Errorf("err = %.200v", err)
	}
}
