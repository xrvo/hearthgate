package remote_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/remote/remotetest"
)

// setLimits shortens the commands' time limits for one test.
func setLimits(t *testing.T, query, change time.Duration) {
	t.Helper()
	old := remote.Limits
	remote.Limits.Query, remote.Limits.Change = query, change
	t.Cleanup(func() { remote.Limits = old })
}

func TestTheLimits(t *testing.T) {
	if remote.Limits.Query != 2*time.Minute || remote.Limits.Change != 15*time.Minute {
		t.Errorf("limits = %+v", remote.Limits)
	}
}

// A command that is never answered ends at its limit, whatever the
// keep-alives say, and the next one can run.
func TestEveryCommandEndsAtItsLimit(t *testing.T) {
	t.Cleanup(remote.SetCloseGraceForTest(50 * time.Millisecond))
	setTiming(t, remote.ConnectTimeout, remote.IdleTimeout, 20*time.Millisecond, 3)
	const short, long = 200 * time.Millisecond, time.Minute
	drop := func(string) {}
	for name, tc := range map[string]struct {
		change bool // the limit it falls under
		run    func(context.Context, *remote.Client) error
	}{
		"Run":       {false, func(ctx context.Context, c *remote.Client) error { _, err := c.Run(ctx, "ask", nil); return err }},
		"RunStream": {true, func(ctx context.Context, c *remote.Client) error { return c.RunStream(ctx, "send", nil, drop) }},
		"exec": {false, func(ctx context.Context, c *remote.Client) error {
			_, err := c.Compose(ctx, "exec -T nginx true")
			return err
		}},
		"logs":    {false, func(ctx context.Context, c *remote.Client) error { return c.ComposeStream(ctx, "logs", drop) }},
		"stop":    {false, func(ctx context.Context, c *remote.Client) error { return c.ComposeStream(ctx, "stop", drop) }},
		"up":      {true, func(ctx context.Context, c *remote.Client) error { return c.ComposeStream(ctx, "up -d", drop) }},
		"restart": {true, func(ctx context.Context, c *remote.Client) error { return c.ComposeStream(ctx, "restart", drop) }},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.change {
				setLimits(t, long, short)
			} else {
				setLimits(t, short, long)
			}
			_, c := setup(t, nil, remotetest.Options{NoExec: true})
			start := time.Now()
			err := tc.run(context.Background(), c)
			if !errors.Is(err, remote.ErrTimeLimit) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want ErrTimeLimit alone", err)
			}
			if !strings.Contains(err.Error(), "the VPS didn't finish within 200ms") {
				t.Errorf("err = %q", err)
			}
			if d := time.Since(start); d < short || d > 5*time.Second {
				t.Errorf("it took %v", d)
			}
		})
	}
}

// Output that keeps coming doesn't extend the limit either.
func TestOutputDoesNotExtendTheLimit(t *testing.T) {
	setLimits(t, time.Minute, 200*time.Millisecond)
	_, c := setup(t, func(_ string, _ io.Reader, stdout, _ io.Writer) int {
		for {
			if _, err := io.WriteString(stdout, "still here\n"); err != nil {
				return 0
			}
			time.Sleep(10 * time.Millisecond)
		}
	}, remotetest.Options{})
	lines := 0
	err := c.ComposeStream(context.Background(), "up -d", func(string) { lines++ })
	if !errors.Is(err, remote.ErrTimeLimit) || lines == 0 {
		t.Errorf("err = %v after %d lines", err, lines)
	}
}

// The caller's own deadline and cancel win, and keep their errors.
func TestTheCallersContextWinsOverTheLimit(t *testing.T) {
	t.Cleanup(remote.SetCloseGraceForTest(50 * time.Millisecond))
	_, c := setup(t, nil, remotetest.Options{NoExec: true})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.Run(ctx, "ask", nil); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, remote.ErrTimeLimit) {
		t.Errorf("deadline: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	if _, err := c.Run(ctx, "ask", nil); !errors.Is(err, context.Canceled) || errors.Is(err, remote.ErrTimeLimit) {
		t.Errorf("cancel: %v", err)
	}
}

func TestDisconnectAll(t *testing.T) {
	_, a := setup(t, echoHandler, remotetest.Options{})
	_, b := setup(t, echoHandler, remotetest.Options{})
	for _, c := range []*remote.Client{a, b} {
		if _, err := c.Run(context.Background(), "x", nil); err != nil {
			t.Fatal(err)
		}
	}
	remote.DisconnectAll()
	if remote.ConnectedForTest(a) != nil || remote.ConnectedForTest(b) != nil {
		t.Error("a connection is still shared")
	}
	if _, err := a.Run(context.Background(), "x", nil); err != nil {
		t.Errorf("the next command: %v", err)
	}
}

// An error that quotes the VPS shows one short clean line, and still wraps
// what it was, which decides what it is.
func TestConnErrorQuotesCleanText(t *testing.T) {
	c := &remote.Client{Target: "me@192.0.2.1", Port: 22}
	orig := &ssh.OpenChannelError{Reason: ssh.Prohibited, Message: "no\n\x1b[2Junable to auth\x07enticate " + strings.Repeat("x", 1<<20)}
	err := remote.ConnErrorForTest(c, orig)
	var got *ssh.OpenChannelError
	if !errors.As(err, &got) || got != orig {
		t.Fatalf("the original error is lost: %T", err)
	}
	if errors.Is(err, remote.ErrAuthRefused) {
		t.Error("the cleaned text decided what the failure is")
	}
	s := err.Error()
	if strings.ContainsAny(s, "\n\x1b\x07") || len(s) > 500 || !strings.Contains(s, "me@192.0.2.1 port 22: ssh: rejected") {
		t.Errorf("text = %.200q (%d bytes)", s, len(s))
	}
}

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		" a\r\nb\x1b[1m\x9bc\n":  "a  b[1mc",
		strings.Repeat("é", 300): strings.Repeat("é", 300),
		strings.Repeat("é", 301): strings.Repeat("é", 300) + "…",
	} {
		if got := remote.CleanText(in); got != want {
			t.Errorf("CleanText(%.20q) = %.40q", in, got)
		}
	}
}

// Millions of tiny writes stay cheap and keep the same tail.
func TestTailBufferManySmallWrites(t *testing.T) {
	const max = 64 << 10
	b := remote.NewTailForTest(max)
	start := time.Now()
	for i := range 4 << 20 {
		b.Write([]byte{byte('a' + i%26)})
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("4 Mi one-byte writes took %v", d)
	}
	var want bytes.Buffer
	for i := 4<<20 - max; i < 4<<20; i++ {
		want.WriteByte(byte('a' + i%26))
	}
	if b.String() != want.String() {
		t.Error("the tail is not the last bytes written")
	}
}
