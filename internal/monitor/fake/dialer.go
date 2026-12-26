package fake

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// Dialer is a monitor.Dialer that answers each port the way Set says, over
// net.Pipe, so PathProber's tests need no network. A port with nothing set
// is refused, like an edge with no server for it.
type Dialer struct {
	mu      sync.Mutex
	answers map[int]Answer
	calls   []string
}

var _ monitor.Dialer = (*Dialer)(nil)

// Answer is how a port behaves: Result is what PathProber should read.
//   - PathTimeout: the dial blocks until its context ends;
//   - PathRefused: connection refused (ECONNREFUSED);
//   - PathError: the name doesn't resolve;
//   - PathClosed: connects, then the far end closes with no data;
//   - PathOpen: connects and stays quiet until the prober hangs up;
//   - PathData: connects, sends Data, then closes.
type Answer struct {
	Result monitor.PathResult
	Data   string
}

// Set makes later dials of port behave as a says.
func (d *Dialer) Set(port int, a Answer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.answers == nil {
		d.answers = map[int]Answer{}
	}
	d.answers[port] = a
}

// Calls returns the addresses dialled, in order.
func (d *Dialer) Calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

// DialContext dials address as Set says.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, p, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.calls = append(d.calls, address)
	a, ok := d.answers[port]
	d.mu.Unlock()
	if !ok {
		a.Result = monitor.PathRefused
	}

	opErr := func(err error) error { return &net.OpError{Op: "dial", Net: network, Err: err} }
	switch a.Result {
	case monitor.PathTimeout:
		<-ctx.Done()
		return nil, opErr(ctx.Err())
	case monitor.PathRefused:
		return nil, opErr(os.NewSyscallError("connect", syscall.ECONNREFUSED))
	case monitor.PathError:
		return nil, opErr(&net.DNSError{Err: "no such host", Name: host, IsNotFound: true})
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		switch a.Result {
		case monitor.PathData:
			server.Write([]byte(a.Data))
		case monitor.PathOpen:
			io.Copy(io.Discard, server) // until the prober closes its end
		}
	}()
	return pipeConn{client}, nil
}

// pipeConn is a net.Pipe that takes a deadline after the far end closed, as a
// TCP connection does.
type pipeConn struct{ net.Conn }

func (c pipeConn) SetReadDeadline(t time.Time) error {
	if err := c.Conn.SetReadDeadline(t); !errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	return nil
}
