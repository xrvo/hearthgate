// Package fake has test doubles for every interface in internal/monitor's
// contract: Clock, Probe, GatewayStatus (and the Dialer under it), EdgePoll,
// Store and Control. Any ticket can use them before the real implementation is merged.
//
// Every fake is safe for concurrent use and its zero value is ready to use,
// except Clock, which starts from NewClock.
package fake

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// Clock is a monitor.Clock that moves only when Advance is called.
//
// A test of code that waits on the clock in another goroutine first waits
// for that code to start waiting (BlockUntil), then advances:
//
//	clk := fake.NewClock(start)
//	go sampler.Run(ctx, clk)
//	clk.BlockUntil(ctx, 1)
//	clk.Advance(time.Minute)
//
// Advance fires each due timer once. A loop that re-arms its timer after
// each tick needs the test to advance a cadence at a time, with BlockUntil
// in between, to see every tick.
type Clock struct {
	mu      sync.Mutex
	now     time.Time
	timers  map[*timer]struct{}
	changed chan struct{} // closed and replaced whenever the set of waiters changes
}

// NewClock returns a Clock whose Now is start.
func NewClock(start time.Time) *Clock {
	return &Clock{now: start, timers: map[*timer]struct{}{}, changed: make(chan struct{})}
}

var _ monitor.Clock = (*Clock)(nil)

// Now returns the clock's current time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After returns a channel that receives the time once the clock has been
// advanced by d.
func (c *Clock) After(d time.Duration) <-chan time.Time { return c.NewTimer(d).C() }

// NewTimer returns a timer that fires once the clock has been advanced by d.
// A d of zero or less fires at once.
func (c *Clock) NewTimer(d time.Duration) monitor.Timer {
	t := &timer{c: c, ch: make(chan time.Time, 1)}
	t.Reset(d)
	return t
}

// Advance moves the clock forward by d and fires every timer due by then, in
// the order they are due.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*timer
	for t := range c.timers {
		if !t.at.After(c.now) {
			due = append(due, t)
			delete(c.timers, t)
		}
	}
	if len(due) > 0 {
		c.signal()
	}
	c.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].at.Before(due[j].at) })
	for _, t := range due {
		t.fire()
	}
}

// Waiters returns how many timers (including After calls) are waiting.
func (c *Clock) Waiters() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

// BlockUntil waits until at least n timers are waiting, or ctx ends, and
// reports whether there are.
func (c *Clock) BlockUntil(ctx context.Context, n int) bool {
	for {
		c.mu.Lock()
		count, changed := len(c.timers), c.changed
		c.mu.Unlock()
		if count >= n {
			return true
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return false
		}
	}
}

// signal wakes BlockUntil. Call with c.mu held.
func (c *Clock) signal() {
	close(c.changed)
	c.changed = make(chan struct{})
}

type timer struct {
	c  *Clock
	ch chan time.Time
	at time.Time // guarded by c.mu
}

func (t *timer) C() <-chan time.Time { return t.ch }

func (t *timer) fire() {
	select {
	case t.ch <- t.at:
	default:
	}
}

// Stop removes the timer and drains its channel, as a Go 1.23 *time.Timer
// does. It reports whether the timer was waiting.
func (t *timer) Stop() bool {
	t.c.mu.Lock()
	_, waiting := t.c.timers[t]
	if waiting {
		delete(t.c.timers, t)
		t.c.signal()
	}
	t.c.mu.Unlock()
	select {
	case <-t.ch:
	default:
	}
	return waiting
}

// Reset stops the timer and starts it again to fire d after the clock's
// current time. It reports whether the timer was waiting.
func (t *timer) Reset(d time.Duration) bool {
	waiting := t.Stop()
	t.c.mu.Lock()
	t.at = t.c.now.Add(d)
	if d <= 0 {
		t.c.mu.Unlock()
		t.fire()
		return waiting
	}
	t.c.timers[t] = struct{}{}
	t.c.signal()
	t.c.mu.Unlock()
	return waiting
}
