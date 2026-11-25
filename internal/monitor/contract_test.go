package monitor

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNotifierCoalescesAndCloses(t *testing.T) {
	var n Notifier
	n.Notify(ChangeProbe) // nobody watching: dropped, never blocks

	ctx, cancel := context.WithCancel(context.Background())
	ch := n.Watch(ctx)
	n.Notify(ChangeProbe)
	n.Notify(ChangeTraffic)
	n.Notify(0)
	var got Change
	for got != ChangeProbe|ChangeTraffic {
		select {
		case c := <-ch:
			got |= c
		case <-time.After(5 * time.Second):
			t.Fatalf("got %b, want probe|traffic", got)
		}
	}
	select {
	case c := <-ch:
		t.Fatalf("extra change %b", c)
	case <-time.After(20 * time.Millisecond):
	}

	// Many notifications to a reader that isn't reading arrive as one.
	for range 1000 {
		n.Notify(ChangeEdge)
	}
	n.Notify(ChangeEvents)
	deadline := time.After(5 * time.Second)
	got = 0
	for got != ChangeEdge|ChangeEvents {
		select {
		case c := <-ch:
			got |= c
		case <-deadline:
			t.Fatalf("got %b", got)
		}
	}

	cancel()
	for range ch {
	}
	n.mu.Lock()
	left := len(n.subs)
	n.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d watchers left after cancel", left)
	}
}

func TestOpLock(t *testing.T) {
	var l OpLock
	if !l.TryLock() {
		t.Fatal("zero OpLock was locked")
	}
	if l.TryLock() {
		t.Fatal("TryLock took a held lock")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := l.Lock(ctx); err == nil {
		t.Fatal("Lock took a held lock")
	}
	done := make(chan error)
	go func() { done <- l.Lock(context.Background()) }()
	l.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	l.Unlock()
	defer func() {
		if recover() == nil {
			t.Fatal("Unlock of an unlocked OpLock did not panic")
		}
	}()
	l.Unlock()
}

func TestLatencyBuckets(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want int
	}{
		{-time.Second, 0},
		{0, 0},
		{999 * time.Microsecond, 0},
		{time.Millisecond, 1},
		{1999 * time.Microsecond, 1},
		{2 * time.Millisecond, 2},
		{100 * time.Millisecond, 7}, // 64–128 ms
		{16383 * time.Millisecond, 14},
		{16384 * time.Millisecond, 15},
		{time.Hour, 15},
	} {
		if got := LatencyBucket(c.d); got != c.want {
			t.Errorf("LatencyBucket(%v) = %d, want %d", c.d, got, c.want)
		}
	}
	for i := 0; i < LatencyBuckets-1; i++ {
		if LatencyBucket(LatencyBucketUpper(i)-1) != i || LatencyBucket(LatencyBucketUpper(i)) != i+1 {
			t.Errorf("bucket %d's upper bound %v is off", i, LatencyBucketUpper(i))
		}
	}
}

func TestStale(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	if !Stale(time.Time{}, now, time.Minute) {
		t.Error("a zero time is not stale")
	}
	if Stale(now.Add(-30*time.Second), now, GatewayStatusInterval) {
		t.Error("three cadences old is already stale")
	}
	if !Stale(now.Add(-31*time.Second), now, GatewayStatusInterval) {
		t.Error("over three cadences old is not stale")
	}
}

func TestSettingsValidate(t *testing.T) {
	if err := DefaultSettings().Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	for _, s := range []Settings{
		{ProbeInterval: 10 * time.Second, EdgePollInterval: 0, HistoryDays: 90},
		{ProbeInterval: time.Minute, EdgePollInterval: 2 * time.Minute, HistoryDays: 90},
		{ProbeInterval: time.Minute, EdgePollInterval: 0, HistoryDays: 365},
	} {
		if s.Validate() == nil {
			t.Errorf("%+v accepted", s)
		}
	}
	only := DefaultSettings()
	only.EdgePollInterval = 0
	if err := only.Validate(); err != nil {
		t.Errorf("poll only when asked rejected: %v", err)
	}
}

func TestEveryEventKindHasACategory(t *testing.T) {
	for _, k := range []EventKind{
		EventHostnameDown, EventHostnameUp, EventTunnelDown, EventTunnelUp,
		EventCertRenewed, EventCertNotRenewing, EventDNSChanged,
		EventEdgeFilesChanged, EventEdgeFilesCopied, EventEdgeFilesSeen,
		EventOperation, EventApplied,
	} {
		if k.Category() == "" {
			t.Errorf("%s has no category", k)
		}
	}
	if EventKind("nope").Category() != "" {
		t.Error("an unknown kind has a category")
	}
}

func TestEventJSONOmitsUnusedFields(t *testing.T) {
	b, err := json.Marshal(Event{At: time.Unix(0, 0).UTC(), Kind: EventTunnelDown})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b); got != `{"at":"1970-01-01T00:00:00Z","kind":"tunnel.down"}` {
		t.Fatalf("JSON = %s", got)
	}
}

// The access log spec matches the line Caddy 2.11 writes with H1's filter
// (spikes/S2.md), and the fields the filter deletes are not in it.
func TestAccessLogEntryDecodesCaddysLine(t *testing.T) {
	line := `{"level":"info","ts":1795583148.2553353,"logger":"http.log.access.log0","msg":"handled request","request":{"proto":"HTTP/1.1","method":"POST","host":"app.test:18443"},"bytes_read":0,"user_id":"","duration":0.0000331,"size":2,"status":200}`
	var e AccessLogEntry
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		t.Fatal(err)
	}
	if e.TS != 1795583148.2553353 || e.Request.Host != "app.test:18443" || e.Request.Method != "POST" ||
		e.Status != 200 || e.Size != 2 || e.Duration != 0.0000331 {
		t.Fatalf("decoded %+v", e)
	}
	for _, f := range AccessLogDeletedFields() {
		leaf := f[strings.LastIndex(f, ">")+1:]
		if strings.Contains(line, `"`+leaf+`"`) {
			t.Errorf("%s is in the filtered line", f)
		}
	}
}

func TestSystemClock(t *testing.T) {
	tm := SystemClock.NewTimer(time.Millisecond)
	<-tm.C()
	if tm.Stop() {
		t.Error("Stop of a fired timer reported true")
	}
	<-SystemClock.After(time.Millisecond)
	if SystemClock.Now().IsZero() {
		t.Error("Now is zero")
	}
}
