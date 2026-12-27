package monitor_test

import (
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// hours lets n hours pass with perHour answers with status to app.test in each.
func (r *requestRig) hours(n, status, perHour int) {
	for range n {
		r.clock.Advance(30 * time.Minute)
		for range perHour {
			r.request("app.test", status, 0, 0.01)
		}
		r.read(30 * time.Minute)
	}
}

func (r *requestRig) surges() (out []monitor.Event) {
	for _, e := range r.store.Events(time.Time{}, r.clock.Now().Add(time.Hour)) {
		if e.Kind == monitor.EventManyRefused || e.Kind == monitor.EventManyMissing {
			out = append(out, e)
		}
	}
	return out
}

func TestSurge(t *testing.T) {
	r := newRequestRig(t)
	r.read(0)
	// Before there is a usual, nothing is unusual.
	r.hours(3, 401, 300)
	if got := r.surges(); len(got) != 0 {
		t.Fatalf("without a usual: %+v", got)
	}
	r = newRequestRig(t)
	r.read(0)
	r.hours(30, 401, 30)
	// Under the least that counts, then under three times the usual.
	r.hours(1, 401, 55)
	r.hours(1, 403, 85)
	if got := r.surges(); len(got) != 0 {
		t.Fatalf("a usual hour: %+v", got)
	}
	for range 150 {
		r.request("app.test", 401, 0, 0.01)
		r.request("app.test", 429, 0, 0.01)
		r.request("blog.test", 404, 0, 0.01)
	}
	r.read(5 * time.Minute)
	got := r.surges()
	if len(got) != 1 || got[0].Kind != monitor.EventManyRefused || got[0].Hostname != "app.test" || got[0].Count < 300 || got[0].Usual < 30 || got[0].Usual > 85 {
		t.Fatalf("a surge: %+v", got)
	}
	// While it goes on, and after a restart, it is one event.
	r.hours(2, 401, 400)
	r.stop()
	r.start()
	r.read(time.Minute)
	if got := r.surges(); len(got) != 1 {
		t.Errorf("the same surge again: %+v", got)
	}
	if p := monitor.SurgePeak(r.store, monitor.EventManyRefused, "app.test", got[0].At.Add(-time.Hour), r.clock.Now()); p < 400 {
		t.Errorf("peak = %d", p)
	}
	r.hours(7, 200, 1)
	r.hours(1, 401, 500)
	if got := r.surges(); len(got) != 2 {
		t.Errorf("another one hours later: %+v", got)
	}
}

// A job that fails to sign in every night is usual from the third on; so is
// nothing at all.
func TestSurgeUsual(t *testing.T) {
	r := newRequestRig(t)
	r.read(0)
	for range 6 {
		r.hours(23, 200, 1)
		r.hours(1, 401, 200)
	}
	before := len(r.surges())
	if before > 2 {
		t.Errorf("%d events for a nightly job, want none after the first two nights", before)
	}
	r.hours(23, 200, 1)
	r.hours(1, 404, 500)
	got := r.surges()
	if len(got) != before+1 || got[len(got)-1].Kind != monitor.EventManyMissing || got[len(got)-1].Usual != 0 {
		t.Errorf("a scan: %+v", got)
	}
}
