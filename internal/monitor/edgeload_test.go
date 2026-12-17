package monitor_test

import (
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

// TestEdgeLoadNeedsAReading: a poll with no load reading counts towards
// nothing in the load mean, while a real zero does.
func TestEdgeLoadNeedsAReading(t *testing.T) {
	s, _ := newStore(t, "", fake.NewClock(t0))
	whole := func() []monitor.Point {
		return s.Range(monitor.Series{Metric: monitor.MetricEdgeLoad}, t0.Add(-time.Hour), t0, time.Hour)
	}
	s.AddEdge(monitor.EdgeSample{At: t0.Add(-3 * time.Minute), Installed: true, HasLoad: true, Load1: 2})
	s.AddEdge(monitor.EdgeSample{At: t0.Add(-2 * time.Minute), Installed: true})
	checkPoints(t, "no reading", whole(), []float64{2}, []int{1})
	s.AddEdge(monitor.EdgeSample{At: t0.Add(-time.Minute), Installed: true, HasLoad: true})
	checkPoints(t, "a zero reading", whole(), []float64{1}, []int{2})
	if e, _ := s.LatestEdge(); e.HasLoad != true {
		t.Error("LatestEdge lost HasLoad")
	}
}
