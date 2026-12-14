package main

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

func kicked(t *testing.T, ctl *fake.Control, want ...monitor.Source) {
	t.Helper()
	if got := ctl.Kicks(); !slices.Equal(got, want) {
		t.Errorf("kicks = %v, want %v", got, want)
	}
}

func TestApplyKicksTheSamplers(t *testing.T) {
	sshDoc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: deploy\n", 1)

	t.Run("success without ssh kicks the probe only", func(t *testing.T) {
		o := newOpsHarness(t)
		ctl := &fake.Control{}
		o.s.control = ctl
		o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"))
		o.apply()
		kicked(t, ctl, monitor.SourceProbe)
	})

	t.Run("an edge sent through the seam kicks the probe, gateway and edge poll", func(t *testing.T) {
		o := newOpsHarness(t)
		ctl := &fake.Control{}
		o.s.control = ctl
		o.useSend()
		o.pending.set(sshDoc + opsTestAgent)
		o.apply()
		kicked(t, ctl, monitor.SourceProbe, monitor.SourceGateway, monitor.SourceEdge)
	})

	t.Run("edge files handed to the user don't poll the edge", func(t *testing.T) {
		o := newOpsHarness(t)
		ctl := &fake.Control{}
		o.s.control = ctl
		o.pending.set(opsTestConfig + opsTestAgent) // CH2: with SSH on, Apply sends
		o.apply()
		kicked(t, ctl, monitor.SourceProbe)
	})

	t.Run("a failed send kicks nothing", func(t *testing.T) {
		o := newOpsHarness(t)
		ctl := &fake.Control{}
		o.s.control = ctl
		o.useSend()
		o.sendErr = errors.New("ssh: connection refused")
		o.pending.set(sshDoc + opsTestAgent)
		o.apply()
		kicked(t, ctl)
	})

	t.Run("no control wired is fine", func(t *testing.T) {
		o := newOpsHarness(t)
		o.s.control = nil
		o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"))
		o.apply()
	})
}
