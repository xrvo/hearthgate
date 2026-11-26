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
	sshDoc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh: deploy@198.51.100.7\n", 1)

	t.Run("success without ssh kicks the probe only", func(t *testing.T) {
		o := newOpsHarness(t)
		ctl := &fake.Control{}
		o.s.control = ctl
		o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"))
		o.apply()
		kicked(t, ctl, monitor.SourceProbe)
	})

	t.Run("a push with ssh kicks the probe and the edge poll", func(t *testing.T) {
		o := newOpsHarness(t)
		ctl := &fake.Control{}
		o.s.control = ctl
		o.pending.set(sshDoc + "  exporter: node-exporter:9100\n")
		o.apply()
		kicked(t, ctl, monitor.SourceProbe, monitor.SourceEdge)
	})

	t.Run("ssh but only home changed does not poll the edge", func(t *testing.T) {
		o := newOpsHarness(t)
		ctl := &fake.Control{}
		o.s.control = ctl
		o.pending.set(addHost(sshDoc, "wiki.example.net: bookstack:80"))
		o.apply()
		kicked(t, ctl, monitor.SourceProbe)
	})

	t.Run("a failed push kicks nothing", func(t *testing.T) {
		o := newOpsHarness(t)
		ctl := &fake.Control{}
		o.s.control = ctl
		o.pushErr = errors.New("ssh: connection refused")
		o.pending.set(sshDoc + "  exporter: node-exporter:9100\n")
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
