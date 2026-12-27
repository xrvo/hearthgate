package main

// Monitoring: the store, the sampler and its sources, started with the server
// and stopped by Close. The sampler runs whether or not anyone is signed in;
// the edge poll shares s.opLock with the operations.

import (
	"path/filepath"
	"sync"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// metricsDir is the store's snapshot directory in Hearthgate's data volume.
const metricsDir = "metrics"

// newMonitoredServer is newUI: newServer plus monitoring. Tests that build a
// server with newServer get no sampler.
func newMonitoredServer(st Startup) (UI, error) {
	s, err := newServer(st)
	if err != nil {
		return nil, err
	}
	if s.setupDone() {
		s.releaseCaddyHold("start-up after setup") // a hold left by a crash
	}
	if s.monitored, err = s.startMonitoring(st.Version); err != nil {
		s.Close()
		return nil, err
	}
	s.goBG(func() { s.updates.run(s.ctx) }) // asks nothing while the check is off
	s.startAddressWatch()
	return s, nil
}

// startMonitoring wires the store and the sampler into s and runs them until
// s.ctx ends. The returned channel closes once both have stopped.
func (s *server) startMonitoring(version string) (<-chan struct{}, error) {
	store := monitor.NewHistoryStore(monitor.StoreOptions{
		Dir: filepath.Join(s.state.Name(), metricsDir), Logf: s.log.Printf,
	})
	if version == "" {
		version = "dev"
	}
	probe, err := monitor.NewPublicProbe(monitor.ProbeOptions{Version: version, Tunnel: store.LatestGateway})
	if err != nil {
		return nil, err
	}
	edge := monitor.NewEdgePoller(monitor.EdgePollConfig{
		Project: s.ops.project(), Keys: s.ops.keys(), Lock: s.opLock,
	})
	requests := monitor.NewRequestLogTailer(monitor.RequestLogOptions{})
	var smp *monitor.Sampler
	gateway := monitor.NewPathProber(monitor.PathProberOptions{ // probes gateway:45899 and the agents from mgmt
		AgentPorts: func() []int { return smp.AgentPorts() }, // read only once smp runs
		EdgeHash:   s.lastEdgeHash,
	})
	smp, err = monitor.NewSampler(monitor.SamplerOptions{
		Store:   quietStore{HistoryStore: store, done: s.setupDone, dropped: &droppedDowns{}, on: s.onMonitorEvent, sampled: s.holdSampled, after: s.certSampled}, // no events before setup is done, nor while the certificate hold waits
		Config:  s.monitorConfig,                                                                                                                                  // nothing sampled before there is a project to watch
		Probe:   probe,
		Gateway: gateway,
		Edge:    edge,
		EdgePaths: func() []string {
			paths := make([]string, 0, len(edgeFiles))
			for _, f := range edgeFiles {
				paths = append(paths, f.Path)
			}
			return paths
		},
		Requests:     requests,
		Counting:     func() []string { return s.ops.project().LoggedHosts() },
		SettingsRoot: s.state,
		Logf:         s.log.Printf,
	})
	if err != nil {
		return nil, err
	}
	s.store, s.control = store, smp

	done := make(chan struct{})
	go func() {
		defer close(done)
		var saver sync.WaitGroup
		saver.Go(func() { store.Run(s.ctx) })
		saver.Go(func() { s.runEdgeMarks(s.ctx) }) // marks edge files whose effect home observes
		saver.Go(func() { s.runOpSettle(s.ctx) })  // an install that only timed out waiting for home ends well once home connects
		smp.Run(s.ctx)
		requests.Close()
		saver.Wait()
		// Run saved as s.ctx ended; this saves what the sampler recorded
		// after that.
		if err := store.Save(); err != nil {
			s.log.Printf("saving the history: %v", err)
		}
	}()
	return done, nil
}

// lastEdgeHash is the edge hash RenderAll computed at the last Apply (or
// the wizard), kept in edge-applied.json, which the probe compares edge
// nginx's answer on 45899 against; "" before the first.
func (s *server) lastEdgeHash() string {
	_, hash, _ := s.loadEdgeApplied()
	return hash
}
