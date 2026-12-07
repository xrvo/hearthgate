// Ticket CX1: the Dashboard's notice when apps can reach the UI through the
// Docker host. internal/monitor/uireach.go runs the check (a bare TCP connect
// from Hearthgate's mgmt address to the host's published UI port, every few
// minutes); this file starts it with monitoring and turns its last result
// into the "uireach-notice" template's data (templates/partials/uireach.tmpl).

package main

import (
	"fmt"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
)

// uiReachView is the notice's data: present only when the last check
// connected.
type uiReachView struct {
	Rule  string   // the DOCKER-USER rule covering dmz and mgmt
	Nft   []string // CY5: the same for Docker's nftables backend, in order
	Port  int      // the published UI port
	DMZ   string   // network names, for the text
	Mgmt  string
	Every string // how often the check runs, in words
}

// startUIReach starts the check; it stops with s.ctx. Servers built by
// newServer alone (tests) have none, and show no notice.
func (s *server) startUIReach() {
	s.uireach = monitor.NewUIReachWatch(monitor.UIReachOptions{Logf: s.log.Printf})
	go s.uireach.Run(s.ctx)
}

// uiReachView is the notice for the current page, or nil.
func (s *server) uiReachView() *uiReachView {
	if s.uireach == nil || !s.uireach.Last().Reachable {
		return nil
	}
	return &uiReachView{Rule: monitor.UIReachRule, Nft: monitor.UIReachNftRules, Port: config.UIPort, DMZ: config.DMZNetwork, Mgmt: config.MgmtNetwork,
		Every: fmt.Sprintf("%d minutes", int(monitor.UIReachInterval.Minutes()))}
}
