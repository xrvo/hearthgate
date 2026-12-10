package monitor

import (
	"context"
	"crypto/x509"
	"net"
	"time"
)

// ProbeHooks are the parts of a PublicProbe that are fixed in production.
// Zero fields leave the probe's own.
type ProbeHooks struct {
	Timeout   time.Duration
	Rand      func(n int64) int64
	Roots     *x509.CertPool
	OnStep    func(step string)
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	HTTPSPort int
}

// SetTestHooks changes p's fixed parts, before its first Probe.
func (p *PublicProbe) SetTestHooks(h ProbeHooks) {
	if h.Timeout != 0 {
		p.timeout = h.Timeout
	}
	if h.Rand != nil {
		p.randN = h.Rand
	}
	if h.Roots != nil {
		p.roots = h.Roots
	}
	if h.Dial != nil {
		p.dial = h.Dial
	}
	if h.OnStep != nil {
		p.onStep = h.OnStep
	}
	if h.HTTPSPort != 0 {
		p.httpsPort = h.HTTPSPort
	}
}

// StepTimeout, Jitter and UserAgent return p's settings for probe_test.
func (p *PublicProbe) StepTimeout() time.Duration { return p.timeout }
func (p *PublicProbe) Jitter() time.Duration      { return p.jitter }
func (p *PublicProbe) UserAgent() string          { return p.ua }
