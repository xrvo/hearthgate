package project

import (
	"testing"
	"time"
)

// TestCertificateLate: overdue means under a sixth of the lifetime left,
// whatever the lifetime; an unknown start falls back to 14 days.
func TestCertificateLate(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cert := func(life, left time.Duration) (time.Time, time.Time) {
		return now.Add(left - life), now.Add(left)
	}
	for _, c := range []struct {
		name       string
		life, left time.Duration
		want       bool
	}{
		{"Let's Encrypt 90 days, fresh", 90 * day, 80 * day, false},
		{"Let's Encrypt 90 days, Caddy's renewal point", 90 * day, 30 * day, false},
		{"Let's Encrypt 90 days, at a sixth", 90 * day, 15 * day, false},
		{"Let's Encrypt 90 days, past a sixth", 90 * day, 15*day - time.Minute, true},
		{"Let's Encrypt 6 days, healthy", 6 * day, 3 * day, false},
		{"Let's Encrypt 6 days, overdue", 6 * day, 12 * time.Hour, true},
		{"Caddy internal 12 hours, healthy", 12 * time.Hour, 5 * time.Hour, false},
		{"Caddy internal 12 hours, overdue", 12 * time.Hour, time.Hour, true},
		{"expired", 90 * day, -time.Hour, true},
	} {
		nb, na := cert(c.life, c.left)
		if got := CertificateLate(nb, na, now); got != c.want {
			t.Errorf("%s: CertificateLate = %v, want %v", c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		name string
		nb   time.Time
		left time.Duration
		want bool
	}{
		{"unknown start, 20 days left", time.Time{}, 20 * day, false},
		{"unknown start, 13 days left", time.Time{}, 13 * day, true},
		{"start after end, 13 days left", now.Add(30 * day), 13 * day, true},
	} {
		if got := CertificateLate(c.nb, now.Add(c.left), now); got != c.want {
			t.Errorf("%s: CertificateLate = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCertificateLeft(t *testing.T) {
	for left, want := range map[time.Duration]string{
		-time.Hour:          "no time",
		59 * time.Minute:    "less than an hour",
		time.Hour:           "1 hour",
		11*time.Hour + 1:    "11 hours",
		48*time.Hour - 1:    "47 hours",
		48 * time.Hour:      "2 days",
		90*24*time.Hour - 1: "89 days",
	} {
		if got := CertificateLeft(left); got != want {
			t.Errorf("CertificateLeft(%v) = %q, want %q", left, got, want)
		}
	}
}
