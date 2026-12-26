// Package trust decides which login events belong to the owner's own tools
// (lap-deck, the antigravity-telegram-connector, or any device on the tailnet)
// so lap-dog can stay quiet about them.
package trust

import (
	"net"
	"strings"
	"time"

	"lap-dog/pkg/config"
	"lap-dog/pkg/event"
)

// RecentLogin marks a remote login that already matched a trusted rule.
type RecentLogin struct {
	User string
	Rule string
	At   time.Time
}

type rule struct {
	name         string
	users        []string
	ips          []net.IP
	cidrs        []*net.IPNet
	fingerprints []string
}

// Matcher holds the compiled trusted-login rules.
type Matcher struct {
	rules  []rule
	window time.Duration
}

// New compiles the config rules. window is how long a PAM session may trail
// the trusted SSH login it belongs to.
func New(rules []config.TrustedLogin, window time.Duration) *Matcher {
	m := &Matcher{window: window}
	if m.window <= 0 {
		m.window = 30 * time.Second
	}

	for _, r := range rules {
		compiled := rule{name: r.Name}
		if compiled.name == "" {
			compiled.name = "trusted"
		}
		for _, u := range r.Users {
			if u = strings.TrimSpace(u); u != "" {
				compiled.users = append(compiled.users, strings.ToLower(u))
			}
		}
		for _, ip := range r.SourceIPs {
			if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
				compiled.ips = append(compiled.ips, parsed)
			}
		}
		for _, c := range r.SourceCIDRs {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if !strings.Contains(c, "/") {
				if parsed := net.ParseIP(c); parsed != nil {
					compiled.ips = append(compiled.ips, parsed)
				}
				continue
			}
			if _, network, err := net.ParseCIDR(c); err == nil {
				compiled.cidrs = append(compiled.cidrs, network)
			}
		}
		for _, fp := range r.SSHKeyFingerprints {
			if fp = normalizeFingerprint(fp); fp != "" {
				compiled.fingerprints = append(compiled.fingerprints, fp)
			}
		}

		// A rule needs at least one real criterion, otherwise it would trust everything.
		if len(compiled.ips) == 0 && len(compiled.cidrs) == 0 && len(compiled.fingerprints) == 0 {
			continue
		}
		m.rules = append(m.rules, compiled)
	}

	return m
}

// Rules returns the number of active rules (used by the CLI).
func (m *Matcher) Rules() int {
	if m == nil {
		return 0
	}
	return len(m.rules)
}

// MatchEvent reports the rule name when a direct event carries a trusted
// source IP, or a trusted SSH key fingerprint. Every criterion set on the rule
// must match (for example both the tailnet subnet and the SSH key).
func (m *Matcher) MatchEvent(evt *event.SecurityEvent) (string, bool) {
	if m == nil || evt == nil {
		return "", false
	}
	// Never suppress failed logins, USB insertions, or other non-login events.
	if evt.EventType != event.RemoteLogin && evt.EventType != event.LoginSuccess && evt.EventType != event.Unlock {
		return "", false
	}

	for _, r := range m.rules {
		if !r.allowsUser(evt.Username) {
			continue
		}
		if len(r.fingerprints) > 0 && !r.hasFingerprint(evt.SSHKeyFingerprint) {
			continue
		}
		if (len(r.ips) > 0 || len(r.cidrs) > 0) && !r.hasIP(evt.SourceIP) {
			continue
		}
		return r.name, true
	}

	return "", false
}

// MatchFollowOn reports the rule name when a PAM / systemd-logind session
// belongs to a trusted remote login that just happened. Those log lines carry
// no IP and no key, so they are matched against the recent trusted logins.
func (m *Matcher) MatchFollowOn(evt *event.SecurityEvent, recent []RecentLogin) (string, bool) {
	if m == nil || evt == nil || len(recent) == 0 {
		return "", false
	}
	if evt.SourceIP != "" {
		return "", false
	}
	if evt.EventType != event.LoginSuccess && evt.EventType != event.Unlock {
		return "", false
	}
	if !strings.Contains(strings.ToLower(evt.Details), "sshd") {
		return "", false
	}

	now := evt.Timestamp
	if now.IsZero() {
		now = time.Now()
	}

	for i := len(recent) - 1; i >= 0; i-- {
		r := recent[i]
		if !strings.EqualFold(r.User, evt.Username) {
			continue
		}
		delta := now.Sub(r.At)
		// Allow a small clock skew backwards, reject anything outside the window.
		if delta < -5*time.Second || delta > m.window {
			continue
		}
		return r.Rule, true
	}

	return "", false
}

func (r rule) allowsUser(user string) bool {
	if len(r.users) == 0 {
		return true
	}
	user = strings.ToLower(strings.TrimSpace(user))
	for _, u := range r.users {
		if u == user {
			return true
		}
	}
	return false
}

func (r rule) hasIP(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return false
	}
	for _, candidate := range r.ips {
		if candidate.Equal(ip) {
			return true
		}
	}
	for _, network := range r.cidrs {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (r rule) hasFingerprint(raw string) bool {
	fp := normalizeFingerprint(raw)
	if fp == "" {
		return false
	}
	for _, candidate := range r.fingerprints {
		if candidate == fp {
			return true
		}
	}
	return false
}

func normalizeFingerprint(raw string) string {
	fp := strings.TrimSpace(raw)
	fp = strings.TrimPrefix(fp, "SHA256:")
	fp = strings.TrimSuffix(fp, "=")
	return fp
}
