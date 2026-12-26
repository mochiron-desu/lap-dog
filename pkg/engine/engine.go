package engine

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"lap-dog/pkg/capture"
	"lap-dog/pkg/config"
	"lap-dog/pkg/event"
	"lap-dog/pkg/storage"
	"lap-dog/pkg/trust"
)

type Engine struct {
	cfg           *config.Config
	store         *storage.Storage
	recentFails   []time.Time
	rateWindow    []time.Time
	recentTrusted []trust.RecentLogin
	mu            sync.Mutex
	capturer      capture.Capturer
	trust         *trust.Matcher
}

func NewEngine(cfg *config.Config, store *storage.Storage) *Engine {
	var capDev capture.Capturer
	if cfg != nil {
		capDev = capture.NewWebcamCapturer(cfg.WebcamCaptureDir, cfg.WebcamCaptureEnabled)
	}
	var trustedRules []config.TrustedLogin
	var trustWindow time.Duration
	if cfg != nil {
		trustedRules = cfg.TrustedLogins
		trustWindow = cfg.TrustWindow()
	}

	return &Engine{
		cfg:           cfg,
		store:         store,
		recentFails:   make([]time.Time, 0),
		rateWindow:    make([]time.Time, 0),
		recentTrusted: make([]trust.RecentLogin, 0),
		capturer:      capDev,
		trust:         trust.New(trustedRules, trustWindow),
	}
}

// noteTrusted remembers a trusted remote login so its PAM session can be
// matched too. Caller must hold e.mu.
func (e *Engine) noteTrusted(evt event.SecurityEvent, ruleName string) {
	if evt.EventType != event.RemoteLogin && !strings.EqualFold(evt.Source, "ssh") {
		return
	}

	now := time.Now()
	cutoff := now.Add(-1 * time.Minute)
	kept := make([]trust.RecentLogin, 0, len(e.recentTrusted)+1)
	for _, r := range e.recentTrusted {
		if r.At.After(cutoff) {
			kept = append(kept, r)
		}
	}
	e.recentTrusted = append(kept, trust.RecentLogin{User: evt.Username, Rule: ruleName, At: now})
}

// SetCapturer allows injecting a custom or mock capturer (useful for tests)
func (e *Engine) SetCapturer(c capture.Capturer) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.capturer = c
}

func (e *Engine) ProcessEvent(evt event.SecurityEvent) (bool, string) {
	e.mu.Lock()

	awayMode := e.store.GetAwayMode()

	// 0. Trusted source check: the owner's own tools (lap-deck, the
	// antigravity-telegram-connector, peer laptops) must not alert.
	if name, ok := e.trust.MatchEvent(&evt); ok {
		e.noteTrusted(evt, name)
		e.mu.Unlock()
		if evt.SourceIP != "" {
			return false, fmt.Sprintf("trusted source '%s' (%s), suppressed", name, evt.SourceIP)
		}
		return false, fmt.Sprintf("trusted source '%s', suppressed", name)
	}
	// PAM / systemd-logind lines carry no IP or key: trust them when they are
	// the session of a trusted SSH login that just happened.
	if name, ok := e.trust.MatchFollowOn(&evt, e.recentTrusted); ok {
		e.mu.Unlock()
		return false, fmt.Sprintf("trusted follow-on session from '%s', suppressed", name)
	}

	// 1. Deduplication check
	fp := evt.Fingerprint()
	if e.store.IsDuplicate(fp, 1*time.Minute) {
		e.mu.Unlock()
		return false, "duplicate event within deduplication window"
	}

	// 2. Rate limiting check
	now := time.Now()
	cutoffRate := now.Add(-1 * time.Minute)
	validRate := make([]time.Time, 0)
	for _, t := range e.rateWindow {
		if t.After(cutoffRate) {
			validRate = append(validRate, t)
		}
	}
	e.rateWindow = validRate

	if len(e.rateWindow) >= e.cfg.RateLimitPerMin {
		e.mu.Unlock()
		return false, fmt.Sprintf("rate limit exceeded (%d alerts in last minute)", e.cfg.RateLimitPerMin)
	}

	// 3. Rule Evaluation
	shouldAlert := false
	alertReason := ""

	if !awayMode {
		// User present: only alert on CRITICAL/HIGH unexpected events
		if evt.Severity == event.SeverityCritical || evt.Severity == event.SeverityHigh {
			shouldAlert = true
			alertReason = "High severity event while active"
		} else {
			e.mu.Unlock()
			return false, "suppressed: away mode is OFF (user present)"
		}
	} else {
		// User AWAY: evaluate rules
		switch evt.EventType {
		case event.LoginSuccess, event.Unlock:
			evt.Severity = event.SeverityCritical
			shouldAlert = true
			alertReason = "Immediate alert: system accessed while away"

		case event.RemoteLogin:
			evt.Severity = event.SeverityHigh
			shouldAlert = true
			alertReason = "Remote login detected while away"

		case event.USBInsert:
			if evt.IsKnownUSB {
				evt.Severity = event.SeverityMedium
				shouldAlert = true
				if evt.DeviceName != "" {
					alertReason = fmt.Sprintf("Known USB device '%s' connected while away", evt.DeviceName)
				} else {
					alertReason = "Known USB device connected while away"
				}
			} else {
				evt.Severity = event.SeverityHigh
				shouldAlert = true
				alertReason = "USB insertion detected while away"
			}

		case event.LoginFailure:
			// Track failure window for escalation
			cutoffFail := now.Add(-e.cfg.FailedLoginWindow())
			validFails := make([]time.Time, 0)
			for _, t := range e.recentFails {
				if t.After(cutoffFail) {
					validFails = append(validFails, t)
				}
			}
			validFails = append(validFails, now)
			e.recentFails = validFails

			failCount := len(e.recentFails)
			if failCount >= e.cfg.FailedLoginThreshold {
				evt.Severity = event.SeverityCritical
				evt.Details = fmt.Sprintf("%d failed login attempts in last %v! (Possible brute force attack)",
					failCount, e.cfg.FailedLoginWindow())
				shouldAlert = true
				alertReason = fmt.Sprintf("Escalated: %d failed login attempts in window", failCount)
			} else {
				evt.Severity = event.SeverityMedium
				shouldAlert = true
				alertReason = fmt.Sprintf("Failed login attempt (%d/%d)", failCount, e.cfg.FailedLoginThreshold)
			}
		default:
			shouldAlert = true
			alertReason = "Security event while away"
		}
	}

	if shouldAlert {
		e.rateWindow = append(e.rateWindow, now)
	}
	capturer := e.capturer
	e.mu.Unlock()

	if shouldAlert {
		// Webcam snapshot on failed attempts
		if evt.EventType == event.LoginFailure && capturer != nil {
			img, status, err := capturer.Capture(context.Background(), evt.Fingerprint())
			evt.ImagePath = img
			evt.WebcamStatus = status
			if err != nil {
				log.Printf("[Engine] Webcam capture fallback for %s: %s (err: %v)", evt.ID, status, err)
			} else if img != "" {
				log.Printf("[Engine] Webcam snapshot captured for %s: %s", evt.ID, img)
			}
		}

		if err := e.store.Enqueue(evt); err != nil {
			log.Printf("[Engine] error enqueuing alert: %v", err)
			return false, fmt.Sprintf("failed to enqueue: %v", err)
		}
		return true, alertReason
	}

	return false, "rule conditions not met"
}

func (e *Engine) Run(ctx context.Context, eventChan <-chan event.SecurityEvent) {
	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-eventChan:
			if !ok {
				return
			}
			alerted, reason := e.ProcessEvent(evt)
			if alerted {
				log.Printf("[Engine] ALERT ENQUEUED: %s (%s, User: %s, Reason: %s)",
					evt.EventType, evt.Severity, evt.Username, reason)
			} else {
				log.Printf("[Engine] Event processed (no alert): %s (Reason: %s)", evt.EventType, reason)
			}
		}
	}
}
