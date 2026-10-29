package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"jsscan/internal/platform"
)

// ── Agent (Pi harness) activity ─────────────────────────────────────────────
//
// The Pi extension POSTs a heartbeat every few seconds plus one event per
// notable action (prompt, tool call, gate block, policy load, arming, scan
// start). The heartbeat is deliberately NOT persisted — it describes a live
// process that is gone as soon as the heartbeats stop — while events go into
// the bounded agent_events table so the operator can scroll back. There is no
// authentication beyond the dashboard's loopback-only fence: only local
// processes can post, and the log is read back by the operator's browser.

// agentHeartbeat is the live state one Pi session reports.
type agentHeartbeat struct {
	SessionID      string   `json:"session_id"`
	PolicyLoaded   bool     `json:"policy_loaded"`
	PolicyHash     string   `json:"policy_hash"`
	PolicyDomain   string   `json:"policy_domain"`
	ScopeIn        []string `json:"scope_in"`
	ScopeOut       []string `json:"scope_out"`
	ManualOnly     bool     `json:"manual_only"`
	AllowScanStart bool     `json:"allow_scan_start"`
	ArmedUntil     string   `json:"armed_until"` // RFC3339; empty = disarmed
	Busy           bool     `json:"busy"`
	Cwd            string   `json:"cwd"`
}

// agentState holds the latest heartbeat and its receive time.
type agentState struct {
	mu       sync.Mutex
	last     agentHeartbeat
	lastSeen time.Time
}

// agentStaleAfter is how long a heartbeat keeps its session "connected": the
// extension reports every 10 s, so three missed ticks mean the session is gone.
const agentStaleAfter = 30 * time.Second

func (a *agentState) record(hb agentHeartbeat, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.last = hb
	a.lastSeen = now
}

// connected reports whether a Pi session heartbeated within the freshness
// window. The supervisor uses it to avoid spawning a second session when the
// operator already has one running interactively.
func (a *agentState) connected(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.lastSeen.IsZero() && now.Sub(a.lastSeen) <= agentStaleAfter
}

// policyHash is the loaded policy's sha256 prefix as reported by the extension;
// the supervisor compares it with the file on disk before re-acking it.
func (a *agentState) policyHash() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last.PolicyHash
}

// snapshot renders the state for the dashboard, deriving connection freshness
// and the armed countdown from the server clock.
func (a *agentState) snapshot(now time.Time) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]any{
		"connected":          false,
		"stale_after_sec":    int(agentStaleAfter.Seconds()),
		"last_seen":          "",
		"last_seen_sec_ago":  0,
		"session_id":         a.last.SessionID,
		"policy_loaded":      a.last.PolicyLoaded,
		"policy_hash":        a.last.PolicyHash,
		"policy_domain":      a.last.PolicyDomain,
		"scope_in":           a.last.ScopeIn,
		"scope_out":          a.last.ScopeOut,
		"manual_only":        a.last.ManualOnly,
		"allow_scan_start":   a.last.AllowScanStart,
		"armed":              false,
		"armed_until":        a.last.ArmedUntil,
		"armed_seconds_left": 0,
		"busy":               a.last.Busy,
		"cwd":                a.last.Cwd,
	}
	if !a.lastSeen.IsZero() {
		out["last_seen"] = a.lastSeen.UTC().Format(time.RFC3339)
		out["last_seen_sec_ago"] = int(now.Sub(a.lastSeen).Seconds())
		out["connected"] = now.Sub(a.lastSeen) <= agentStaleAfter
	}
	if t, err := time.Parse(time.RFC3339, a.last.ArmedUntil); err == nil && t.After(now) {
		out["armed"] = true
		out["armed_seconds_left"] = int(t.Sub(now).Seconds())
	}
	return out
}

var agentKindRE = regexp.MustCompile(`^[a-z0-9_-]{1,40}$`)

// trimRunes caps s at max runes, marking a cut so a reader knows it is not the
// whole line. (Applies to log lines only — secret values are never touched by
// this server.)
func trimRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func (s *server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	var hb agentHeartbeat
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&hb); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	hb.SessionID = trimRunes(strings.TrimSpace(hb.SessionID), 64)
	hb.PolicyHash = trimRunes(strings.TrimSpace(hb.PolicyHash), 64)
	hb.PolicyDomain = trimRunes(strings.TrimSpace(hb.PolicyDomain), 255)
	hb.Cwd = trimRunes(strings.TrimSpace(hb.Cwd), 512)
	hb.ScopeIn = trimPatternList(hb.ScopeIn)
	hb.ScopeOut = trimPatternList(hb.ScopeOut)
	// An unparsable armed_until reads as disarmed — never trust a clock value
	// we cannot check against our own.
	if hb.ArmedUntil != "" {
		if _, err := time.Parse(time.RFC3339, hb.ArmedUntil); err != nil {
			hb.ArmedUntil = ""
		}
	}
	s.agent.record(hb, time.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func trimPatternList(in []string) []string {
	if len(in) > 100 {
		in = in[:100]
	}
	out := make([]string, 0, len(in))
	for _, p := range in {
		out = append(out, trimRunes(strings.TrimSpace(p), 255))
	}
	return out
}

func (s *server) handleAgentState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.agent.snapshot(time.Now().UTC()))
}

func (s *server) handleAgentEventPost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID string          `json:"session_id"`
		Kind      string          `json:"kind"`
		Msg       string          `json:"msg"`
		Data      json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	body.Kind = strings.ToLower(strings.TrimSpace(body.Kind))
	if !agentKindRE.MatchString(body.Kind) {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("kind must match [a-z0-9_-]{1,40}"))
		return
	}
	if len(body.Data) > 16<<10 {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("event data too large (16 KiB max)"))
		return
	}
	ev := platform.AgentEvent{
		TS:        time.Now().UTC(),
		SessionID: trimRunes(strings.TrimSpace(body.SessionID), 64),
		Kind:      body.Kind,
		Msg:       trimRunes(strings.TrimSpace(body.Msg), 4000),
		Data:      body.Data,
	}
	id, err := s.store.InsertAgentEvent(ev)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (s *server) handleAgentEventList(w http.ResponseWriter, r *http.Request) {
	limit := 250
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	events, err := s.store.ListAgentEvents(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if events == nil {
		events = []platform.AgentEvent{}
	}
	writeJSON(w, http.StatusOK, events)
}

// handleAgentEventsClear removes the log — all of it, or one session's rows
// (?session_id=…) — for the dashboard's Clear button and scoped cleanup.
func (s *server) handleAgentEventsClear(w http.ResponseWriter, r *http.Request) {
	deleted, err := s.store.ClearAgentEvents(strings.TrimSpace(r.URL.Query().Get("session_id")))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}
