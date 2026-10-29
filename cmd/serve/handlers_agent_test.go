package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"jsscan/internal/platform"
)

func TestAgentHeartbeatAndEventsEndpoints(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()
	client := &http.Client{Timeout: 5 * time.Second}

	getState := func() map[string]any {
		t.Helper()
		res, err := client.Get(srv.URL + "/api/agent/state")
		if err != nil {
			t.Fatalf("GET state: %v", err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("state status = %d", res.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatalf("decode state: %v", err)
		}
		return out
	}
	post := func(path string, body any) *http.Response {
		t.Helper()
		raw, _ := json.Marshal(body)
		res, err := client.Post(srv.URL+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return res
	}
	listEvents := func() []platform.AgentEvent {
		t.Helper()
		res, err := client.Get(srv.URL + "/api/agent/events")
		if err != nil {
			t.Fatalf("GET events: %v", err)
		}
		defer res.Body.Close()
		var out []platform.AgentEvent
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatalf("decode events: %v", err)
		}
		return out
	}

	// Before any heartbeat there is no session — and that must read as
	// "nothing checked in", not as an error.
	st := getState()
	if st["connected"] != false || st["session_id"] != "" || st["last_seen"] != "" {
		t.Fatalf("fresh state = %+v", st)
	}

	// A heartbeat registers the live session; the armed countdown is derived
	// from the server clock, not trusted from the payload text.
	armed := time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339)
	res := post("/api/agent/heartbeat", map[string]any{
		"session_id":       "pi-test",
		"policy_loaded":    true,
		"policy_hash":      "abc123def456",
		"policy_domain":    "example.com",
		"scope_in":         []string{"*.example.com"},
		"scope_out":        []string{"status.example.com"},
		"manual_only":      true,
		"allow_scan_start": true,
		"armed_until":      armed,
		"busy":             true,
		"cwd":              "/mnt/d/JS_SCANNER",
	})
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat status = %d", res.StatusCode)
	}
	st = getState()
	if st["connected"] != true || st["session_id"] != "pi-test" || st["busy"] != true {
		t.Fatalf("connected state = %+v", st)
	}
	if st["armed"] != true || st["armed_seconds_left"].(float64) <= 0 {
		t.Fatalf("armed countdown missing: %+v", st)
	}
	if st["policy_hash"] != "abc123def456" || st["policy_domain"] != "example.com" {
		t.Fatalf("policy fields = %+v", st)
	}
	if in, ok := st["scope_in"].([]any); !ok || len(in) != 1 || in[0] != "*.example.com" {
		t.Fatalf("scope_in = %#v", st["scope_in"])
	}

	// An unparsable armed_until reads as disarmed.
	res = post("/api/agent/heartbeat", map[string]any{"session_id": "pi-test", "armed_until": "not-a-time"})
	res.Body.Close()
	if st = getState(); st["armed"] != false || st["armed_until"] != "" {
		t.Fatalf("bad armed_until accepted: %+v", st)
	}

	// Event kinds are constrained; a valid prompt round-trips verbatim.
	res = post("/api/agent/events", map[string]any{"session_id": "pi-test", "kind": "Tool OK!", "msg": "x"})
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad kind status = %d, want 400", res.StatusCode)
	}
	res = post("/api/agent/events", map[string]any{
		"session_id": "pi-test",
		"kind":       "prompt",
		"msg":        "scan cleric.ai",
		"data":       map[string]any{"source": "interactive"},
	})
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("event status = %d", res.StatusCode)
	}
	evs := listEvents()
	if len(evs) != 1 || evs[0].Kind != "prompt" || evs[0].Msg != "scan cleric.ai" || evs[0].SessionID != "pi-test" {
		t.Fatalf("events = %+v", evs)
	}

	// The scoped clear removes one session only; the dashboard's clear-all
	// button (no query) removes the rest.
	res = post("/api/agent/events", map[string]any{"session_id": "pi-other", "kind": "session", "msg": "other"})
	res.Body.Close()
	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/agent/events?session_id=pi-test", nil)
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("DELETE scoped: %v", err)
	}
	res.Body.Close()
	if evs = listEvents(); len(evs) != 1 || evs[0].SessionID != "pi-other" {
		t.Fatalf("after scoped clear = %+v", evs)
	}
	req, _ = http.NewRequest(http.MethodDelete, srv.URL+"/api/agent/events", nil)
	res, err = client.Do(req)
	if err != nil {
		t.Fatalf("DELETE all: %v", err)
	}
	res.Body.Close()
	if evs = listEvents(); len(evs) != 0 {
		t.Fatalf("after clear all = %+v", evs)
	}
}
