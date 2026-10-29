package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"
)

func (s *server) routes(mux *http.ServeMux) {
	// Admin
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/build", s.handleBuild)
	// Loopback diagnostic surface for a wedged run: the goroutine stacks a
	// SIGQUIT would print, without exiting the server (changelog §3.69).
	mux.HandleFunc("GET /api/debug/goroutines", s.handleGoroutines)
	mux.HandleFunc("GET /api/tools", s.handleTools)

	// Scans CRUD
	mux.HandleFunc("GET /api/scans", s.handleListScans)
	mux.HandleFunc("POST /api/scans", s.handleCreateScan)
	mux.HandleFunc("GET /api/scans/{id}", s.handleGetScan)
	mux.HandleFunc("POST /api/scans/{id}/cancel", s.handleCancel)
	mux.HandleFunc("POST /api/scans/{id}/stop", s.handleCancel)
	mux.HandleFunc("POST /api/scans/{id}/resume", s.handleResume)
	mux.HandleFunc("POST /api/scans/{id}/rescan", s.handleRescan)
	mux.HandleFunc("PATCH /api/scans/{id}/schedule", s.handlePatchSchedule)
	mux.HandleFunc("DELETE /api/scans/{id}", s.handleDeleteScan)
	mux.HandleFunc("POST /api/scans/delete", s.handleBulkDeleteScans)

	// Exclusions
	mux.HandleFunc("POST /api/scans/{id}/exclude", s.handleExclude)
	mux.HandleFunc("DELETE /api/scans/{id}/exclude", s.handleClearExclude)
	mux.HandleFunc("POST /api/scans/{id}/exclude-urls", s.handleExcludeURLs)
	mux.HandleFunc("DELETE /api/scans/{id}/exclude-urls", s.handleClearExcludeURLs)

	// Crawl
	mux.HandleFunc("DELETE /api/scans/{id}/crawl", s.handleClearCrawl)
	mux.HandleFunc("POST /api/scans/{id}/crawl", s.handleCrawl)

	// Independent evidence (OpenAPI, Wayback, optional host lists) and the
	// explicit gated verifier.
	mux.HandleFunc("GET /api/scans/{id}/evidence", s.handleGetEvidence)
	mux.HandleFunc("POST /api/scans/{id}/evidence/collect", s.handleCollectEvidence)
	mux.HandleFunc("POST /api/scans/{id}/evidence/verify", s.handleVerifyEvidence)
	// The render pass is an operator action, never a scan stage: a headless browser
	// fetches the target's own subresources at a rate the crawl's limiter cannot see.
	mux.HandleFunc("POST /api/scans/{id}/render", s.handleRender)

	// Data
	mux.HandleFunc("GET /api/scans/{id}/urls", s.handleListURLs)
	mux.HandleFunc("GET /api/scans/{id}/params", s.handleParams)
	mux.HandleFunc("GET /api/scans/{id}/secrets", s.handleScanSecrets)
	mux.HandleFunc("GET /api/scans/{id}/export", s.handleExport)
	mux.HandleFunc("GET /api/scans/{id}/tls", s.handleTLS)
	mux.HandleFunc("GET /api/scans/{id}/nuclei", s.handleNuclei)
	mux.HandleFunc("GET /api/scans/{id}/authdiff", s.handleAuthDiff)
	mux.HandleFunc("GET /api/scans/{id}/findings", s.handleFindings)
	mux.HandleFunc("GET /api/scans/{id}/fingerprint", s.handleScanFingerprint)

	// The agent's model: which provider serves it, and which model.
	mux.HandleFunc("GET /api/agent/model", s.handleGetAgentModel)
	mux.HandleFunc("POST /api/agent/model", s.handleSetAgentModel)
	mux.HandleFunc("GET /api/scans/{id}/report", s.handleReport)
	mux.HandleFunc("POST /api/scans/{id}/scope", s.handleScopeImport)
	mux.HandleFunc("GET /api/scans/{id}/diff", s.handleDiff)
	mux.HandleFunc("POST /api/scans/{id}/replay", s.handleReplay)
	mux.HandleFunc("POST /api/scans/{id}/verify-secrets", s.handleVerifySecrets)

	// Streaming
	mux.HandleFunc("GET /api/scans/{id}/events", s.handleEvents)
	mux.HandleFunc("GET /api/scans/{id}/stream", s.handleStream)

	// Authorisation (bug-bounty / VDP discovery records)
	mux.HandleFunc("GET /api/vdp", s.handleVDPList)
	mux.HandleFunc("GET /api/vdp/{domain}", s.handleVDPGet)

	// Harness policy: draft from the authorisation record; approve writes it
	// (the operator's pen — the extension fence keeps the model out).
	mux.HandleFunc("GET /api/policy/proposal", s.handlePolicyProposal)
	mux.HandleFunc("POST /api/policy/approve", s.handlePolicyApprove)

	// Agent (Pi harness) activity: the extension's heartbeat state and its
	// event log (prompts, tool calls, gate blocks, policy loads, arming).
	mux.HandleFunc("POST /api/agent/heartbeat", s.handleAgentHeartbeat)
	mux.HandleFunc("GET /api/agent/state", s.handleAgentState)
	mux.HandleFunc("POST /api/agent/events", s.handleAgentEventPost)
	mux.HandleFunc("GET /api/agent/events", s.handleAgentEventList)
	mux.HandleFunc("DELETE /api/agent/events", s.handleAgentEventsClear)

	// UI
	s.setupUI(mux)
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
