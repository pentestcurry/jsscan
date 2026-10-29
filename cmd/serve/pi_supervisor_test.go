package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

func TestSummarizePiLineHidesMessageContent(t *testing.T) {
	// Message deltas and completed messages can carry verbatim secret values;
	// the RPC log must keep the record type only.
	for _, line := range []string{
		`{"type":"message_update","assistantMessageEvent":{"type":"text_delta","delta":"AKIAIOSFODNN7EXAMPLE"}}`,
		`{"type":"message_end","message":{"content":[{"type":"text","text":"AKIAIOSFODNN7EXAMPLE"}]}}`,
		`{"type":"turn_end","message":{"role":"assistant","content":"AKIAIOSFODNN7EXAMPLE"}}`,
	} {
		if got := summarizePiLine(line); got != "" {
			t.Fatalf("summarizePiLine(%s) = %q, want empty", line, got)
		}
	}

	got := summarizePiLine(`{"type":"response","command":"prompt","success":false,"error":"bad command"}`)
	if !strings.Contains(got, "command=prompt") || !strings.Contains(got, "success=false") || !strings.Contains(got, "bad command") {
		t.Fatalf("response summary = %q", got)
	}
	got = summarizePiLine(`{"type":"tool_execution_end","toolName":"jsscan_secrets","isError":true}`)
	if !strings.Contains(got, "tool=jsscan_secrets") || !strings.Contains(got, "error=true") {
		t.Fatalf("tool summary = %q", got)
	}
}

// The key of a provider Pi does not know must reach the child process.
//
// The provider's entry in models.json points at an environment variable rather
// than carrying the key — that file is world-readable. The key lives in the
// agent's auth.json, at 0600. So the supervisor exports it into the child's
// environment, where the reference resolves.
func TestPiKeyEnvExportsTheStoredKey(t *testing.T) {
	dir := testtemp.Dir(t)
	t.Setenv("PI_AGENT_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "auth.json"),
		[]byte(`{"commandcode":{"type":"api_key","key":"cc-secret"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	env := piKeyEnv([]string{"PATH=/usr/bin"}, "commandcode/claude-sonnet-5-5")
	found := ""
	for _, e := range env {
		if strings.HasPrefix(e, "COMMANDCODE_API_KEY=") {
			found = strings.TrimPrefix(e, "COMMANDCODE_API_KEY=")
		}
	}
	if found != "cc-secret" {
		t.Errorf("the key was not exported: %v", env)
	}

	// A provider with no key, and a model with no provider, change nothing.
	for _, model := range []string{"ollama/qwen3.5:4b-q4_K_M", "qwen3.5:4b-q4_K_M", ""} {
		env = piKeyEnv([]string{"PATH=/usr/bin"}, model)
		for _, e := range env {
			if strings.Contains(e, "_API_KEY=") {
				t.Errorf("model %q exported a key: %v", model, env)
			}
		}
	}
}

func TestResolvePiBinPrefersRepoLocalInstall(t *testing.T) {
	dir := testtemp.Dir(t)
	binName := "pi"
	if runtime.GOOS == "windows" {
		binName = "pi.cmd"
	}
	local := filepath.Join(dir, ".pi-runtime", "node_modules", ".bin", binName)
	if err := os.MkdirAll(filepath.Dir(local), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(local, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolvePiBin("", dir); got != local {
		t.Fatalf("resolvePiBin local = %q, want %q", got, local)
	}
	if got := resolvePiBin("/custom/pi", dir); got != "/custom/pi" {
		t.Fatalf("explicit bin lost: %q", got)
	}
	if got := resolvePiBin("", testtemp.Dir(t)); got != "pi" {
		t.Fatalf("missing install fallback = %q, want pi", got)
	}
}

func TestAgentStateConnectedAndPolicyHash(t *testing.T) {
	var a agentState
	now := time.Now()
	if a.connected(now) {
		t.Fatal("zero state reads connected")
	}
	a.record(agentHeartbeat{PolicyHash: "abc123"}, now.Add(-agentStaleAfter-time.Second))
	if a.connected(now) {
		t.Fatal("stale heartbeat reads connected")
	}
	a.record(agentHeartbeat{PolicyHash: "abc123"}, now)
	if !a.connected(now) {
		t.Fatal("fresh heartbeat reads disconnected")
	}
	if got := a.policyHash(); got != "abc123" {
		t.Fatalf("policyHash = %q", got)
	}
}

func TestPiEnvOverridesScannerVarsWithoutDuplicates(t *testing.T) {
	t.Setenv("JSSCAN_API", "http://old:1")
	t.Setenv("JSSCAN_POLICY", "/old/policy.md")
	t.Setenv("JSSCAN_AGENT_LOG", "0")

	env := piEnv("http://new:2", "/new/policy.md")
	var api, policy, logFlag int
	for _, e := range env {
		switch {
		case strings.HasPrefix(e, "JSSCAN_API="):
			api++
			if e != "JSSCAN_API=http://new:2" {
				t.Fatalf("stale API env leaked: %q", e)
			}
		case strings.HasPrefix(e, "JSSCAN_POLICY="):
			policy++
			if e != "JSSCAN_POLICY=/new/policy.md" {
				t.Fatalf("stale policy env leaked: %q", e)
			}
		case strings.HasPrefix(e, "JSSCAN_AGENT_LOG="):
			logFlag++
			if e != "JSSCAN_AGENT_LOG=0" {
				t.Fatalf("explicit telemetry opt-out was overridden: %q", e)
			}
		}
	}
	if api != 1 || policy != 1 || logFlag != 1 {
		t.Fatalf("env counts api=%d policy=%d log=%d", api, policy, logFlag)
	}
}

func TestSupervisorDoesNotSpawnOverFreshHeartbeat(t *testing.T) {
	srv := &server{}
	srv.agent.record(agentHeartbeat{}, time.Now())
	p := newPiSupervisor(srv, piSupervisorConfig{
		Bin:        filepath.Join(testtemp.Dir(t), "missing-pi"),
		APIBase:    "http://127.0.0.1:1",
		Cwd:        testtemp.Dir(t),
		PolicyPath: filepath.Join(testtemp.Dir(t), "policy.md"),
		LogPath:    filepath.Join(testtemp.Dir(t), "pi.log"),
	})
	p.ensure()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd != nil || p.failures != 0 {
		t.Fatalf("supervisor acted on a fresh heartbeat: cmd=%v failures=%d", p.cmd, p.failures)
	}
}

func TestSupervisorSpawnFailureBacksOff(t *testing.T) {
	srv := &server{}
	p := newPiSupervisor(srv, piSupervisorConfig{
		Bin:        filepath.Join(testtemp.Dir(t), "missing-pi"),
		APIBase:    "http://127.0.0.1:1",
		Cwd:        testtemp.Dir(t),
		PolicyPath: filepath.Join(testtemp.Dir(t), "policy.md"),
		LogPath:    filepath.Join(testtemp.Dir(t), "pi.log"),
	})
	p.ensure()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd != nil {
		t.Fatal("missing binary produced a running command")
	}
	if p.failures != 1 || !p.nextTry.After(time.Now()) {
		t.Fatalf("no backoff after spawn failure: failures=%d nextTry=%v", p.failures, p.nextTry)
	}
}
