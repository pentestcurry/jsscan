package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"jsscan/internal/pimodel"
)

// ── Pi RPC supervisor ───────────────────────────────────────────────────────
//
// The dashboard can keep one Pi session alive without a terminal. Pi's RPC mode
// (`pi --mode rpc --no-session --approve`) is a long-lived subprocess driven by
// JSONL on stdin/stdout; stdout is protocol only, so this supervisor drains it
// continuously (a client that stops reading stalls Pi) and logs a bounded
// summary — never message content, which can carry verbatim secrets.
//
// The extension is the part that make this useful: it loads after project
// trust (`--approve` supplies that without an interactive prompt) and starts
// reporting its heartbeat plus Agent-view events to the dashboard. The
// supervisor spawns only when no fresh heartbeat exists, so an operator-run
// interactive Pi is never duplicated.
//
// Auto-policy (opt-in) re-acks the operator-owned policy file: when the file
// appears or its sha256 changes, the supervisor sends the extension command
// `/jsscan-policy` through RPC. This is the one thing it ever prompts — no
// model request is made. The policy-area write fence in the extension still
// prevents the agent from rewriting the file.

// piOptions is the set of CLI flags that control the supervisor.
type piOptions struct {
	Autostart  bool
	AutoPolicy bool
	Bin        string
	Model      string
	LogPath    string
}

// piSupervisorConfig is the resolved runtime configuration.
type piSupervisorConfig struct {
	Bin        string
	APIBase    string
	Cwd        string
	PolicyPath string
	LogPath    string
	Model      string
	AutoPolicy bool
}

type piSupervisor struct {
	srv        *server
	bin        string
	apiBase    string
	cwd        string
	policyPath string
	logPath    string
	model      string
	autoPolicy bool

	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}

	mu         sync.Mutex
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	started    time.Time
	failures   int
	nextTry    time.Time
	lastSent   string
	lastSentAt time.Time
	warned     bool
}

func newPiSupervisor(srv *server, cfg piSupervisorConfig) *piSupervisor {
	return &piSupervisor{
		srv:        srv,
		bin:        cfg.Bin,
		apiBase:    cfg.APIBase,
		cwd:        cfg.Cwd,
		policyPath: cfg.PolicyPath,
		logPath:    cfg.LogPath,
		model:      cfg.Model,
		autoPolicy: cfg.AutoPolicy,
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
	}
}

// Start launches the supervision loop. Stop must be called on shutdown.
func (p *piSupervisor) Start() { go p.loop() }

// Stop closes stdin (the documented orderly-shutdown signal) and waits for the
// session to exit; a session that does not exit is killed with its process group.
func (p *piSupervisor) Stop() {
	p.stopOnce.Do(func() { close(p.stop) })
	select {
	case <-p.done:
	case <-time.After(8 * time.Second):
		p.mu.Lock()
		cmd := p.cmd
		p.mu.Unlock()
		if cmd != nil {
			killPiProc(cmd)
		}
	}
}

func (p *piSupervisor) loop() {
	defer close(p.done)
	p.ensure()
	p.maybeReloadPolicy()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.stop:
			p.shutdown()
			return
		case <-ticker.C:
			p.ensure()
			p.maybeReloadPolicy()
		}
	}
}

// ensure spawns a session when there is neither a live child nor a fresh
// heartbeat from an operator-run Pi. Spawn failures back off exponentially.
func (p *piSupervisor) ensure() {
	if stopped(p.stop) {
		return
	}

	p.mu.Lock()
	if p.cmd != nil {
		alive := p.cmd
		since := time.Since(p.started)
		warned := p.warned
		p.mu.Unlock()
		if !warned && since > 90*time.Second && p.srv != nil && !p.srv.agent.connected(time.Now()) {
			log.Printf("pi-supervisor: Pi pid %d has been running for %s with no heartbeat — is the extension loading? (project trust is supplied by --approve)", alive.Process.Pid, since.Round(time.Second))
			p.mu.Lock()
			p.warned = true
			p.mu.Unlock()
		}
		return
	}
	if time.Now().Before(p.nextTry) {
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()

	if p.srv != nil && p.srv.agent.connected(time.Now()) {
		return
	}
	if err := p.spawn(); err != nil {
		p.mu.Lock()
		delay := p.backoffLocked()
		p.failures++
		if p.failures > 6 {
			p.failures = 6
		}
		p.nextTry = time.Now().Add(delay)
		p.mu.Unlock()
		log.Printf("pi-supervisor: start failed: %v (retry in %s)", err, delay.Round(time.Second))
	}
}

func (p *piSupervisor) spawn() error {
	args := []string{"--mode", "rpc", "--no-session", "--approve"}
	if p.model != "" {
		args = append(args, "--model", p.model)
	}

	cmd := exec.Command(p.bin, args...)
	cmd.Dir = p.cwd
	cmd.Env = piKeyEnv(piEnv(p.apiBase, p.policyPath), p.model)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	// Manual pipes for stdout/stderr: Wait must not close the read side while
	// the drains are still reading, and a tool child that inherits a write end
	// must not hold Wait hostage.
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		_ = outR.Close()
		_ = outW.Close()
		return err
	}
	cmd.Stdout = outW
	cmd.Stderr = errW

	configurePiProc(cmd)
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
		return err
	}
	// The parent's copies of the write ends must be closed or the drains never
	// see EOF after the child exits.
	_ = outW.Close()
	_ = errW.Close()

	lw := openPiLog(p.logPath)
	p.mu.Lock()
	p.cmd = cmd
	p.stdin = stdin
	p.started = time.Now()
	p.warned = false
	p.mu.Unlock()

	log.Printf("pi-supervisor: started %s --mode rpc (pid %d, cwd %s)", p.bin, cmd.Process.Pid, p.cwd)
	go p.drain(outR, true, lw)
	go p.drain(errR, false, lw)
	go p.wait(cmd, outR, errR, lw)
	return nil
}

func (p *piSupervisor) wait(cmd *exec.Cmd, outR, errR *os.File, lw *piLogWriter) {
	err := cmd.Wait()
	_ = outR.Close()
	_ = errR.Close()

	p.mu.Lock()
	if p.cmd == cmd {
		p.cmd = nil
		p.stdin = nil
	}
	runFor := time.Since(p.started)
	if runFor > 60*time.Second {
		p.failures = 0
	}
	delay := p.backoffLocked()
	p.failures++
	if p.failures > 6 {
		p.failures = 6
	}
	p.nextTry = time.Now().Add(delay)
	p.mu.Unlock()

	if lw != nil {
		_ = lw.Close()
	}
	if stopped(p.stop) {
		log.Printf("pi-supervisor: Pi stopped after %s", runFor.Round(time.Second))
		return
	}
	log.Printf("pi-supervisor: Pi exited after %s: %v (retry in %s)", runFor.Round(time.Second), err, delay.Round(time.Second))
}

func (p *piSupervisor) backoffLocked() time.Duration {
	d := 5 * time.Second
	for i := 0; i < p.failures && d < 60*time.Second; i++ {
		d *= 2
	}
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	return d
}

// restartWithModel replaces the running session with one on a different model.
//
// A session holds its model from the moment it starts, so a model switch only
// reaches the agent on a new session. The old one is closed the documented way
// (stdin close) and, if it does not go, its process group is killed — the
// same rule the shutdown path uses.
func (p *piSupervisor) restartWithModel(model string) bool {
	if model == "" {
		return false
	}
	p.mu.Lock()
	p.model = model
	cmd := p.cmd
	p.mu.Unlock()
	if cmd == nil {
		// Nothing running: the next spawn picks the model up.
		return false
	}
	log.Printf("pi-supervisor: restarting Pi on model %s", model)
	p.shutdown()
	p.mu.Lock()
	p.cmd = nil
	p.stdin = nil
	p.failures = 0
	p.nextTry = time.Time{}
	p.mu.Unlock()
	return true
}

func (p *piSupervisor) shutdown() {
	p.mu.Lock()
	stdin := p.stdin
	cmd := p.cmd
	p.mu.Unlock()

	if stdin != nil {
		// RPC shutdown: closing stdin asks Pi to dispose the runtime and exit.
		_ = stdin.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		alive := p.cmd != nil
		p.mu.Unlock()
		if !alive {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	if cmd != nil {
		log.Printf("pi-supervisor: Pi did not exit after stdin close; killing its process group")
		killPiProc(cmd)
	}
}

func (p *piSupervisor) drain(r io.Reader, summarize bool, lw *piLogWriter) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !summarize {
			lw.line("stderr: %s", line)
			continue
		}
		if s := summarizePiLine(line); s != "" {
			lw.line("%s", s)
		}
	}
	if err := sc.Err(); err != nil && !strings.Contains(err.Error(), "file already closed") {
		lw.line("stdout read error: %v", err)
	}
}

// send writes one JSONL command. It is used only for get_state and the
// operator-owned policy re-ack; the supervisor never sends a model prompt.
func (p *piSupervisor) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stdin == nil {
		return errors.New("pi supervisor: no running session")
	}
	_, err = p.stdin.Write(b)
	return err
}

// maybeReloadPolicy re-acks the policy file when it appears or changes. It
// waits for the extension's first heartbeat so `/jsscan-policy` is registered
// before the command is sent, and it stops once the heartbeat's hash matches.
func (p *piSupervisor) maybeReloadPolicy() {
	if !p.autoPolicy || p.policyPath == "" || p.srv == nil {
		return
	}
	if !p.srv.agent.connected(time.Now()) {
		return
	}
	data, err := os.ReadFile(p.policyPath)
	if err != nil {
		return // not created yet — the scan's auto-draft may create it later
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])[:12]
	if p.srv.agent.policyHash() == hash {
		return
	}

	now := time.Now()
	p.mu.Lock()
	if p.stdin == nil {
		p.mu.Unlock()
		return
	}
	if now.Sub(p.lastSentAt) < 10*time.Second {
		p.mu.Unlock()
		return
	}
	if p.lastSent == hash && now.Sub(p.lastSentAt) < time.Minute {
		p.mu.Unlock()
		return
	}
	p.lastSent = hash
	p.lastSentAt = now
	p.mu.Unlock()

	msg := map[string]any{
		"id":      fmt.Sprintf("policy-%d", now.UnixNano()),
		"type":    "prompt",
		"message": "/jsscan-policy",
	}
	if err := p.send(msg); err != nil {
		log.Printf("pi-supervisor: policy re-ack failed: %v", err)
		return
	}
	log.Printf("pi-supervisor: asked Pi to load policy %s (%s)", hash, p.policyPath)
}

// piEnv points the extension at this dashboard and policy without duplicating
// variables (getenv returns the first match on Linux). Telemetry is enabled by
// default for a supervised session, but an explicit JSSCAN_AGENT_LOG=0 is
// respected — note that auto-policy needs the heartbeat, so it stays off then.
func piEnv(apiBase, policyPath string) []string {
	out := make([]string, 0, len(os.Environ())+3)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "JSSCAN_API=") || strings.HasPrefix(e, "JSSCAN_POLICY=") {
			continue
		}
		out = append(out, e)
	}
	out = append(out, "JSSCAN_API="+apiBase, "JSSCAN_POLICY="+policyPath)
	if _, ok := os.LookupEnv("JSSCAN_AGENT_LOG"); !ok {
		out = append(out, "JSSCAN_AGENT_LOG=1")
	}
	return out
}

// piKeyEnv exports the key of the provider Pi is about to use.
//
// The provider's entry in models.json points at an environment variable
// rather than carrying the key: that file is world-readable and must not hold
// a secret. The key itself lives in the agent's auth.json, at 0600. So the
// child process gets it in its environment, where the reference resolves.
//
// A provider Pi already knows — openrouter — needs none of this: it reads
// its credential from auth.json directly.
func piKeyEnv(env []string, model string) []string {
	provider := model
	if i := strings.IndexAny(model, "/:"); i > 0 {
		provider = model[:i]
	}
	if provider == "" || !strings.Contains(model, "/") {
		return env
	}
	dir, err := pimodel.Dir()
	if err != nil {
		return env
	}
	key := pimodel.Key(dir, provider)
	if key == "" {
		return env
	}
	name := pimodel.EnvVarFor(provider)
	if name == "" {
		return env
	}
	return append(env, name+"="+key)
}

func stopped(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// summarizePiLine keeps the RPC log useful without copying message content:
// message deltas and tool results can carry verbatim secret values and belong
// in the extension's bounded event log, not in a second copy on disk.
func summarizePiLine(line string) string {
	var rec struct {
		Type     string `json:"type"`
		Command  string `json:"command"`
		Success  *bool  `json:"success"`
		Error    string `json:"error"`
		ToolName string `json:"toolName"`
		IsError  *bool  `json:"isError"`
	}
	if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Type == "" {
		return "raw: " + trimRunes(line, 240)
	}
	switch rec.Type {
	case "response":
		ok := false
		if rec.Success != nil {
			ok = *rec.Success
		}
		out := fmt.Sprintf("response command=%s success=%v", rec.Command, ok)
		if rec.Error != "" {
			out += " error=" + trimRunes(rec.Error, 300)
		}
		return out
	case "message_update", "message_start", "message_end", "turn_start", "turn_end":
		return "" // content may contain secret values; type alone adds nothing
	case "agent_start", "agent_end", "agent_settled", "session_start", "session_shutdown",
		"tool_execution_start", "tool_execution_end", "compaction_start", "compaction_end",
		"retry_start", "retry_end":
		out := "event " + rec.Type
		if rec.ToolName != "" {
			out += " tool=" + rec.ToolName
		}
		if rec.IsError != nil && *rec.IsError {
			out += " error=true"
		}
		return out
	default:
		return "event " + rec.Type
	}
}

// resolvePiBin prefers the repo-local install so a dashboard run does not
// depend on the operator's PATH; the explicit flag wins, and a missing local
// install falls back to `pi`.
func resolvePiBin(explicit, cwd string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	names := []string{"pi"}
	if runtime.GOOS == "windows" {
		// The npm-installed .bin/pi is a Unix symlink; a native Windows run
		// needs the cmd shim, otherwise fall through to PATH lookup.
		names = []string{"pi.cmd", "pi.exe"}
	}
	for _, n := range names {
		p := filepath.Join(cwd, ".pi-runtime", "node_modules", ".bin", n)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return "pi"
}

// piLogWriter serialises the supervisor's summary lines and Pi's stderr into
// one file, rotating a >10 MB log once on open.
type piLogWriter struct {
	mu sync.Mutex
	w  io.Writer
	f  *os.File
}

func openPiLog(path string) *piLogWriter {
	if path == "" {
		return &piLogWriter{w: os.Stderr}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return &piLogWriter{w: os.Stderr}
	}
	if st, err := os.Stat(path); err == nil && st.Size() > 10<<20 {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return &piLogWriter{w: os.Stderr}
	}
	return &piLogWriter{w: f, f: f}
}

func (l *piLogWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func (l *piLogWriter) line(format string, args ...any) {
	_, _ = fmt.Fprintf(l, format+"\n", args...)
}

func (l *piLogWriter) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}
