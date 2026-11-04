package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"time"

	"jsscan/internal/module"
	"jsscan/internal/platform"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address (localhost only by default)")
	dataDir := flag.String("data", "./data", "directory for SQLite and exports")
	policy := flag.String("policy", "harness/policy/jsscan.policy.md", "harness policy file the dashboard writes on operator approval")
	piAutostart := flag.Bool("pi-autostart", false, "keep one Pi RPC session alive so the Agent view works without a terminal")
	piAutoPolicy := flag.Bool("pi-auto-policy", false, "auto-load the operator-owned policy file into the supervised Pi session (opens the read-only gate; requires --pi-autostart)")
	piBin := flag.String("pi-bin", "", "Pi executable (default: .pi-runtime/node_modules/.bin/pi in the repo, else pi from PATH)")
	piModel := flag.String("pi-model", "", "optional model passed to Pi as --model")
	piLog := flag.String("pi-log", "", "Pi RPC log file (default <data>/pi-agent.log)")
	brand := flag.String("brand", defaultBrand, "platform name shown in the dashboard shell (each tool keeps its own name)")
	flag.Parse()

	if err := run(*addr, *dataDir, *policy, *brand, piOptions{
		Autostart:  *piAutostart,
		AutoPolicy: *piAutoPolicy,
		Bin:        *piBin,
		Model:      *piModel,
		LogPath:    *piLog,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(addr, dataDir, policyPath, brand string, pi piOptions) error {
	if !isLoopbackListenAddr(addr) {
		return fmt.Errorf("server only accepts loopback listen addresses; remote access is disabled")
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	store, err := platform.OpenStore(filepath.Join(dataDir, "scans.db"))
	if err != nil {
		return err
	}
	defer store.Close()
	// With JSSCAN_WORK_DIR redirection active, land the working DB back in --data
	// before the process exits (also done after every scan completion).
	defer func() {
		if err := store.Evacuate(); err != nil {
			log.Printf("evacuate at shutdown: %v", err)
		}
	}()

	// A scan left in a running state by a previous server process
	// (crash, kill, restart) has no worker attached anymore, so it
	// would show as "enumerating" or "crawling" forever. Mark those
	// interrupted so history reflects reality.
	if list, lerr := store.ListScans(); lerr == nil {
		for _, sc := range list {
			switch sc.Status {
			case platform.StatusDone, platform.StatusError, platform.StatusStopped, platform.StatusCancelled:
				continue
			}
			if uerr := store.SetStatus(sc.ID, platform.StatusStopped, "interrupted by server restart"); uerr != nil {
				log.Printf("reconcile scan %s: %v", sc.ID, uerr)
			}
		}
	}
	// A network run has the same problem: its worker lived in the previous
	// process, so a queued/running row would claim the segment forever.
	if n, nerr := store.RecoverInterruptedNetRuns(); nerr != nil {
		log.Printf("reconcile net runs: %v", nerr)
	} else if n > 0 {
		log.Printf("recovered %d interrupted net run(s) as cancelled", n)
	}

	hub := platform.NewHub()
	runner := platform.NewRunner(store, hub)
	// The same authorisation lookup the dashboard uses also aims every scan:
	// hosts outside the published scope are excluded before probing.
	vdpHTTP := &http.Client{Timeout: 90 * time.Second}
	vdpDir := filepath.Join(dataDir, "vdp")
	runner.VDPHTTP = vdpHTTP
	runner.VDPDir = vdpDir
	// A fresh dashboard-started scan auto-drafts the harness policy from the
	// same record it uses for exclusions; Pi does not have to be running.
	runner.PolicyPath = policyPath
	scheduler := platform.NewScheduler(store, runner)
	scheduler.Start() // 60s cadence: monitors trigger children, children deliver webhooks
	defer scheduler.Stop()
	srv := &server{
		store: store, hub: hub, runner: runner,
		vdpDir:     vdpDir,
		vdpHTTP:    vdpHTTP,
		policyPath: policyPath,
		brand:      brand,
	}

	mux := http.NewServeMux()
	srv.routes(mux)

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           withLocalAccess(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	// Bind before starting the supervisor: the extension's first heartbeat must
	// find a listening dashboard, not a race with ListenAndServe.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()

	if pi.Autostart {
		cwd, cerr := os.Getwd()
		if cerr != nil {
			return cerr
		}
		logPath := pi.LogPath
		if logPath == "" {
			logPath = filepath.Join(dataDir, "pi-agent.log")
		}
		absPolicy, aerr := filepath.Abs(policyPath)
		if aerr != nil {
			absPolicy = policyPath
		}
		sup := newPiSupervisor(srv, piSupervisorConfig{
			Bin:        resolvePiBin(pi.Bin, cwd),
			APIBase:    "http://" + addr,
			Cwd:        cwd,
			PolicyPath: absPolicy,
			LogPath:    logPath,
			Model:      pi.Model,
			AutoPolicy: pi.AutoPolicy,
		})
		sup.Start()
		defer sup.Stop()
		srv.pi = sup
		log.Printf("Pi supervisor: autostart on (bin %s, auto-policy %v, log %s)", sup.bin, pi.AutoPolicy, logPath)
	}

	log.Printf("%s dashboard → http://%s", brand, addr)
	err = httpSrv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

type server struct {
	store   *platform.Store
	hub     *platform.Hub
	runner  *platform.Runner
	vdpDir  string
	vdpHTTP *http.Client
	// policyPath is where an operator-approved policy draft is written
	// (--policy; defaults to harness/policy/jsscan.policy.md relative to the
	// working directory the server was started in).
	policyPath string
	// agent is the latest Pi-harness heartbeat, refreshed by the extension
	// every few seconds — the Agent view's live state. Zero value = no session.
	agent agentState
	// Evidence collection is synchronous and deliberately one-per-scan: the
	// guard stops two browser clicks from running the same Wayback pass twice.
	evidenceMu      sync.Mutex
	evidenceRunning map[string]bool
	// Network discovery is one-run-per-network: two sweeps that overlap would
	// double the packet rate the operator asked for. The prefix, not its
	// spelling, decides. netCancels lets Stop/Delete reach the worker and wait
	// for it to unwind before the rows are removed.
	netMu      sync.Mutex
	netRunning map[string]netip.Prefix
	netCancels map[string]context.CancelFunc
	// pi is the supervised Pi session, when the dashboard keeps one alive.
	// The model switch restarts it, because a session holds its model from
	// the moment it starts.
	pi *piSupervisor
	// brand is the platform name the shell displays (--brand). Modules keep
	// their own names; this is only what the platform calls itself.
	brand string
	// registry is the mounted tool list, built once by routes and read by
	// GET /api/modules.
	registry *module.Registry
}
