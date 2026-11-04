package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"jsscan/internal/module"
	"jsscan/internal/netvapt"
	"jsscan/internal/platform"
)

// netvaptModule is the LAN discovery tool as the platform sees it. It owns the
// /api/m/netvapt prefix the registry hands it and nothing else: no scan rows, no
// netguard dialing, no crawl.
type netvaptModule struct{ srv *server }

func (m netvaptModule) Descriptor() module.Descriptor {
	// The Go server implements discovery, scope and the runs list only. The
	// engagement/assistant pages are Rust-reference; pointing Home at them would
	// land on routes this server does not serve.
	return module.Descriptor{
		ID:       "netvapt",
		Name:     "Network Recon",
		Summary:  "LAN discovery: passive-first device inventory, service/TLS identity, and the discovery hand-off.",
		Category: "Network VAPT",
		Home:     "#/m/netvapt",
	}
}

func (m netvaptModule) Register(mux *http.ServeMux, base string) {
	s := m.srv
	mux.HandleFunc("GET "+base+"/interfaces", s.handleNetInterfaces)
	mux.HandleFunc("POST "+base+"/runs", s.handleNetStart)
	mux.HandleFunc("GET "+base+"/runs", s.handleNetList)
	mux.HandleFunc("GET "+base+"/runs/{id}", s.handleNetGet)
	mux.HandleFunc("POST "+base+"/runs/{id}/stop", s.handleNetStop)
	mux.HandleFunc("DELETE "+base+"/runs/{id}", s.handleNetDelete)
}

const (
	defaultPassiveMS = 30_000
	minPassiveMS     = 5_000
	maxPassiveMS     = 120_000
	defaultRatePPS   = 50.0
	maxRatePPS       = 200.0
	maxPorts         = 64
)

type netStartRequest struct {
	CIDR      string  `json:"cidr"`
	Iface     string  `json:"iface"`
	Routed    bool    `json:"routed"`
	PassiveMS int     `json:"passive_ms"`
	RatePPS   float64 `json:"rate_pps"`
	Ports     []int   `json:"ports"`
}

type netRunView struct {
	ID          string `json:"id"`
	CIDR        string `json:"cidr"`
	Iface       string `json:"iface"`
	Routed      bool   `json:"routed"`
	Status      string `json:"status"`
	Error       string `json:"error"`
	HostCount   int    `json:"host_count"`
	PacketsSent int    `json:"packets_sent"`
	DurationMS  int    `json:"duration_ms"`
	CreatedAt   string `json:"created_at"`
	FinishedAt  string `json:"finished_at"`
}

func netRunToView(r platform.NetRun) netRunView {
	v := netRunView{
		ID:          r.ID,
		CIDR:        r.CIDR,
		Iface:       r.Iface,
		Routed:      r.Routed,
		Status:      r.Status,
		Error:       r.Err,
		HostCount:   r.HostCount,
		PacketsSent: r.PacketsSent,
		DurationMS:  r.DurationMS,
		CreatedAt:   r.CreatedAt.UTC().Format(time.RFC3339),
	}
	if !r.FinishedAt.IsZero() {
		v.FinishedAt = r.FinishedAt.UTC().Format(time.RFC3339)
	}
	return v
}

// handleNetInterfaces gives the UI the interfaces and networks it may offer,
// so the operator cannot type a segment this host is not attached to.
func (s *server) handleNetInterfaces(w http.ResponseWriter, r *http.Request) {
	type view struct {
		Name    string   `json:"name"`
		Address string   `json:"address"`
		CIDRs   []string `json:"cidrs"`
	}
	out := []view{}
	for _, iface := range netvapt.Interfaces() {
		out = append(out, view{Name: iface.Name, Address: iface.Address, CIDRs: iface.CIDRs})
	}
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": out})
}

func (s *server) handleNetStart(w http.ResponseWriter, r *http.Request) {
	var req netStartRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	if strings.TrimSpace(req.Iface) == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("iface is required"))
		return
	}

	prefix, err := netvapt.ValidateCIDR(req.CIDR)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	attached, attachErr := netvapt.PrefixOnInterface(req.Iface, prefix)
	if attachErr != nil && errors.Is(attachErr, netvapt.ErrNoInterface) {
		writeErr(w, http.StatusBadRequest, attachErr)
		return
	}
	if !attached && !req.Routed {
		// The target is behind the gateway. ARP cannot reach it, so this is the
		// one case where the operator has to say "yes, route it" explicitly.
		writeErr(w, http.StatusBadRequest, fmt.Errorf(
			"netvapt: %s is not configured on %s — enable routed scan to reach it through the default gateway",
			prefix, req.Iface))
		return
	}

	passive := req.PassiveMS
	if passive == 0 {
		passive = defaultPassiveMS
	}
	if passive < minPassiveMS {
		passive = minPassiveMS
	}
	if passive > maxPassiveMS {
		passive = maxPassiveMS
	}

	rate := req.RatePPS
	if rate <= 0 {
		rate = defaultRatePPS
	}
	if rate > maxRatePPS {
		rate = maxRatePPS
	}

	ports, err := normalizePorts(req.Ports)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}

	key := prefix.String()
	if conflict, ok := s.beginNetRun(key, prefix); !ok {
		writeErr(w, http.StatusConflict, fmt.Errorf(
			"a run for %s is already in flight — %s overlaps it", conflict, key))
		return
	}

	runID, err := newNetRunID()
	if err != nil {
		s.endNetRun(key)
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	run := platform.NetRun{
		ID:        runID,
		CIDR:      key,
		Iface:     req.Iface,
		Routed:    req.Routed,
		Status:    "queued",
		CreatedAt: time.Now().UTC(),
	}
	if err := s.store.CreateNetRun(run); err != nil {
		s.endNetRun(key)
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	opts := netvapt.Options{
		Iface:      req.Iface,
		CIDR:       key,
		PassiveMS:  passive,
		RatePPS:    rate,
		Ports:      ports,
		ReverseDNS: true,
		Routed:     req.Routed,
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.registerNetCancel(runID, cancel)
	go s.runNetProbe(ctx, runID, key, opts)

	writeJSON(w, http.StatusAccepted, map[string]string{"id": runID})
}

func (s *server) handleNetList(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	runs, err := s.store.ListNetRuns(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	views := make([]netRunView, 0, len(runs))
	for _, run := range runs {
		views = append(views, netRunToView(run))
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": views, "total": len(views)})
}

func (s *server) handleNetGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	run, err := s.store.GetNetRun(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	hosts, err := s.store.NetHosts(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	ports, err := s.store.NetPorts(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	byIP := map[string][]netvapt.Port{}
	for _, p := range ports {
		cpe := []string{}
		if p.CPE != "" {
			cpe = strings.Split(p.CPE, ",")
		}
		byIP[p.IP] = append(byIP[p.IP], netvapt.Port{
			Port:         p.Port,
			Proto:        p.Proto,
			State:        p.State,
			Service:      p.Service,
			Product:      p.Product,
			Version:      p.Version,
			Extrainfo:    p.Extrainfo,
			CPE:          cpe,
			Tunnel:       p.Tunnel,
			Method:       p.Method,
			TLSSubject:   p.TLSSubject,
			TLSIssuer:    p.TLSIssuer,
			TLSNoteAfter: p.TLSNoteAfter,
		})
	}

	type hostView struct {
		IP        string         `json:"ip"`
		MAC       string         `json:"mac"`
		Vendor    string         `json:"vendor"`
		Hostnames []string       `json:"hostnames"`
		OSHint    string         `json:"os_hint"`
		TTL       int            `json:"ttl"`
		Sources   []string       `json:"sources"`
		Identity  []string       `json:"identity"`
		Ports     []netvapt.Port `json:"ports"`
	}
	views := make([]hostView, 0, len(hosts))
	for _, h := range hosts {
		views = append(views, hostView{
			IP:        h.IP,
			MAC:       h.MAC,
			Vendor:    h.Vendor,
			Hostnames: splitList(h.Hostnames),
			OSHint:    h.OSHint,
			TTL:       h.TTL,
			Sources:   splitList(h.Sources),
			Identity:  splitList(h.Identity),
			Ports:     byIP[h.IP],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":   netRunToView(*run),
		"hosts": views,
		"ports": len(ports),
	})
}

// handleNetStop asks the active worker to stop and leaves the rows it already
// recorded. A terminal run is a no-op; a run with no worker (the server
// restarted since it started) is stamped cancelled directly.
func (s *server) handleNetStop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	run, err := s.store.GetNetRun(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	if netRunTerminal(run.Status) {
		writeJSON(w, http.StatusOK, map[string]any{"stopped": false, "run": netRunToView(*run)})
		return
	}
	if s.cancelNetRun(id) {
		s.waitNetRun(run.CIDR, 3*time.Second)
	} else if err := s.store.SetNetRunStatus(id, "cancelled", "stopped by operator"); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	updated, err := s.store.GetNetRun(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": true, "run": netRunToView(*updated)})
}

func (s *server) handleNetDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	run, err := s.store.GetNetRun(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	// The worker unregisters only after its last row is written. If it is still
	// persisting, deleting now would orphan rows (net_hosts/net_ports carry no
	// foreign key), so refuse and let the caller retry.
	if s.cancelNetRun(id) && !s.waitNetRun(run.CIDR, 10*time.Second) {
		writeErr(w, http.StatusConflict, fmt.Errorf("the run is still stopping — try the delete again"))
		return
	}
	if err := s.store.DeleteNetRun(id); err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func netRunTerminal(status string) bool {
	return status == "done" || status == "error" || status == "cancelled"
}

// runNetProbe is the whole job: validate nothing (the handler did), run the
// helper under a budget derived from the passive window, persist, finish.
func (s *server) runNetProbe(parent context.Context, runID, key string, opts netvapt.Options) {
	defer s.endNetRun(key)
	defer s.removeNetCancel(runID)
	// The registered cancel is idempotent; calling it here releases the parent
	// context whether the run finished, timed out or was stopped.
	defer s.cancelNetRun(runID)

	ctx, cancel := context.WithTimeout(parent, netRunBudget(opts))
	defer cancel()

	if err := s.store.SetNetRunStatus(runID, "running", ""); err != nil {
		return
	}

	res, err := netvapt.Probe(ctx, opts)
	if err != nil {
		status := "error"
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			status = "cancelled"
		}
		_ = s.store.SetNetRunStatus(runID, status, err.Error())
		return
	}

	for _, h := range res.Hosts {
		if err := s.store.AddNetHost(platform.NetHost{
			RunID:     runID,
			IP:        h.IP,
			MAC:       h.MAC,
			Hostnames: strings.Join(h.Hostnames, ","),
			OSHint:    netvapt.OSHint(h.TTL),
			TTL:       h.TTL,
			Sources:   strings.Join(h.Sources, ","),
			Identity:  strings.Join(h.Identity, ","),
		}); err != nil {
			_ = s.store.SetNetRunStatus(runID, "error", err.Error())
			return
		}
		for _, p := range h.Ports {
			if err := s.store.AddNetPort(platform.NetPort{
				RunID:        runID,
				IP:           h.IP,
				Port:         p.Port,
				Proto:        p.Proto,
				State:        p.State,
				Service:      p.Service,
				Product:      p.Product,
				Version:      p.Version,
				Extrainfo:    p.Extrainfo,
				CPE:          strings.Join(p.CPE, ","),
				Tunnel:       p.Tunnel,
				Method:       p.Method,
				TLSSubject:   p.TLSSubject,
				TLSIssuer:    p.TLSIssuer,
				TLSNoteAfter: p.TLSNoteAfter,
			}); err != nil {
				_ = s.store.SetNetRunStatus(runID, "error", err.Error())
				return
			}
		}
	}
	_ = s.store.SetNetRunCounts(runID, len(res.Hosts), int(res.PacketsSent), int(res.DurationMS))
	_ = s.store.SetNetRunStatus(runID, "done", "")
}

// netRunBudget bounds a whole run. It is derived, not fixed: on-link a /24 costs
// one ARP per address, but a routed /24 costs one SYN per address *per port*, so
// the probe time scales with hosts × ports ÷ rate.
func netRunBudget(opts netvapt.Options) time.Duration {
	hosts := netvapt.HostCount(opts.CIDR)
	if hosts <= 0 {
		hosts = 1
	}
	ports := len(opts.Ports)
	if ports == 0 {
		ports = 11 // the helper's default port set
	}
	rate := opts.RatePPS
	if rate <= 0 {
		rate = defaultRatePPS
	}
	probeSeconds := float64(hosts*ports) / rate
	budget := time.Duration(opts.PassiveMS)*time.Millisecond +
		time.Duration(probeSeconds*1.3*float64(time.Second)) + 45*time.Second
	if budget > 25*time.Minute {
		budget = 25 * time.Minute
	}
	return budget
}

// beginNetRun claims one in-flight slot per network. Two sweeps that overlap
// would double the packet rate the operator asked for, so the claim compares
// prefixes, not their spelling. Returns the conflicting key when refused.
func (s *server) beginNetRun(key string, prefix netip.Prefix) (string, bool) {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	if s.netRunning == nil {
		s.netRunning = map[string]netip.Prefix{}
	}
	for otherKey, other := range s.netRunning {
		if prefix.Contains(other.Addr()) || other.Contains(prefix.Addr()) {
			return otherKey, false
		}
	}
	s.netRunning[key] = prefix
	return "", true
}

func (s *server) endNetRun(key string) {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	delete(s.netRunning, key)
}

func (s *server) registerNetCancel(id string, cancel context.CancelFunc) {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	if s.netCancels == nil {
		s.netCancels = map[string]context.CancelFunc{}
	}
	s.netCancels[id] = cancel
}

func (s *server) removeNetCancel(id string) {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	delete(s.netCancels, id)
}

// cancelNetRun signals the worker, if one exists. False means there is no
// worker in this process (a run from before a restart).
func (s *server) cancelNetRun(id string) bool {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	cancel, ok := s.netCancels[id]
	if ok {
		cancel()
	}
	return ok
}

func (s *server) waitNetRun(key string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		s.netMu.Lock()
		_, active := s.netRunning[key]
		s.netMu.Unlock()
		if !active {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func normalizePorts(in []int) ([]int, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, p := range in {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d is out of range", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) > maxPorts {
		return nil, fmt.Errorf("at most %d ports per run", maxPorts)
	}
	sort.Ints(out)
	return out, nil
}

func newNetRunID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return []string{}
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
