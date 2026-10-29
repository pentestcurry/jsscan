package platform

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

// Hub fans scan events out to SSE subscribers.
type Hub struct {
	mu        sync.Mutex
	subs      map[string]map[chan Event]struct{}
	jsonlSubs map[string]map[chan StreamEvent]struct{}
}

func NewHub() *Hub {
	return &Hub{
		subs:      make(map[string]map[chan Event]struct{}),
		jsonlSubs: make(map[string]map[chan StreamEvent]struct{}),
	}
}

func (h *Hub) Subscribe(scanID string) (<-chan Event, func()) {
	ch := make(chan Event, 32)
	h.mu.Lock()
	if h.subs[scanID] == nil {
		h.subs[scanID] = make(map[chan Event]struct{})
	}
	h.subs[scanID][ch] = struct{}{}
	h.mu.Unlock()

	unsub := func() {
		h.mu.Lock()
		if m := h.subs[scanID]; m != nil {
			delete(m, ch)
			if len(m) == 0 {
				delete(h.subs, scanID)
			}
		}
		h.mu.Unlock()
		close(ch)
	}
	return ch, unsub
}

func (h *Hub) SubscribeJSONL(scanID string) (<-chan StreamEvent, func()) {
	ch := make(chan StreamEvent, 128)
	h.mu.Lock()
	if h.jsonlSubs[scanID] == nil {
		h.jsonlSubs[scanID] = make(map[chan StreamEvent]struct{})
	}
	h.jsonlSubs[scanID][ch] = struct{}{}
	h.mu.Unlock()

	unsub := func() {
		h.mu.Lock()
		if m := h.jsonlSubs[scanID]; m != nil {
			delete(m, ch)
			if len(m) == 0 {
				delete(h.jsonlSubs, scanID)
			}
		}
		h.mu.Unlock()
		close(ch)
	}
	return ch, unsub
}

func (h *Hub) Publish(scanID string, ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[scanID] {
		select {
		case ch <- ev:
		default:
			// Keep the newest progress snapshot for slow subscribers.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

func (h *Hub) PublishJSONL(scanID string, ev StreamEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.jsonlSubs[scanID] {
		select {
		case ch <- ev:
		default:
			// Drop event if subscriber is slow
		}
	}
}

// Runner owns in-flight scan cancellation.
type Runner struct {
	Store *Store
	Hub   *Hub

	// VDPHTTP and VDPDir wire the authorisation lookup the published-scope
	// step runs when a scan's domain has no stored record (runner_scope.go).
	// Left zero, the step reads the store only — bare test runners do not
	// touch the network; the serve process sets both.
	VDPHTTP *http.Client
	VDPDir  string

	// PolicyPath is the harness policy file. When set, a dashboard-started
	// fresh scan auto-drafts it from the authorisation record it already
	// fetched for exclusions, and a policy whose domain matches the scan
	// contributes its scope.out as additional exclusions. Empty skips both
	// (bare test runners and headless callers).
	PolicyPath string

	mu       sync.Mutex
	cancels  map[string]context.CancelFunc
	policyMu sync.Mutex // serialises the policy read/check/write in the live stage

	// progressMu guards lastProgress. See shouldPersistProgress.
	progressMu   sync.Mutex
	lastProgress map[string]time.Time
}

// progressPersistInterval bounds how often a non-terminal progress frame is
// written to the store. Every emit() used to be an UPDATE on the store's single
// connection, and a crawl emits once per few scripts — so the writer owned the
// connection and every dashboard read queued behind it. The progress column is
// a snapshot (history row, reconnect), not a log, so one write a second is
// enough; terminal frames always persist.
const progressPersistInterval = time.Second

func NewRunner(store *Store, hub *Hub) *Runner {
	// A nil Hub would panic in Publish on the first progress event, taking the
	// whole scan goroutine with it. Defaulting keeps Runner usable headless.
	if hub == nil {
		hub = NewHub()
	}
	return &Runner{
		Store:        store,
		Hub:          hub,
		cancels:      make(map[string]context.CancelFunc),
		lastProgress: make(map[string]time.Time),
	}
}

func (r *Runner) emit(id string, stage string, pct int, msg string) {
	r.publish(id, Event{Stage: stage, Pct: pct, Message: msg})
	r.publishJSONL(id, StreamEvent{
		Type:      "scan_progress",
		Timestamp: time.Now(),
		ScanID:    id,
		Data: StreamProgressData{
			Stage:   stage,
			Pct:     pct,
			Message: msg,
		},
	})
}

func (r *Runner) emitDone(id string, errMsg string) {
	ev := Event{Stage: "done", Pct: 100, Message: "finished", Done: true}
	if errMsg != "" {
		ev.Stage = "error"
		ev.Error = errMsg
		ev.Message = errMsg
	}
	r.publish(id, ev)
	r.publishJSONL(id, StreamEvent{
		Type:      "scan_complete",
		Timestamp: time.Now(),
		ScanID:    id,
		Data: StreamCompleteData{
			DurationMS: 0, // Would need to track start time
		},
	})
	// Terminal moment: the redirected working DB (DrvFS + JSSCAN_WORK_DIR) is copied
	// back to its requested home. No-op unredirected.
	if err := r.Store.Evacuate(); err != nil {
		log.Printf("evacuate after scan %s: %v", id, err)
	}
}

func (r *Runner) publish(id string, ev Event) {
	if r.shouldPersistProgress(id, ev, time.Now()) {
		_ = r.Store.SetProgress(id, ev)
	}
	r.Hub.Publish(id, ev)
}

// shouldPersistProgress decides whether this frame is written to the store.
//
// The store holds one connection, so a progress UPDATE is not just cheap work:
// it takes the connection the crawl's BatchWriter and every dashboard read need.
// Non-terminal frames are therefore coalesced to one per progressPersistInterval;
// a terminal frame (done/error/stopped) always writes and clears the entry, so a
// finished scan never leaves a stale row behind.
func (r *Runner) shouldPersistProgress(id string, ev Event, now time.Time) bool {
	terminal := ev.Done || ev.Stage == "error" || ev.Stage == "stopped"
	r.progressMu.Lock()
	defer r.progressMu.Unlock()
	if terminal {
		delete(r.lastProgress, id)
		return true
	}
	if last, ok := r.lastProgress[id]; ok && now.Sub(last) < progressPersistInterval {
		return false
	}
	r.lastProgress[id] = now
	return true
}

func (r *Runner) publishJSONL(id string, ev StreamEvent) {
	ev.ScanID = id
	r.Hub.PublishJSONL(id, ev)
}

func (r *Runner) Cancel(id string) error {
	r.mu.Lock()
	cancel, ok := r.cancels[id]
	r.mu.Unlock()
	if ok {
		cancel()
		return nil
	}
	// Server restart or race: DB still says running but cancel fn is gone.
	// Force-stop and keep whatever is already persisted.
	sc, err := r.Store.GetScanSummary(id)
	if err != nil {
		return fmt.Errorf("scan not found")
	}
	switch sc.Status {
	case StatusEnumerating, StatusProbing, StatusCrawling, StatusQueued:
		stage := string(sc.Status)
		if stage == string(StatusQueued) {
			stage = StageEnumerating
		}
		if sc.StoppedStage != "" {
			stage = sc.StoppedStage
		}
		r.finishStopped(id, stage, "stopped — partial data kept")
		return nil
	default:
		return fmt.Errorf("scan is not running (status=%s)", sc.Status)
	}
}

func (r *Runner) IsRunning(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.cancels[id]
	return ok
}

func (r *Runner) track(id string, cancel context.CancelFunc) {
	r.mu.Lock()
	r.cancels[id] = cancel
	r.mu.Unlock()
}

func (r *Runner) untrack(id string) {
	r.mu.Lock()
	delete(r.cancels, id)
	r.mu.Unlock()
}
