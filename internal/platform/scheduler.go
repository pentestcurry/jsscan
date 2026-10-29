package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

// Scheduler watches terminal scan records; any of them carrying
// Options.ScheduleIntervalMin gets a fresh child scan (same options, interval
// cleared) every N minutes, measured from the last scheduled run. When that child
// reaches a terminal state, it is diffed against its parent and any additions are
// POSTed to the parent's WebhookURL. Data lives in scans.db (scheduled_at column +
// options JSON), so restarts never multiply runs or webhooks.
//
// In-flight watch state is in-memory by design: a scheduler restart mid-child-run
// drops one webhook delivery, nothing more.
type Scheduler struct {
	store  *Store
	runner *Runner

	stop chan struct{}
	done chan struct{}

	mu      sync.Mutex
	watches map[string]watchRec // child scan id -> diff target
}

type watchRec struct {
	parentID string
}

// NewScheduler builds a Scheduler; callers own its lifecycle via Start/Stop.
func NewScheduler(store *Store, runner *Runner) *Scheduler {
	return &Scheduler{
		store:   store,
		runner:  runner,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
		watches: make(map[string]watchRec),
	}
}

// Start runs the tick loop in the background; a 60s tick is the spec's cadence.
func (s *Scheduler) Start() {
	go s.loop()
}

// Stop terminates the loop and waits for it to exit. It does not cancel scans the
// scheduler started — those belong to the Runner like any other scan.
func (s *Scheduler) Stop() {
	close(s.stop)
	<-s.done
}

func (s *Scheduler) loop() {
	defer close(s.done)
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.tick()
		}
	}
}

func isTerminalStatus(st Status) bool {
	switch st {
	case StatusDone, StatusError, StatusStopped, StatusCancelled:
		return true
	}
	return false
}

func (s *Scheduler) tick() {
	s.pollWatches()
	s.pollMonitors()
}

// pollMonitors starts due children and records them for diffing.
func (s *Scheduler) pollMonitors() {
	list, err := s.store.ListScans()
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, it := range list {
		if !isTerminalStatus(it.Status) || it.FinishedAt == nil {
			continue
		}
		// Cheap gate first, then the load. The list row already carries the monitor
		// flags, and GetScanSummary is the expensive read (summarizeURLs walks every
		// URL row): loading a summary for every terminal scan once a minute held the
		// single DB connection for hours on a 400MB estate and starved reads like the
		// history list. Paused monitors keep their interval and their history; they
		// simply do not fire.
		if it.ScheduleIntervalMin <= 0 || it.SchedulePaused {
			continue
		}
		sc, err := s.store.GetScanSummary(it.ID)
		if err != nil {
			continue
		}
		interval := sc.Options.ScheduleIntervalMin
		if s.runner.IsRunning(it.ID) {
			continue
		}
		// The last scheduled run paces the next one; FinishedAt only sets the baseline.
		last := sc.FinishedAt
		if sc.ScheduledAt != nil && sc.ScheduledAt.After(*last) {
			last = sc.ScheduledAt
		}
		if time.Since(*last) < time.Duration(interval)*time.Minute {
			continue
		}

		child := sc.Options
		child.ScheduleIntervalMin = 0 // the parent stays the only recurring trigger
		// A scheduled child must never rewrite the operator's active policy;
		// the parent's original start already made the draft.
		child.AutoPolicy = false
		id, err := newScheduledID()
		if err != nil {
			continue
		}
		if _, err := s.store.CreateScan(id, child); err != nil {
			log.Printf("scheduler: create scan for %s: %v", sc.Domain, err)
			continue
		}
		if err := s.store.SetScheduledAt(it.ID, now); err != nil {
			log.Printf("scheduler: stamp %s: %v", it.ID, err)
		}
		s.mu.Lock()
		s.watches[id] = watchRec{parentID: it.ID}
		s.mu.Unlock()
		s.runner.Start(context.Background(), id, child)
		it := it
		log.Printf("scheduler: triggered scheduled scan %s (%s) from monitor %s", id, it.Domain, it.ID)
	}
}

// pollWatches diffs completed children and fires webhooks on additions.
func (s *Scheduler) pollWatches() {
	s.mu.Lock()
	targets := make(map[string]watchRec, len(s.watches))
	for id, rec := range s.watches {
		targets[id] = rec
	}
	s.mu.Unlock()

	for id, rec := range targets {
		sc, err := s.store.GetScanSummary(id)
		if err != nil {
			// Deleted while watched — drop it.
			s.mu.Lock()
			delete(s.watches, id)
			s.mu.Unlock()
			continue
		}
		if sc.Status == StatusQueued || sc.Status == StatusEnumerating ||
			sc.Status == StatusProbing || sc.Status == StatusCrawling {
			continue // still running
		}
		s.mu.Lock()
		delete(s.watches, id)
		s.mu.Unlock()

		parent, err := s.store.GetScan(rec.parentID)
		if err != nil {
			log.Printf("scheduler: load parent %s: %v", rec.parentID, err)
			continue
		}
		child, err := s.store.GetScan(id)
		if err != nil {
			log.Printf("scheduler: load child %s: %v", id, err)
			continue
		}
		diff := ComputeDiff(parent, child)
		if !diffHasAdditions(diff) {
			continue
		}
		if err := postWebhook(sc.Options.WebhookURL, sc.Domain, id, diff); err != nil {
			log.Printf("scheduler: webhook for %s: %v", id, err)
		}
	}
}

func diffHasAdditions(d *ScanDiff) bool {
	return len(d.HostsAdded) > 0 || len(d.SecretsAdded) > 0 ||
		len(d.NucleiAdded) > 0 || len(d.JSContentChanged) > 0
}

// postWebhook sends the compact alert payload; a 10s timeout keeps the tick loop
// from stalling on a dead endpoint.
func postWebhook(url, domain, scanID string, diff *ScanDiff) error {
	payload := map[string]any{
		"domain":  domain,
		"scan_id": scanID,
		"summary": diff.FormatDiffSummary(),
		"counts": map[string]int{
			"hosts_added":        len(diff.HostsAdded),
			"secrets_added":      len(diff.SecretsAdded),
			"nuclei_added":       len(diff.NucleiAdded),
			"js_content_changed": len(diff.JSContentChanged),
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook responded %d", resp.StatusCode)
	}
	return nil
}

func newScheduledID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
