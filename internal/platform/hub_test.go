package platform

import (
	"path/filepath"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

func TestHubJSONLPubSub(t *testing.T) {
	h := NewHub()
	ch, unsub := h.SubscribeJSONL("scan-1")
	defer unsub()

	// The Hub is a dumb fan-out: it delivers exactly what was published.
	h.PublishJSONL("scan-1", StreamEvent{
		Type:   "enum_name",
		ScanID: "scan-1",
		Data:   StreamEnumNameData{Name: "a.example.com"},
	})

	select {
	case ev := <-ch:
		if ev.Type != "enum_name" {
			t.Errorf("Type = %q, want enum_name", ev.Type)
		}
		if ev.ScanID != "scan-1" {
			t.Errorf("ScanID = %q, want scan-1", ev.ScanID)
		}
		d, ok := ev.Data.(StreamEnumNameData)
		if !ok || d.Name != "a.example.com" {
			t.Errorf("Data = %#v, want StreamEnumNameData{a.example.com}", ev.Data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for JSONL event")
	}
}

func TestRunnerPublishJSONLStampsScanID(t *testing.T) {
	h := NewHub()
	r := NewRunner(nil, h)
	ch, unsub := h.SubscribeJSONL("scan-9")
	defer unsub()

	r.publishJSONL("scan-9", StreamEvent{Type: "host_live"})

	select {
	case ev := <-ch:
		if ev.ScanID != "scan-9" {
			t.Errorf("ScanID = %q, want scan-9 (Runner must stamp it)", ev.ScanID)
		}
		if ev.Type != "host_live" {
			t.Errorf("Type = %q, want host_live", ev.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for JSONL event")
	}
}

func TestHubJSONLScopesToScan(t *testing.T) {
	h := NewHub()
	ch, unsub := h.SubscribeJSONL("scan-1")
	defer unsub()

	h.PublishJSONL("scan-2", StreamEvent{Type: "enum_name"})

	select {
	case ev := <-ch:
		t.Fatalf("received event for another scan: %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestHubJSONLUnsubscribe(t *testing.T) {
	h := NewHub()
	ch, unsub := h.SubscribeJSONL("scan-1")
	unsub()

	h.PublishJSONL("scan-1", StreamEvent{Type: "enum_name"})

	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("received event after unsubscribe")
		}
		// Channel closed by unsub — expected.
	case <-time.After(100 * time.Millisecond):
		t.Fatal("expected closed channel to be readable")
	}
}

func TestHubEventPubSub(t *testing.T) {
	h := NewHub()
	ch, unsub := h.Subscribe("scan-1")
	defer unsub()

	h.Publish("scan-1", Event{Stage: StageCrawling, Pct: 50, Message: "halfway"})

	select {
	case ev := <-ch:
		if ev.Stage != StageCrawling || ev.Pct != 50 {
			t.Errorf("event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}
}

func TestNewRunnerDefaultsHub(t *testing.T) {
	r := NewRunner(nil, nil)
	if r.Hub == nil {
		t.Fatal("NewRunner(nil, nil) must default its Hub")
	}
}

func TestRunnerIsRunning(t *testing.T) {
	store, err := OpenStore(filepath.Join(testtemp.Dir(t), "hub-test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	r := NewRunner(store, nil)
	if r.IsRunning("nope") {
		t.Error("IsRunning on unknown scan should be false")
	}
	if err := r.Cancel("nope"); err == nil {
		t.Error("Cancel on unknown scan should fail")
	}
}
