package platform

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

func TestAgentEventStoreRoundTrip(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	for i := 0; i < 5; i++ {
		if _, err := st.InsertAgentEvent(AgentEvent{
			TS:        time.Date(2026, 10, 19, 12, i, 0, 0, time.UTC),
			SessionID: "pi-1",
			Kind:      "tool_ok",
			Msg:       fmt.Sprintf("event %d", i),
			Data:      json.RawMessage(fmt.Sprintf(`{"n":%d}`, i)),
		}); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}

	// The newest window comes back oldest-first, ready to render top-down.
	evs, err := st.ListAgentEvents(3)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(evs) != 3 {
		t.Fatalf("len = %d, want 3", len(evs))
	}
	if evs[0].Msg != "event 2" || evs[2].Msg != "event 4" {
		t.Fatalf("window order wrong: %q … %q", evs[0].Msg, evs[2].Msg)
	}
	if evs[0].TS.IsZero() || evs[0].SessionID != "pi-1" || string(evs[0].Data) != `{"n":2}` {
		t.Fatalf("row not round-tripped: %+v", evs[0])
	}
	if evs[0].ID == 0 || evs[1].ID <= evs[0].ID {
		t.Fatalf("ids do not order the log: %d, %d", evs[0].ID, evs[1].ID)
	}

	// A session-scoped clear removes only that session's rows.
	if _, err := st.InsertAgentEvent(AgentEvent{SessionID: "pi-2", Kind: "session", Msg: "other session"}); err != nil {
		t.Fatal(err)
	}
	n, err := st.ClearAgentEvents("pi-1")
	if err != nil || n != 5 {
		t.Fatalf("clear pi-1 deleted %d (err %v), want 5", n, err)
	}
	evs, err = st.ListAgentEvents(10)
	if err != nil || len(evs) != 1 || evs[0].SessionID != "pi-2" {
		t.Fatalf("remaining after scoped clear = %+v (err %v)", evs, err)
	}
	if n, err = st.ClearAgentEvents(""); err != nil || n != 1 {
		t.Fatalf("clear all deleted %d (err %v), want 1", n, err)
	}
	if evs, _ = st.ListAgentEvents(10); len(evs) != 0 {
		t.Fatalf("log not empty after clear: %+v", evs)
	}
}

func TestAgentEventLogCap(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	oldCap := agentEventLogCap
	agentEventLogCap = 8
	defer func() { agentEventLogCap = oldCap }()

	for i := 0; i < 20; i++ {
		if _, err := st.InsertAgentEvent(AgentEvent{
			SessionID: "pi-cap",
			Kind:      "tool_ok",
			Msg:       fmt.Sprintf("event %d", i),
		}); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	evs, err := st.ListAgentEvents(100)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(evs) != 8 {
		t.Fatalf("len = %d, want the 8-row cap", len(evs))
	}
	if evs[0].Msg != "event 12" || evs[7].Msg != "event 19" {
		t.Fatalf("pruned window wrong: %q … %q", evs[0].Msg, evs[7].Msg)
	}
}
