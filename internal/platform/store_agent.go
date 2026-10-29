package platform

import (
	"database/sql"
	"encoding/json"
	"slices"
	"time"
)

// AgentEvent is one harness-activity record POSTed by the Pi extension:
// prompts, tool calls, gate blocks, policy loads, arming and scan starts —
// the dashboard's window into what the agent session is doing. Data is a
// small JSON object with structured detail (tool, duration, reason …).
type AgentEvent struct {
	ID        int64           `json:"id"`
	TS        time.Time       `json:"ts"`
	SessionID string          `json:"session_id,omitempty"`
	Kind      string          `json:"kind"`
	Msg       string          `json:"msg"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// agentEventLogCap bounds the persisted log; a var so tests can lower it.
// Older rows are pruned on insert.
var agentEventLogCap = 5000

// InsertAgentEvent stores one event and returns its row id.
func (s *Store) InsertAgentEvent(ev AgentEvent) (int64, error) {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	data := string(ev.Data)
	if data == "" {
		data = "{}"
	}
	res, err := s.db.Exec(
		`INSERT INTO agent_events (ts, session_id, kind, msg, data_json) VALUES (?, ?, ?, ?, ?)`,
		ev.TS.UTC().Format(time.RFC3339Nano), ev.SessionID, ev.Kind, ev.Msg, data)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	// Exact pruning costs one tiny indexed delete per insert; events arrive at
	// human pace, so there is no reason to run it lazily.
	if _, err := s.db.Exec(
		`DELETE FROM agent_events WHERE id <= (SELECT MAX(id) FROM agent_events) - ?`, agentEventLogCap); err != nil {
		return id, err
	}
	return id, nil
}

// ListAgentEvents returns the newest window of at most limit events, oldest
// first (chronological), so a caller can render it top-to-bottom.
func (s *Store) ListAgentEvents(limit int) ([]AgentEvent, error) {
	if limit <= 0 {
		limit = 250
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.Query(
		`SELECT id, ts, session_id, kind, msg, data_json FROM agent_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentEvent
	for rows.Next() {
		var ev AgentEvent
		var ts, data string
		if err := rows.Scan(&ev.ID, &ts, &ev.SessionID, &ev.Kind, &ev.Msg, &data); err != nil {
			return nil, err
		}
		ev.TS, _ = time.Parse(time.RFC3339Nano, ts)
		if data != "" {
			ev.Data = json.RawMessage(data)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

// ClearAgentEvents deletes the whole log, or only the rows of one session
// (an exact session_id match) when sessionID is non-empty. Returns the number
// of rows removed.
func (s *Store) ClearAgentEvents(sessionID string) (int64, error) {
	var (
		res sql.Result
		err error
	)
	if sessionID == "" {
		res, err = s.db.Exec(`DELETE FROM agent_events`)
	} else {
		res, err = s.db.Exec(`DELETE FROM agent_events WHERE session_id = ?`, sessionID)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
