//! The agent-activity log: what the Pi extension reports.
//!
//! Ported from `internal/platform/store_agent.go`. The log is bounded — every insert
//! prunes rows beyond the cap — because it describes a process, and only the recent
//! window is worth keeping. Tool results never reach this table; that rule lives in the
//! extension's gate, not here.

use anyhow::Result;
use jsscan_core::timeutil::now_rfc3339_nano;
use serde_json::Value;

use crate::store::Store;
use crate::text::read_text;

/// How many events the log keeps. Go makes this a package variable so a test can lower
/// it; here the public API takes no global, and `insert_agent_event_capped` is the
/// crate-private seam the tests use.
pub const AGENT_EVENT_LOG_CAP: i64 = 5000;

/// One recorded event: a prompt, a tool call, a gate block, a policy load, an arming or
/// a scan start.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentEvent {
    /// Row id; ignored on insert, filled by the read.
    pub id: i64,
    /// RFC3339Nano. An empty value means "now" at insert time.
    pub ts: String,
    pub session_id: String,
    pub kind: String,
    pub msg: String,
    /// Structured detail (tool, duration, reason). Stored as JSON; `{}` when absent.
    pub data: Option<Value>,
}

impl AgentEvent {
    pub fn new(kind: &str, msg: &str) -> Self {
        Self {
            id: 0,
            ts: String::new(),
            session_id: String::new(),
            kind: kind.to_string(),
            msg: msg.to_string(),
            data: None,
        }
    }

    pub fn in_session(mut self, session_id: &str) -> Self {
        self.session_id = session_id.to_string();
        self
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }
}

impl Store {
    /// Store one event and return its row id.
    pub fn insert_agent_event(&self, event: &AgentEvent) -> Result<i64> {
        self.insert_agent_event_capped(event, AGENT_EVENT_LOG_CAP)
    }

    /// Store one event, pruning everything beyond `cap` rows.
    pub(crate) fn insert_agent_event_capped(&self, event: &AgentEvent, cap: i64) -> Result<i64> {
        let ts = if event.ts.is_empty() {
            now_rfc3339_nano()
        } else {
            event.ts.clone()
        };
        // The Go insert stores `string(ev.Data)` and substitutes "{}" for nil. A JSON
        // null is the same absence here.
        let data = match &event.data {
            None => "{}".to_string(),
            Some(Value::Null) => "{}".to_string(),
            Some(value) => value.to_string(),
        };

        let conn = self.db();
        conn.execute(
            "INSERT INTO agent_events (ts, session_id, kind, msg, data_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![ts, event.session_id, event.kind, event.msg, data],
        )?;
        let id = conn.last_insert_rowid();

        // Exact pruning costs one indexed delete per insert; events arrive at human
        // pace, so there is no reason to defer it.
        if cap > 0 {
            conn.execute(
                "DELETE FROM agent_events
                 WHERE id <= (SELECT MAX(id) FROM agent_events) - ?1",
                [cap],
            )?;
        }
        Ok(id)
    }

    /// The newest window of at most `limit` events, oldest first.
    ///
    /// Go clamps to 250 by default and 1000 at most; the same clamps keep one request
    /// from pulling the whole log.
    pub fn list_agent_events(&self, limit: usize) -> Result<Vec<AgentEvent>> {
        let limit = if limit == 0 { 250 } else { limit.min(1000) };
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT id, ts, session_id, kind, msg, data_json
             FROM agent_events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            let data = read_text(row, 5)?;
            Ok(AgentEvent {
                id: row.get(0)?,
                ts: read_text(row, 1)?,
                session_id: read_text(row, 2)?,
                kind: read_text(row, 3)?,
                msg: read_text(row, 4)?,
                data: if data.is_empty() {
                    None
                } else {
                    serde_json::from_str(&data).ok()
                },
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        // The query walks backwards to take the NEWEST window; the caller renders
        // top-to-bottom, so the window is reversed into chronological order.
        out.reverse();
        Ok(out)
    }

    /// Delete the whole log, or only one session's rows. Returns the number removed.
    pub fn clear_agent_events(&self, session_id: &str) -> Result<usize> {
        let conn = self.db();
        let removed = if session_id.is_empty() {
            conn.execute("DELETE FROM agent_events", [])?
        } else {
            conn.execute(
                "DELETE FROM agent_events WHERE session_id = ?1",
                [session_id],
            )?
        };
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn open(dir: &TestDir) -> Store {
        Store::open(dir.db_path()).expect("open")
    }

    #[test]
    fn events_come_back_oldest_first_and_keep_their_data() {
        let dir = TestDir::new();
        let store = open(&dir);

        store
            .insert_agent_event(&AgentEvent::new("prompt", "triage this").in_session("s1"))
            .expect("first");
        store
            .insert_agent_event(
                &AgentEvent::new("tool_ok", "jsscan_scans_list")
                    .in_session("s1")
                    .with_data(serde_json::json!({"ms": 12})),
            )
            .expect("second");

        let events = store.list_agent_events(10).expect("list");
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0].kind, "prompt",
            "the newest window is chronological"
        );
        assert_eq!(events[1].data, Some(serde_json::json!({"ms": 12})));
        assert_eq!(events[0].data, Some(serde_json::json!({})));
        assert!(!events[0].ts.is_empty(), "an insert stamps a timestamp");
    }

    #[test]
    fn the_cap_prunes_old_rows_on_insert() {
        let dir = TestDir::new();
        let store = open(&dir);
        for index in 0..4 {
            store
                .insert_agent_event_capped(&AgentEvent::new("tool_ok", &format!("call-{index}")), 2)
                .expect("insert");
        }
        let events = store.list_agent_events(10).expect("list");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].msg, "call-2");
        assert_eq!(events[1].msg, "call-3");
    }

    #[test]
    fn clearing_one_session_leaves_the_others() {
        let dir = TestDir::new();
        let store = open(&dir);
        store
            .insert_agent_event(&AgentEvent::new("prompt", "a").in_session("s1"))
            .expect("a");
        store
            .insert_agent_event(&AgentEvent::new("prompt", "b").in_session("s2"))
            .expect("b");

        assert_eq!(store.clear_agent_events("s1").expect("clear"), 1);
        let left = store.list_agent_events(10).expect("list");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].session_id, "s2");

        assert_eq!(store.clear_agent_events("").expect("clear all"), 1);
        assert!(store.list_agent_events(10).expect("list").is_empty());
    }
}
