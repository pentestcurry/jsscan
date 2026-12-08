//! The agent's supervision state: heartbeats, the derived dashboard snapshot, and the
//! model switch.
//!
//! Ported from `handlers_agent.go` and `handlers_agent_model.go`. The extension reports
//! every ten seconds; three missed ticks mean the session is gone, so freshness is derived
//! from the server clock rather than trusted from the payload. The armed window is the one
//! clock value that comes from the client, and it is only honoured when it parses.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// How long a heartbeat keeps its session "connected".
pub const AGENT_STALE_AFTER: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentHeartbeat {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub policy_loaded: bool,
    #[serde(default)]
    pub policy_hash: String,
    #[serde(default)]
    pub policy_domain: String,
    #[serde(default)]
    pub scope_in: Vec<String>,
    #[serde(default)]
    pub scope_out: Vec<String>,
    #[serde(default)]
    pub manual_only: bool,
    #[serde(default)]
    pub allow_scan_start: bool,
    /// RFC3339; empty means disarmed.
    #[serde(default)]
    pub armed_until: String,
    #[serde(default)]
    pub busy: bool,
    #[serde(default)]
    pub cwd: String,
}

#[derive(Debug, Default)]
pub struct AgentState {
    last: AgentHeartbeat,
    last_seen: Option<Instant>,
    last_seen_text: String,
}

impl AgentState {
    pub fn record(&mut self, heartbeat: AgentHeartbeat, now: Instant) {
        self.last = heartbeat;
        self.last_seen = Some(now);
        self.last_seen_text = format_rfc3339(now_unix());
    }

    /// Whether a heartbeat arrived inside the freshness window.
    pub fn connected(&self, now: Instant) -> bool {
        self.last_seen
            .is_some_and(|seen| now.duration_since(seen) <= AGENT_STALE_AFTER)
    }

    /// The hash the extension last reported, empty when it never loaded a policy.
    pub fn policy_hash(&self) -> String {
        self.last.policy_hash.clone()
    }

    /// Render the state for the dashboard, deriving freshness and the armed countdown from
    /// the server clock.
    pub fn snapshot(&self, now: Instant) -> Value {
        let connected = self
            .last_seen
            .is_some_and(|seen| now.duration_since(seen) <= AGENT_STALE_AFTER);
        let seconds_ago = self
            .last_seen
            .map(|seen| now.duration_since(seen).as_secs() as i64)
            .unwrap_or(0);

        let mut armed = false;
        let mut armed_seconds_left = 0i64;
        if let Some(until) = parse_rfc3339(&self.last.armed_until) {
            let remaining = until - now_unix();
            if remaining > 0 {
                armed = true;
                armed_seconds_left = remaining;
            }
        }

        json!({
            "connected": connected,
            "stale_after_sec": AGENT_STALE_AFTER.as_secs(),
            "last_seen": self.last_seen_text,
            "last_seen_sec_ago": seconds_ago,
            "session_id": self.last.session_id,
            "policy_loaded": self.last.policy_loaded,
            "policy_hash": self.last.policy_hash,
            "policy_domain": self.last.policy_domain,
            "scope_in": self.last.scope_in,
            "scope_out": self.last.scope_out,
            "manual_only": self.last.manual_only,
            "allow_scan_start": self.last.allow_scan_start,
            "armed": armed,
            "armed_until": self.last.armed_until,
            "armed_seconds_left": armed_seconds_left,
            "busy": self.last.busy,
            "cwd": self.last.cwd,
        })
    }
}

/// Shared state the handlers read and update.
pub type SharedAgentState = std::sync::Arc<Mutex<AgentState>>;

pub fn shared() -> SharedAgentState {
    std::sync::Arc::new(Mutex::new(AgentState::default()))
}

/// Trim, cap and validate a heartbeat the way Go's handler does: an unparsable armed time
/// reads as disarmed, and every free-text field is bounded.
pub fn sanitise(mut heartbeat: AgentHeartbeat) -> AgentHeartbeat {
    heartbeat.session_id = trim_chars(&heartbeat.session_id, 64);
    heartbeat.policy_hash = trim_chars(&heartbeat.policy_hash, 64);
    heartbeat.policy_domain = trim_chars(&heartbeat.policy_domain, 255);
    heartbeat.cwd = trim_chars(&heartbeat.cwd, 512);
    heartbeat.scope_in = trim_patterns(&heartbeat.scope_in);
    heartbeat.scope_out = trim_patterns(&heartbeat.scope_out);
    if !heartbeat.armed_until.is_empty() && parse_rfc3339(&heartbeat.armed_until).is_none() {
        heartbeat.armed_until.clear();
    }
    heartbeat
}

fn trim_patterns(patterns: &[String]) -> Vec<String> {
    patterns
        .iter()
        .take(100)
        .map(|pattern| trim_chars(pattern, 255))
        .collect()
}

pub fn trim_chars(value: &str, max: usize) -> String {
    let value = value.trim();
    let mut chars: Vec<char> = value.chars().collect();
    if chars.len() <= max {
        return value.to_string();
    }
    chars.truncate(max);
    let mut out: String = chars.into_iter().collect();
    out.push('…');
    out
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// `YYYY-MM-DDTHH:MM:SSZ` — the shape both Go's RFC3339 formatting and the extension use.
pub fn format_rfc3339(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let rest = epoch.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` (and a fraction) to epoch seconds.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, time) = text.split_once('T').or_else(|| text.split_once('t'))?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time = time.trim_end_matches('Z').trim_end_matches('z');
    let time = time.split(['+', '-']).next().unwrap_or(time);
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let seconds: f64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || !(0..=23).contains(&hour) || !(0..=59).contains(&minute) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + seconds as i64)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The wire shape of the model selection, as `pimodel::current` renders it.
#[derive(Debug, Serialize)]
pub struct SelectionPayload {
    #[serde(flatten)]
    pub selection: jsscan_pimodel::Selection,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_state_is_disconnected() {
        let state = AgentState::default();
        let snapshot = state.snapshot(Instant::now());
        assert_eq!(snapshot["connected"], false);
        assert_eq!(snapshot["last_seen"], "");
        assert_eq!(snapshot["armed"], false);
        assert_eq!(snapshot["stale_after_sec"], 30);
    }

    #[test]
    fn a_heartbeat_connects_and_carries_its_fields() {
        let mut state = AgentState::default();
        state.record(
            sanitise(AgentHeartbeat {
                session_id: "  s1  ".into(),
                policy_hash: "abc".into(),
                scope_in: vec!["*.a.test".into()],
                manual_only: true,
                ..AgentHeartbeat::default()
            }),
            Instant::now(),
        );
        let snapshot = state.snapshot(Instant::now());
        assert_eq!(snapshot["connected"], true);
        assert_eq!(snapshot["session_id"], "s1");
        assert_eq!(snapshot["scope_in"], json!(["*.a.test"]));
        assert_eq!(snapshot["manual_only"], true);
        assert!(snapshot["last_seen"].as_str().expect("time").ends_with('Z'));
    }

    #[test]
    fn an_unparsable_armed_time_reads_as_disarmed() {
        let sanitised = sanitise(AgentHeartbeat {
            armed_until: "not a time".into(),
            ..AgentHeartbeat::default()
        });
        assert_eq!(sanitised.armed_until, "");
    }

    #[test]
    fn an_armed_window_counts_down_on_the_server_clock() {
        let until = now_unix() + 120;
        let mut state = AgentState::default();
        state.record(
            sanitise(AgentHeartbeat {
                armed_until: format_rfc3339(until),
                ..AgentHeartbeat::default()
            }),
            Instant::now(),
        );
        let snapshot = state.snapshot(Instant::now());
        assert_eq!(snapshot["armed"], true);
        let left = snapshot["armed_seconds_left"].as_i64().expect("seconds");
        assert!((115..=121).contains(&left), "{left}");
    }

    #[test]
    fn rfc3339_round_trips() {
        let epoch = 1_700_000_000;
        assert_eq!(format_rfc3339(epoch), "2023-11-14T22:13:20Z");
        assert_eq!(parse_rfc3339("2023-11-14T22:13:20Z"), Some(epoch));
        assert_eq!(parse_rfc3339("2023-11-14T22:13:20.500Z"), Some(epoch));
        assert_eq!(parse_rfc3339("garbage"), None);
    }

    #[test]
    fn trimming_marks_a_cut_so_a_reader_knows_it_is_partial() {
        let long = "a".repeat(80);
        let trimmed = trim_chars(&long, 64);
        assert_eq!(trimmed.chars().count(), 65);
        assert!(trimmed.ends_with('…'));
    }
}
