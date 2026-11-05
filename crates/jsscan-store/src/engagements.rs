//! VAPT engagements, hypotheses and the assistant's budget/cache ledger.
//!
//! An engagement is the long-lived object the assistant reasons over: it links the
//! discovery and deep-scan runs, owns the operator's scope decision, and records the
//! token budget. Hypotheses are per host and carry a fingerprint; the fingerprint is
//! also the key into `hypothesis_cache`, so the same service on ten hosts costs one
//! reasoning pass and nine cache hits.

use anyhow::Result;
use jsscan_core::timeutil::now_rfc3339_nano;
use rusqlite::OptionalExtension;

use crate::store::Store;
use crate::text::read_text;

/// A fresh audit-event id. `/dev/urandom` is the only randomness std can reach;
/// when it is unavailable the fallback is time plus pid, which is unique enough
/// for an audit id and never used as a secret.
pub(crate) fn audit_id() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        return bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let seed = format!("{nanos}-{}", std::process::id());
    for (index, byte) in seed.bytes().enumerate() {
        bytes[index % 16] ^= byte;
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One assessment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engagement {
    pub id: String,
    pub name: String,
    pub cidr: String,
    pub iface: String,
    pub authorization: String,
    /// The normalized scope spec as JSON (`{"cidrs":[],"hosts":[],"excluded":[]}`).
    /// Empty means "the engagement CIDR".
    pub scope_json: String,
    pub token_budget: i64,
    pub tokens_used: i64,
    pub cache_hits: i64,
    pub status: String,
    pub created_at: String,
    /// The compiled knowledge pack this engagement is pinned to; empty for legacy rows.
    pub knowledge_version: String,
    /// Filled by the read methods; not a stored column.
    pub hypothesis_count: i64,
    /// Confirmed findings, filled by the read methods.
    pub finding_count: i64,
    /// Assistant ledger totals, filled by the read methods.
    pub assistant_calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub context_tokens: i64,
}

/// One assistant hypothesis, attached to a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hypothesis {
    pub id: String,
    pub engagement_id: String,
    pub host: String,
    pub claim: String,
    pub rationale: String,
    pub confidence: String,
    pub severity: String,
    pub status: String,
    pub fingerprint: String,
    pub check_action: String,
    pub created_at: String,
    pub updated_at: String,
    pub port: i64,
    /// `tcp` or `udp`; host-level hypotheses use `host`.
    pub proto: String,
    pub service: String,
    pub check_id: String,
    pub check_class: String,
    pub check_status: String,
    pub check_result: String,
}

/// One executed safe check, kept as the audit record.
///
/// Append-only: the table carries triggers that abort UPDATE/DELETE, so history
/// cannot be silently rewritten. `actor` is who authorised the run and
/// `authorization` is the authorization text in force when it executed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagementCheck {
    pub id: String,
    pub engagement_id: String,
    pub hypothesis_id: String,
    pub host: String,
    pub action: String,
    pub class: String,
    pub status: String,
    pub command: String,
    pub output: String,
    pub parsed: String,
    pub error: String,
    pub actor: String,
    pub authorization: String,
    pub started_at: String,
    pub finished_at: String,
}

/// One append-only audit event for an engagement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub id: String,
    pub engagement_id: String,
    pub kind: String,
    pub actor: String,
    pub detail_json: String,
    pub created_at: String,
}

/// One confirmed finding, derived from a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagementFinding {
    pub id: String,
    pub engagement_id: String,
    pub hypothesis_id: String,
    pub host: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    /// `finding` for actionable risk, `observation` for discovery/inventory evidence.
    pub kind: String,
    pub port: i64,
    pub proto: String,
    pub service: String,
    pub check_id: String,
    pub confidence: String,
    /// Human summary; `evidence` keeps the raw tool output.
    pub summary: String,
    pub evidence: String,
    pub remediation: String,
    pub created_at: String,
    pub updated_at: String,
}

/// One assistant invocation. The rules engine records `model = "rules"` with zero
/// tokens; an LLM run records its real usage. The budget meter reads this ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantRun {
    pub id: String,
    pub engagement_id: String,
    pub model: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_hits: i64,
    pub escalations: i64,
    pub note: String,
    pub purpose: String,
    pub context_tokens: i64,
    pub created_at: String,
}

/// A reusable hypothesis template keyed by a service/rule fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedHypothesis {
    pub fingerprint: String,
    pub claim: String,
    pub rationale: String,
    pub confidence: String,
    pub severity: String,
    pub check_action: String,
    pub check_id: String,
    pub check_class: String,
    pub hits: i64,
    pub created_at: String,
}

fn row_to_engagement(row: &rusqlite::Row<'_>) -> rusqlite::Result<Engagement> {
    Ok(Engagement {
        id: read_text(row, 0)?,
        name: read_text(row, 1)?,
        cidr: read_text(row, 2)?,
        iface: read_text(row, 3)?,
        authorization: read_text(row, 4)?,
        scope_json: read_text(row, 17)?,
        token_budget: row.get(5)?,
        tokens_used: row.get(6)?,
        cache_hits: row.get(7)?,
        status: read_text(row, 8)?,
        created_at: read_text(row, 9)?,
        knowledge_version: read_text(row, 16)?,
        hypothesis_count: row.get(10)?,
        finding_count: row.get(11)?,
        assistant_calls: row.get(12)?,
        input_tokens: row.get(13)?,
        output_tokens: row.get(14)?,
        context_tokens: row.get(15)?,
    })
}

/// The engagement projection shared by every list read. Keep the column order in
/// step with [`row_to_engagement`]; duplicating it is how the two drift.
const ENGAGEMENT_ROWS: &str =
    "SELECT e.id, e.name, e.cidr, e.iface, e.authorization, e.token_budget,
            e.tokens_used, e.cache_hits, e.status, e.created_at,
            (SELECT COUNT(*) FROM engagement_hypotheses h
              WHERE h.engagement_id=e.id
                AND (h.check_id = ''
                     OR h.check_id NOT IN ('service-exposed','service-connect')
                     OR NOT EXISTS (
                       SELECT 1 FROM engagement_hypotheses s
                       WHERE s.engagement_id=h.engagement_id
                         AND s.host=h.host AND s.port=h.port
                         AND s.check_id != ''
                         AND s.check_id NOT IN ('service-exposed','service-connect')
                     ))),
            (SELECT COUNT(*) FROM engagement_findings f
              WHERE f.engagement_id=e.id),
            (SELECT COUNT(*) FROM engagement_assistant_runs ar
              WHERE ar.engagement_id=e.id),
            (SELECT COALESCE(SUM(ar.input_tokens),0)
              FROM engagement_assistant_runs ar WHERE ar.engagement_id=e.id),
            (SELECT COALESCE(SUM(ar.output_tokens),0)
              FROM engagement_assistant_runs ar WHERE ar.engagement_id=e.id),
            (SELECT COALESCE(SUM(ar.context_tokens),0)
              FROM engagement_assistant_runs ar WHERE ar.engagement_id=e.id),
            e.knowledge_version, e.scope_json
     FROM engagements e";

impl Store {
    /// Insert a new engagement. The id is owned by the caller.
    pub fn create_engagement(&self, engagement: &Engagement) -> Result<()> {
        self.db().execute(
            "INSERT INTO engagements
               (id, name, cidr, iface, authorization, token_budget, tokens_used,
                cache_hits, status, created_at, knowledge_version, scope_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            rusqlite::params![
                engagement.id,
                engagement.name,
                engagement.cidr,
                engagement.iface,
                engagement.authorization,
                engagement.token_budget,
                engagement.tokens_used,
                engagement.cache_hits,
                engagement.status,
                engagement.created_at,
                engagement.knowledge_version,
                engagement.scope_json,
            ],
        )?;
        Ok(())
    }

    /// One engagement, or `None`.
    pub fn get_engagement(&self, id: &str) -> Result<Option<Engagement>> {
        let conn = self.read_db();
        let row = conn
            .query_row(
                "SELECT e.id, e.name, e.cidr, e.iface, e.authorization, e.token_budget,
                        e.tokens_used, e.cache_hits, e.status, e.created_at,
                        (SELECT COUNT(*) FROM engagement_hypotheses h
                          WHERE h.engagement_id=e.id
                            AND (h.check_id = ''
                                 OR h.check_id NOT IN ('service-exposed','service-connect')
                                 OR NOT EXISTS (
                                   SELECT 1 FROM engagement_hypotheses s
                                   WHERE s.engagement_id=h.engagement_id
                                     AND s.host=h.host AND s.port=h.port
                                     AND s.check_id != ''
                                     AND s.check_id NOT IN ('service-exposed','service-connect')
                                 ))),
                        (SELECT COUNT(*) FROM engagement_findings f
                          WHERE f.engagement_id=e.id),
                        (SELECT COUNT(*) FROM engagement_assistant_runs ar
                          WHERE ar.engagement_id=e.id),
                        (SELECT COALESCE(SUM(ar.input_tokens),0)
                          FROM engagement_assistant_runs ar WHERE ar.engagement_id=e.id),
                        (SELECT COALESCE(SUM(ar.output_tokens),0)
                          FROM engagement_assistant_runs ar WHERE ar.engagement_id=e.id),
                        (SELECT COALESCE(SUM(ar.context_tokens),0)
                          FROM engagement_assistant_runs ar WHERE ar.engagement_id=e.id),
                        e.knowledge_version, e.scope_json
                 FROM engagements e WHERE e.id=?1",
                [id],
                row_to_engagement,
            )
            .optional()?;
        Ok(row)
    }

    /// Engagements, newest first.
    pub fn list_engagements(&self, limit: usize) -> Result<Vec<Engagement>> {
        let limit = if limit == 0 || limit > 200 { 50 } else { limit };
        let conn = self.read_db();
        let mut stmt = conn.prepare(&format!(
            "{ENGAGEMENT_ROWS} ORDER BY e.created_at DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map([limit as i64], row_to_engagement)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Engagements that should have a chain running: authorisation on record and
    /// at least one safe check still unrun. Startup resume uses this rather than a
    /// capped list, so an old engagement is never skipped because it fell past 200.
    pub fn engagements_with_pending_checks(&self) -> Result<Vec<Engagement>> {
        let conn = self.read_db();
        let mut stmt = conn.prepare(&format!(
            "{ENGAGEMENT_ROWS}
             WHERE e.authorization != ''
               AND EXISTS (
                 SELECT 1 FROM engagement_hypotheses h
                 WHERE h.engagement_id=e.id
                   AND h.check_class='safe'
                   AND h.check_status='none'
                   AND h.check_id != ''
                   AND h.status NOT IN ('confirmed','dismissed')
               )
             ORDER BY e.created_at"
        ))?;
        let rows = stmt.query_map([], row_to_engagement)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Insert a hypothesis, ignoring a duplicate `(engagement, host, fingerprint)`.
    /// Returns true when a row was written.
    pub fn add_hypothesis(&self, hypothesis: &Hypothesis) -> Result<bool> {
        let changed = self.db().execute(
            "INSERT OR IGNORE INTO engagement_hypotheses
               (id, engagement_id, host, claim, rationale, confidence, severity,
                status, fingerprint, check_action, port, proto, service, check_id,
                check_class, check_status, check_result, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, ?15, ?16, ?17, ?18, ?19)",
            rusqlite::params![
                hypothesis.id,
                hypothesis.engagement_id,
                hypothesis.host,
                hypothesis.claim,
                hypothesis.rationale,
                hypothesis.confidence,
                hypothesis.severity,
                hypothesis.status,
                hypothesis.fingerprint,
                hypothesis.check_action,
                hypothesis.port,
                if hypothesis.proto.is_empty() {
                    "tcp"
                } else {
                    hypothesis.proto.as_str()
                },
                hypothesis.service,
                hypothesis.check_id,
                hypothesis.check_class,
                hypothesis.check_status,
                hypothesis.check_result,
                hypothesis.created_at,
                hypothesis.updated_at,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Remove a generic service hypothesis only when it has not been acted on.
    /// This is the cleanup path for a catalog-only name superseded by a newer
    /// probe or a specific approach on the same host:port.
    pub fn delete_unused_generic_hypothesis(
        &self,
        engagement_id: &str,
        hypothesis_id: &str,
    ) -> Result<bool> {
        let changed = self.db().execute(
            "DELETE FROM engagement_hypotheses
             WHERE id=?1 AND engagement_id=?2
               AND status='proposed' AND check_status='none'
               AND check_id IN ('service-exposed','service-connect')
               AND NOT EXISTS (
                 SELECT 1 FROM engagement_checks c WHERE c.hypothesis_id=?1
               )
               AND NOT EXISTS (
                 SELECT 1 FROM engagement_findings f WHERE f.hypothesis_id=?1
               )",
            rusqlite::params![hypothesis_id, engagement_id],
        )?;
        Ok(changed > 0)
    }

    /// Every hypothesis of an engagement, stable order for the UI.
    pub fn hypotheses(&self, engagement_id: &str) -> Result<Vec<Hypothesis>> {
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT id, engagement_id, host, claim, rationale, confidence, severity,
                    status, fingerprint, check_action, created_at, updated_at,
                    port, proto, service, check_id, check_class, check_status, check_result
             FROM engagement_hypotheses WHERE engagement_id=?1
             ORDER BY host, created_at",
        )?;
        let rows = stmt.query_map([engagement_id], |row| {
            Ok(Hypothesis {
                id: read_text(row, 0)?,
                engagement_id: read_text(row, 1)?,
                host: read_text(row, 2)?,
                claim: read_text(row, 3)?,
                rationale: read_text(row, 4)?,
                confidence: read_text(row, 5)?,
                severity: read_text(row, 6)?,
                status: read_text(row, 7)?,
                fingerprint: read_text(row, 8)?,
                check_action: read_text(row, 9)?,
                created_at: read_text(row, 10)?,
                updated_at: read_text(row, 11)?,
                port: row.get(12)?,
                proto: read_text(row, 13)?,
                service: read_text(row, 14)?,
                check_id: read_text(row, 15)?,
                check_class: read_text(row, 16)?,
                check_status: read_text(row, 17)?,
                check_result: read_text(row, 18)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Move one hypothesis between `proposed`, `confirmed` and `dismissed`.
    pub fn set_hypothesis_status(&self, id: &str, status: &str) -> Result<bool> {
        let changed = self.db().execute(
            "UPDATE engagement_hypotheses SET status=?1, updated_at=?2 WHERE id=?3",
            rusqlite::params![status, now_rfc3339_nano(), id],
        )?;
        Ok(changed > 0)
    }

    /// Record one assistant invocation.
    pub fn add_assistant_run(&self, run: &AssistantRun) -> Result<()> {
        self.db().execute(
            "INSERT INTO engagement_assistant_runs
               (id, engagement_id, model, input_tokens, output_tokens, cache_hits,
                escalations, note, purpose, context_tokens, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            rusqlite::params![
                run.id,
                run.engagement_id,
                run.model,
                run.input_tokens,
                run.output_tokens,
                run.cache_hits,
                run.escalations,
                run.note,
                run.purpose,
                run.context_tokens,
                run.created_at,
            ],
        )?;
        Ok(())
    }

    /// The most recent assistant invocations of an engagement.
    pub fn assistant_runs(&self, engagement_id: &str, limit: usize) -> Result<Vec<AssistantRun>> {
        let limit = if limit == 0 || limit > 50 { 10 } else { limit };
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT id, engagement_id, model, input_tokens, output_tokens, cache_hits,
                    escalations, note, purpose, context_tokens, created_at
             FROM engagement_assistant_runs WHERE engagement_id=?1
             ORDER BY created_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(rusqlite::params![engagement_id, limit as i64], |row| {
            Ok(AssistantRun {
                id: read_text(row, 0)?,
                engagement_id: read_text(row, 1)?,
                model: read_text(row, 2)?,
                input_tokens: row.get(3)?,
                output_tokens: row.get(4)?,
                cache_hits: row.get(5)?,
                escalations: row.get(6)?,
                note: read_text(row, 7)?,
                purpose: read_text(row, 8)?,
                context_tokens: row.get(9)?,
                created_at: read_text(row, 10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// A cached hypothesis template, or `None`.
    pub fn cached_hypothesis(&self, fingerprint: &str) -> Result<Option<CachedHypothesis>> {
        let conn = self.read_db();
        let row = conn
            .query_row(
                "SELECT fingerprint, claim, rationale, confidence, severity, check_action,
                        hits, created_at, check_id, check_class
                 FROM hypothesis_cache WHERE fingerprint=?1",
                [fingerprint],
                |row| {
                    Ok(CachedHypothesis {
                        fingerprint: read_text(row, 0)?,
                        claim: read_text(row, 1)?,
                        rationale: read_text(row, 2)?,
                        confidence: read_text(row, 3)?,
                        severity: read_text(row, 4)?,
                        check_action: read_text(row, 5)?,
                        hits: row.get(6)?,
                        created_at: read_text(row, 7)?,
                        check_id: read_text(row, 8)?,
                        check_class: read_text(row, 9)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Store a new template. A concurrent writer may have inserted it already;
    /// that is a no-op, not an error.
    pub fn add_cached_hypothesis(&self, cached: &CachedHypothesis) -> Result<()> {
        self.db().execute(
            "INSERT OR IGNORE INTO hypothesis_cache
               (fingerprint, claim, rationale, confidence, severity, check_action,
                hits, created_at, check_id, check_class)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                cached.fingerprint,
                cached.claim,
                cached.rationale,
                cached.confidence,
                cached.severity,
                cached.check_action,
                cached.hits,
                cached.created_at,
                cached.check_id,
                cached.check_class,
            ],
        )?;
        Ok(())
    }

    /// Count one cache hit.
    pub fn bump_cached_hypothesis(&self, fingerprint: &str) -> Result<()> {
        self.db().execute(
            "UPDATE hypothesis_cache SET hits=hits+1 WHERE fingerprint=?1",
            [fingerprint],
        )?;
        Ok(())
    }

    /// Record or replace the authorisation text for an engagement.
    ///
    /// The change and its audit row are one transaction: an authorization that
    /// changes with no trace of the old one is not usable in a report.
    pub fn set_engagement_authorization(&self, id: &str, authorization: &str) -> Result<bool> {
        let mut conn = self.db();
        let previous: Option<String> = conn
            .query_row(
                "SELECT authorization FROM engagements WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(previous) = previous else {
            return Ok(false);
        };
        let transaction = conn.transaction()?;
        transaction.execute(
            "UPDATE engagements SET authorization=?1 WHERE id=?2",
            rusqlite::params![authorization, id],
        )?;
        transaction.execute(
            "INSERT INTO engagement_audit_events
               (id, engagement_id, kind, actor, detail_json, created_at)
             VALUES (?1, ?2, 'authorization_set', 'operator', ?3, ?4)",
            rusqlite::params![
                audit_id(),
                id,
                serde_json::json!({"old": previous, "new": authorization}).to_string(),
                now_rfc3339_nano(),
            ],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// Record the normalized scope spec for an engagement, with its audit row in
    /// the same transaction.
    pub fn set_engagement_scope(&self, id: &str, scope_json: &str, actor: &str) -> Result<bool> {
        let mut conn = self.db();
        let previous: Option<String> = conn
            .query_row(
                "SELECT scope_json FROM engagements WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(previous) = previous else {
            return Ok(false);
        };
        let transaction = conn.transaction()?;
        transaction.execute(
            "UPDATE engagements SET scope_json=?1 WHERE id=?2",
            rusqlite::params![scope_json, id],
        )?;
        transaction.execute(
            "INSERT INTO engagement_audit_events
               (id, engagement_id, kind, actor, detail_json, created_at)
             VALUES (?1, ?2, 'scope_set', ?3, ?4, ?5)",
            rusqlite::params![
                audit_id(),
                id,
                actor,
                serde_json::json!({"old": previous, "new": scope_json}).to_string(),
                now_rfc3339_nano(),
            ],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// The only writer of audit events. Every authorization/scope/check/rejection
    /// this server makes goes through here so the trail is complete by construction.
    pub fn record_audit_event(&self, event: &AuditEvent) -> Result<()> {
        self.db().execute(
            "INSERT INTO engagement_audit_events
               (id, engagement_id, kind, actor, detail_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                event.id,
                event.engagement_id,
                event.kind,
                event.actor,
                event.detail_json,
                event.created_at,
            ],
        )?;
        Ok(())
    }

    /// The audit trail of an engagement, oldest first — it reads forward.
    pub fn audit_events(&self, engagement_id: &str) -> Result<Vec<AuditEvent>> {
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT id, engagement_id, kind, actor, detail_json, created_at
               FROM engagement_audit_events WHERE engagement_id=?1
              ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([engagement_id], |row| {
            Ok(AuditEvent {
                id: read_text(row, 0)?,
                engagement_id: read_text(row, 1)?,
                kind: read_text(row, 2)?,
                actor: read_text(row, 3)?,
                detail_json: read_text(row, 4)?,
                created_at: read_text(row, 5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Backfill the target/action metadata on a hypothesis that pre-dates P1.
    #[allow(clippy::too_many_arguments)]
    pub fn refresh_hypothesis_meta(
        &self,
        engagement_id: &str,
        host: &str,
        fingerprint: &str,
        port: i64,
        proto: &str,
        service: &str,
        check_id: &str,
        check_class: &str,
        check_action: &str,
    ) -> Result<()> {
        self.db().execute(
            "UPDATE engagement_hypotheses
             SET port=?1, proto=?2, service=?3, check_id=?4, check_class=?5, check_action=?6,
                 updated_at=?7
             WHERE engagement_id=?8 AND host=?9 AND fingerprint=?10",
            rusqlite::params![
                port,
                if proto.is_empty() { "tcp" } else { proto },
                service,
                check_id,
                check_class,
                check_action,
                now_rfc3339_nano(),
                engagement_id,
                host,
                fingerprint,
            ],
        )?;
        Ok(())
    }

    /// Record the latest check status and verdict for a hypothesis.
    pub fn set_hypothesis_check(&self, id: &str, status: &str, result: &str) -> Result<()> {
        self.db().execute(
            "UPDATE engagement_hypotheses SET check_status=?1, check_result=?2, updated_at=?3
             WHERE id=?4",
            rusqlite::params![status, result, now_rfc3339_nano(), id],
        )?;
        Ok(())
    }

    /// Clear checks left `running` by a process that died mid-queue. The queue
    /// itself is in memory, so no worker exists after a restart.
    /// A safe check that was running when the process died has no partial
    /// result worth keeping, and leaving it `error` makes the resumed chain
    /// skip it. Put it back to `none` so the chain retries it; the audit row in
    /// `engagement_checks` still records the interrupted attempt.
    pub fn recover_interrupted_checks(&self) -> Result<usize> {
        let changed = self.db().execute(
            "UPDATE engagement_hypotheses
             SET check_status='none', check_result='', updated_at=?1
             WHERE check_status='running'",
            rusqlite::params![now_rfc3339_nano()],
        )?;
        Ok(changed)
    }

    /// Append one executed check to the audit history.
    ///
    /// There is deliberately no UPDATE/DELETE for this table: the schema carries
    /// triggers that abort them, so an audit row cannot be edited or removed
    /// even by a later edit in this file.
    pub fn add_engagement_check(&self, check: &EngagementCheck) -> Result<()> {
        self.db().execute(
            "INSERT INTO engagement_checks
               (id, engagement_id, hypothesis_id, host, action, class, status, command,
                output, parsed, error, started_at, finished_at, actor, authorization)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            rusqlite::params![
                check.id,
                check.engagement_id,
                check.hypothesis_id,
                check.host,
                check.action,
                check.class,
                check.status,
                check.command,
                check.output,
                check.parsed,
                check.error,
                check.started_at,
                check.finished_at,
                check.actor,
                check.authorization,
            ],
        )?;
        Ok(())
    }

    /// The most recent checks of an engagement (newest first).
    pub fn engagement_checks(
        &self,
        engagement_id: &str,
        limit: usize,
    ) -> Result<Vec<EngagementCheck>> {
        let limit = if limit == 0 || limit > 200 { 50 } else { limit };
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT id, engagement_id, hypothesis_id, host, action, class, status,
                    command, output, parsed, error, started_at, finished_at, actor, authorization
             FROM engagement_checks WHERE engagement_id=?1
             ORDER BY started_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(rusqlite::params![engagement_id, limit as i64], |row| {
            Ok(EngagementCheck {
                id: read_text(row, 0)?,
                engagement_id: read_text(row, 1)?,
                hypothesis_id: read_text(row, 2)?,
                host: read_text(row, 3)?,
                action: read_text(row, 4)?,
                class: read_text(row, 5)?,
                status: read_text(row, 6)?,
                command: read_text(row, 7)?,
                output: read_text(row, 8)?,
                parsed: read_text(row, 9)?,
                error: read_text(row, 10)?,
                started_at: read_text(row, 11)?,
                finished_at: read_text(row, 12)?,
                actor: read_text(row, 13)?,
                authorization: read_text(row, 14)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Insert or refresh the finding that belongs to a hypothesis.
    pub fn upsert_finding(&self, finding: &EngagementFinding) -> Result<()> {
        self.db().execute(
            "INSERT INTO engagement_findings
               (id, engagement_id, hypothesis_id, host, title, severity, status,
                kind, port, proto, service, check_id, confidence, summary,
                evidence, remediation, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                     ?15, ?16, ?17, ?18)
             ON CONFLICT(engagement_id, hypothesis_id) DO UPDATE SET
               title=excluded.title, severity=excluded.severity, status=excluded.status,
               kind=excluded.kind, port=excluded.port, proto=excluded.proto,
               service=excluded.service, check_id=excluded.check_id,
               confidence=excluded.confidence, summary=excluded.summary,
               evidence=excluded.evidence, remediation=excluded.remediation,
               updated_at=excluded.updated_at",
            rusqlite::params![
                finding.id,
                finding.engagement_id,
                finding.hypothesis_id,
                finding.host,
                finding.title,
                finding.severity,
                finding.status,
                finding.kind,
                finding.port,
                finding.proto,
                finding.service,
                finding.check_id,
                finding.confidence,
                finding.summary,
                finding.evidence,
                finding.remediation,
                finding.created_at,
                finding.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Change one finding's status (`open`/`resolved`).
    pub fn set_finding_status(
        &self,
        engagement_id: &str,
        finding_id: &str,
        status: &str,
    ) -> Result<bool> {
        let changed = self.db().execute(
            "UPDATE engagement_findings SET status=?1, updated_at=?2
             WHERE engagement_id=?3 AND id=?4",
            rusqlite::params![status, now_rfc3339_nano(), engagement_id, finding_id],
        )?;
        Ok(changed > 0)
    }

    /// Resolve every finding attached to a hypothesis (used when a retest is negative).
    pub fn resolve_findings_for_hypothesis(
        &self,
        engagement_id: &str,
        hypothesis_id: &str,
        status: &str,
    ) -> Result<usize> {
        let changed = self.db().execute(
            "UPDATE engagement_findings SET status=?1, updated_at=?2
             WHERE engagement_id=?3 AND hypothesis_id=?4",
            rusqlite::params![status, now_rfc3339_nano(), engagement_id, hypothesis_id],
        )?;
        Ok(changed)
    }

    /// Findings of an engagement.
    pub fn findings(&self, engagement_id: &str) -> Result<Vec<EngagementFinding>> {
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT id, engagement_id, hypothesis_id, host, title, severity, status,
                    kind, port, proto, service, check_id, confidence, summary,
                    evidence, remediation, created_at, updated_at
             FROM engagement_findings WHERE engagement_id=?1
             ORDER BY host, created_at",
        )?;
        let rows = stmt.query_map([engagement_id], |row| {
            Ok(EngagementFinding {
                id: read_text(row, 0)?,
                engagement_id: read_text(row, 1)?,
                hypothesis_id: read_text(row, 2)?,
                host: read_text(row, 3)?,
                title: read_text(row, 4)?,
                severity: read_text(row, 5)?,
                status: read_text(row, 6)?,
                kind: read_text(row, 7)?,
                port: row.get(8)?,
                proto: read_text(row, 9)?,
                service: read_text(row, 10)?,
                check_id: read_text(row, 11)?,
                confidence: read_text(row, 12)?,
                summary: read_text(row, 13)?,
                evidence: read_text(row, 14)?,
                remediation: read_text(row, 15)?,
                created_at: read_text(row, 16)?,
                updated_at: read_text(row, 17)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Add to the engagement's assistant ledger. The budget itself is enforced by
    /// the caller; this records what was spent.
    pub fn add_engagement_usage(
        &self,
        engagement_id: &str,
        tokens: i64,
        cache_hits: i64,
    ) -> Result<()> {
        self.db().execute(
            "UPDATE engagements
             SET tokens_used=tokens_used+?1, cache_hits=cache_hits+?2
             WHERE id=?3",
            rusqlite::params![tokens, cache_hits, engagement_id],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    #[test]
    fn engagement_hypothesis_cache_and_usage_round_trip() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let stamp = now_rfc3339_nano();
        let engagement = Engagement {
            id: "e1".into(),
            name: "lab".into(),
            cidr: "192.168.1.0/24".into(),
            iface: "eth0".into(),
            authorization: "signed".into(),
            scope_json: String::new(),
            token_budget: 20_000,
            tokens_used: 0,
            cache_hits: 0,
            status: "open".into(),
            created_at: stamp.clone(),
            knowledge_version: "test".into(),
            hypothesis_count: 0,
            finding_count: 0,
            assistant_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            context_tokens: 0,
        };
        store.create_engagement(&engagement).expect("create");

        let cached = CachedHypothesis {
            fingerprint: "fp1".into(),
            claim: "SMB signing may not be required on {ip}".into(),
            rationale: "SMB is reachable.".into(),
            confidence: "medium".into(),
            severity: "high".into(),
            check_action: "nmap --script smb2-security-mode {ip}".into(),
            check_id: "smb2-security-mode".into(),
            check_class: "safe".into(),
            hits: 0,
            created_at: stamp.clone(),
        };
        store.add_cached_hypothesis(&cached).expect("cache");
        assert!(store.cached_hypothesis("fp1").expect("read").is_some());
        store.bump_cached_hypothesis("fp1").expect("hit");

        let hypothesis = Hypothesis {
            id: "h1".into(),
            engagement_id: "e1".into(),
            host: "192.168.1.10".into(),
            claim: "SMB signing may not be required on 192.168.1.10".into(),
            rationale: "SMB is reachable.".into(),
            confidence: "medium".into(),
            severity: "high".into(),
            status: "proposed".into(),
            fingerprint: "fp1".into(),
            check_action: "nmap --script smb2-security-mode 192.168.1.10".into(),
            created_at: stamp.clone(),
            updated_at: stamp.clone(),
            port: 445,
            proto: "tcp".into(),
            service: "microsoft-ds".into(),
            check_id: "smb2-security-mode".into(),
            check_class: "safe".into(),
            check_status: "none".into(),
            check_result: String::new(),
        };
        assert!(store.add_hypothesis(&hypothesis).expect("hypothesis"));
        assert!(
            !store.add_hypothesis(&hypothesis).expect("duplicate"),
            "the host+fingerprint pair is unique"
        );
        assert_eq!(store.hypotheses("e1").expect("hypotheses").len(), 1);
        assert!(store
            .set_hypothesis_status("h1", "confirmed")
            .expect("status"));

        store
            .add_assistant_run(&AssistantRun {
                id: "a1".into(),
                engagement_id: "e1".into(),
                model: "rules".into(),
                input_tokens: 0,
                output_tokens: 0,
                cache_hits: 1,
                escalations: 0,
                note: "deterministic".into(),
                purpose: "analyze".into(),
                context_tokens: 100,
                created_at: stamp.clone(),
            })
            .expect("assistant run");
        assert_eq!(store.assistant_runs("e1", 10).expect("runs").len(), 1);
        let metered = store.get_engagement("e1").expect("get").expect("found");
        assert_eq!(metered.assistant_calls, 1);
        assert_eq!(metered.input_tokens, 0);
        assert_eq!(metered.output_tokens, 0);
        assert_eq!(metered.context_tokens, 100);

        store.add_engagement_usage("e1", 0, 1).expect("usage");
        let loaded = store.get_engagement("e1").expect("get").expect("found");
        assert_eq!(loaded.cache_hits, 1);
        assert_eq!(loaded.hypothesis_count, 1);
        assert_eq!(loaded.token_budget, 20_000);
        assert_eq!(store.list_engagements(10).expect("list").len(), 1);

        store
            .add_engagement_check(&EngagementCheck {
                id: "c1".into(),
                engagement_id: "e1".into(),
                hypothesis_id: "h1".into(),
                host: "192.168.1.10".into(),
                action: "smb-signing".into(),
                class: "safe".into(),
                status: "done".into(),
                command: "nmap --script smb2-security-mode".into(),
                output: "signing required".into(),
                parsed: "{}".into(),
                error: String::new(),
                actor: "operator".into(),
                authorization: "signed".into(),
                started_at: stamp.clone(),
                finished_at: stamp.clone(),
            })
            .expect("check");
        assert_eq!(store.engagement_checks("e1", 10).expect("checks").len(), 1);

        let finding = EngagementFinding {
            id: "f1".into(),
            engagement_id: "e1".into(),
            hypothesis_id: "h1".into(),
            host: "192.168.1.10".into(),
            title: "SMB signing is not required".into(),
            severity: "high".into(),
            status: "open".into(),
            kind: "finding".into(),
            port: 445,
            proto: "tcp".into(),
            service: "microsoft-ds".into(),
            check_id: "smb2-security-mode".into(),
            confidence: "medium".into(),
            summary: "Signing is disabled.".into(),
            evidence: "signing: disabled".into(),
            remediation: "Require signing.".into(),
            created_at: stamp.clone(),
            updated_at: stamp.clone(),
        };
        store.upsert_finding(&finding).expect("finding");
        store.upsert_finding(&finding).expect("finding upsert");
        assert_eq!(store.findings("e1").expect("findings").len(), 1);
        assert_eq!(
            store
                .get_engagement("e1")
                .expect("get")
                .expect("found")
                .finding_count,
            1
        );
    }

    #[test]
    fn pending_chain_engagements_require_authorization_and_an_unrun_check() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let stamp = now_rfc3339_nano();
        let engagement = |id: &str, authorization: &str| Engagement {
            id: id.into(),
            name: "lab".into(),
            cidr: "192.168.1.0/24".into(),
            iface: "eth0".into(),
            authorization: authorization.into(),
            scope_json: String::new(),
            token_budget: 20_000,
            tokens_used: 0,
            cache_hits: 0,
            status: "open".into(),
            created_at: stamp.clone(),
            knowledge_version: "test".into(),
            hypothesis_count: 0,
            finding_count: 0,
            assistant_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            context_tokens: 0,
        };
        let hypothesis =
            |engagement: &str, status: &str, class: &str, check_status: &str, check_id: &str| {
                Hypothesis {
                    id: format!("{engagement}-h"),
                    engagement_id: engagement.into(),
                    host: "192.168.1.10".into(),
                    claim: "check".into(),
                    rationale: "why".into(),
                    confidence: "medium".into(),
                    severity: "high".into(),
                    status: status.into(),
                    fingerprint: "fp".into(),
                    check_action: "action".into(),
                    created_at: stamp.clone(),
                    updated_at: stamp.clone(),
                    port: 445,
                    proto: "tcp".into(),
                    service: "microsoft-ds".into(),
                    check_id: check_id.into(),
                    check_class: class.into(),
                    check_status: check_status.into(),
                    check_result: String::new(),
                }
            };

        for (id, auth) in [("e1", "signed"), ("e2", ""), ("e3", "signed")] {
            store.create_engagement(&engagement(id, auth)).expect("eng");
        }
        store
            .add_hypothesis(&hypothesis("e1", "proposed", "safe", "none", "smb2"))
            .expect("e1 row");
        store
            .add_hypothesis(&hypothesis("e2", "proposed", "safe", "none", "smb2"))
            .expect("e2 row");
        store
            .add_hypothesis(&hypothesis("e3", "proposed", "safe", "done", "smb2"))
            .expect("e3 row");

        let pending = store.engagements_with_pending_checks().expect("pending");
        assert_eq!(
            pending.len(),
            1,
            "only e1 is authorised with an unrun check"
        );
        assert_eq!(pending[0].id, "e1");
    }

    #[test]
    fn recover_interrupted_checks_requeues_running_rows() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let stamp = now_rfc3339_nano();
        store
            .create_engagement(&Engagement {
                id: "e1".into(),
                name: "lab".into(),
                cidr: "192.168.1.0/24".into(),
                iface: "eth0".into(),
                authorization: "signed".into(),
                scope_json: String::new(),
                token_budget: 20_000,
                tokens_used: 0,
                cache_hits: 0,
                status: "open".into(),
                created_at: stamp.clone(),
                knowledge_version: "test".into(),
                hypothesis_count: 0,
                finding_count: 0,
                assistant_calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                context_tokens: 0,
            })
            .expect("create");
        store
            .add_hypothesis(&Hypothesis {
                id: "h1".into(),
                engagement_id: "e1".into(),
                host: "192.168.1.10".into(),
                claim: "check".into(),
                rationale: "why".into(),
                confidence: "medium".into(),
                severity: "high".into(),
                status: "proposed".into(),
                fingerprint: "fp1".into(),
                check_action: "action".into(),
                created_at: stamp.clone(),
                updated_at: stamp.clone(),
                port: 445,
                proto: "tcp".into(),
                service: "microsoft-ds".into(),
                check_id: "smb2-security-mode".into(),
                check_class: "safe".into(),
                check_status: "none".into(),
                check_result: String::new(),
            })
            .expect("hypothesis");
        store
            .set_hypothesis_check("h1", "running", "")
            .expect("running");

        assert_eq!(store.recover_interrupted_checks().expect("recover"), 1);
        let row = &store.hypotheses("e1").expect("hypotheses")[0];
        assert_eq!(row.check_status, "none", "requeued, not failed");
        assert_eq!(row.check_result, "");
        assert_eq!(
            store.recover_interrupted_checks().expect("second pass"),
            0,
            "idempotent"
        );
    }

    fn audit_engagement(store: &Store, stamp: &str) {
        store
            .create_engagement(&Engagement {
                id: "e1".into(),
                name: "lab".into(),
                cidr: "192.168.1.0/24".into(),
                iface: "eth0".into(),
                authorization: String::new(),
                scope_json: String::new(),
                token_budget: 20_000,
                tokens_used: 0,
                cache_hits: 0,
                status: "open".into(),
                created_at: stamp.into(),
                knowledge_version: "test".into(),
                hypothesis_count: 0,
                finding_count: 0,
                assistant_calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                context_tokens: 0,
            })
            .expect("create");
    }

    #[test]
    fn an_authorization_change_keeps_both_versions_in_the_audit_trail() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        audit_engagement(&store, &now_rfc3339_nano());

        assert!(store
            .set_engagement_authorization("e1", "first")
            .expect("auth"));
        assert!(store
            .set_engagement_authorization("e1", "second")
            .expect("auth"));

        let events = store.audit_events("e1").expect("events");
        assert_eq!(events.len(), 2, "both versions are recorded: {events:?}");
        assert!(events.iter().all(|event| event.kind == "authorization_set"));
        let first: serde_json::Value = serde_json::from_str(&events[0].detail_json).expect("json");
        let second: serde_json::Value = serde_json::from_str(&events[1].detail_json).expect("json");
        assert_eq!(first["new"], "first");
        assert_eq!(second["old"], "first");
        assert_eq!(second["new"], "second");

        assert_eq!(
            store
                .get_engagement("e1")
                .expect("get")
                .expect("found")
                .authorization,
            "second"
        );
        assert!(
            !store
                .set_engagement_authorization("missing", "x")
                .expect("missing"),
            "a missing engagement is not an error, it is a false"
        );
    }

    #[test]
    fn audit_history_is_append_only_at_the_database_layer() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let stamp = now_rfc3339_nano();
        audit_engagement(&store, &stamp);
        store
            .set_engagement_authorization("e1", "signed")
            .expect("auth");

        store
            .add_engagement_check(&EngagementCheck {
                id: "c1".into(),
                engagement_id: "e1".into(),
                hypothesis_id: "h1".into(),
                host: "192.168.1.10".into(),
                action: "smb-signing".into(),
                class: "safe".into(),
                status: "done".into(),
                command: String::new(),
                output: String::new(),
                parsed: "{}".into(),
                error: String::new(),
                actor: "operator".into(),
                authorization: "signed".into(),
                started_at: stamp.clone(),
                finished_at: stamp.clone(),
            })
            .expect("check");

        let conn = store.db();
        for statement in [
            "UPDATE engagement_checks SET status='changed' WHERE id='c1'",
            "DELETE FROM engagement_checks WHERE id='c1'",
            "UPDATE engagement_audit_events SET kind='tampered' WHERE engagement_id='e1'",
            "DELETE FROM engagement_audit_events WHERE engagement_id='e1'",
        ] {
            assert!(
                conn.execute(statement, []).is_err(),
                "the database must refuse: {statement}"
            );
        }
        assert_eq!(store.engagement_checks("e1", 10).expect("checks").len(), 1);
        assert_eq!(store.audit_events("e1").expect("events").len(), 1);
    }

    #[test]
    fn a_scope_change_is_audited_with_both_versions() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        audit_engagement(&store, &now_rfc3339_nano());

        assert!(store
            .set_engagement_scope("e1", r#"{"cidrs":["192.168.1.0/24"]}"#, "alice")
            .expect("scope"));
        assert!(store
            .set_engagement_scope("e1", r#"{"hosts":["192.168.1.10"]}"#, "alice")
            .expect("scope"));

        let events = store.audit_events("e1").expect("events");
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.kind == "scope_set"));
        assert!(events.iter().all(|event| event.actor == "alice"));
        let second: serde_json::Value = serde_json::from_str(&events[1].detail_json).expect("json");
        assert_eq!(second["old"], r#"{"cidrs":["192.168.1.0/24"]}"#);
        assert_eq!(
            store
                .get_engagement("e1")
                .expect("get")
                .expect("found")
                .scope_json,
            r#"{"hosts":["192.168.1.10"]}"#
        );
    }
}
