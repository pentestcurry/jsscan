package platform

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"jsscan/internal/astsink"
	"jsscan/internal/policy"
	"jsscan/internal/secrets"
)

// algoliaAppIDRe finds the application id the Algolia admin-key detector pairs
// with its key in the same source line. without it the key names no host.
var algoliaAppIDRe = regexp.MustCompile(`(?i)(?:app[_-]?id|application[_-]?id)["']?\s*[:=]\s*["']([A-Z0-9]{8,12})["']`)

// posthogHostRe finds the cloud region the bundle names. PostHog personal keys
// are region-scoped: verifying a European key against the US host would call a
// live key dead, so the check only runs when the region is known.
var posthogHostRe = regexp.MustCompile(`(?i)https://(us|eu)(?:\.i)?\.posthog\.com`)

// grafanaHostRe finds the stack host the bundle names. A bare link to the
// vendor's own site is not a stack: grafana.com is excluded below, and any
// other host must carry the word to qualify.
var grafanaHostRe = regexp.MustCompile(`(?i)(https?)://([a-z0-9.-]*grafana[a-z0-9.-]*)`)

// oktaHostRe finds the org domain the bundle names. Vendor sites are excluded:
// a token must never be sent to developer.okta.com because a docs link was in
// the same file.
var oktaHostRe = regexp.MustCompile(`(?i)https://([a-z0-9-]+)\.okta\.com`)

// auth0TenantRe finds the tenant domain the bundle names; the verifier pins
// the dialed host to *.auth0.com itself, so a lookalike domain extracted here
// is refused rather than probed.
var auth0TenantRe = regexp.MustCompile(`(?i)(?:https://)?([a-z0-9][a-z0-9-]{0,60}\.auth0\.com)`)

// auth0ClientIDRe finds the client id paired with an Auth0 client secret.
// Auth0 client ids are 32 hex characters; anything looser would pair the
// secret with an unrelated identifier.
var auth0ClientIDRe = regexp.MustCompile(`(?i)client[_-]?id["']?\s*[:=]\s*["']?([a-f0-9]{32})["']?`)

// dockerHubUserRe finds the Docker Hub username the PAT belongs to, either
// from a hub.docker.com/u/<name> profile link or a username field near a
// docker mention. The PAT itself does not encode it.
var dockerHubUserRe = regexp.MustCompile(`(?i)hub\.docker\.com/u/([a-z0-9][a-z0-9_.-]{2,34})`)
var dockerHubUserFieldRe = regexp.MustCompile(`(?i)(?:dockerhub|docker[_-]?hub|hub\.docker\.com)[^\n]{0,100}?(?:user(?:name)?|login)["']?\s*[:=]\s*["']?([a-z0-9][a-z0-9_.-]{2,34})`)

// firebaseProjectFieldRe finds the project id a Firebase web config names
// beside its API key — the same value authDomain, databaseURL and
// storageBucket all encode as their first host label.
var firebaseProjectFieldRe = regexp.MustCompile(`(?i)project[_-]?id["']?\s*[:=]\s*["']([a-z][a-z0-9-]{2,29})["']`)

// firebaseHostRe finds the Firebase project in a *.firebaseapp.com /
// *.web.app / *.firebaseio.com / *.appspot.com host — the referrer the key was
// issued for, whether it appears in the bundle or the page URL.
var firebaseHostRe = regexp.MustCompile(`(?i)(?:https?://)?([a-z][a-z0-9-]{2,29})\.(?:firebaseapp\.com|web\.app|firebaseio\.com|firebasedatabase\.app|appspot\.com)`)

// secretVerifyContext builds the context keys a verifier needs but the value
// does not encode. token_meta_json is the primary seam (offline claims such as
// the AWS account id); co-location adds what the row's own source line names.
func secretVerifyContext(r SecretRow) map[string]string {
	ctx := map[string]string{}
	if r.TokenMeta != "" && r.TokenMeta != "{}" {
		var meta map[string]any
		if json.Unmarshal([]byte(r.TokenMeta), &meta) == nil {
			for k, v := range meta {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					ctx[k] = strings.TrimSpace(s)
				}
			}
		}
	}
	// token_meta names the Algolia application id after its own detector; the
	// check's facet key is the generic app_id.
	if _, ok := ctx["app_id"]; !ok {
		if v, ok := ctx["algolia_app_id"]; ok {
			ctx["app_id"] = v
		}
	}
	if r.Type == "algolia_admin_key" {
		if _, ok := ctx["app_id"]; !ok {
			if m := algoliaAppIDRe.FindStringSubmatch(r.Context); len(m) > 1 {
				ctx["app_id"] = m[1]
			}
		}
	}
	if r.Type == "posthog_api_key" {
		if m := posthogHostRe.FindStringSubmatch(r.Context + " " + r.SourceURL); len(m) > 1 {
			ctx["posthog_host"] = "https://" + strings.ToLower(m[1]) + ".posthog.com"
		}
	}
	if r.Type == "grafana_service_account_token" {
		if _, ok := ctx["grafana_host"]; !ok {
			if m := grafanaHostRe.FindStringSubmatch(r.Context + " " + r.SourceURL); len(m) > 2 {
				host := strings.ToLower(m[2])
				if host != "grafana.com" && host != "www.grafana.com" {
					ctx["grafana_host"] = strings.ToLower(m[1]) + "://" + host
				}
			}
		}
	}
	if r.Type == "okta_api_token" {
		if _, ok := ctx["okta_domain"]; !ok {
			if m := oktaHostRe.FindStringSubmatch(r.Context + " " + r.SourceURL); len(m) > 1 {
				host := strings.ToLower(m[1]) + ".okta.com"
				switch host {
				case "developer.okta.com", "www.okta.com", "support.okta.com", "help.okta.com", "docs.okta.com":
				default:
					ctx["okta_domain"] = "https://" + host
				}
			}
		}
	}
	if r.Type == "auth0_client_secret" {
		hay := r.Context + " " + r.SourceURL
		if _, ok := ctx["auth0_domain"]; !ok {
			if m := auth0TenantRe.FindStringSubmatch(hay); len(m) > 1 {
				ctx["auth0_domain"] = "https://" + strings.ToLower(m[1])
			}
		}
		if _, ok := ctx["auth0_client_id"]; !ok {
			if m := auth0ClientIDRe.FindStringSubmatch(hay); len(m) > 1 {
				ctx["auth0_client_id"] = m[1]
			}
		}
	}
	if r.Type == "dockerhub_access_token" {
		if _, ok := ctx["dockerhub_username"]; !ok {
			hay := r.Context + " " + r.SourceURL
			if m := dockerHubUserRe.FindStringSubmatch(hay); len(m) > 1 {
				ctx["dockerhub_username"] = strings.ToLower(m[1])
			} else if m := dockerHubUserFieldRe.FindStringSubmatch(hay); len(m) > 1 {
				ctx["dockerhub_username"] = strings.ToLower(m[1])
			}
		}
	}
	if r.Type == "firebase_web_api_key" {
		if _, ok := ctx["firebase_project"]; !ok {
			hay := r.Context + " " + r.SourceURL
			if m := firebaseProjectFieldRe.FindStringSubmatch(hay); len(m) > 1 {
				ctx["firebase_project"] = strings.ToLower(m[1])
			} else if m := firebaseHostRe.FindStringSubmatch(hay); len(m) > 1 {
				ctx["firebase_project"] = strings.ToLower(m[1])
			} else if project := firebaseJWTProject(r.Value); project != "" {
				ctx["firebase_project"] = project
			}
		}
	}
	if r.Type == "shopify_access_token" {
		if u, err := url.Parse(r.SourceURL); err == nil {
			host := strings.ToLower(u.Hostname())
			if strings.HasSuffix(host, ".myshopify.com") {
				ctx["shop"] = host
			}
		}
	}
	if len(ctx) == 0 {
		return nil
	}
	return ctx
}

// domainCountRefresh recomputes, for every stored row carrying the value, how
// many distinct scans hold that repeat-prone value. The entropy family and
// credential_in_url are tracked — other typed detectors are never touched —
// and the stored value itself is never modified; only the ranking metadata
// changes.
const domainCountRefresh = `UPDATE scan_secrets
SET domain_count = (
  SELECT COUNT(DISTINCT scan_id) FROM scan_secrets
  WHERE type IN ('high_entropy_string', 'credential_in_url') AND value = ?1
)
WHERE type IN ('high_entropy_string', 'credential_in_url') AND value = ?1`

func refreshDomainCount(tx *sql.Tx, upd *sql.Stmt, sec SecretRow) error {
	if sec.Type != "high_entropy_string" && sec.Type != "credential_in_url" {
		return nil
	}
	_, err := upd.Exec(sec.Value)
	return err
}

func (s *Store) InsertSecrets(id string, secrets []SecretRow) error {
	if len(secrets) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT INTO scan_secrets
  (scan_id, type, value, context, source_url, line_number, severity, description, entropy, confidence, note,
   ast_sink_type, enclosing_symbol_path, webpack_module_id, token_meta_json, policy_status)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
  ON CONFLICT(scan_id, type, value) DO UPDATE SET occurrences = occurrences + 1`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	upd, err := tx.Prepare(domainCountRefresh)
	if err != nil {
		return err
	}
	defer func() { _ = upd.Close() }()
	for _, sec := range secrets {
		sink, sym, mod, meta, pol := secretDefaults(sec)
		if _, err := stmt.Exec(id, sec.Type, sec.Value, sec.Context, sec.SourceURL, sec.LineNumber, sec.Severity, sec.Description, sec.Entropy, sec.Confidence, sec.Note, sink, sym, mod, meta, pol); err != nil {
			return err
		}
		if err := refreshDomainCount(tx, upd, sec); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// secretDefaults applies triage-column defaults in Go so the pre-enrichment
// ingest path and the enriched path share one INSERT.
func secretDefaults(sec SecretRow) (sink, sym, mod, meta, pol string) {
	if sink = sec.ASTSinkType; sink == "" {
		sink = astsink.Bare
	}
	if sym = sec.SymbolPath; sym == "" {
		sym = ""
	}
	if mod = sec.ModuleID; mod == "" {
		mod = ""
	}
	if meta = sec.TokenMeta; meta == "" {
		meta = "{}"
	}
	if pol = sec.Policy; pol == "" {
		pol = policy.StatusUnclassified
	}
	return sink, sym, mod, meta, pol
}

func (s *Store) loadSecrets(ctx context.Context, id string) ([]SecretRow, error) {
	rows, err := s.readDB().QueryContext(ctx, `
SELECT type, value, context, source_url, line_number, severity, description, entropy, confidence, note, verified, verify_detail,
 ast_sink_type, enclosing_symbol_path, webpack_module_id, token_meta_json, policy_status, occurrences, domain_count
FROM scan_secrets WHERE scan_id=? ORDER BY severity DESC, type, domain_count`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretRow
	for rows.Next() {
		var s SecretRow
		var verified sql.NullInt64
		if err := rows.Scan(&s.Type, &s.Value, &s.Context, &s.SourceURL, &s.LineNumber, &s.Severity, &s.Description, &s.Entropy, &s.Confidence, &s.Note, &verified, &s.VerifyDetail,
			&s.ASTSinkType, &s.SymbolPath, &s.ModuleID, &s.TokenMeta, &s.Policy, &s.Occurrences, &s.DomainCount); err != nil {
			return nil, err
		}
		if verified.Valid {
			v := verified.Int64 != 0
			s.Verified = &v
		}
		// A value seen on five or more unrelated domains is a tracking token or
		// shared config, not a per-target secret — demote the display severity.
		// The stored row keeps its verdict; this is read-time presentation.
		if s.DomainCount >= 5 &&
			(s.Type == "high_entropy_string" || s.Type == "credential_in_url") {
			s.Severity = "info"
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetScanSecrets is the Secrets tab's read: the full secret row list for a
// scan, values verbatim — the never-mask rule is about findings, and a reader
// must be able to copy a value into a provider checker. The scan payload
// stopped carrying these rows (28.2 MB → shell); this endpoint is where they
// travel instead, only when the tab opens.
func (s *Store) GetScanSecrets(id string) ([]SecretRow, error) {
	return s.loadSecrets(context.Background(), id)
}

// SecretVerdictCounts counts the verification verdicts in one query, for the
// verify-secrets response that used to load every row just to count three
// numbers. checked counts rows with a verdict; live and notConfirmed split
// them. NULL stays NULL: an unchecked type is not "not confirmed" (§3.52).
func (s *Store) SecretVerdictCounts(ctx context.Context, id string) (checked, live, notConfirmed int, err error) {
	row := s.readDB().QueryRowContext(ctx, `
SELECT COALESCE(SUM(CASE WHEN verified IS NOT NULL THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN verified = 0 THEN 1 ELSE 0 END), 0)
FROM scan_secrets WHERE scan_id=?`, id)
	err = row.Scan(&checked, &live, &notConfirmed)
	return
}

// VerifySecrets runs the opt-in active verification pass for a scan's stored
// secrets: deduplicates candidates, asks internal/secrets to probe the four
// safe checks (≤5 concurrent, 5s timeout, per-provider throttle), then records
// each verdict. Unchecked types (public-by-design keys, unsupported detectors)
// keep verified=NULL — the JSON simply omits the field.
func (s *Store) VerifySecrets(id string) error {
	rows, err := s.loadSecrets(context.Background(), id)
	if err != nil {
		return err
	}
	verifiable := secrets.VerifiableTypes()
	cands := make([]secrets.Candidate, 0, len(rows))
	seen := make(map[string]struct{}, len(rows))
	// AWS needs the pair: an access key id is only verifiable alongside its secret access
	// key. Pairs are matched on the source they were both found in, falling back to the
	// scan's single secret key when exactly one exists.
	pairs := make(map[string]string, len(rows))
	singles := []string{}
	for _, r := range rows {
		if r.Type != "aws_secret_access_key" || r.Value == "" || looksMasked(r.Value) {
			continue
		}
		if r.SourceURL != "" {
			if _, dup := pairs[r.SourceURL]; !dup {
				pairs[r.SourceURL] = r.Value
			}
		}
		singles = append(singles, r.Value)
	}
	for _, r := range rows {
		if !verifiable[r.Type] || r.Value == "" || looksMasked(r.Value) {
			continue
		}
		key := r.Type + "\x00" + r.Value
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		cand := secrets.Candidate{Type: r.Type, Value: r.Value}
		if r.Type == "aws_access_key_id" {
			cand.Secret = pairs[r.SourceURL]
			if cand.Secret == "" && len(singles) == 1 {
				cand.Secret = singles[0]
			}
		}
		if ctx := secretVerifyContext(r); len(ctx) > 0 {
			cand.Context = ctx
			// Shopify's verifier has always taken the shop host in Candidate.Secret;
			// the context facet now supplies it from the row's own source URL.
			if r.Type == "shopify_access_token" && cand.Secret == "" {
				cand.Secret = ctx["shop"]
			}
		}
		cands = append(cands, cand)
	}
	if len(cands) == 0 {
		return nil
	}
	for _, v := range secrets.Verify(context.Background(), cands) {
		if err := s.SetSecretVerdict(id, v.Type, v.Value, v.Verified, v.Detail); err != nil {
			return err
		}
	}
	return nil
}

// SetSecretVerdict records one active-verification verdict and the reason
// behind it.
//
// A verified pair is promoted to critical; a checked pair keeps its severity
// (the JS still leaked the string — the provider just refused it). The detail
// is kept because a false verdict covers both "the provider rejected it" and
// "the probe failed", and only the detail tells them apart.
func (s *Store) SetSecretVerdict(id, typ, value string, verified bool, detail string) error {
	newSeverity := ""
	if verified {
		newSeverity = "critical"
	}
	_, err := s.db.Exec(`UPDATE scan_secrets
SET verified=?, verify_detail=?, severity=CASE WHEN ? != '' THEN ? ELSE severity END
WHERE scan_id=? AND type=? AND value=?`,
		boolToInt(verified), detail, newSeverity, newSeverity, id, typ, value)
	return err
}

// SecretRollup computes the value-level view of a scan's secrets.
//
// The stored table keeps one row per value — one value found in six bundles is
// one finding with an occurrence count, because the file each came from is
// evidence and the count records how many places there were. This is the
// roll-up a reader needs instead of counting 22,000 rows by hand.
//
// The unit is a distinct (type, value) pair. The noise family — the unnamed
// high-entropy strings — is counted separately, and a value whose policy
// verdict is "public" or "invalid" is not signal either.
func (s *Store) SecretRollup(ctx context.Context, scanID string) (*SecretValueRollup, error) {
	rollup := &SecretValueRollup{ByType: map[string]int{}, BySeverity: map[string]int{}}

	rows, err := s.readDB().QueryContext(ctx, `
SELECT type, COUNT(*), COUNT(DISTINCT value)
FROM scan_secrets WHERE scan_id = ?
GROUP BY type`, scanID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var typ string
		var rowCount, valueCount int
		if err := rows.Scan(&typ, &rowCount, &valueCount); err != nil {
			_ = rows.Close()
			return nil, err
		}
		rollup.Rows += rowCount
		rollup.DistinctValues += valueCount
		rollup.ByType[typ] = valueCount
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if rollup.Rows == 0 {
		return rollup, nil
	}

	// Signal: a typed provider finding whose policy verdict is neither
	// "public by design" nor "provably fake".
	if err := s.readDB().QueryRowContext(ctx, `
SELECT COUNT(DISTINCT value) FROM scan_secrets
WHERE scan_id = ?
  AND type NOT IN ('high_entropy_string', 'credential_context_string')
  AND severity != 'info'
  AND (policy_status IS NULL OR policy_status NOT IN ('DEMOTED_PUBLIC', 'INVALID_CHECKSUM'))`,
		scanID).Scan(&rollup.SignalValues); err != nil {
		return nil, err
	}
	// Noise: the unnamed high-entropy family, whether or not a rule demoted it.
	if err := s.readDB().QueryRowContext(ctx, `
SELECT COUNT(DISTINCT value) FROM scan_secrets
WHERE scan_id = ? AND type = 'high_entropy_string'`, scanID).Scan(&rollup.NoiseValues); err != nil {
		return nil, err
	}
	// How many places the values came from: a value in six bundles is one
	// finding seen six times. The stored table keeps one row per value, so
	// the count is the sum of the rows' occurrence counts rather than the
	// number of distinct files — the same key in one file twice is two
	// places, and a file list per value would put the duplication back.
	if err := s.readDB().QueryRowContext(ctx, `
SELECT COALESCE(SUM(occurrences), 0) FROM scan_secrets WHERE scan_id = ? AND source_url != ''`,
		scanID).Scan(&rollup.Places); err != nil {
		return nil, err
	}
	// Severity over stored rows and the rows the triage pass actually
	// classified — what the Pi scan-detail tool needs from the shell (§3.66);
	// UNCLASSIFIED is the ingest default, not a verdict.
	severityRows, err := s.readDB().QueryContext(ctx, `
SELECT severity, COUNT(*) FROM scan_secrets WHERE scan_id = ?
GROUP BY severity`, scanID)
	if err != nil {
		return nil, err
	}
	for severityRows.Next() {
		var sev string
		var n int
		if err := severityRows.Scan(&sev, &n); err != nil {
			_ = severityRows.Close()
			return nil, err
		}
		rollup.BySeverity[sev] = n
	}
	_ = severityRows.Close()
	if err := severityRows.Err(); err != nil {
		return nil, err
	}
	if err := s.readDB().QueryRowContext(ctx, `
SELECT COUNT(*) FROM scan_secrets
WHERE scan_id = ? AND policy_status != '' AND policy_status != 'UNCLASSIFIED'`,
		scanID).Scan(&rollup.PolicyKnown); err != nil {
		return nil, err
	}
	return rollup, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// looksMasked reports whether a stored value has the shape the old masking helper produced:
// a short prefix, a run of asterisks, and a short suffix. Such a value can never be verified.
func looksMasked(v string) bool {
	if v == "" {
		return false
	}
	if strings.Trim(v, "*") == "" {
		return true
	}
	if len(v) <= 8 {
		return false
	}
	return strings.Trim(v[4:len(v)-4], "*") == ""
}

// PruneMaskedSecrets drops secret rows whose value was masked before storage and whose source
// URL was fetched again by this crawl. Restricting it to re-fetched URLs means the masked
// placeholder is replaced rather than simply deleted.
func (s *Store) PruneMaskedSecrets(id string, crawledURLs []string) (int, error) {
	if len(crawledURLs) == 0 {
		return 0, nil
	}
	refetched := make(map[string]struct{}, len(crawledURLs))
	for _, u := range crawledURLs {
		refetched[u] = struct{}{}
	}
	rows, err := s.readDB().Query(`SELECT type, value, source_url FROM scan_secrets WHERE scan_id=?`, id)
	if err != nil {
		return 0, err
	}
	type secretKey struct{ typ, val, src string }
	var doomed []secretKey
	for rows.Next() {
		var k secretKey
		if err := rows.Scan(&k.typ, &k.val, &k.src); err != nil {
			rows.Close()
			return 0, err
		}
		if !looksMasked(k.val) {
			continue
		}
		if _, ok := refetched[k.src]; ok {
			doomed = append(doomed, k)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(doomed) == 0 {
		return 0, nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, k := range doomed {
		if _, err := tx.Exec(`DELETE FROM scan_secrets WHERE scan_id=? AND type=? AND value=? AND source_url=?`, id, k.typ, k.val, k.src); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(doomed), nil
}

// SecretsNeedingSymbolPath returns the stored rows whose enclosing_symbol_path
// is still empty — the set the source-name backfill can still label. Only the
// columns the matcher needs are read.
func (s *Store) SecretsNeedingSymbolPath(id string) ([]SecretRow, error) {
	rows, err := s.db.Query(`SELECT type, value, context, source_url FROM scan_secrets
WHERE scan_id=? AND enclosing_symbol_path=''`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretRow
	for rows.Next() {
		var r SecretRow
		if err := rows.Scan(&r.Type, &r.Value, &r.Context, &r.SourceURL); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// EnrichSecretsWithSourceNames is the post-crawl source-map pass: every name a
// scan's maps recorded becomes a candidate label, and each still-unlabelled
// secret row takes the name nearest its value in the stored context window.
// Rows the AST classifier already labelled keep their path — a source name is
// a fallback, not an override.
func (s *Store) EnrichSecretsWithSourceNames(id string) (int, error) {
	nameRows, err := s.SourceNamesAll(id)
	if err != nil || len(nameRows) == 0 {
		return 0, err
	}
	names := make(map[string]struct{}, len(nameRows))
	for _, n := range nameRows {
		names[n.Name] = struct{}{}
	}
	rows, err := s.SecretsNeedingSymbolPath(id)
	if err != nil {
		return 0, err
	}
	var enrich []SecretEnrichment
	for _, row := range rows {
		if label := SourceNameLabel(row.Context, row.Value, names); label != "" {
			enrich = append(enrich, SecretEnrichment{
				Type: row.Type, Value: row.Value, SourceURL: row.SourceURL,
				SymbolPath: label,
			})
		}
	}
	if err := s.EnrichSecrets(id, enrich); err != nil {
		return 0, err
	}
	return len(enrich), nil
}

// EnrichSecrets backfills the triage columns for rows already stored, keyed by
// the (scan_id, type, value, source_url) primary key. Only non-empty fields
// are written; every affected row keeps the rest of its enrichment.
func (s *Store) EnrichSecrets(scanID string, rows []SecretEnrichment) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`UPDATE scan_secrets SET
  ast_sink_type = CASE WHEN ?<>'' THEN ? ELSE ast_sink_type END,
  enclosing_symbol_path = CASE WHEN ?<>'' THEN ? ELSE enclosing_symbol_path END,
  webpack_module_id = CASE WHEN ?<>'' THEN ? ELSE webpack_module_id END,
  token_meta_json = CASE WHEN ? NOT IN ('','{}') THEN ? ELSE token_meta_json END,
  policy_status = CASE WHEN ?<>'' THEN ? ELSE policy_status END
  WHERE scan_id=? AND type=? AND value=? AND source_url=?`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, r := range rows {
		if _, err := stmt.Exec(r.Sink, r.Sink, r.SymbolPath, r.SymbolPath, r.ModuleID, r.ModuleID, r.TokenMeta, r.TokenMeta, r.Policy, r.Policy, scanID, r.Type, r.Value, r.SourceURL); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// firebaseJWTProject decodes a JWT-shaped value's aud claim — the project id a
// Firebase-issued token names. AIza web keys are not JWTs, so this only fires
// when the value actually carries a decodable payload.
func firebaseJWTProject(value string) string {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Aud any `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	switch aud := claims.Aud.(type) {
	case string:
		return strings.ToLower(aud)
	case []any:
		if len(aud) > 0 {
			if s, ok := aud[0].(string); ok {
				return strings.ToLower(s)
			}
		}
	}
	return ""
}
