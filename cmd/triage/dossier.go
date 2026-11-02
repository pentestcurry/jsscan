package main

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
)

// dossier is the per-type field report the labelling loop needs (§3.107): for
// every detector type in the store copy — rows, distinct values, live /
// not-confirmed verdicts, and the policy funnel's split — plus, with --type, a
// sample of real rows (value verbatim, context window, source) to label
// against. Read-only; values are never masked (the standing rule), so the
// output belongs on the operator's machine and nowhere else.
func runDossier(db *sql.DB, typeFilter string, samples int) []string {
	var out []string

	var totalRows, totalValues, live, notConfirmed int
	var typeCount int
	if err := db.QueryRow(`
SELECT (SELECT COUNT(*) FROM scan_secrets),
       (SELECT COUNT(DISTINCT value) FROM scan_secrets),
       (SELECT COUNT(*) FROM scan_secrets WHERE verified=1),
       (SELECT COUNT(*) FROM scan_secrets WHERE verified=0),
       (SELECT COUNT(DISTINCT type) FROM scan_secrets)`).
		Scan(&totalRows, &totalValues, &live, &notConfirmed, &typeCount); err != nil {
		return append(out, "totals: "+err.Error())
	}
	out = append(out, fmt.Sprintf("total rows=%d distinct values=%d types=%d verified: live=%d not-confirmed=%d",
		totalRows, totalValues, typeCount, live, notConfirmed))

	rows, err := db.Query(`
SELECT type, COUNT(*), COUNT(DISTINCT value),
       SUM(CASE WHEN verified=1 THEN 1 ELSE 0 END),
       SUM(CASE WHEN verified=0 THEN 1 ELSE 0 END)
FROM scan_secrets
GROUP BY type ORDER BY COUNT(*) DESC`)
	if err != nil {
		return append(out, "per-type: "+err.Error())
	}
	defer rows.Close()
	out = append(out, "", fmt.Sprintf("%-34s %7s %7s %6s %8s", "type", "rows", "values", "live", "notconf"))
	for rows.Next() {
		var t string
		var n, values int
		var l, nc sql.NullInt64
		if err := rows.Scan(&t, &n, &values, &l, &nc); err != nil {
			return append(out, "scan: "+err.Error())
		}
		if typeFilter != "" && t != typeFilter {
			continue
		}
		out = append(out, fmt.Sprintf("%-34s %7d %7d %6d %8d", short(t, 34), n, values, l.Int64, nc.Int64))
	}
	if err := rows.Err(); err != nil {
		out = append(out, "rows: "+err.Error())
	}

	// The policy funnel split, only for types where something was classified:
	// DEMOTED_* and friends are the rows the offline pass already settled.
	pol, err := db.Query(`
SELECT type, COALESCE(policy_status,''), COUNT(*)
FROM scan_secrets
WHERE COALESCE(policy_status,'') NOT IN ('', 'UNCLASSIFIED')
GROUP BY type, policy_status ORDER BY COUNT(*) DESC`)
	if err == nil {
		defer pol.Close()
		var polLines []string
		for pol.Next() {
			var t, s string
			var n int
			if err := pol.Scan(&t, &s, &n); err == nil {
				polLines = append(polLines, fmt.Sprintf("  %-34s %-24s %6d", short(t, 34), s, n))
			}
		}
		if len(polLines) > 0 {
			out = append(out, "", "policy funnel (classified rows only):")
			out = append(out, polLines...)
		}
	}

	if typeFilter != "" && samples > 0 {
		sr, err := db.Query(`
SELECT value, COALESCE(context,''), COALESCE(source_url,''), COALESCE(policy_status,'')
FROM scan_secrets WHERE type=? ORDER BY rowid LIMIT ?`, typeFilter, samples)
		if err == nil {
			defer sr.Close()
			out = append(out, "", fmt.Sprintf("sample rows for %s (verbatim — label these):", typeFilter))
			for sr.Next() {
				var v, c, u, p string
				if err := sr.Scan(&v, &c, &u, &p); err == nil {
					out = append(out, fmt.Sprintf("  value=%s", short(v, 72)))
					out = append(out, fmt.Sprintf("    context=%s", short(strings.TrimSpace(c), 96)))
					out = append(out, fmt.Sprintf("    source=%s policy=%s", short(u, 72), p))
				}
			}
		}
	}
	return out
}

// appendBenchRow records one labelled field row in the self-bench corpus — the
// loop the discipline suite asks for ("reduce a real misfire/miss to a value
// pair and add it"), without hand-editing the CSV. The corpus asserts a minimum
// row count, never an exact one, so an append cannot break the build; the
// caller still has to re-run TestSelfBenchCorpus, which the reminder says.
func appendBenchRow(path string, label bool, category, context, secret string) (bool, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return false, fmt.Errorf("--value is required (the verbatim value, never a masked form)")
	}
	category = strings.TrimSpace(category)
	if category == "" {
		return false, fmt.Errorf("--category is required (e.g. field_slack_token_fp)")
	}
	context = strings.TrimSpace(context)
	if context == "" {
		context = "plain"
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	content := string(data)
	for _, line := range strings.Split(content, "\n") {
		if strings.HasSuffix(line, ","+secret) {
			return false, fmt.Errorf("the bench already carries this value: %s", short(secret, 40))
		}
	}
	// O_APPEND: the corpus is append-only, and a write at offset 0 would
	// silently eat the header (the bug this flag prevents).
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if content != "" && !strings.HasSuffix(content, "\n") {
		if _, err := f.WriteString("\n"); err != nil {
			return false, err
		}
	}
	lab := "false"
	if label {
		lab = "true"
	}
	if _, err := f.WriteString(fmt.Sprintf("%s,%s,%s,%s\n", lab, csvField(category), csvField(context), csvField(secret))); err != nil {
		return false, err
	}
	return true, nil
}

// csvField quotes a field only when it would otherwise change shape (comma,
// quote, newline) — the bench corpus carries bare values.
func csvField(s string) string {
	if strings.ContainsAny(s, ",\"\n\r") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}
