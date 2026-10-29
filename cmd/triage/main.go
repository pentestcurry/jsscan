// Command triage is the offline driver for the triage roadmap:
//
//	triage --db copy.db status      policy funnel snapshot (read-only)
//	triage --db copy.db introspect [--scan id]
//	                        Layer 0.5/1A pass: offline JWT/AWS decode, same-body
//	                        peers, internal/policy verdict → writes
//	                        policy_status + token_meta_json (by rowid).
//	triage --db copy.db correlate [--limit n]
//	                        Layer 1B read-only report (estate-wide): bound
//	                        endpoints, blast radius, orphan audit, sinks.
//
// The migration runs on open (platform.OpenStore), so the columns exist on any
// store copy — including the bench copy in /tmp. Network stays off in every
// subcommand; point --db at a copy, never at the file the server holds open.
package main

import (
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"jsscan/internal/correlate"
	"jsscan/internal/introspect"
	"jsscan/internal/platform"
	"jsscan/internal/policy"
)

type benchRow struct {
	RowID     int64
	ScanID    string
	Type      string
	Value     string
	Context   string
	SourceURL string
	Policy    string
	TokenMeta string
}

func main() {
	dbPath := flag.String("db", "", "path to a sqlite store COPY (required)")
	scanID := flag.String("scan", "", "introspect: restrict to one scan id")
	limit := flag.Int("limit", 60, "correlate: report row limit")
	flag.CommandLine.Usage = func() { fmt.Fprintln(os.Stderr, usage) }
	flag.Parse()
	if *dbPath == "" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	st, err := platform.OpenStore(*dbPath)
	if err != nil {
		fail("open %s: %v", *dbPath, err)
	}
	defer func() { _ = st.Close() }()

	if flag.NArg() < 1 {
		fail("missing subcommand (status | introspect | correlate)")
	}
	switch flag.Arg(0) {
	case "status":
		st0, err := correlate.Funnel(st.DB())
		if err != nil {
			fail("funnel: %v", err)
		}
		fmt.Printf("total=%d demoted=%d needs_bind=%d escalated=%d invalid=%d unclassified=%d\n",
			st0.Total, st0.Demoted, st0.NeedsBind, st0.Escalated, st0.Invalid, st0.Unclassified)
	case "introspect":
		runIntrospect(st.DB(), *scanID)
	case "correlate":
		runCorrelate(st.DB(), *limit)
	default:
		fail("unknown subcommand %q", flag.Arg(0))
	}
}

const usage = `usage: triage --db <sqlite-copy> <status|introspect|correlate> [--scan id] [--limit n]`

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	os.Exit(1)
}

// peersOfInterest marks rows whose value/type can pair with another row from
// the same body: the AWS secret pair, the Algolia app id, and GA4 measurement
// ids (G-…).
func peersOfInterest(t, v string) bool {
	switch t {
	case "aws_secret_access_key", "algolia_app_id":
		return true
	}
	return strings.HasPrefix(v, "G-")
}

func runIntrospect(db *sql.DB, scanID string) {
	start := time.Now()
	rows, err := db.Query(`SELECT rowid, scan_id, type, value, context, source_url, policy_status, token_meta_json
FROM scan_secrets ORDER BY rowid`)
	if err != nil {
		fail("load: %v", err)
	}
	defer rows.Close()

	type key struct{ scan, src string }
	peers := map[key][]policy.Peer{}
	var pending []benchRow
	for rows.Next() {
		var r benchRow
		if err := rows.Scan(&r.RowID, &r.ScanID, &r.Type, &r.Value, &r.Context, &r.SourceURL, &r.Policy, &r.TokenMeta); err != nil {
			fail("scan: %v", err)
		}
		if scanID != "" && r.ScanID != scanID {
			continue
		}
		if peersOfInterest(r.Type, r.Value) {
			k := key{r.ScanID, r.SourceURL}
			peers[k] = append(peers[k], policy.Peer{Type: r.Type, Value: r.Value})
		}
		pending = append(pending, r)
	}
	if err := rows.Err(); err != nil {
		fail("scan err: %v", err)
	}

	var (
		updated  int
		before   = map[string]int{}
		after    = map[string]int{}
		reasons  = map[string]int{}
		jwtTotal int
		jwtRole  int
		batch    []benchRow
	)
	tx, err := db.Begin()
	if err != nil {
		fail("tx: %v", err)
	}
	stmt, err := tx.Prepare(`UPDATE scan_secrets SET policy_status=?, token_meta_json=? WHERE rowid=?`)
	if err != nil {
		fail("prepare: %v", err)
	}
	flush := func() error {
		for _, r := range batch {
			k := key{r.ScanID, r.SourceURL}
			// peer list for this row excludes its own entry
			var ps []policy.Peer
			for _, p := range peers[k] {
				if p.Value != r.Value || p.Type != r.Type {
					ps = append(ps, p)
				}
			}
			m := meta(r)
			res := policy.Classify(policy.Finding{
				Type: r.Type, Value: r.Value, Context: r.Context, SourceURL: r.SourceURL, Peers: ps,
			}, m)
			before[r.Policy]++
			after[res.Status]++
			reasons[res.Status+" | "+res.Reason]++
			if m.Claims.Valid && r.Type == "jwt" || strings.HasPrefix(r.Value, "eyJ") {
				jwtTotal++
				if m.Claims.Role != "" {
					jwtRole++
				}
			}
			metaJSON, _ := json.Marshal(m)
			if _, err := stmt.Exec(res.Status, string(metaJSON), r.RowID); err != nil {
				return err
			}
			updated++
		}
		batch = batch[:0]
		return nil
	}
	for _, r := range pending {
		batch = append(batch, r)
		if len(batch) >= 10000 {
			if err := flush(); err != nil {
				fail("update: %v", err)
			}
		}
	}
	if err := flush(); err != nil {
		fail("update: %v", err)
	}
	if err := stmt.Close(); err != nil {
		fail("close: %v", err)
	}
	if err := tx.Commit(); err != nil {
		fail("commit: %v", err)
	}
	fmt.Println("policy funnel — before → after:")
	for _, s := range []string{policy.StatusUnclassified, policy.StatusDemoted, policy.StatusNeedsBind, policy.StatusEscalated, policy.StatusInvalid} {
		fmt.Printf("  %-18s %6d → %6d\n", s, before[s], after[s])
	}
	type kv struct {
		k string
		n int
	}
	var top []kv
	for k, n := range reasons {
		top = append(top, kv{k, n})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].n > top[j].n })
	fmt.Println("\nreasons (status | text — counts):")
	for i, r := range top {
		if i == 14 && len(top) > 15 {
			fmt.Printf("  … %d more\n", len(top)-15)
			break
		}
		fmt.Printf("  %6d  %s\n", r.n, r.k)
	}
	fmt.Printf("\njwt rows decoded=%d with role claim=%d\nupdated %d rows in %s\n",
		jwtTotal, jwtRole, updated, time.Since(start).Round(time.Millisecond))
}

// meta collects offline structure for one row.
func meta(r benchRow) policy.Meta {
	m := policy.Meta{}
	if r.Type == "jwt" || strings.HasPrefix(r.Value, "eyJ") {
		if c, err := introspect.DecodeJWT(r.Value); err == nil && c.Valid {
			m.Claims = c
		}
	}
	if acc, ok := introspect.AWSAccountID(r.Value); ok {
		m.AWSAccount = acc
	}
	return m
}

func runCorrelate(db *sql.DB, limit int) {
	st, err := correlate.Funnel(db)
	if err != nil {
		fail("funnel: %v", err)
	}
	fmt.Printf("funnel: total=%d demoted=%d needs_bind=%d escalated=%d unclassified=%d\n",
		st.Total, st.Demoted, st.NeedsBind, st.Escalated, st.Unclassified)

	fmt.Println("\n— bound endpoints (same bundle) —")
	bound, err := correlate.BoundEndpoints(db, limit)
	if err == nil {
		for _, b := range bound {
			fmt.Printf("  %-13s %-38s %-58s %s\n", short(b.Type, 13), short(b.Value, 38), short(b.Endpoint, 58), b.Method)
		}
	} else {
		fmt.Println("  error:", err)
	}

	fmt.Println("\n— blast radius top (shared across bundles) —")
	blast, err := correlate.BlastTop(db, 2, limit)
	if err == nil {
		for _, b := range blast {
			fmt.Printf("  bun=%3d sc=%2d %-13s %s\n", b.Bundles, b.Scans, short(b.Type, 13), short(b.Value, 58))
		}
	} else {
		fmt.Println("  error:", err)
	}

	fmt.Println("\n— orphan audit (entropy ≥ 4.0, no bound endpoint in bundle) —")
	orph, err := correlate.UnboundTop(db, limit)
	if err == nil {
		for _, o := range orph {
			fmt.Printf("  bun=%3d %-13s %s\n", o.Bundles, short(o.Type, 13), short(o.Value, 58))
		}
	} else {
		fmt.Println("  error:", err)
	}

	fmt.Println("\n— AST sinks among survivors —")
	sinks, err := correlate.SinkTop(db)
	if err == nil {
		for _, s := range sinks {
			fmt.Printf("  %-14s %d\n", s.Type, s.Bundles)
		}
	}
}

func short(s string, n int) string {
	r := strings.NewReplacer("\n", "", "\r", "", "\t", " ")
	s = r.Replace(s)
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
