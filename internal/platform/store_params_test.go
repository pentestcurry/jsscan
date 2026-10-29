package platform

import (
	"strings"
	"testing"

	"jsscan/internal/testtemp"
)

// Round-trip for the request-skeleton columns: write through InsertParams, read
// back through both paginated readers and the summary path. Before the skeleton
// columns existed, scan_params had no store-level test at all.
func TestParamSkeletonRoundTrip(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("skscan", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}

	in := []ParamRow{
		{ScanID: "skscan", Host: "api.example.com", ParamName: "customer_ref",
			SourceURL: "https://example.com/app.js", ParamType: "body_json",
			HTTPMethod: "POST", Endpoint: "/api/v1/orders",
			BodyShape:   "{orderId,customer_ref,profile:{name,email}}",
			ContentType: "application/json", Bound: true, ValueKind: "slug", Occurrences: 2},
		{ScanID: "skscan", Host: "api.example.com", ParamName: "id",
			SourceURL: "https://example.com/routes.js", ParamType: "path",
			Endpoint: "/users/:id/orders/{oid}"},
		{ScanID: "skscan", Host: "api.example.com", ParamName: "status",
			SourceURL: "https://example.com/app.js", ParamType: "query"},
	}
	if err := st.InsertParams("skscan", in); err != nil {
		t.Fatal(err)
	}

	page, total, err := st.GetParamsPage("skscan", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if total != len(in) || len(page) != len(in) {
		t.Fatalf("got %d/%d rows, want %d", len(page), total, len(in))
	}
	byName := map[string]ParamRow{}
	for _, p := range page {
		byName[p.ParamName] = p
	}
	for _, want := range in {
		p := byName[want.ParamName]
		if p.HTTPMethod != want.HTTPMethod || p.Endpoint != want.Endpoint || p.BodyShape != want.BodyShape || p.ContentType != want.ContentType ||
			p.Bound != want.Bound || p.ValueKind != want.ValueKind || p.Occurrences != occurrenceCount(want.Occurrences) {
			t.Fatalf("%s: row = %+v, want %+v", want.ParamName, p, want)
		}
		if p.Skeleton == "" {
			t.Fatalf("%s: skeleton empty on read", want.ParamName)
		}
	}
	if got := byName["customer_ref"].Skeleton; !strings.HasPrefix(got, "POST /api/v1/orders ") || !strings.Contains(got, "[application/json]") {
		t.Errorf("customer_ref skeleton %q, want POST /api/v1/orders [application/json] <shape>", got)
	}
	if got := byName["id"].Skeleton; !strings.Contains(got, "/users/:id/orders/{oid}") {
		t.Errorf("path skeleton %q missing route template", got)
	}
	if got := byName["status"].Skeleton; !strings.HasPrefix(got, "? (from ") {
		t.Errorf("query skeleton %q should render unknown method as ? and its source", got)
	}

	// The summary path (UI + json export) must carry the same data.
	sc, err := st.GetScanSummary("skscan")
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.Params) != len(in) {
		t.Fatalf("summary params=%d, want %d", len(sc.Params), len(in))
	}
	sum := map[string]ParamRow{}
	for _, p := range sc.Params {
		sum[p.ParamName] = p
	}
	if sum["customer_ref"].BodyShape != in[0].BodyShape {
		t.Errorf("summary shape %q lost on round trip", sum["customer_ref"].BodyShape)
	}
}

// TestParamsKeyedByEndpoint pins the key change: one script naming `id` in two
// endpoints is two parameter facts, not one. The old key dropped the second.
func TestParamsKeyedByEndpoint(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("pscan", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	in := []ParamRow{
		{ScanID: "pscan", Host: "api.example.com", ParamName: "id",
			SourceURL: "https://example.com/app.js", ParamType: "path", Endpoint: "/users/:id"},
		{ScanID: "pscan", Host: "api.example.com", ParamName: "id",
			SourceURL: "https://example.com/app.js", ParamType: "path", Endpoint: "/orders/:id"},
	}
	if err := st.InsertParams("pscan", in); err != nil {
		t.Fatal(err)
	}
	page, total, err := st.GetParamsPage("pscan", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(page) != 2 {
		t.Fatalf("got %d/%d rows, want 2 (one per endpoint)", len(page), total)
	}
	got := map[string]bool{}
	for _, p := range page {
		got[p.Endpoint] = true
	}
	for _, p := range in {
		if !got[p.Endpoint] {
			t.Errorf("endpoint %q missing from %v", p.Endpoint, got)
		}
	}
}

// TestParamOccurrencesUpsert pins the counter's conflict rule: a re-sighting
// keeps the larger count (a re-crawl must not halve it), and the bound/kind
// fields follow the latest write.
func TestParamOccurrencesUpsert(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("uscan", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	row := ParamRow{ScanID: "uscan", Host: "api.example.com", ParamName: "id",
		SourceURL: "https://example.com/app.js", ParamType: "path",
		Endpoint: "/users/:id", Bound: true, ValueKind: "int", Occurrences: 2}
	if err := st.InsertParams("uscan", []ParamRow{row}); err != nil {
		t.Fatal(err)
	}
	row.Occurrences = 1
	if err := st.InsertParams("uscan", []ParamRow{row}); err != nil {
		t.Fatal(err)
	}
	page, total, err := st.GetParamsPage("uscan", 0, 10)
	if err != nil || total != 1 || len(page) != 1 {
		t.Fatalf("got %d/%d rows, err=%v; want one upserted row", len(page), total, err)
	}
	if page[0].Occurrences != 2 {
		t.Errorf("occurrences = %d after a smaller re-sighting, want 2", page[0].Occurrences)
	}
	row.Occurrences = 5
	row.ValueKind = "token"
	if err := st.InsertParams("uscan", []ParamRow{row}); err != nil {
		t.Fatal(err)
	}
	page, _, err = st.GetParamsPage("uscan", 0, 10)
	if err != nil || len(page) != 1 {
		t.Fatalf("read after the larger re-sighting: %d rows, err=%v", len(page), err)
	}
	if page[0].Occurrences != 5 || page[0].ValueKind != "token" {
		t.Errorf("after the larger re-sighting: occurrences=%d kind=%q, want 5/token", page[0].Occurrences, page[0].ValueKind)
	}
}

// TestMigrateParamsPKIncludesEndpoint pins the one-time table rebuild. The
// legacy table collapses by (scan, host, name, source_url); after migrate the
// endpoint is part of the key, the old row survives, and two endpoints are two
// rows. Re-running the migration is a no-op.
func TestMigrateParamsPKIncludesEndpoint(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for _, q := range []string{
		`DROP TABLE scan_params`,
		`CREATE TABLE scan_params (
		  scan_id TEXT NOT NULL,
		  host TEXT NOT NULL,
		  param_name TEXT NOT NULL,
		  source_url TEXT NOT NULL DEFAULT '',
		  param_type TEXT NOT NULL DEFAULT '',
		  http_method TEXT NOT NULL DEFAULT '',
		  endpoint TEXT NOT NULL DEFAULT '',
		  body_shape TEXT NOT NULL DEFAULT '',
		  content_type TEXT NOT NULL DEFAULT '',
		  bound INTEGER NOT NULL DEFAULT 0,
		  value_kind TEXT NOT NULL DEFAULT '',
		  occurrences INTEGER NOT NULL DEFAULT 1,
		  PRIMARY KEY (scan_id, host, param_name, source_url))`,
		`INSERT INTO scan_params (scan_id,host,param_name,source_url,param_type,content_type,bound,value_kind,occurrences)
		  VALUES ('s','h','id','u','path','application/json',1,'int',3)`,
	} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.migrateParamsPrimaryKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO scan_params (scan_id,host,param_name,source_url,param_type,endpoint)
		VALUES ('s','h','id','u','path','/a'), ('s','h','id','u','path','/b')`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM scan_params`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("got %d rows, want 3 (legacy row + two endpoints)", n)
	}
	var legacyType, legacyKind string
	var legacyBound, legacyOcc int
	if err := st.db.QueryRow(`SELECT content_type, bound, value_kind, occurrences FROM scan_params WHERE endpoint=''`).
		Scan(&legacyType, &legacyBound, &legacyKind, &legacyOcc); err != nil {
		t.Fatal(err)
	}
	if legacyType != "application/json" || legacyBound != 1 || legacyKind != "int" || legacyOcc != 3 {
		t.Errorf("legacy row = %q/%d/%q/%d, want application/json/1/int/3 (the rebuild dropped a column)",
			legacyType, legacyBound, legacyKind, legacyOcc)
	}
	// A second open must not rebuild again or lose rows.
	if err := st.migrateParamsPrimaryKey(); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM scan_params`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("migration is not idempotent: %d rows after the second run", n)
	}
}
