package correlate

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"jsscan/internal/testtemp"
)

func fixture(t *testing.T) *sql.DB {
	t.Helper()
	dir := testtemp.Dir(t)
	path := filepath.Join(dir, "c.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	schema, err := os.ReadFile("../../testdata/correlate_schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(schema)); err != nil {
		t.Fatal(err)
	}
	seed := `INSERT INTO scan_secrets (scan_id,type,value,context,source_url,severity,entropy,policy_status) VALUES
 ('S1','api_key','AK123','ctx','https://h.test/app.js','high',4.5,'UNCLASSIFIED'),
 ('S1','api_key','BZ456','ctx','https://h.test/app.js','high',4.5,'NEEDS_SCOPE_BIND'),
 ('S1','api_key','CD789','ctx','https://h.test/vendor.js','high',4.9,'ESCALATED_CRITICAL'),
 ('S1','mapbox_secret_token','sk.dead','ctxx','https://h.test/vendor.js','high',4.2,'DEMOTED_PUBLIC');
INSERT INTO scan_params (scan_id,host,param_name,source_url,endpoint,http_method) VALUES
 ('S1','h.test','id','https://h.test/app.js','https://api.h.test/v2/records','PUT');
`
	if _, err := db.Exec(seed); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestFunnelAndBound(t *testing.T) {
	db := fixture(t)
	st, err := Funnel(db)
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != 4 || st.Demoted != 1 || st.NeedsBind != 1 || st.Escalated != 1 || st.Unclassified != 1 {
		t.Fatalf("stats=%+v", st)
	}
	bound, err := BoundEndpoints(db, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(bound) != 2 {
		t.Fatalf("bound=%+v", bound)
	}
	values := map[string]bool{bound[0].Value: true, bound[1].Value: true}
	if !values["AK123"] || !values["BZ456"] {
		t.Fatalf("bound=%+v", bound)
	}
	b := bound[0]
	if b.Param != "id" || b.Method != "PUT" || b.Endpoint != "https://api.h.test/v2/records" {
		t.Fatalf("bound details=%+v", b)
	}
}
