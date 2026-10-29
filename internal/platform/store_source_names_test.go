package platform

import (
	"testing"

	"jsscan/internal/testtemp"
)

func TestInsertSourceNames(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	url := "https://app.example.com/static/js/app.js.map"
	if err := st.InsertSourceNames("s1", "app.example.com", url,
		[]string{"clientSecret", "apiKey", "apiKey", ""}); err != nil {
		t.Fatal(err)
	}
	got, err := st.SourceNames("s1", url)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "apiKey" || got[1] != "clientSecret" {
		t.Fatalf("names = %v, want [apiKey clientSecret]", got)
	}
	// A re-crawl re-inserts the same rows; the PK keeps one each.
	if err := st.InsertSourceNames("s1", "app.example.com", url, []string{"apiKey"}); err != nil {
		t.Fatal(err)
	}
	got, err = st.SourceNames("s1", url)
	if err != nil || len(got) != 2 {
		t.Fatalf("after re-insert names = %v, err=%v", got, err)
	}
	if unknown, err := st.SourceNames("s1", "https://app.example.com/nope.map"); err != nil || len(unknown) != 0 {
		t.Fatalf("unknown map = %v, err=%v", unknown, err)
	}
}
