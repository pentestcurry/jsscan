package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"jsscan/internal/crawl"
	"jsscan/internal/evidence"
)

func TestArchivedURLRowIsHonest(t *testing.T) {
	body := []byte(`console.log("archived")`)
	row := archivedURLRow(evidence.ArchivedItem{
		Timestamp: "20200101000000",
		Original:  "https://example.com/app.js",
		MIMEType:  "application/javascript",
		Digest:    "abc",
	}, body)
	if row.Source != "wayback-archive" || row.Kind != "js" {
		t.Errorf("row = %+v", row)
	}
	if row.URL != "https://example.com/app.js" || row.Host != "example.com" {
		t.Errorf("url/host = %q/%q", row.URL, row.Host)
	}
	if row.ContentType != "application/javascript" {
		t.Errorf("mimetype = %q", row.ContentType)
	}
	sum := sha256.Sum256(body)
	if row.BodyHash != hex.EncodeToString(sum[:]) {
		t.Errorf("body hash = %q", row.BodyHash)
	}

	jsonRow := archivedURLRow(evidence.ArchivedItem{
		Original: "https://example.com/data.json?v=1",
		MIMEType: "application/json",
	}, []byte(`{"ok":true}`))
	if jsonRow.Kind != "other" || jsonRow.Host != "example.com" || !strings.HasSuffix(jsonRow.URL, "?v=1") {
		t.Errorf("json row = %+v", jsonRow)
	}
}

func TestArchivedRouteRow(t *testing.T) {
	row := archivedRouteRow("https://example.com/app.js", crawl.URLRecord{
		Host: "api.example.com", URL: "https://api.example.com/v1/users",
		Method: "GET", CandidateType: "fetch",
	})
	if row.Kind != "route" || row.Source != "https://example.com/app.js" || row.FoundIn != row.Source {
		t.Errorf("route row = %+v", row)
	}
	if row.DiscoveredFrom != "route-candidate" || !row.Unverified || row.Method != "GET" || row.CandidateType != "fetch" {
		t.Errorf("route provenance = %+v", row)
	}
}
