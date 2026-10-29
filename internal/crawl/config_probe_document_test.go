package crawl

import "testing"

// A config probe "returned a document" only when it is not the site's HTML
// shell. A SPA answers every unknown path with 200 text/html and a body that
// differs per path, so the body-hash comparison against "/" alone inflates the
// count — a scan reported "741 returned a document" for a site that returned
// none.
func TestConfigProbeDocumentIsNotTheHTMLShell(t *testing.T) {
	shell := "<!DOCTYPE html><html><head><title>App</title></head><body><div id=root></div></body></html>"
	cases := []struct {
		name        string
		contentType string
		body        string
		want        bool
	}{
		{"the SPA shell as text/html", "text/html; charset=utf-8", shell, true},
		{"the shell with an xhtml type", "application/xhtml+xml", shell, true},
		{"the shell with no content type", "", shell, true},
		{"an HTML page that is not a doctype", "", "<html><body>hi</body></html>", true},
		// A config file is not an HTML document, whatever the server calls it.
		{"a dotenv body typed as text/html", "text/html", "DB_HOST=localhost\nDB_PASS=hunter2", false},
		{"a dotenv body as text/plain", "text/plain", "DB_HOST=localhost", false},
		{"a JSON config", "application/json", `{"apiKey":"abc"}`, false},
		{"a git config", "text/plain", "[core]\n\trepositoryformatversion = 0", false},
		// A body with no content type that only mentions a tag is not a shell.
		{"a value containing a script tag", "", "template=<script src=x>", false},
		{"an empty body", "", "", false},
	}
	for _, tc := range cases {
		if got := isHTMLDocument(tc.contentType, tc.body); got != tc.want {
			t.Errorf("%s: isHTMLDocument(%q, …) = %v, want %v", tc.name, tc.contentType, got, tc.want)
		}
	}
}
