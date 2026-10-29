package signals

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func captureHeader(t *testing.T, path string, configure func(*http.Request)) http.Header {
	t.Helper()
	var hdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client := &http.Client{Transport: BrowserTransport(srv.Client().Transport)}
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(req)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return hdr
}

// TestBrowserTransportFillsDocumentProfile pins the navigation header set: a
// page fetch must carry the headers a browser sends, not just a User-Agent.
func TestBrowserTransportFillsDocumentProfile(t *testing.T) {
	h := captureHeader(t, "/page", nil)
	if ua := h.Get("User-Agent"); !strings.HasPrefix(ua, "Mozilla/5.0") {
		t.Errorf("User-Agent = %q, want a browser UA", ua)
	}
	if got := h.Get("Accept-Language"); got != "en-US,en;q=0.9" {
		t.Errorf("Accept-Language = %q", got)
	}
	if !strings.Contains(h.Get("Accept"), "text/html") {
		t.Errorf("Accept = %q, want a document accept", h.Get("Accept"))
	}
	if h.Get("Sec-Fetch-Site") != "none" || h.Get("Sec-Fetch-Mode") != "navigate" || h.Get("Sec-Fetch-Dest") != "document" {
		t.Errorf("Sec-Fetch = %q/%q/%q", h.Get("Sec-Fetch-Site"), h.Get("Sec-Fetch-Mode"), h.Get("Sec-Fetch-Dest"))
	}
	if h.Get("Upgrade-Insecure-Requests") != "1" || h.Get("Sec-Fetch-User") != "?1" {
		t.Errorf("navigation headers missing: uir=%q user=%q", h.Get("Upgrade-Insecure-Requests"), h.Get("Sec-Fetch-User"))
	}
}

// TestBrowserTransportScriptProfile pins the subresource shape: a bundle fetch
// looks like a script request, not a second navigation.
func TestBrowserTransportScriptProfile(t *testing.T) {
	h := captureHeader(t, "/_next/static/chunks/app.js", nil)
	if h.Get("Accept") != "*/*" {
		t.Errorf("Accept = %q, want */* for a script", h.Get("Accept"))
	}
	if h.Get("Sec-Fetch-Dest") != "script" || h.Get("Sec-Fetch-Mode") != "no-cors" {
		t.Errorf("Sec-Fetch = %q/%q", h.Get("Sec-Fetch-Mode"), h.Get("Sec-Fetch-Dest"))
	}
	if h.Get("Upgrade-Insecure-Requests") != "" {
		t.Error("a script request must not carry Upgrade-Insecure-Requests")
	}
}

// TestBrowserTransportKeepsExplicitUserAgent pins the override: an operator or
// auth config that sets a User-Agent keeps it.
func TestBrowserTransportKeepsExplicitUserAgent(t *testing.T) {
	h := captureHeader(t, "/page", func(r *http.Request) { r.Header.Set("User-Agent", "custom-agent/1.0") })
	if got := h.Get("User-Agent"); got != "custom-agent/1.0" {
		t.Errorf("User-Agent = %q, want the explicit one", got)
	}
}
