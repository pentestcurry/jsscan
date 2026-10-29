package crawl

import (
	"net/url"
	"strings"
	"testing"
)

func TestCallContentType(t *testing.T) {
	cases := []struct{ args, want string }{
		{`"/api", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(x)}`, "application/json"},
		{`"/api", {method:"POST", headers:{"content-type":"application/x-www-form-urlencoded; charset=UTF-8"}}`, "application/x-www-form-urlencoded"},
		{`"/api", {method:"POST", headers:new Headers({"Content-Type":"text/plain"})}`, "text/plain"},
		{`"/api", {method:"POST", body: x}`, ""},
		{`"/api"`, ""},
	}
	for _, tc := range cases {
		if got := callContentType(tc.args); got != tc.want {
			t.Errorf("callContentType(%q) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestBodyPayloadFor(t *testing.T) {
	out, ok := bodyPayloadFor("{orderId,customer_ref}", "application/x-www-form-urlencoded", nil)
	if !ok {
		t.Fatal("a form body was refused")
	}
	vals, err := url.ParseQuery(string(out))
	if err != nil {
		t.Fatalf("form body %q is not parseable: %v", out, err)
	}
	if vals.Get("orderId") == "" || vals.Get("customer_ref") == "" {
		t.Errorf("form body %q lost a key", out)
	}
	if _, ok := bodyPayloadFor("{a}", "multipart/form-data; boundary=x", nil); ok {
		t.Error("a multipart body was invented")
	}
	jsonOut, ok := bodyPayloadFor("{orderId}", "application/json", nil)
	if !ok || !strings.Contains(string(jsonOut), "orderId") {
		t.Errorf("JSON body = %q, ok=%v", jsonOut, ok)
	}
}
