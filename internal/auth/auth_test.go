package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHeaderPairsAndCookieHeader(t *testing.T) {
	ac := &AuthConfig{
		Headers:     map[string]string{"X-Api-Key": "abc", "Accept": "application/json"},
		BearerToken: "tok123",
		Cookies:     []Cookie{{Name: "sid", Value: "s1"}, {Name: "csrftoken", Value: "c1"}},
	}
	if ch := ac.CookieHeader(); !strings.Contains(ch, "sid=s1") || !strings.Contains(ch, "csrftoken=c1") {
		t.Fatalf("cookie header=%q", ch)
	}
	joined := strings.Join(ac.HeaderPairs(), "|")
	for _, want := range []string{"X-Api-Key: abc", "Authorization: Bearer tok123", "Cookie: "} {
		if !strings.Contains(joined, want) {
			t.Fatalf("header pairs missing %q: %s", want, joined)
		}
	}
}

func TestApplyToClientAttachesCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("Cookie")))
	}))
	defer srv.Close()

	ac := &AuthConfig{Cookies: []Cookie{{Name: "sid", Value: "s1"}}}
	client := srv.Client()
	ac.ApplyToClient(client)

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "sid=s1") {
		t.Fatalf("cookie not sent: %q", string(buf[:n]))
	}
}

func TestPersistentCookieJarRoundTrip(t *testing.T) {
	jar, err := NewCookieJar()
	if err != nil {
		t.Fatal(err)
	}
	jar.AddCookie(&http.Cookie{Name: "session", Value: "abc", Path: "/"})
	got := jar.AllCookies()
	if len(got) != 1 || got[0].Name != "session" || got[0].Value != "abc" {
		t.Fatalf("AllCookies() = %+v, want one session=abc cookie", got)
	}
	// Upsert: same name/domain/path replaces instead of duplicating.
	jar.AddCookie(&http.Cookie{Name: "session", Value: "xyz", Path: "/"})
	if all := jar.AllCookies(); len(all) != 1 || all[0].Value != "xyz" {
		t.Fatalf("upsert failed: %+v, want single session=xyz", all)
	}
}

func TestPersistentCookieJarSetCookies(t *testing.T) {
	jar, err := NewCookieJar()
	if err != nil {
		t.Fatal(err)
	}
	u := &url.URL{Scheme: "https", Host: "example.com"}
	jar.SetCookies(u, []*http.Cookie{{Name: "a", Value: "1"}, {Name: "b", Value: "2"}})
	if got := jar.Cookies(u); len(got) != 2 {
		t.Fatalf("Cookies() = %d cookies, want 2", len(got))
	}
}

func TestApplyToClientAppliesAuth(t *testing.T) {
	ac := &AuthConfig{
		Cookies:     []Cookie{{Name: "sid", Value: "v", Domain: "example.com", Path: "/"}},
		Headers:     map[string]string{"X-Api-Key": "secret"},
		BearerToken: "tok123",
	}
	client := &http.Client{}
	ac.ApplyToClient(client)

	if ac.CookieJar == nil {
		t.Fatal("ApplyToClient did not create a cookie jar")
	}
	tr, ok := client.Transport.(*authRoundTripper)
	if !ok {
		t.Fatalf("client.Transport is %T, want *authRoundTripper", client.Transport)
	}
	if tr.authConfig.Headers["X-Api-Key"] != "secret" {
		t.Errorf("header not applied: %v", tr.authConfig.Headers)
	}
	if tr.authConfig.BearerToken != "tok123" {
		t.Errorf("bearer token not applied: %q", tr.authConfig.BearerToken)
	}
	if all := ac.CookieJar.AllCookies(); len(all) != 1 || all[0].Name != "sid" {
		t.Errorf("cookies not installed in jar: %+v", all)
	}
}

func TestApplyToClientNil(t *testing.T) {
	ac := &AuthConfig{BearerToken: "x"}
	ac.ApplyToClient(nil) // must not panic
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestAuthTransportAddsHeaders(t *testing.T) {
	captured := make(chan *http.Request, 1)
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		captured <- req
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}, nil
	})
	ac := &AuthConfig{
		Headers:     map[string]string{"X-Custom": "yes"},
		BearerToken: "b",
	}
	client := &http.Client{}
	ac.ApplyToClient(client)
	tr := client.Transport.(*authRoundTripper)
	tr.base = base

	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(req); err != nil {
		t.Fatal(err)
	}
	out := <-captured
	if got := out.Header.Get("X-Custom"); got != "yes" {
		t.Errorf("X-Custom = %q, want yes", got)
	}
	if got := out.Header.Get("Authorization"); got != "Bearer b" {
		t.Errorf("Authorization = %q, want Bearer b", got)
	}
}

func TestFormLoginExecutePostsFormAndStoresCookies(t *testing.T) {
	var gotForm url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
			return
		}
		gotForm = r.PostForm
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "logged-in"})
		w.WriteHeader(200)
	}))
	defer srv.Close()

	jar, err := NewCookieJar()
	if err != nil {
		t.Fatal(err)
	}
	fl := &FormLoginConfig{
		URL:           srv.URL,
		Username:      "user",
		Password:      "pass",
		UsernameField: "username",
		PasswordField: "password",
		ExtraFields:   map[string]string{"csrf": "tok"},
	}
	if err := fl.Execute(context.Background(), srv.Client(), jar); err != nil {
		t.Fatal(err)
	}
	if gotForm.Get("username") != "user" || gotForm.Get("password") != "pass" || gotForm.Get("csrf") != "tok" {
		t.Errorf("posted form = %v", gotForm)
	}
	cookies := jar.AllCookies()
	if len(cookies) != 1 || cookies[0].Value != "logged-in" {
		t.Errorf("login cookie not captured: %+v", cookies)
	}
}

func TestFormLoginJSONPreLoginCSRFAndTokenExtraction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login-page":
			http.SetCookie(w, &http.Cookie{Name: "csrf", Value: "dyn-token"})
			fmt.Fprint(w, `<meta name="csrf-token" content="dyn-token">`)
		case "/login":
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("content-type = %q", r.Header.Get("Content-Type"))
			}
			var payload map[string]string
			_ = json.NewDecoder(r.Body).Decode(&payload)
			if payload["username"] != "u" || payload["password"] != "p" {
				t.Errorf("credentials missing: %v", payload)
			}
			if payload["CSRFToken"] != "dyn-token" {
				t.Errorf("dynamic csrf missing: %v", payload)
			}
			w.WriteHeader(200)
			fmt.Fprint(w, `{"data":{"accessToken":"tok-123"}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	jar, err := NewCookieJar()
	if err != nil {
		t.Fatal(err)
	}
	fl := &FormLoginConfig{
		URL:           srv.URL + "/login",
		Username:      "u",
		Password:      "p",
		UsernameField: "username",
		PasswordField: "password",
		ContentType:   "json",
		PreLoginURL:   srv.URL + "/login-page",
		CSRFSelector:  "csrf", // resolves from the pre-login cookie
		CSRFField:     "CSRFToken",
		TokenJSONPath: "data.accessToken",
	}
	ac := &AuthConfig{FormLogin: fl, CookieJar: jar}
	if err := ac.Login(context.Background(), srv.Client()); err != nil {
		t.Fatal(err)
	}
	if fl.ExtractedToken != "tok-123" || ac.BearerToken != "tok-123" {
		t.Fatalf("token extraction failed: %q / %q", fl.ExtractedToken, ac.BearerToken)
	}
}

func TestLookupJSONPath(t *testing.T) {
	m := map[string]any{"data": map[string]any{"accessToken": "x", "n": 5}}
	if v, ok := lookupJSONPath(m, "data.accessToken"); !ok || v != "x" {
		t.Fatalf("got %q %v", v, ok)
	}
	if _, ok := lookupJSONPath(m, "data.missing"); ok {
		t.Fatal("missing path should not match")
	}
	if _, ok := lookupJSONPath(m, "data.accessToken.deep"); ok {
		t.Fatal("walking into a string should not match")
	}
}

func TestExtractCSRFRegex(t *testing.T) {
	body := []byte(`<input name="_csrf" value="abc-123"></form>`)
	if got := extractCSRF(nil, nil, body, `name="_csrf" value="([^"]+)"`); got != "abc-123" {
		t.Fatalf("got %q", got)
	}
	if got := extractCSRF(nil, nil, body, `name="other" value="([^"]+)"`); got != "" {
		t.Fatalf("no-match should be empty: %q", got)
	}
}

func TestLoginWithoutFormConfig(t *testing.T) {
	ac := &AuthConfig{}
	if err := ac.Login(context.Background(), &http.Client{}); err != nil {
		t.Fatalf("Login with nil FormLogin should be a no-op, got %v", err)
	}
}

func TestTokenRefreshDefaultsInterval(t *testing.T) {
	tr := &TokenRefreshConfig{URL: "http://127.0.0.1:1", RefreshToken: "r", AccessTokenField: "access_token"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tr.Run(ctx, &http.Client{}, &AuthConfig{})
	if tr.Interval != 15*time.Minute {
		t.Errorf("Interval = %v, want 15m default", tr.Interval)
	}
}

func TestStartTokenRefresherNoConfig(t *testing.T) {
	ac := &AuthConfig{}
	ac.StartTokenRefresher(context.Background(), &http.Client{}) // must not panic or spawn
}
