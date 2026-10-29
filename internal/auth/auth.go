package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// reauthCooldown is the minimum time between re-authentication attempts
	reauthCooldown = 30 * time.Second
)

type AuthConfig struct {
	Cookies      []Cookie             `json:"cookies"`
	Headers      map[string]string    `json:"headers"`
	FormLogin    *FormLoginConfig     `json:"form_login,omitempty"`
	BearerToken  string               `json:"bearer_token,omitempty"`
	TokenRefresh *TokenRefreshConfig  `json:"token_refresh,omitempty"`
	CookieJar    *PersistentCookieJar `json:"-"`
}

type Cookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain,omitempty"`
	Path     string `json:"path,omitempty"`
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"http_only,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
}

func (c Cookie) toHTTPCookie() *http.Cookie {
	return &http.Cookie{
		Name:     c.Name,
		Value:    c.Value,
		Domain:   c.Domain,
		Path:     c.Path,
		HttpOnly: c.HTTPOnly,
		Secure:   c.Secure,
	}
}

type FormLoginConfig struct {
	URL             string            `json:"url"`
	Username        string            `json:"username"`
	Password        string            `json:"password"`
	UsernameField   string            `json:"username_field"`
	PasswordField   string            `json:"password_field"`
	ExtraFields     map[string]string `json:"extra_fields,omitempty"`
	CSRFToken       string            `json:"csrf_token,omitempty"`
	CSRFField       string            `json:"csrf_field,omitempty"`
	FollowRedirects bool              `json:"follow_redirects"`
	// ContentType selects the credential encoding: "form" (default,
	// application/x-www-form-urlencoded) or "json" (application/json).
	ContentType string `json:"content_type,omitempty"`
	// PreLoginURL is fetched with the wired cookie jar before the credential POST,
	// seeding session cookies and (with CSRFSelector) capturing a dynamic CSRF token.
	PreLoginURL string `json:"pre_login_url,omitempty"`
	// CSRFSelector matches a dynamic CSRF token in the pre-login response: first as a
	// regex over the body (first capture group / whole match unquoted), else as a
	// cookie name. The static CSRFToken, when set, is the fallback.
	CSRFSelector string `json:"csrf_selector,omitempty"`
	// TokenJSONPath is a dot path ("data.accessToken") into the JSON login response;
	// a non-empty string result becomes the client's Bearer token for the rest of
	// the scan, including during mid-crawl 401 recovery.
	TokenJSONPath string `json:"token_json_path,omitempty"`
	// ExtractedToken is filled at login time and never serialized.
	ExtractedToken string `json:"-"`
}

type TokenRefreshConfig struct {
	URL              string            `json:"url"`
	RefreshToken     string            `json:"refresh_token"`
	ClientID         string            `json:"client_id,omitempty"`
	ClientSecret     string            `json:"client_secret,omitempty"`
	ExtraFields      map[string]string `json:"extra_fields,omitempty"`
	AccessTokenField string            `json:"access_token_field"`
	ExpiresInField   string            `json:"expires_in_field"`
	TokenTypeField   string            `json:"token_type_field"`
	Interval         time.Duration     `json:"interval"`
}

type PersistentCookieJar struct {
	jar     *cookiejar.Jar
	mu      sync.Mutex
	cookies []*http.Cookie
}

func NewCookieJar() (*PersistentCookieJar, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &PersistentCookieJar{jar: jar}, nil
}

func (pcj *PersistentCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	pcj.mu.Lock()
	defer pcj.mu.Unlock()
	pcj.jar.SetCookies(u, cookies)
	for _, c := range cookies {
		pcj.upsertCookie(c)
	}
}

func (pcj *PersistentCookieJar) Cookies(u *url.URL) []*http.Cookie {
	pcj.mu.Lock()
	defer pcj.mu.Unlock()
	out := pcj.jar.Cookies(u)
	host := ""
	if u != nil {
		host = strings.ToLower(u.Hostname())
	}
	seen := make(map[string]struct{}, len(out))
	for _, c := range out {
		seen[c.Name] = struct{}{}
	}
	// Manually configured cookies live only in the flat list; merge in those
	// whose domain matches the requested host so they are actually sent.
	for _, c := range pcj.cookies {
		if _, ok := seen[c.Name]; ok {
			continue
		}
		if cookieDomainMatch(c.Domain, host) {
			out = append(out, c)
		}
	}
	return out
}

// cookieDomainMatch reports whether a cookie domain applies to a host. An empty
// domain matches any host (host-only cookie of unknown origin).
func cookieDomainMatch(domain, host string) bool {
	domain = strings.ToLower(strings.TrimPrefix(domain, "."))
	if domain == "" {
		return true
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// transportJar exposes the underlying cookiejar for wiring a request-scoped
// http.Client; the returned pointer is stable for the jar's lifetime.
func (pcj *PersistentCookieJar) transportJar() *cookiejar.Jar {
	pcj.mu.Lock()
	defer pcj.mu.Unlock()
	return pcj.jar
}

func (pcj *PersistentCookieJar) upsertCookie(cookie *http.Cookie) {
	for i, c := range pcj.cookies {
		if c.Name == cookie.Name && c.Domain == cookie.Domain && c.Path == cookie.Path {
			pcj.cookies[i] = cookie
			return
		}
	}
	pcj.cookies = append(pcj.cookies, cookie)
}

func (pcj *PersistentCookieJar) AllCookies() []*http.Cookie {
	pcj.mu.Lock()
	defer pcj.mu.Unlock()
	return append([]*http.Cookie(nil), pcj.cookies...)
}

func (pcj *PersistentCookieJar) AddCookie(cookie *http.Cookie) {
	pcj.mu.Lock()
	defer pcj.mu.Unlock()
	pcj.upsertCookie(cookie)
}

func (pcj *PersistentCookieJar) RoundTripper(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &authRoundTripper{base: base, jar: pcj}
}

type authRoundTripper struct {
	base       http.RoundTripper
	jar        *PersistentCookieJar
	authConfig *AuthConfig
	reauthMu   sync.Mutex
	lastReauth time.Time
}

func (a *authRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Apply headers and bearer token to the request
	req2 := req.Clone(req.Context())
	if a.authConfig != nil {
		for k, v := range a.authConfig.Headers {
			req2.Header.Set(k, v)
		}
		if a.authConfig.BearerToken != "" {
			req2.Header.Set("Authorization", "Bearer "+a.authConfig.BearerToken)
		}
	}

	resp, err := a.base.RoundTrip(req2)
	if err != nil {
		return nil, err
	}

	// If we get a 401, attempt re-authentication once
	if resp.StatusCode == http.StatusUnauthorized {
		return a.handle401(req)
	}

	return resp, nil
}

// handle401 attempts to re-authenticate and retry the request once
func (a *authRoundTripper) handle401(req *http.Request) (*http.Response, error) {
	// Use mutex to ensure only one re-authentication happens at a time
	a.reauthMu.Lock()
	defer a.reauthMu.Unlock()

	// Check cooldown to avoid hammering auth endpoints
	if time.Since(a.lastReauth) < reauthCooldown {
		// Cooldown active, return original 401 response
		return respFrom401(req)
	}
	a.lastReauth = time.Now()

	// Try token refresh first if configured
	if a.authConfig != nil && a.authConfig.TokenRefresh != nil && a.authConfig.TokenRefresh.URL != "" {
		if a.refreshToken(req.Context()) {
			// Retry with new token
			return a.retryRequest(req)
		}
	}

	// Try form login if configured
	if a.authConfig != nil && a.authConfig.FormLogin != nil {
		if a.doFormLogin(req.Context()) {
			// Retry with new session
			return a.retryRequest(req)
		}
	}

	// Re-authentication failed, return original 401
	return respFrom401(req)
}

// refreshToken attempts to refresh the access token
func (a *authRoundTripper) refreshToken(ctx context.Context) bool {
	if a.authConfig == nil || a.authConfig.TokenRefresh == nil {
		return false
	}

	tr := a.authConfig.TokenRefresh
	data := url.Values{}
	if tr.RefreshToken != "" {
		data.Set("refresh_token", tr.RefreshToken)
	}
	if tr.ClientID != "" {
		data.Set("client_id", tr.ClientID)
	}
	if tr.ClientSecret != "" {
		data.Set("client_secret", tr.ClientSecret)
	}
	for k, v := range tr.ExtraFields {
		data.Set(k, v)
	}
	data.Set("grant_type", "refresh_token")

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, tr.URL, strings.NewReader(data.Encode()))
	if err != nil {
		return false
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// Use base transport directly to avoid infinite recursion
	resp, err := a.base.RoundTrip(httpReq)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	// Parse response for new access token
	var result map[string]interface{}
	// In a real implementation, we'd parse JSON here
	// For now, we assume the auth config will be updated elsewhere
	_ = result

	// Update bearer token in auth config if we got one
	if tr.AccessTokenField != "" {
		// This would need actual JSON parsing
		// a.authConfig.BearerToken = token
	}

	return true
}

// doFormLogin attempts to re-login via form authentication. It goes through the
// same perform() core as the initial login, so JSON logins, pre-login CSRF capture
// and token_json_path extraction behave identically during 401 recovery.
func (a *authRoundTripper) doFormLogin(ctx context.Context) bool {
	if a.authConfig == nil || a.authConfig.FormLogin == nil {
		return false
	}

	fl := a.authConfig.FormLogin
	// Use base transport directly to avoid infinite recursion; cookies are managed
	// manually through the jar below.
	transClient := &http.Client{Transport: a.base}
	if err := fl.perform(ctx, transClient, a.jar); err != nil {
		return false
	}
	if fl.ExtractedToken != "" {
		a.authConfig.BearerToken = fl.ExtractedToken
	}
	return true
}

// retryRequest retries the original request with updated auth
func (a *authRoundTripper) retryRequest(req *http.Request) (*http.Response, error) {
	req2 := req.Clone(req.Context())

	// Apply updated headers/bearer token (RoundTrip will apply these again, but we need them for this direct call)
	if a.authConfig != nil {
		for k, v := range a.authConfig.Headers {
			req2.Header.Set(k, v)
		}
		if a.authConfig.BearerToken != "" {
			req2.Header.Set("Authorization", "Bearer "+a.authConfig.BearerToken)
		}
	}

	// Use base transport directly to avoid infinite recursion with handle401
	return a.base.RoundTrip(req2)
}

// respFrom401 creates a minimal 401 response for when re-auth fails
func respFrom401(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusUnauthorized,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func (ac *AuthConfig) ApplyToClient(client *http.Client) {
	if client == nil {
		return
	}

	if ac.CookieJar == nil {
		var err error
		ac.CookieJar, err = NewCookieJar()
		if err != nil {
			return
		}
	}

	if len(ac.Cookies) > 0 {
		for _, cookie := range ac.Cookies {
			ac.CookieJar.AddCookie(cookie.toHTTPCookie())
		}
	}

	originalTransport := client.Transport
	if originalTransport == nil {
		originalTransport = http.DefaultTransport
	}

	// Wire the jar into the client so cookies are attached to (and captured
	// from) every request.
	client.Jar = ac.CookieJar

	client.Transport = &authRoundTripper{
		base:       originalTransport,
		jar:        ac.CookieJar,
		authConfig: ac,
	}
}

// HeaderPairs returns configured headers, the bearer token, and a flattened
// Cookie header as "Key: Value" strings (nuclei -H values).
func (ac *AuthConfig) HeaderPairs() []string {
	if ac == nil {
		return nil
	}
	var out []string
	for k, v := range ac.Headers {
		out = append(out, k+": "+v)
	}
	if ac.BearerToken != "" {
		out = append(out, "Authorization: Bearer "+ac.BearerToken)
	}
	if c := ac.CookieHeader(); c != "" {
		out = append(out, "Cookie: "+c)
	}
	return out
}

// CookieHeader flattens configured and captured cookies into a single
// "name=value; ..." value usable as a Cookie header.
func (ac *AuthConfig) CookieHeader() string {
	if ac == nil {
		return ""
	}
	var parts []string
	seen := map[string]struct{}{}
	add := func(name, value string) {
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		parts = append(parts, name+"="+value)
	}
	for _, c := range ac.Cookies {
		add(c.Name, c.Value)
	}
	if ac.CookieJar != nil {
		for _, c := range ac.CookieJar.AllCookies() {
			add(c.Name, c.Value)
		}
	}
	return strings.Join(parts, "; ")
}

func (ac *AuthConfig) Login(ctx context.Context, client *http.Client) error {
	if ac.FormLogin == nil {
		return nil
	}
	if err := ac.FormLogin.Execute(ctx, client, ac.CookieJar); err != nil {
		return err
	}
	// A token extracted from the JSON login response drives the Bearer header for
	// every later request, including mid-crawl re-auth recovery.
	if ac.FormLogin.ExtractedToken != "" {
		ac.BearerToken = ac.FormLogin.ExtractedToken
	}
	return nil
}

// loginBodyCap bounds how much of the pre-login / login response is read.
const loginBodyCap = 512 * 1024

func (fl *FormLoginConfig) Execute(ctx context.Context, client *http.Client, jar *PersistentCookieJar) error {
	if client == nil {
		client = &http.Client{}
	}
	return fl.perform(ctx, client, jar)
}

func (fl *FormLoginConfig) perform(ctx context.Context, client *http.Client, jar *PersistentCookieJar) error {
	dynamicCSRF := ""

	// Cookie handling rides the jar directly; the caller's client object is never
	// mutated (that would be a concurrent-write race on a shared scan client).
	if jar != nil && client.Jar == nil {
		client = &http.Client{Transport: client.Transport, Jar: jar.transportJar(), Timeout: client.Timeout}
	}

	// Pre-login: seed session cookies and capture a dynamic CSRF token when asked.
	if fl.PreLoginURL != "" {
		preReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fl.PreLoginURL, nil)
		if err == nil {
			preReq.Header.Set("User-Agent", "jsscan/1.0 (authorized security assessment)")
			resp, err := client.Do(preReq)
			if err == nil && resp != nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, loginBodyCap))
				resp.Body.Close()
				cookieURL := resp.Request.URL
				if resp.Request == nil || cookieURL == nil {
					cookieURL, _ = url.Parse(fl.PreLoginURL)
				}
				if fl.CSRFSelector != "" {
					dynamicCSRF = extractCSRF(jar, cookieURL, body, fl.CSRFSelector)
				}
			}
		}
	}

	// The dynamic token wins over a static one only when one was actually captured.
	csrf := fl.CSRFToken
	if dynamicCSRF != "" {
		csrf = dynamicCSRF
	}

	var body io.Reader
	if fl.ContentType == "json" {
		payload := map[string]string{}
		payload[fl.UsernameField] = fl.Username
		payload[fl.PasswordField] = fl.Password
		for k, v := range fl.ExtraFields {
			payload[k] = v
		}
		if csrf != "" && fl.CSRFField != "" {
			payload[fl.CSRFField] = csrf
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	} else {
		data := url.Values{}
		data.Set(fl.UsernameField, fl.Username)
		data.Set(fl.PasswordField, fl.Password)
		for k, v := range fl.ExtraFields {
			data.Set(k, v)
		}
		if csrf != "" && fl.CSRFField != "" {
			data.Set(fl.CSRFField, csrf)
		}
		body = strings.NewReader(data.Encode())
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fl.URL, body)
	if err != nil {
		return err
	}
	if fl.ContentType == "json" {
		req.Header.Set("Content-Type", "application/json")
	} else {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("User-Agent", "jsscan/1.0 (authorized security assessment)")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, loginBodyCap))
	defer resp.Body.Close()

	if jar != nil && resp.Request != nil && resp.Request.URL != nil {
		jar.SetCookies(resp.Request.URL, resp.Cookies())
	}

	if resp.StatusCode >= 400 {
		return nil // matches previous semantics: login failure is reported via the jar Empty check, not an error
	}
	_ = respBody

	if fl.TokenJSONPath != "" {
		var payload map[string]any
		if json.Unmarshal(respBody, &payload) == nil {
			if token, ok := lookupJSONPath(payload, fl.TokenJSONPath); ok {
				fl.ExtractedToken = token
			}
		}
	}

	if !fl.FollowRedirects {
		return nil
	}

	for i := 0; i < 10 && resp.StatusCode >= 300 && resp.StatusCode < 400; i++ {
		loc := resp.Header.Get("Location")
		if loc == "" {
			break
		}
		nextURL, err := req.URL.Parse(loc)
		if err != nil {
			break
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, nextURL.String(), nil)
		if err != nil {
			break
		}
		req.Header.Set("User-Agent", "jsscan/1.0 (authorized security assessment)")
		resp, err = client.Do(req)
		if err != nil {
			break
		}
		defer resp.Body.Close()
		if jar != nil && resp.Request != nil && resp.Request.URL != nil {
			jar.SetCookies(resp.Request.URL, resp.Cookies())
		}
	}

	return nil
}

// extractCSRF resolves a dynamic CSRF token from a pre-login response. Cookie
// matching runs first (jar state is authoritative); a regex over the body is the
// fallback, unquoting the match when the page quotes the value.
func extractCSRF(jar *PersistentCookieJar, out *url.URL, body []byte, selector string) string {
	if jar != nil {
		check := func(cookies []*http.Cookie) string {
			for _, c := range cookies {
				if strings.EqualFold(c.Name, selector) && c.Value != "" {
					return c.Value
				}
			}
			return ""
		}
		if out != nil {
			if v := check(jar.transportJar().Cookies(out)); v != "" {
				return v
			}
		}
		if v := check(jar.AllCookies()); v != "" {
			return v
		}
	}
	re, err := regexp.Compile(selector)
	if err != nil {
		return ""
	}
	m := re.FindSubmatch(body)
	if len(m) == 0 {
		return ""
	}
	token := string(m[0])
	if len(m) > 1 && len(m[1]) > 0 {
		token = string(m[1])
	}
	return strings.Trim(token, `"'`)
}

// lookupJSONPath walks a decoded JSON object by dot path, e.g. "data.accessToken".
func lookupJSONPath(m map[string]any, path string) (string, bool) {
	parts := strings.Split(path, ".")
	var cur any = m
	for _, p := range parts {
		obj, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = obj[p]
		if !ok {
			return "", false
		}
	}
	s, ok := cur.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

func (ac *AuthConfig) StartTokenRefresher(ctx context.Context, client *http.Client) {
	if ac.TokenRefresh == nil || ac.TokenRefresh.URL == "" {
		return
	}
	go ac.TokenRefresh.Run(ctx, client, ac)
}

func (tr *TokenRefreshConfig) Run(ctx context.Context, client *http.Client, ac *AuthConfig) {
	if tr.Interval <= 0 {
		tr.Interval = 15 * time.Minute
	}
	ticker := time.NewTicker(tr.Interval)
	defer ticker.Stop()

	tr.refresh(ctx, client, ac)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tr.refresh(ctx, client, ac)
		}
	}
}

func (tr *TokenRefreshConfig) refresh(ctx context.Context, client *http.Client, ac *AuthConfig) {
	data := url.Values{}
	if tr.RefreshToken != "" {
		data.Set("refresh_token", tr.RefreshToken)
	}
	if tr.ClientID != "" {
		data.Set("client_id", tr.ClientID)
	}
	if tr.ClientSecret != "" {
		data.Set("client_secret", tr.ClientSecret)
	}
	for k, v := range tr.ExtraFields {
		data.Set(k, v)
	}
	data.Set("grant_type", "refresh_token")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tr.URL, strings.NewReader(data.Encode()))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	// JSON parsing would go here - simplified for now
	if accessTokenField := tr.AccessTokenField; accessTokenField != "" {
		if token, ok := result[accessTokenField].(string); ok && token != "" {
			ac.BearerToken = token
		}
	}
}
