package enum

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"jsscan/internal/ratelimit"
)

var rateLimiter = ratelimit.DefaultMultiLimiter()

// HTTPSource fetches a JSON endpoint over HTTP. Tests inject their own implementation.
type HTTPSource interface {
	Get(ctx context.Context, url string) (io.ReadCloser, error)
}

type httpSource struct{ c *http.Client }

func (h httpSource) Get(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// Identify honestly. Presenting as a browser to get past a block is the beginning of
	// evasion, and evasion is out of bounds for this module.
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := h.c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return resp.Body, nil
}

const userAgent = "jsscan/1.0 (authorized security assessment)"

// fetchJSON gets a URL and decodes it, bounded so a large response cannot exhaust memory.
func fetchJSON(ctx context.Context, h HTTPSource, rawURL string, v any) error {
	if h == nil {
		h = httpSource{c: &http.Client{Timeout: 60 * time.Second}}
	}
	host := extractHost(rawURL)
	if host != "" {
		if err := rateLimiter.Wait(ctx, host, 1, 2); err != nil {
			return err
		}
	}
	body, err := h.Get(ctx, rawURL)
	if err != nil {
		return err
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, 64<<20))
	if err != nil {
		return fmt.Errorf("read %s: %w", rawURL, err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("decode %s: %w", rawURL, err)
	}
	return nil
}

func extractHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// fetchBytes gets a URL as raw bytes (bounded). Used by free text/JSON sources.
func fetchBytes(ctx context.Context, h HTTPSource, rawURL string) ([]byte, error) {
	if h == nil {
		h = httpSource{c: &http.Client{Timeout: 90 * time.Second}}
	}
	host := extractHost(rawURL)
	if host != "" {
		if err := rateLimiter.Wait(ctx, host, 1, 2); err != nil {
			return nil, err
		}
	}
	body, err := h.Get(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rawURL, err)
	}
	return raw, nil
}

// CTSource reads Certificate Transparency: the public log of certificates that were
// genuinely issued, by a certificate authority, for names that genuinely existed.
//
// It is the highest-value source available for this task and it contacts nobody. It is also
// the only one that works against a wildcarded domain, because a catch-all DNS record does
// not retroactively issue certificates.
//
// Its limit is age. CT shows what existed, not what exists — which is precisely why a later
// liveness stage is required rather than optional.
type CTSource struct {
	// Endpoint carries a {domain} placeholder rather than a bare %s, so a URL that happens
	// to contain a percent sign is not silently mangled by a formatting call.
	Endpoint string
	HTTP     HTTPSource
	label    string
}

func (c CTSource) Name() string {
	if c.label != "" {
		return c.label
	}
	return "ct"
}

// ResolvesLiveDNS is false. CT reads a published log.
func (c CTSource) ResolvesLiveDNS() bool { return false }

// crt.sh returns name_value as a single newline-separated string.
type ctEntry struct {
	NameValue string `json:"name_value"`
}

func (c CTSource) Collect(ctx context.Context, domain string) ([]string, error) {
	u := strings.Replace(c.Endpoint, "{domain}", domain, 1)
	if strings.Contains(u, "{domain}") {
		return nil, fmt.Errorf("ct: unsubstituted placeholder in %q", c.Endpoint)
	}
	var entries []ctEntry
	if err := fetchJSON(ctx, c.HTTP, u, &entries); err != nil {
		return nil, err
	}

	var out []string
	for _, e := range entries {
		// One certificate can cover hundreds of names, and SAN fields are newline-delimited.
		for _, name := range strings.Split(e.NameValue, "\n") {
			if name = strings.TrimSpace(name); name != "" {
				out = append(out, name)
			}
		}
	}
	return out, nil
}

// CertSpotterSource is a second CT reader.
//
// Redundancy is not decoration here. crt.sh failed repeatedly during testing — 502, 429 and
// 404 across one session — and a single-reader design turns that into an empty result
// rather than a degraded one. Two independent readers mean one outage costs coverage, not
// correctness.
type CertSpotterSource struct {
	Endpoint string
	HTTP     HTTPSource
}

func (CertSpotterSource) Name() string          { return "certspotter" }
func (CertSpotterSource) ResolvesLiveDNS() bool { return false }

type certSpotterEntry struct {
	DNSNames []string `json:"dns_names"`
}

func (c CertSpotterSource) Collect(ctx context.Context, domain string) ([]string, error) {
	u := strings.Replace(c.Endpoint, "{domain}", domain, 1)
	var entries []certSpotterEntry
	if err := fetchJSON(ctx, c.HTTP, u, &entries); err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.DNSNames...)
	}
	return out, nil
}
