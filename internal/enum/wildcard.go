package enum

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"jsscan/internal/dns"
)

// wildcardProbeTimeout bounds the probe lookup. The system resolver has no
// deadline of its own: a DNS server that blackholes queries (drops packets
// instead of refusing them) would block the probe — and therefore the whole
// scan at 5% — indefinitely. A bounded probe turns that into a visible error
// the operator can act on instead of a scan that never finishes.
const wildcardProbeTimeout = 15 * time.Second

// WildcardBodyCap is how many bytes of a response body the wildcard
// fingerprint covers.
//
// The profile that captures the fingerprint and the live probe that compares
// against it must read the SAME bytes. A hash over 64 KiB can never equal a
// hash over 4 KiB, so for any page larger than the smaller cap the clone
// filter silently stops matching — and every catch-all host is then reported
// alive. The crowdin.com scan reported 88 of its 104 "alive" hosts as one
// catch-all landing page, and the live stage never noticed.
const WildcardBodyCap = 4096

// wildcardProbeClient is the HTTP client the fingerprint probe uses. It is a
// function so a test can point the probe at a local server.
var wildcardProbeClient = func() *http.Client {
	return &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// WildcardProfile captures the fingerprint of a wildcard DNS response.
// This allows downstream stages (live probing, crawling) to filter out
// wildcard clones while preserving legitimate hosts that differ from the
// wildcard response.
type WildcardProfile struct {
	// IPs are the IP addresses returned by the wildcard DNS resolution
	IPs []string `json:"ips,omitempty"`
	// HTTPStatusCode is the HTTP status code from probing a wildcard subdomain
	HTTPStatusCode int `json:"http_status_code,omitempty"`
	// ResponseHash is the SHA256 hash of the normalized response body
	ResponseHash string `json:"response_hash,omitempty"`
	// ContentLength is the length of the response body
	ContentLength int64 `json:"content_length,omitempty"`
	// TLSValid indicates if the wildcard subdomain has valid TLS
	TLSValid *bool `json:"tls_valid,omitempty"`
}

// WildcardProbe resolves one random label under the domain.
//
// The label is 20 random characters from crypto/rand. Two properties matter: it must never
// have been asked before by anyone, and it must not be predictable. An attacker who could
// pre-create the probe label, or who knew which label we would pick, could make the probe
// return NXDOMAIN against a domain that genuinely has a catch-all — disabling the one guard
// the rest of the enumeration depends on.
func WildcardProbe(ctx context.Context, domain string, r Resolver) (bool, error) {
	profile, err := WildcardProbeProfile(ctx, domain, r)
	if err != nil {
		return false, err
	}
	return profile != nil && len(profile.IPs) > 0, nil
}

// WildcardProbeProfile performs an enhanced wildcard detection by probing
// 3 random UUID subdomains and capturing their DNS/HTTP fingerprints.
// This profile is used downstream to filter out wildcard clones.
func WildcardProbeProfile(ctx context.Context, domain string, r Resolver) (*WildcardProfile, error) {
	if r == nil {
		r = dns.NetResolver{}
	}
	const (
		alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
		nChars   = 20
		prefix   = "jsscan-probe-"
	)

	// Generate 3 random probe labels
	probes := make([]string, 3)
	for i := 0; i < 3; i++ {
		var rnd [64]byte
		var label [nChars]byte
		filled := 0
		for filled < nChars {
			if _, err := rand.Read(rnd[:]); err != nil {
				return nil, err
			}
			for _, b := range rnd {
				if filled == nChars {
					break
				}
				if b >= 252 {
					continue
				}
				label[filled] = alphabet[int(b)%len(alphabet)]
				filled++
			}
		}

		var b strings.Builder
		b.Grow(len(prefix) + nChars + 1 + len(domain))
		b.WriteString(prefix)
		b.Write(label[:])
		b.WriteByte('.')
		b.WriteString(domain)
		probes[i] = b.String()
	}

	// Resolve all 3 probes
	var allIPs []string
	var lastErr error
	for _, probe := range probes {
		probeCtx, cancel := context.WithTimeout(ctx, wildcardProbeTimeout)
		addrs, err := r.LookupHost(probeCtx, probe)
		cancel()
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				continue // NXDOMAIN is expected for non-wildcard
			}
			lastErr = err // Non-NXDOMAIN error - propagate later
			continue
		}
		if len(addrs) > 0 {
			allIPs = append(allIPs, addrs...)
		}
	}

	if len(allIPs) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, nil // No wildcard
	}

	// Deduplicate IPs
	ipSet := make(map[string]struct{})
	for _, ip := range allIPs {
		ipSet[ip] = struct{}{}
	}
	uniqueIPs := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		uniqueIPs = append(uniqueIPs, ip)
	}

	// Probe the first wildcard subdomain for HTTP fingerprint
	firstProbe := probes[0]
	profile := &WildcardProfile{
		IPs: uniqueIPs,
	}

	// HTTP probe to capture response characteristics
	client := wildcardProbeClient()

	for _, scheme := range []string{"https", "http"} {
		url := scheme + "://" + firstProbe + "/"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "jsscan/1.0 (wildcard probe)")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		// Read limited response body for hashing
		body, _ := io.ReadAll(io.LimitReader(resp.Body, WildcardBodyCap))
		hash := sha256.Sum256(body)
		profile.ResponseHash = hex.EncodeToString(hash[:])
		profile.ContentLength = int64(len(body))
		profile.HTTPStatusCode = resp.StatusCode

		// Check TLS validity for HTTPS
		if scheme == "https" && resp.TLS != nil {
			valid := true
			if len(resp.TLS.PeerCertificates) > 0 {
				opts := x509.VerifyOptions{DNSName: firstProbe}
				if len(resp.TLS.PeerCertificates) > 1 {
					opts.Intermediates = x509.NewCertPool()
					for _, cert := range resp.TLS.PeerCertificates[1:] {
						opts.Intermediates.AddCert(cert)
					}
				}
				_, err := resp.TLS.PeerCertificates[0].Verify(opts)
				if err != nil {
					valid = false
				}
			} else {
				valid = false
			}
			profile.TLSValid = &valid
		}
		break // Only probe one scheme that works
	}

	return profile, nil
}
