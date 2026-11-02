package dns

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// QuorumVerdict is the confirmation a DoH quorum gives for a system-resolver
// NXDOMAIN. Unknown is a real answer: a transport failure is not evidence that
// a name is dead, and a takeover must never be reported from it.
type QuorumVerdict string

const (
	QuorumNXDOMAIN QuorumVerdict = "nxdomain"
	QuorumExists   QuorumVerdict = "exists"
	QuorumUnknown  QuorumVerdict = "unknown"
)

// QuorumFunc asks two independent resolvers about a name. The live probe takes
// one of these so tests and offline runs can leave it nil.
type QuorumFunc func(ctx context.Context, name string) QuorumVerdict

// DefaultDoHEndpoints are two independent public resolvers. They are used only
// to confirm a CNAME target the system resolver already called NXDOMAIN — a
// bounded, rare request, not a per-host pass.
var DefaultDoHEndpoints = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/dns-query",
}

// DoHQuorum confirms an NXDOMAIN against DefaultDoHEndpoints.
func DoHQuorum(ctx context.Context, name string) QuorumVerdict {
	return DoHQuorumWith(ctx, name, DefaultDoHEndpoints)
}

// DoHQuorumWith queries each endpoint over DoH and returns NXDOMAIN only when
// every endpoint answered NXDOMAIN. One endpoint naming the name (even with no
// address records) means it exists; any transport failure or non-NOERROR/
// NXDOMAIN response makes the result Unknown.
func DoHQuorumWith(ctx context.Context, name string, endpoints []string) QuorumVerdict {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(endpoints) < 2 {
		return QuorumUnknown
	}
	answered, nx, exists, failures := 0, 0, 0, 0
	for _, ep := range endpoints {
		rcode, err := dohRCode(ctx, ep, name, 1) // A
		if err != nil {
			failures++
			continue
		}
		answered++
		switch rcode {
		case 0: // NOERROR: the name exists (a NODATA answer still means it exists)
			exists++
		case 3: // NXDOMAIN
			nx++
		default: // SERVFAIL, REFUSED, FORMERR: not a verdict
			failures++
		}
	}
	if exists > 0 {
		return QuorumExists
	}
	if failures == 0 && answered >= 2 && nx == answered {
		return QuorumNXDOMAIN
	}
	return QuorumUnknown
}

// dohRCode sends one GET query (RFC 8484 wire format in the `dns` parameter)
// and returns the DNS RCODE. GET-only: no write method is sent to a resolver.
func dohRCode(ctx context.Context, endpoint, name string, qtype uint16) (int, error) {
	body, err := dohMessage(ctx, endpoint, name, qtype)
	if err != nil {
		return 0, err
	}
	flags := binary.BigEndian.Uint16(body[2:4])
	return int(flags & 0x000f), nil
}

// dohMessage sends one GET query (RFC 8484 wire format in the `dns` parameter)
// and returns the raw DNS message. GET-only: no write method is sent.
func dohMessage(ctx context.Context, endpoint, name string, qtype uint16) ([]byte, error) {
	query, err := buildDNSQuery(name, qtype)
	if err != nil {
		return nil, err
	}
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	url := endpoint + sep + "dns=" + base64.RawURLEncoding.EncodeToString(query)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "jsscan-doh/1.0 (authorized security assessment)")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh %s: status %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("doh %s: short message", endpoint)
	}
	return body, nil
}

// buildDNSQuery encodes an A/HTTPS query for the DoH GET parameter.
func buildDNSQuery(name string, qtype uint16) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(name) > 253 {
		return nil, fmt.Errorf("invalid DNS name %q", name)
	}
	b := make([]byte, 0, 12+len(name)+6)
	// ID 0, flags RD, QDCOUNT 1, AN/NS/AR 0.
	b = append(b, 0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("invalid label in %q", name)
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return b, nil
}
