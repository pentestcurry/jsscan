package vdp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// securityTxtBodyCap bounds the file we are willing to read (RFC 9116 files are
// key-value text; anything past this is not one).
const securityTxtBodyCap = 1 << 20 // 1 MiB

// UserAgent identifies discovery fetches — a security.txt lookup should be
// attributable.
const UserAgent = "jsscan-vdp/0.1 (authorisation lookup; local triage)"

// securityTxtCandidates lists the locations to try, in order: the RFC 9116
// well-known location over https, the legacy root location, then http for
// hosts without TLS.
func securityTxtCandidates(domain string) []string {
	return []string{
		"https://" + domain + "/.well-known/security.txt",
		"https://" + domain + "/security.txt",
		"http://" + domain + "/.well-known/security.txt",
		"http://" + domain + "/security.txt",
	}
}

// FetchSecurityTxt retrieves and parses the domain's security.txt. A domain
// that publishes none returns (nil, nil): "not published" is a result, and the
// caller records it as such. An error means every candidate failed to answer
// at the transport level.
func FetchSecurityTxt(ctx context.Context, hc *http.Client, domain string) (*SecurityTxt, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	var errs []string
	responded := false
	for _, u := range securityTxtCandidates(domain) {
		st, ok, err := fetchSecurityTxtAt(ctx, hc, u)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", u, err))
			continue
		}
		if ok {
			responded = true
		}
		if st.Usable() {
			return st, nil
		}
	}
	if !responded && len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	return nil, nil
}

// fetchSecurityTxtAt performs one candidate request. ok reports that the server
// answered at all; st is non-nil only on a 200 whose body parses as a file.
func fetchSecurityTxtAt(ctx context.Context, hc *http.Client, url string) (st *SecurityTxt, ok bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, true, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, securityTxtBodyCap))
	if err != nil {
		return nil, true, err
	}
	parsed := ParseSecurityTxt(string(body))
	parsed.SourceURL = url
	if !parsed.Usable() {
		return nil, true, nil
	}
	return parsed, true, nil
}

// ParseSecurityTxt parses the RFC 9116 key-value format: "Key: value" lines,
// '#' comments, repeated Contact entries. PGP-clearsigned bodies (RFC 4880
// section 7) are unwrapped and their armour ignored.
func ParseSecurityTxt(raw string) *SecurityTxt {
	st := &SecurityTxt{Raw: raw}
	text := unwrapClearsigned(raw)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, val, found := strings.Cut(trimmed, ":")
		if !found {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "contact":
			st.Contacts = append(st.Contacts, val)
		case "policy":
			if st.Policy == "" {
				st.Policy = val
			}
		case "expires":
			if st.Expires == "" {
				st.Expires = val
			}
		case "canonical":
			if st.Canonical == "" {
				st.Canonical = val
			}
		}
	}
	return st
}

// unwrapClearsigned returns the message part of a PGP clearsigned body: it
// skips the armour headers after the BEGIN line (down to the first blank line)
// and cuts everything from the signature block on.
func unwrapClearsigned(raw string) string {
	const begin = "-----BEGIN PGP SIGNED MESSAGE-----"
	const sig = "-----BEGIN PGP SIGNATURE-----"
	i := strings.Index(raw, begin)
	if i < 0 {
		return raw
	}
	msg := raw[i+len(begin):]
	if j := strings.Index(msg, sig); j >= 0 {
		msg = msg[:j]
	}
	// Armour headers (Hash: sha256 …) run to the first blank line.
	lines := strings.Split(msg, "\n")
	for k, line := range lines {
		if strings.TrimSpace(strings.TrimRight(line, "\r")) == "" {
			return strings.Join(lines[k+1:], "\n")
		}
	}
	return ""
}
