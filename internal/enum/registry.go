package enum

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"jsscan/internal/brute"
)

var PassiveSources = []string{
	"ct",
	"certspotter",
	"hackertarget",
	"anubis",
	"urlscan",
	"github-code",
}

var ActiveSources = []string{
	"dns-bruteforce",
	"dns-bruteforce-perm",
}

var DefaultPassiveSources = []string{"certspotter"}

var DefaultActiveSources = []string{"dns-bruteforce"}

var DefaultTools = []string{"subfinder-json"}

var DefaultKaliSources = []string{"knockpy"}

// RecommendedPassiveSources are the passive sources a dashboard scan runs when
// the operator has not chosen anything.
//
// Every exclusion is a measurement from the stored scans (2026-10-04 →
// 2026-10-20), not a preference:
//
//	anubis   failed 36/36 runs (HTTP 403)
//	wayback  13/38 runs failed and the 8 names it contributed came from
//	         110,915 records — its wildcard CDX query enumerates two hosts
//	ct       22/41 runs failed (HTTP 502) and 108 names came from 72,028 records
//	urlscan  ran cleanly but returned the same 7 records every time and not
//	         one name that another source had not already found — zero
//	         contributed names across every run that recorded the breakdown
//
// Everything listed here either runs reliably or adds names nothing else found.
var RecommendedPassiveSources = []string{"certspotter"}

// RecommendedTools are the external enumerators a dashboard scan runs when the
// operator has not chosen anything.
//
//	amass     timed out (3 min) in 16 of 35 runs and contributed 57 records in
//	          total — it usually sets the stage's wall clock for nothing
//	subfinder the same binary as subfinder-json without attribution: 385 names,
//	          and not one that another source had not already found
//
// knockpy and fierce are included because between them they are the sole
// finder of 641 alive hosts.
var RecommendedTools = []string{"subfinder-json", "assetfinder", "findomain", "knockpy", "fierce"}

func defaultWordlist() []string {
	path := filepath.Join("wordlists", "subdomains.txt")
	data, err := os.ReadFile(path)
	if err != nil {
		return brute.DefaultWordlist()
	}
	var words []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words = append(words, line)
	}
	return words
}

func NewPassiveSource(name string) (Source, error) {
	switch name {
	case "ct":
		return CTSource{Endpoint: "https://crt.sh/?q={domain}&output=json"}, nil
	case "certspotter":
		return CertSpotterSource{
			Endpoint: "https://api.certspotter.com/v1/issuances?domain={domain}" +
				"&include_subdomains=true&expand=dns_names&match_wildcards=true",
		}, nil
	case "wayback":
		return WaybackSource{}, nil
	case "hackertarget":
		return HackerTargetSource{}, nil
	case "anubis":
		return AnubisSource{}, nil
	case "urlscan":
		return URLScanSource{}, nil
	case "github-code":
		return GitHubCodeSource{}, nil
	default:
		return nil, fmt.Errorf("unknown passive source %q (try: %v)", name, PassiveSources)
	}
}

func NewActiveSource(name string) (Source, error) {
	words := defaultWordlist()
	switch name {
	case "dns-bruteforce":
		return brute.DNSBruteforceSource{
			Wordlist:     words,
			Permutations: false,
			Concurrency:  200,
			RateLimit:    5 * time.Millisecond,
			MaxNames:     50000,
		}, nil
	case "dns-bruteforce-perm":
		return brute.DNSBruteforceSource{
			Wordlist:     words,
			Permutations: true,
			Concurrency:  200,
			RateLimit:    5 * time.Millisecond,
			MaxNames:     50000,
		}, nil
	default:
		return nil, fmt.Errorf("unknown active source %q (try: %v)", name, ActiveSources)
	}
}

// NewBruteSourceForDomain returns a DNS brute-force source whose wordlist is
// the default list extended with every label that appears in the domain itself.
// This ensures that "self-named" subdomains (e.g. kavayahcybersecurity.kavayahcybersecurity.in
// when scanning kavayahcybersecurity.in) are always tried, even though no standard
// wordlist carries an org-specific label.
func NewBruteSourceForDomain(domain string) Source {
	words := defaultWordlist()

	// Split the domain into labels and inject each one that is not already in the
	// wordlist. Labels are the dot-separated parts of the name (minus the TLD).
	// For "kavayahcybersecurity.in" we inject "kavayahcybersecurity".
	// For "api.prod.example.com" we inject "api", "prod", "example".
	seen := make(map[string]struct{}, len(words))
	for _, w := range words {
		seen[w] = struct{}{}
	}
	parts := strings.Split(domain, ".")
	// Skip the TLD (last part) and the second-level label (second-to-last) since
	// those produce the apex record, not a subdomain.
	if len(parts) > 2 {
		parts = parts[:len(parts)-2]
	} else if len(parts) == 2 {
		// Just a domain like "example.in" — inject the SLD label.
		parts = parts[:1]
	}
	for _, label := range parts {
		label = strings.ToLower(strings.TrimSpace(label))
		if label == "" {
			continue
		}
		if _, dup := seen[label]; !dup {
			words = append([]string{label}, words...) // prepend so it runs first
			seen[label] = struct{}{}
		}
	}

	return brute.DNSBruteforceSource{
		Wordlist:     words,
		Permutations: false,
		Concurrency:  200,
		RateLimit:    5 * time.Millisecond,
		MaxNames:     50000,
	}
}
