package enum

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// --- Kali OSINT / recon wrappers ------------------------------------------------
// These tools have awkward CLIs (temp files, JSON blobs, banners), so they are
// first-class Source implementations rather than generic ToolSpec line scrapers.

type KnockpySource struct {
	Bin string
}

func (KnockpySource) Name() string          { return "knockpy" }
func (KnockpySource) ResolvesLiveDNS() bool { return false } // --recon is OSINT

func (k KnockpySource) Collect(ctx context.Context, domain string) ([]string, error) {
	bin := k.Bin
	if bin == "" {
		bin = "knockpy"
	}
	cmd := exec.CommandContext(ctx, bin, "-d", domain, "--recon", "--silent", "--json")
	configureExecProcGroup(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	out := bytes.TrimSpace(stdout.Bytes())
	if len(out) == 0 {
		if err != nil {
			return nil, fmt.Errorf("knockpy: %w%s", err, tail(stderr.String()))
		}
		return nil, nil
	}
	var rows []struct {
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("knockpy decode: %w", err)
	}
	names := make([]string, 0, len(rows))
	for _, r := range rows {
		if r.Domain != "" {
			names = append(names, r.Domain)
		}
	}
	return names, nil
}

type Sublist3rSource struct {
	Bin string
}

func (Sublist3rSource) Name() string          { return "sublist3r" }
func (Sublist3rSource) ResolvesLiveDNS() bool { return false }

func (s Sublist3rSource) Collect(ctx context.Context, domain string) ([]string, error) {
	bin := s.Bin
	if bin == "" {
		bin = "sublist3r"
	}
	dir, err := os.MkdirTemp("", "jsscan-sublist3r-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	outPath := filepath.Join(dir, "out.txt")
	cmd := exec.CommandContext(ctx, bin, "-d", domain, "-n", "-o", outPath)
	configureExecProcGroup(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run() // non-zero common when engines fail; file may still have names
	raw, err := os.ReadFile(outPath)
	if err != nil {
		if stderr.Len() > 0 {
			return nil, fmt.Errorf("sublist3r: %s", truncate(stderr.String(), 200))
		}
		return nil, fmt.Errorf("sublist3r: no output file")
	}
	var names []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

type DNSReconCRTSource struct {
	Bin string
}

func (DNSReconCRTSource) Name() string          { return "dnsrecon" }
func (DNSReconCRTSource) ResolvesLiveDNS() bool { return false } // -k is crt.sh

func (d DNSReconCRTSource) Collect(ctx context.Context, domain string) ([]string, error) {
	bin := d.Bin
	if bin == "" {
		bin = "dnsrecon"
	}
	dir, err := os.MkdirTemp("", "jsscan-dnsrecon-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	outPath := filepath.Join(dir, "out.json")
	cmd := exec.CommandContext(ctx, bin, "-d", domain, "-k", "-j", outPath)
	configureExecProcGroup(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run()
	raw, err := os.ReadFile(outPath)
	if err != nil {
		return nil, fmt.Errorf("dnsrecon: %w%s", err, tail(stderr.String()))
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("dnsrecon decode: %w", err)
	}
	return dnsReconNames(rows, domain), nil
}

// dnsReconNames keeps only names at or under the scanned domain: dnsrecon
// rows also carry NS records, CNAME targets, ALB names and unrelated hosts.
func dnsReconNames(rows []map[string]any, domain string) []string {
	domain = strings.ToLower(domain)
	names := make([]string, 0, len(rows))
	for _, r := range rows {
		for _, key := range []string{"name", "domain", "target"} {
			if v, ok := r[key].(string); ok && v != "" {
				low := strings.ToLower(strings.TrimSpace(v))
				if low == domain || strings.HasSuffix(low, "."+domain) {
					names = append(names, v)
				}
			}
		}
	}
	return names
}

type FierceSource struct {
	Bin string
}

func (FierceSource) Name() string          { return "fierce" }
func (FierceSource) ResolvesLiveDNS() bool { return true }

func (f FierceSource) Collect(ctx context.Context, domain string) ([]string, error) {
	bin := f.Bin
	if bin == "" {
		bin = "fierce"
	}
	cmd := exec.CommandContext(ctx, bin, "--domain", domain)
	configureExecProcGroup(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	_ = cmd.Run()
	var names []string
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		// Fierce prints mixed prose; keep dotted host-looking tokens.
		for _, tok := range strings.Fields(line) {
			tok = strings.Trim(tok, ".,;:")
			if strings.Count(tok, ".") >= 1 && !strings.Contains(tok, "/") &&
				!strings.EqualFold(tok, "NS:") && !strings.EqualFold(tok, "SOA:") {
				low := strings.ToLower(tok)
				if strings.HasSuffix(low, "."+strings.ToLower(domain)) || low == strings.ToLower(domain) {
					names = append(names, tok)
				}
			}
		}
	}
	if len(names) == 0 && stderr.Len() > 0 && stdout.Len() == 0 {
		return nil, fmt.Errorf("fierce: %s", truncate(stderr.String(), 160))
	}
	return names, nil
}

// NewKaliSource returns a Kali/open-source tool Source by name.
func NewKaliSource(name string) (Source, error) {
	switch name {
	case "knockpy":
		return KnockpySource{}, nil
	case "sublist3r":
		return Sublist3rSource{}, nil
	case "dnsrecon":
		return DNSReconCRTSource{}, nil
	case "fierce":
		return FierceSource{}, nil
	default:
		return nil, fmt.Errorf("unknown kali source %q", name)
	}
}

// KaliSources are discovery tools installed via apt on Kali (beyond ToolSpec registry).
var KaliSources = []string{"knockpy", "sublist3r", "dnsrecon", "fierce"}
