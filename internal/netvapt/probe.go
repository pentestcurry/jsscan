package netvapt

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

var (
	// ErrHelperMissing means the Rust helper is not built or not on PATH. The
	// handler turns this into a setup instruction rather than a scan failure.
	ErrHelperMissing = errors.New("netvapt: netprobe helper not found — build it with scripts/build-netprobe.sh or set JSSCAN_NETPROBE")
	// ErrPermission means the helper could not open a raw socket.
	ErrPermission = errors.New("netvapt: the probe helper needs raw-socket permission — see scripts/build-netprobe.sh")
)

// Host is one discovered device, merged from every event that mentioned it.
type Host struct {
	IP        string
	MAC       string
	Vendor    string
	Hostnames []string
	OSHint    string
	TTL       int
	Sources   []string
	// Identity holds the facts the device published about itself
	// (`mdns:model=…`, `dhcp:vendor_class=…`), never an inference.
	Identity []string
	Ports    []Port
}

// Port is one TCP answer to a SYN probe, enriched by the application probe.
type Port struct {
	Port         int      `json:"port"`
	Proto        string   `json:"proto"`
	State        string   `json:"state"`
	Service      string   `json:"service"`
	Product      string   `json:"product"`
	Version      string   `json:"version"`
	Extrainfo    string   `json:"extrainfo"`
	CPE          []string `json:"cpe"`
	Tunnel       string   `json:"tunnel"`
	Method       string   `json:"method"`
	TLSSubject   string   `json:"tls_subject"`
	TLSIssuer    string   `json:"tls_issuer"`
	TLSNoteAfter string   `json:"tls_not_after"`
}

// Options is one run, already validated by the caller.
type Options struct {
	Iface     string
	CIDR      string
	PassiveMS int
	RatePPS   float64
	Ports     []int
	// ReverseDNS fills Host.Hostnames after the probe finishes. Off by default
	// so tests and callers that do not want resolver traffic stay quiet.
	ReverseDNS bool
	// Routed means the targets sit behind the gateway rather than on the local
	// segment: ARP is skipped and every SYN goes to the gateway's MAC. The
	// caller decides this; see PrefixOnInterface.
	Routed bool
}

// Result is what the run found.
type Result struct {
	Hosts       []Host
	Ports       int
	PacketsSent int64
	DurationMS  int64
}

// event mirrors protocol v1. Unknown fields are ignored and unknown event types
// are skipped, so adding an event upstream does not break this decoder.
type event struct {
	V              int      `json:"v"`
	Event          string   `json:"event"`
	IP             string   `json:"ip"`
	MAC            string   `json:"mac"`
	Vendor         string   `json:"vendor"`
	Hostnames      []string `json:"hostnames"`
	Sources        []string `json:"sources"`
	Identity       []string `json:"identity"`
	TTL            int      `json:"ttl"`
	Port           int      `json:"port"`
	Proto          string   `json:"proto"`
	State          string   `json:"state"`
	Service        string   `json:"service"`
	Product        string   `json:"product"`
	ProductVersion string   `json:"product_version"`
	Detail         string   `json:"detail"`
	Method         string   `json:"method"`
	TLSSubject     string   `json:"tls_subject"`
	TLSIssuer      string   `json:"tls_issuer"`
	TLSNoteAfter   string   `json:"tls_not_after"`
	Hosts          int      `json:"hosts"`
	PacketsSent    int64    `json:"packets_sent"`
	DurationMS     int64    `json:"duration_ms"`
	Code           string   `json:"code"`
	Message        string   `json:"message"`
}

// Probe runs the helper and returns the merged result. A cancelled context
// returns whatever had been decoded plus context.Canceled, because the helper
// is killed mid-stream and the partial result is still evidence.
func Probe(ctx context.Context, opts Options) (*Result, error) {
	bin, err := binaryPath()
	if err != nil {
		return nil, err
	}

	mode := "arp"
	if opts.Routed {
		mode = "routed"
	}
	args := []string{"--iface", opts.Iface, "--cidr", opts.CIDR, "--mode", mode}
	if opts.PassiveMS > 0 {
		args = append(args, "--passive-ms", strconv.Itoa(opts.PassiveMS))
	}
	if opts.RatePPS > 0 {
		args = append(args, "--rate-pps", strconv.FormatFloat(opts.RatePPS, 'f', -1, 64))
	}
	if len(opts.Ports) > 0 {
		ports := make([]string, len(opts.Ports))
		for i, p := range opts.Ports {
			ports[i] = strconv.Itoa(p)
		}
		args = append(args, "--ports", strings.Join(ports, ","))
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	configureExecProcGroup(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, n: 8 << 10}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHelperMissing, err)
	}
	res, decodeErr := decodeEvents(stdout)
	waitErr := cmd.Wait()

	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if decodeErr != nil {
		return nil, decodeErr
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, fmt.Errorf("netvapt: probe helper failed: %w", waitErr)
		}
		return nil, fmt.Errorf("netvapt: probe helper failed: %w: %s", waitErr, msg)
	}
	if opts.ReverseDNS && res != nil && len(res.Hosts) > 0 {
		enrichHostnames(ctx, res.Hosts, 8)
	}
	return res, nil
}

// decodeEvents folds the helper's JSONL stream into one record per device.
func decodeEvents(r io.Reader) (*Result, error) {
	res := &Result{}
	byIP := map[string]*Host{}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev event
		if err := json.Unmarshal(line, &ev); err != nil {
			// A killed helper can leave one truncated line. That is the tail of
			// a cancelled run, not a protocol violation, so skip it when the
			// line is visibly incomplete.
			if line[len(line)-1] != '}' {
				continue
			}
			return nil, fmt.Errorf("netvapt: bad event line: %w", err)
		}
		if ev.V != 1 {
			return nil, fmt.Errorf("netvapt: unsupported protocol version %d", ev.V)
		}
		switch ev.Event {
		case "hello", "progress":
			// Nothing to merge; progress is polled from the run row instead.
		case "host":
			if ev.IP == "" {
				continue
			}
			h := byIP[ev.IP]
			if h == nil {
				h = &Host{IP: ev.IP}
				byIP[ev.IP] = h
			}
			if h.MAC == "" {
				h.MAC = ev.MAC
			}
			if h.Vendor == "" {
				h.Vendor = ev.Vendor
			}
			if ev.TTL > 0 {
				h.TTL = ev.TTL
			}
			for _, name := range ev.Hostnames {
				if name != "" && !containsString(h.Hostnames, name) {
					h.Hostnames = append(h.Hostnames, name)
				}
			}
			for _, s := range ev.Sources {
				if !containsString(h.Sources, s) {
					h.Sources = append(h.Sources, s)
				}
			}
			for _, fact := range ev.Identity {
				if fact != "" && !containsString(h.Identity, fact) {
					h.Identity = append(h.Identity, fact)
				}
			}
		case "port":
			if ev.IP == "" || ev.Port == 0 {
				continue
			}
			h := byIP[ev.IP]
			if h == nil {
				h = &Host{IP: ev.IP}
				byIP[ev.IP] = h
			}
			proto := ev.Proto
			if proto == "" {
				proto = "tcp"
			}
			index := -1
			for i := range h.Ports {
				if h.Ports[i].Port == ev.Port && h.Ports[i].Proto == proto {
					index = i
					break
				}
			}
			if index < 0 {
				h.Ports = append(h.Ports, Port{Port: ev.Port, Proto: proto, State: ev.State})
				res.Ports++
				index = len(h.Ports) - 1
			}
			// The first event is the SYN answer and keeps its state; a second
			// event carries what the application said about the same endpoint.
			p := &h.Ports[index]
			if ev.Service != "" {
				p.Service = ev.Service
			}
			if ev.Product != "" {
				p.Product = ev.Product
			}
			if ev.ProductVersion != "" {
				p.Version = ev.ProductVersion
			}
			if ev.Detail != "" {
				p.Extrainfo = ev.Detail
			}
			if ev.Method != "" {
				p.Method = ev.Method
			}
			if ev.TLSSubject != "" {
				p.TLSSubject = ev.TLSSubject
			}
			if ev.TLSIssuer != "" {
				p.TLSIssuer = ev.TLSIssuer
			}
			if ev.TLSNoteAfter != "" {
				p.TLSNoteAfter = ev.TLSNoteAfter
			}
		case "done":
			res.PacketsSent = ev.PacketsSent
			res.DurationMS = ev.DurationMS
		case "error":
			if ev.Code == "perm" {
				return res, fmt.Errorf("%w: %s", ErrPermission, ev.Message)
			}
			return res, fmt.Errorf("netvapt: probe helper: %s", ev.Message)
		}
	}
	if err := sc.Err(); err != nil {
		return res, err
	}

	res.Hosts = make([]Host, 0, len(byIP))
	for _, h := range byIP {
		sort.Slice(h.Ports, func(i, j int) bool { return h.Ports[i].Port < h.Ports[j].Port })
		res.Hosts = append(res.Hosts, *h)
	}
	sort.Slice(res.Hosts, func(i, j int) bool { return lessIPString(res.Hosts[i].IP, res.Hosts[j].IP) })
	return res, nil
}

// binaryPath resolves the helper: an explicit override wins, then the repo
// build output, then PATH.
func binaryPath() (string, error) {
	if p := os.Getenv("JSSCAN_NETPROBE"); p != "" {
		return p, nil
	}
	for _, candidate := range []string{"./bin/netprobe", "netprobe"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p, nil
		}
	}
	return "", ErrHelperMissing
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// lessIPString orders dotted quads numerically so 10.0.0.9 sorts before
// 10.0.0.10; a plain string sort would not.
func lessIPString(a, b string) bool {
	pa, erra := parseQuad(a)
	pb, errb := parseQuad(b)
	if erra != nil || errb != nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

func parseQuad(s string) ([4]int, error) {
	var out [4]int
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return out, fmt.Errorf("not a quad")
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return out, fmt.Errorf("not a quad")
		}
		out[i] = n
	}
	return out, nil
}

// limitedWriter keeps the helper's stderr bounded; a chatty failure must not be
// able to grow the error string without limit.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	l.n -= len(p)
	return l.w.Write(p)
}
