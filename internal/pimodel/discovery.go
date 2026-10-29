package pimodel

import (
	"bufio"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// The ollama discovery.
//
// The dashboard runs in WSL and the models are served by the Windows host, so
// "localhost" is the wrong address: inside WSL it means WSL. The host is found
// the way the harness's discovery helper finds it — the address it recorded
// last time, then the loopback, the WSL nameserver and the default gateway.
// The candidates are probed in parallel, because a wrong address costs a
// timeout and the operator is waiting.

const ollamaHostFile = "/tmp/opencode/ollama_host.txt"

// findOllamaHost returns the host that serves ollama.
func findOllamaHost() (string, error) {
	candidates := ollamaCandidates()
	type result struct {
		host string
		ok   bool
	}
	results := make(chan result, len(candidates))
	var wg sync.WaitGroup
	for _, c := range candidates {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			results <- result{host: host, ok: ollamaAnswers(host)}
		}(c)
	}
	go func() { wg.Wait(); close(results) }()
	for r := range results {
		if r.ok {
			return r.host, nil
		}
	}
	return "", errNoOllama
}

// errNoOllama is what the operator sees when no ollama answers.
var errNoOllama = ollamaError("no ollama answered on the loopback, the WSL nameserver or the default gateway")

type ollamaError string

func (e ollamaError) Error() string { return string(e) }

// ollamaCandidates lists the addresses worth probing, best first.
func ollamaCandidates() []string {
	var out []string
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		for _, seen := range out {
			if seen == h {
				return
			}
		}
		out = append(out, h)
	}
	if raw, err := os.ReadFile(ollamaHostFile); err == nil {
		add(string(raw))
	}
	add("127.0.0.1")
	add(nameserverHost())
	add(defaultGateway())
	return out
}

// ollamaAnswers reports whether an ollama answers on a host.
func ollamaAnswers(host string) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + host + ":11434/api/version")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// nameserverHost is the WSL nameserver, which is the Windows host on a
// default WSL2 NAT setup.
func nameserverHost() string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "nameserver") {
			fields := strings.Fields(line)
			if len(fields) > 1 {
				return fields[1]
			}
		}
	}
	return ""
}

// defaultGateway is the route's gateway, which is the Windows host on a NAT
// setup where the nameserver is something else.
func defaultGateway() string {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		// The default route: destination 00000000, gateway in the third column.
		if fields[1] == "00000000" {
			if ip := hexToIPv4(fields[2]); ip != "" {
				return ip
			}
		}
	}
	return ""
}

// hexToIPv4 converts the little-endian hex address /proc/net/route uses.
func hexToIPv4(h string) string {
	var b [4]byte
	if len(h) != 8 {
		return ""
	}
	for i := 0; i < 4; i++ {
		part := h[6-2*i : 8-2*i]
		var v int
		for _, c := range part {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= int(c - '0')
			case c >= 'a' && c <= 'f':
				v |= int(c-'a') + 10
			case c >= 'A' && c <= 'F':
				v |= int(c-'A') + 10
			default:
				return ""
			}
		}
		b[i] = byte(v)
	}
	return net.IP(b[:]).String()
}
