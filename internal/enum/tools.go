package enum

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Runner executes an external binary. Tests inject a fake, so the tool sources are testable
// on a machine where subfinder is not installed.
type Runner interface {
	LookPath(file string) (string, error)
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) LookPath(file string) (string, error) { return exec.LookPath(file) }

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	// Security tools are frequently launched behind a shell wrapper; killing the wrapper
	// alone leaves the real binary holding the output pipes and Output() wedged forever.
	// The process-group setup makes a cancelled context reach every descendant.
	configureExecProcGroup(cmd)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	// These tools warn on partial source failure and still print usable results. A non-zero
	// exit with output on stdout is a partial success, not a failure — discarding it would
	// throw away findings over a single unreachable source.
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("%s: %w%s", name, err, tail(stderr.String()))
	}
	return out, nil
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return ": " + s
}

// OutputFormat is how a tool prints results.
type OutputFormat int

const (
	FormatLines OutputFormat = iota
	FormatJSONLines
)

// ToolSpec describes one external enumerator.
//
// Name and Binary are separate because one binary can be driven in more than one mode.
// Conflating them means looking up an executable named "subfinder-json", which does not
// exist — a bug that only appears once the tool is installed.
type ToolSpec struct {
	// Name is the provenance label.
	Name string
	// Binary is the executable to find on PATH. Falls back to Name.
	Binary string
	// Args are passed before the domain.
	Args []string
	// Format is how to parse stdout.
	Format OutputFormat
	// ResolvesDNS marks a tool that queries the target's DNS. See Source.ResolvesLiveDNS.
	ResolvesDNS bool
	// Install maps GOOS to an install command. A missing entry means "no known path",
	// which is reported rather than guessed — an invented package name fails in a way that
	// looks like a tool bug.
	Install map[string]string
}

// Tools is the registry of supported external enumerators (Kali / go-installable).
var Tools = []ToolSpec{
	{
		Name:        "subfinder",
		Args:        []string{"-silent", "-all", "-d"},
		Format:      FormatLines,
		ResolvesDNS: true,
		Install:     goInstall("github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", "subfinder"),
	},
	{
		// Same binary, JSON mode. Requesting attribution is worth a separate entry.
		Name:        "subfinder-json",
		Binary:      "subfinder",
		Args:        []string{"-json", "-all", "-d"},
		Format:      FormatJSONLines,
		ResolvesDNS: true,
		Install:     goInstall("github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", "subfinder"),
	},
	{
		Name:        "assetfinder",
		Args:        []string{"--subs-only"},
		Format:      FormatLines,
		ResolvesDNS: false,
		Install:     goInstall("github.com/tomnomnom/assetfinder@latest", "assetfinder"),
	},
	{
		// Passive amass is the Kali-friendly mode: no active brute of the target DNS.
		Name:        "amass",
		Args:        []string{"enum", "-passive", "-nocolor", "-d"},
		Format:      FormatLines,
		ResolvesDNS: false,
		Install: map[string]string{
			"linux":   "sudo apt install amass  # or: go install -v github.com/owasp-amass/amass/v4/...@master",
			"windows": "go install -v github.com/owasp-amass/amass/v4/...@master",
			"darwin":  "brew install amass",
		},
	},
	{
		Name:        "findomain",
		Args:        []string{"-t", "{domain}", "-q"},
		Format:      FormatLines,
		ResolvesDNS: false,
		Install: map[string]string{
			"linux":   "sudo apt install findomain  # or grab a release from https://github.com/Findomain/Findomain",
			"windows": "see https://github.com/Findomain/Findomain/releases",
			"darwin":  "brew install findomain",
		},
	},
}

// AllCompareTools is the ToolSpec names included in a default full compare.
var AllCompareTools = []string{
	"subfinder-json", // prefer JSON mode; skip duplicate line mode in defaults
	"assetfinder",
	"amass",
	"findomain",
}

// goInstall builds the install hints for a Go tool. The same command works on Linux and
// Windows; darwin gets Homebrew, and assetfinder has no module path with a "cmd/" element
// worth guessing at, so its hint is passed explicitly.
func goInstall(pkg, brew string) map[string]string {
	cmd := "go install -v " + pkg
	return map[string]string{"linux": cmd, "windows": cmd, "darwin": "brew install " + brew}
}

func ToolByName(name string) (ToolSpec, bool) {
	for _, t := range Tools {
		if t.Name == name {
			return t, true
		}
	}
	return ToolSpec{}, false
}

// ToolSource runs an external enumerator as a discovery source.
//
// It is a value type so it satisfies Source without every construction site taking an
// address. That forbids caching the binary lookup behind a sync.Once, which costs nothing —
// LookPath runs once per source per run.
type ToolSource struct {
	Spec ToolSpec
	Run  Runner

	// upstream is allocated once and only ever mutated, never rebound. A map's contents
	// survive a struct copy but assigning t.upstream inside a value-receiver method would
	// rebind only the local copy — and the tally would vanish the moment Discover took its
	// own copy, leaving a field that looks implemented and is always empty.
	upstream map[string]int
}

func NewToolSource(name string, r Runner) (ToolSource, error) {
	spec, ok := ToolByName(name)
	if !ok {
		return ToolSource{}, fmt.Errorf("unknown tool %q", name)
	}
	if r == nil {
		r = execRunner{}
	}
	return ToolSource{Spec: spec, Run: r, upstream: map[string]int{}}, nil
}

func (t ToolSource) Name() string { return t.Spec.Name }

func (t ToolSource) binary() string {
	if t.Spec.Binary != "" {
		return t.Spec.Binary
	}
	return t.Spec.Name
}

func (t ToolSource) ResolvesLiveDNS() bool { return t.Spec.ResolvesDNS }

func (t ToolSource) UpstreamCounts() map[string]int {
	if t.upstream == nil {
		return nil
	}
	out := make(map[string]int, len(t.upstream))
	for k, v := range t.upstream {
		out[k] = v
	}
	return out
}

// Collect runs the tool and parses its output.
func (t ToolSource) Collect(ctx context.Context, domain string) ([]string, error) {
	path, err := t.Available()
	if err != nil {
		return nil, fmt.Errorf("%s is not installed (%s) - %s",
			t.binary(), err, InstallHint(t.Spec, runtime.GOOS))
	}

	args := buildToolArgs(t.Spec.Args, domain)
	out, err := t.Run.Run(ctx, path, args...)
	if err != nil {
		return nil, err
	}
	names, upstreams := parseToolOutput(t.Spec.Format, out)
	for k, v := range upstreams {
		t.upstream[k] = v
	}
	return names, nil
}

// buildToolArgs expands {domain} in Args when present; otherwise appends the domain last
// (subfinder/assetfinder/amass style).
func buildToolArgs(specArgs []string, domain string) []string {
	args := make([]string, 0, len(specArgs)+1)
	substituted := false
	for _, a := range specArgs {
		if strings.Contains(a, "{domain}") {
			args = append(args, strings.ReplaceAll(a, "{domain}", domain))
			substituted = true
			continue
		}
		args = append(args, a)
	}
	if !substituted {
		args = append(args, domain)
	}
	return args
}

// Available reports the resolved binary path.
func (t ToolSource) Available() (string, error) {
	if t.Run == nil {
		return "", fmt.Errorf("no runner configured")
	}
	return t.Run.LookPath(t.binary())
}

// parseToolOutput returns the names, and per-upstream counts where the tool reports them.
func parseToolOutput(f OutputFormat, out []byte) ([]string, map[string]int) {
	// Estimate lines from newlines so the names slice does not grow from zero on a
	// 20k-line subfinder dump.
	names := make([]string, 0, bytes.Count(out, []byte{'\n'})+1)
	upstreams := map[string]int{}

	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		if f == FormatJSONLines {
			var rec struct {
				Host   string `json:"host"`
				Source string `json:"source"`
			}
			// Unmarshal copies into rec; sc.Bytes() is only valid until the next Scan.
			if err := json.Unmarshal(raw, &rec); err != nil || rec.Host == "" {
				continue
			}
			names = append(names, rec.Host)
			if rec.Source != "" {
				upstreams[rec.Source]++
			}
			continue
		}
		names = append(names, string(raw))
	}
	return names, upstreams
}

// InstallHint returns the install command for a platform, or a clear statement that there is
// none known.
func InstallHint(spec ToolSpec, goos string) string {
	if cmd, ok := spec.Install[goos]; ok {
		return "install with: " + cmd
	}
	return fmt.Sprintf("no known install path for %s; see the tool's own documentation", goos)
}

// ToolStatus is one line of the availability report.
type ToolStatus struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
	Resolves  bool   `json:"resolves_dns"`
	Install   string `json:"install_hint,omitempty"`
	Error     string `json:"error,omitempty"`
	// FoundElsewhere names a directory holding an installed binary that is not on PATH.
	//
	// Every Go tool installs to $GOPATH/bin, which on a default Kali shell is not on PATH.
	// Reporting such a tool as "missing" is true and useless: the operator installed it, the
	// binary is present, and the only fault is a shell setting. That reads as a broken
	// install and sends them to reinstall something they already have.
	FoundElsewhere string `json:"found_elsewhere,omitempty"`
}

// KaliToolStatus is an availability line for a Kali apt tool that has no ToolSpec.
type KaliToolStatus struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
	Install   string `json:"install_hint,omitempty"`
}

// KaliInstallHint gives the apt line for each Kali tool, or "" when unknown.
var KaliInstallHint = map[string]string{
	"knockpy":   "sudo apt install knockpy",
	"sublist3r": "sudo apt install sublist3r",
	"dnsrecon":  "sudo apt install dnsrecon",
	"fierce":    "sudo apt install fierce",
}

// ReportKaliToolStatus checks the Kali apt tools alongside the ToolSpec registry.
//
// These were previously invisible: `enum tools` walked only Tools, so four tools
// installed on a standard Kali never appeared in the report. An operator saw
// "5 tools" and no sign of knockpy, and reasonably concluded it was absent.
func ReportKaliToolStatus(r Runner) []KaliToolStatus {
	if r == nil {
		r = execRunner{}
	}
	out := make([]KaliToolStatus, 0, len(KaliSources))
	for _, name := range KaliSources {
		st := KaliToolStatus{Name: name, Install: KaliInstallHint[name]}
		if p, err := r.LookPath(name); err == nil {
			st.Available, st.Path = true, p
		} else {
			st.Path = SearchExtraDirs(name)
		}
		out = append(out, st)
	}
	return out
}

// ReportToolStatus checks every registered tool against this machine.
func ReportToolStatus(r Runner) []ToolStatus {
	if r == nil {
		r = execRunner{}
	}
	out := make([]ToolStatus, 0, len(Tools))
	for _, spec := range Tools {
		st := ToolStatus{
			Name:     spec.Name,
			Resolves: spec.ResolvesDNS,
			Install:  InstallHint(spec, runtime.GOOS),
		}
		bin := spec.Binary
		if bin == "" {
			bin = spec.Name
		}
		if p, err := r.LookPath(bin); err == nil {
			st.Available, st.Path = true, p
		} else {
			st.Error = err.Error()
			st.FoundElsewhere = SearchExtraDirs(bin)
		}
		out = append(out, st)
	}
	return out
}

// ExtraDirs are searched when a binary is not on PATH.
var ExtraDirs = []string{
	"/home/kali/go/bin",
	"/usr/local/go/bin",
	"/root/go/bin",
}

// SearchDirs returns $GOPATH/bin and $HOME/go/bin first, then ExtraDirs.
//
// Env-derived paths come first so a configured install location beats the Kali defaults
// in ExtraDirs — otherwise a machine that already has /home/kali/go/bin always reports
// that directory even when GOPATH points elsewhere (and tests cannot isolate the lookup).
func SearchDirs() []string {
	var dirs []string
	if gp := os.Getenv("GOPATH"); gp != "" {
		// GOPATH may be a list; go install writes to the first entry.
		if i := strings.IndexAny(gp, string(os.PathListSeparator)); i >= 0 {
			gp = gp[:i]
		}
		dirs = append(dirs, filepath.Join(gp, "bin"))
	}
	if home := os.Getenv("HOME"); home != "" {
		dirs = append(dirs, filepath.Join(home, "go", "bin"))
	}
	dirs = append(dirs, ExtraDirs...)
	return dirs
}

// SearchExtraDirs reports the first directory in SearchDirs holding an executable named
// bin, or "" if none does.
func SearchExtraDirs(bin string) string {
	if bin == "" {
		return ""
	}
	for _, d := range SearchDirs() {
		p := filepath.Join(d, bin)
		if runtime.GOOS == "windows" && !strings.HasSuffix(p, ".exe") {
			p += ".exe"
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return d + " (add it to PATH)"
		}
	}
	return ""
}
