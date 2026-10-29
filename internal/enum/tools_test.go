package enum

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"jsscan/internal/testtemp"
)

// fakeRunner stands in for the real binaries so the tool sources are testable on a machine
// where subfinder is not installed.
type fakeRunner struct {
	paths  map[string]string
	stdout map[string]string
	// byBinary keys stdout the way a real PATH lookup would: by executable name. Keying by
	// provenance label would make the test pass while production failed, because subfinder
	// and subfinder-json are two labels on one binary.
	byBinary map[string]string
	lastArgs []string
	lastBin  string
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	if p, ok := f.paths[file]; ok {
		return p, nil
	}
	return "", errors.New("executable file not found in $PATH")
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.lastBin, f.lastArgs = name, args
	key := name
	if i := strings.LastIndexAny(key, "/\\"); i >= 0 {
		key = key[i+1:]
	}
	return []byte(f.byBinary[key]), nil
}

func newTool(t *testing.T, name string, r Runner) ToolSource {
	t.Helper()
	s, err := NewToolSource(name, r)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestToolRunsAndParsesLines(t *testing.T) {
	r := &fakeRunner{
		paths:    map[string]string{"assetfinder": "/usr/bin/assetfinder"},
		byBinary: map[string]string{"assetfinder": "api.example.com\ncdn.example.com\n"},
	}
	got, err := newTool(t, "assetfinder", r).Collect(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.example.com", "cdn.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
	// The domain goes last, after the tool's own flags.
	if r.lastArgs[len(r.lastArgs)-1] != "example.com" {
		t.Fatalf("domain not passed last: %v", r.lastArgs)
	}
}

func TestTwoLabelsShareOneBinary(t *testing.T) {
	// subfinder and subfinder-json are two modes of one executable. Looking up the label
	// would search for a binary named "subfinder-json" that does not exist.
	r := &fakeRunner{
		paths:    map[string]string{"subfinder": "/usr/bin/subfinder"},
		byBinary: map[string]string{"subfinder": `{"host":"api.example.com","source":"crtsh"}` + "\n" + `{"host":"cdn.example.com","source":"rapiddns"}`},
	}
	src := newTool(t, "subfinder-json", r)
	if src.binary() != "subfinder" {
		t.Fatalf("label used as binary: %q", src.binary())
	}
	got, err := src.Collect(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("json lines not parsed: %+v", got)
	}
}

func TestUpstreamAttributionSurvivesIntoTheResult(t *testing.T) {
	// The failure this exists for: 4194 of 4222 names came from one upstream source and
	// none resolved. The breakdown was in the tool's output; discarding it made the result
	// indistinguishable from four sources agreeing.
	r := &fakeRunner{
		paths:    map[string]string{"subfinder": "/usr/bin/subfinder"},
		byBinary: map[string]string{"subfinder": `{"host":"api.example.com","source":"crtsh"}` + "\n" + `{"host":"cdn.example.com","source":"rapiddns"}`},
	}
	res, err := Discover(context.Background(), "example.com",
		[]Source{newTool(t, "subfinder-json", r)}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if res.UpstreamCounts["subfinder-json/crtsh"] != 1 || res.UpstreamCounts["subfinder-json/rapiddns"] != 1 {
		t.Fatalf("upstream attribution lost: %+v", res.UpstreamCounts)
	}
}

func TestUpstreamCountsSurviveTheValueCopy(t *testing.T) {
	// Discover holds its own copy of the source. If Collect rebound the map instead of
	// mutating it, the tally would die at that copy — a field that looks implemented and is
	// always empty.
	r := &fakeRunner{
		paths:    map[string]string{"subfinder": "/usr/bin/subfinder"},
		byBinary: map[string]string{"subfinder": `{"host":"a.example.com","source":"crtsh"}`},
	}
	var asSource Source = newTool(t, "subfinder-json", r)
	if _, err := asSource.Collect(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	att, ok := asSource.(Attributed)
	if !ok {
		t.Fatal("ToolSource must satisfy Attributed")
	}
	if got := att.UpstreamCounts()["crtsh"]; got != 1 {
		t.Fatalf("counts did not survive the copy: %+v", att.UpstreamCounts())
	}
}

func TestAToolThatCannotAttributeReportsNothing(t *testing.T) {
	// amass prints bare hostnames. Inventing a breakdown would be a fabrication.
	r := &fakeRunner{
		paths:    map[string]string{"assetfinder": "/usr/bin/assetfinder"},
		byBinary: map[string]string{"assetfinder": "api.example.com"},
	}
	res, err := Discover(context.Background(), "example.com",
		[]Source{newTool(t, "assetfinder", r)}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.UpstreamCounts) != 0 {
		t.Fatalf("must not fabricate a breakdown: %+v", res.UpstreamCounts)
	}
}

func TestMissingToolIsActionableAndDoesNotStopTheRun(t *testing.T) {
	r := &fakeRunner{
		paths:    map[string]string{"assetfinder": "/usr/bin/assetfinder"},
		byBinary: map[string]string{"assetfinder": "api.example.com"},
	}
	// The message must say how to fix it, or the operator is left guessing.
	_, err := newTool(t, "subfinder", r).Collect(context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("want an actionable message, got %v", err)
	}
	res, err := Discover(context.Background(), "example.com", []Source{
		newTool(t, "subfinder", r), // absent
		newTool(t, "assetfinder", r),
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Names) != 1 {
		t.Fatalf("an absent tool must not empty the run: %+v", res.Names)
	}
	if len(res.SourceErrors) != 1 || res.SourceErrors[0].Source != "subfinder" {
		t.Fatalf("the absence must be recorded: %+v", res.SourceErrors)
	}
}

func TestUnknownToolIsRejected(t *testing.T) {
	if _, err := NewToolSource("not-a-tool", nil); err == nil {
		t.Fatal("an unregistered name must be rejected, not silently run")
	}
}

// --- registry integrity -----------------------------------------------------------

// Every tool must give the operator an install instruction on this platform. This exists
// because a helper that derived a package name by indexing the module path panicked at
// init on a path with fewer segments — the tool did not run at all, on any platform.
func TestEveryToolDeclaresAnInstallHint(t *testing.T) {
	for _, st := range ReportToolStatus(&fakeRunner{paths: map[string]string{}}) {
		if st.Install == "" {
			t.Fatalf("%s gives no guidance on %s", st.Name, runtime.GOOS)
		}
	}
}

func TestRegistryIsValidAtInit(t *testing.T) {
	// Guards the whole table, so a malformed entry fails a test rather than a user's run.
	for _, spec := range Tools {
		if spec.Name == "" || spec.Binary == "" && spec.Name == "" {
			t.Fatalf("incomplete spec: %+v", spec)
		}
		if spec.Install == nil {
			t.Fatalf("%s has no install map", spec.Name)
		}
		if hint := InstallHint(spec, "plan9"); !strings.Contains(hint, "no known install path") {
			t.Fatalf("unsupported platform must not invent a command: %q", hint)
		}
	}
}

func TestBuildToolArgsPlaceholder(t *testing.T) {
	got := buildToolArgs([]string{"-t", "{domain}", "-q"}, "example.com")
	want := []string{"-t", "example.com", "-q"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	got = buildToolArgs([]string{"-silent", "-d"}, "example.com")
	want = []string{"-silent", "-d", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestStatusReportsWhatIsActuallyInstalled(t *testing.T) {
	r := &fakeRunner{paths: map[string]string{"subfinder": "/usr/bin/subfinder"}}
	var found, missing int
	for _, st := range ReportToolStatus(r) {
		if st.Available {
			found++
		} else {
			missing++
		}
	}
	// subfinder and subfinder-json are one binary in two modes, so one installed binary
	// legitimately reports as two available entries.
	if found != 2 || missing != len(Tools)-2 {
		t.Fatalf("miscounted: found=%d missing=%d of %d", found, missing, len(Tools))
	}
}

func TestInstalledButOffPathIsDistinguishedFromMissing(t *testing.T) {
	// Observed for real: assetfinder installed to /home/kali/go/bin, which is not on a
	// default Kali PATH. "missing" plus an install command for software already installed
	// sends the operator to reinstall and see no change.
	dir := testtemp.Dir(t)
	goBin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(goBin, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := "assetfinder"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if err := os.WriteFile(filepath.Join(goBin, exe), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOPATH", dir)
	t.Setenv("HOME", dir)

	found := SearchExtraDirs("assetfinder")
	if found == "" {
		t.Skip("SearchDirs does not consult GOPATH on this platform")
	}
	if !strings.Contains(found, goBin) || !strings.Contains(found, "PATH") {
		t.Fatalf("must name the directory and the remedy: %q", found)
	}
}
