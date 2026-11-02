// Command enum discovers subdomains for a single root domain.
//
//	enum discover --domain example.com
//	enum compare --domain example.com --live
//	enum tools
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"

	"jsscan/internal/dns"
	"jsscan/internal/enum"
	"jsscan/internal/live"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "discover":
		err = cmdDiscover(os.Args[2:])
	case "compare":
		err = cmdCompare(os.Args[2:])
	case "tools":
		err = cmdTools(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `enum - subdomain discovery for a single root domain

  discover   find subdomain names for --domain
    --domain D        root domain (required)
    --source NAME     passive source, repeatable:
                      ct, certspotter, wayback, hackertarget, anubis, urlscan
                      (default: certspotter)
    --tool NAME       enumerator, repeatable:
                      subfinder-json, subfinder, assetfinder, amass, findomain,
                      knockpy, sublist3r, dnsrecon, fierce
                      (default: subfinder-json, knockpy)
    --live            also live-check discovered hosts via HTTP/HTTPS probe
    --out FILE        write JSON here instead of stdout
    --names FILE      write a plain newline-delimited host list here

  compare    run sources/tools one-by-one and score exclusive / overlapping names
    --domain D        root domain (required)
    --source NAME     passive sources (repeatable; default: all free passive)
    --tool NAME       Kali/external tools (repeatable; default: all installed tools)
    --live            also live-check the union and attribute alive hits
    --out FILE        write JSON report here instead of stdout

  tools                report which external tools this machine can run
    --json             machine-readable output

`)
}

type repeatFlag []string

func (r *repeatFlag) String() string     { return strings.Join(*r, ",") }
func (r *repeatFlag) Set(v string) error { *r = append(*r, v); return nil }

func cmdDiscover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	domain := fs.String("domain", "", "root domain")
	var sourceNames, toolNames repeatFlag
	fs.Var(&sourceNames, "source", "passive source (repeatable)")
	fs.Var(&toolNames, "tool", "external enumerator (repeatable)")
	doLive := fs.Bool("live", false, "live-check discovered subdomains via HTTP/HTTPS probe")
	out := fs.String("out", "", "output JSON path")
	namesOut := fs.String("names", "", "write plain host list here")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *domain == "" {
		return fmt.Errorf("--domain is required")
	}

	sources, err := buildSources(sourceNames, toolNames)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	res, err := enum.Discover(ctx, *domain, sources, nil)
	if err != nil {
		return err
	}
	if err := writeNames(res, *namesOut); err != nil {
		return err
	}

	if *doLive && len(res.Names) > 0 {
		names := make([]string, len(res.Names))
		for i, n := range res.Names {
			names[i] = n.Name
		}
		fmt.Fprintf(os.Stderr, "live-checking %d discovered hosts...\n", len(names))
		lr, lerr := live.Check(ctx, *domain, names, live.Options{NXDOMAINQuorum: dns.DoHQuorum, ECHLookup: dns.ECHAdvertised})
		if lerr != nil {
			fmt.Fprintf(os.Stderr, "live check error: %v\n", lerr)
		} else {
			liveOut := map[string]any{
				"domain": *domain,
				"enum":   res,
				"live":   lr,
				"alive":  lr.Counts,
			}
			return emit(liveOut, *out)
		}
	}

	return emit(res, *out)
}

func cmdCompare(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	domain := fs.String("domain", "", "root domain")
	var sourceNames, toolNames repeatFlag
	fs.Var(&sourceNames, "source", "passive source (repeatable)")
	fs.Var(&toolNames, "tool", "external tool (repeatable)")
	doLive := fs.Bool("live", false, "live-check union and attribute alive hits")
	out := fs.String("out", "", "output JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *domain == "" {
		return fmt.Errorf("--domain is required")
	}

	if len(sourceNames) == 0 {
		sourceNames = append([]string{}, enum.PassiveSources...)
	}
	if len(toolNames) == 0 {
		for _, name := range enum.AllCompareTools {
			src, err := enum.NewToolSource(name, nil)
			if err != nil {
				continue
			}
			if _, err := src.Available(); err != nil {
				fmt.Fprintf(os.Stderr, "skip tool %s (not installed)\n", name)
				continue
			}
			toolNames = append(toolNames, name)
		}
	}

	var sources []enum.Source
	for _, name := range sourceNames {
		src, err := enum.NewPassiveSource(name)
		if err != nil {
			return err
		}
		sources = append(sources, src)
	}
	for _, name := range toolNames {
		src, err := enum.NewToolSource(name, nil)
		if err != nil {
			return err
		}
		sources = append(sources, src)
	}
	// Kali apt tools (knockpy/sublist3r/dnsrecon/fierce) — include when on PATH.
	for _, name := range enum.KaliSources {
		if _, err := exec.LookPath(kaliBinary(name)); err != nil {
			fmt.Fprintf(os.Stderr, "skip kali %s (not installed)\n", name)
			continue
		}
		src, err := enum.NewKaliSource(name)
		if err != nil {
			return err
		}
		sources = append(sources, src)
	}
	if len(sources) == 0 {
		return fmt.Errorf("nothing to compare")
	}

	fmt.Fprintf(os.Stderr, "comparing %d inputs on %s...\n", len(sources), *domain)
	for _, s := range sources {
		fmt.Fprintf(os.Stderr, "  - %s\n", s.Name())
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	cmp, err := enum.Compare(ctx, *domain, sources)
	if err != nil {
		return err
	}

	report := map[string]any{
		"domain":     cmp.Domain,
		"union":      cmp.Union,
		"sources":    cmp.Sources,
		"overlap":    cmp.Overlap,
		"warnings":   cmp.Warnings,
		"elapsed_ms": cmp.ElapsedMS,
		"live":       *doLive,
	}

	if *doLive && len(cmp.UnionNames) > 0 {
		fmt.Fprintf(os.Stderr, "live-checking %d union hosts...\n", len(cmp.UnionNames))
		lr, err := live.Check(ctx, cmp.Domain, cmp.UnionNames, live.Options{NXDOMAINQuorum: dns.DoHQuorum, ECHLookup: dns.ECHAdvertised})
		if err != nil {
			return err
		}
		alive := map[string]bool{}
		for _, h := range lr.Hosts {
			if h.Status == live.StatusAlive {
				alive[h.Host] = true
			}
		}
		type liveScore struct {
			enum.SourceScore
			Alive     int `json:"alive"`
			AliveOnly int `json:"alive_only"`
		}
		scored := make([]liveScore, len(cmp.Sources))
		byName := make(map[string]*liveScore, len(cmp.Sources))
		for i, sc := range cmp.Sources {
			scored[i] = liveScore{SourceScore: sc}
			byName[sc.Name] = &scored[i]
		}
		// One O(N) pass over the attributed merge: a name's source list is already
		// computed, so alive/alive_only need no source×source loops.
		for _, n := range cmp.Names {
			if !alive[n.Name] {
				continue
			}
			for _, s := range n.Sources {
				if ls, ok := byName[s]; ok {
					ls.Alive++
				}
			}
			if len(n.Sources) == 1 {
				byName[n.Sources[0]].AliveOnly++
			}
		}
		rows := make([]liveRow, 0, len(scored))
		for i := range scored {
			rows = append(rows, liveRow{
				Name:       scored[i].Name,
				Unique:     scored[i].Unique,
				OnlyThis:   scored[i].OnlyThis,
				Alive:      scored[i].Alive,
				AliveOnly:  scored[i].AliveOnly,
				DurationMS: scored[i].DurationMS,
				Error:      scored[i].Error,
				Sample:     scored[i].Sample,
			})
		}
		report["alive_union"] = len(alive)
		report["sources"] = rows
		report["live_counts"] = lr.Counts
	}

	printCompareSummary(cmp, *doLive, report)
	return emit(report, *out)
}

type liveRow struct {
	Name       string   `json:"name"`
	Unique     int      `json:"unique"`
	OnlyThis   int      `json:"only_this"`
	Alive      int      `json:"alive"`
	AliveOnly  int      `json:"alive_only"`
	DurationMS int64    `json:"duration_ms"`
	Error      string   `json:"error,omitempty"`
	Sample     []string `json:"sample,omitempty"`
}

func printCompareSummary(cmp *enum.CompareResult, didLive bool, report map[string]any) {
	fmt.Fprintf(os.Stderr, "\n=== compare %s ===\n", cmp.Domain)
	fmt.Fprintf(os.Stderr, "union names: %d\n", cmp.Union)
	if v, ok := report["alive_union"]; ok {
		fmt.Fprintf(os.Stderr, "alive union: %v\n", v)
	}
	fmt.Fprintln(os.Stderr, "source             unique  only_this  alive  alive_only     ms  error")
	if didLive {
		raw, _ := json.Marshal(report["sources"])
		var rows []liveRow
		_ = json.Unmarshal(raw, &rows)
		for _, s := range rows {
			fmt.Fprintf(os.Stderr, "%-18s %6d %9d %6d %10d %6d  %s\n",
				s.Name, s.Unique, s.OnlyThis, s.Alive, s.AliveOnly, s.DurationMS, s.Error)
		}
	} else {
		for _, s := range cmp.Sources {
			fmt.Fprintf(os.Stderr, "%-18s %6d %9d %6s %10s %6d  %s\n",
				s.Name, s.Unique, s.OnlyThis, "-", "-", s.DurationMS, s.Error)
		}
	}
	for _, line := range cmp.Warnings {
		fmt.Fprintf(os.Stderr, "warn: %s\n", line)
	}
	fmt.Fprintln(os.Stderr)
}

func buildSources(sourceNames, toolNames []string) ([]enum.Source, error) {
	if len(sourceNames) == 0 && len(toolNames) == 0 {
		sourceNames = append([]string{}, enum.DefaultPassiveSources...)
		toolNames = append([]string{}, enum.DefaultTools...)
		toolNames = append(toolNames, enum.DefaultKaliSources...)
	}
	var sources []enum.Source
	for _, name := range sourceNames {
		src, err := enum.NewPassiveSource(name)
		if err != nil {
			return nil, err
		}
		sources = append(sources, src)
	}
	for _, name := range toolNames {
		if src, err := enum.NewKaliSource(name); err == nil {
			sources = append(sources, src)
			continue
		}
		src, err := enum.NewToolSource(name, nil)
		if err != nil {
			return nil, err
		}
		sources = append(sources, src)
	}
	return sources, nil
}

func cmdTools(args []string) error {
	fs := flag.NewFlagSet("tools", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	status := enum.ReportToolStatus(nil)
	kali := enum.ReportKaliToolStatus(nil)
	if *asJSON {
		return emit(map[string]any{"registry": status, "kali": kali}, "")
	}
	fmt.Printf("platform: %s/%s\n\n", runtime.GOOS, runtime.GOARCH)
	for _, st := range status {
		mark := "  missing"
		if st.Available {
			mark = "  ok     " + st.Path
		}
		fmt.Printf("%-16s %s\n", st.Name, mark)
		fmt.Printf("%-16s %s\n", "", st.Install)
		if st.FoundElsewhere != "" {
			fmt.Printf("%-16s installed but not on PATH: %s\n", "", st.FoundElsewhere)
		}
		if st.Resolves {
			fmt.Printf("%-16s %s\n", "", "resolves live DNS - subject to the wildcard stop")
		}
	}
	if len(kali) > 0 {
		fmt.Printf("\nKali apt tools\n")
		for _, st := range kali {
			mark := "  missing"
			if st.Available {
				mark = "  ok     " + st.Path
			}
			fmt.Printf("%-16s %s\n", st.Name, mark)
			if st.Install != "" {
				fmt.Printf("%-16s %s\n", "", st.Install)
			}
		}
	}
	return nil
}

func writeNames(res *enum.Result, path string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	w := bufio.NewWriterSize(f, 64*1024)
	for _, n := range res.Names {
		if _, err := w.WriteString(n.Name); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	return w.Flush()
}

func emit(v any, path string) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if path == "" {
		_, err = os.Stdout.Write(b)
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func kaliBinary(name string) string {
	switch name {
	case "knockpy", "sublist3r", "dnsrecon", "fierce":
		return name
	default:
		return name
	}
}
