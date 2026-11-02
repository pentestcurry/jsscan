package secrets

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The detector discipline, asserted. A detector type must state, in code:
//
//   - whether a read-only verifier exists for it (verifiableTypes, or the
//     noVerifier list with a reason);
//   - whether the self-bench corpus exercises it (a bench row, or the
//     noBenchRow list with a reason);
//   - whether it carries a shape validator (one, or the noValidator list with
//     a reason).
//
// The three lists are where a type says "not here, and here's why". A type
// that is in none of them has all three. The bench list is additionally
// capped: a new detector may not be added to it, so every new detector ships
// a bench row of its own.

// maxNoBenchRow is the ceiling on the bench exemption list. It only ever
// shrinks — a detector that gains a row leaves the list — and a detector that
// ships without a row fails the build.
//
// The one exception is the labelled-credential type: the rule needs the
// syntax tree, and the corpus is a list of values with no tree, so it cannot
// exercise it. It has its own tests instead.
const maxNoBenchRow = 49

// allDetectorTypes returns every detector type the scanner can emit: the
// types the pattern registry declares, and the types it assigns outside a
// pattern (the entropy family, the re-typed rows).
func allDetectorTypes() []string {
	out := make([]string, 0, len(patterns))
	seen := make(map[string]bool, len(patterns))
	add := func(ty string) {
		if ty == "" || seen[ty] {
			return
		}
		seen[ty] = true
		out = append(out, ty)
	}
	for _, p := range patterns {
		add(p.typeName)
	}
	for _, ty := range assignedTypes() {
		add(ty)
	}
	return out
}

// assignedTypes reads the package's own sources for the detector types the
// scanner assigns outside a pattern literal: `f.Type = "…"` and the literal
// `Type: "…"` in a candidate.
func assignedTypes() []string {
	files, err := filepath.Glob("*.go")
	if err != nil {
		return nil
	}
	re := regexp.MustCompile(`\.Type\s*=\s*"([a-z0-9_]+)"|\.Type\s*,[^=]*=\s*"([a-z0-9_]+)"|Type:\s*"([a-z0-9_]+)"|Type\s*=\s*"([a-z0-9_]+)"`)
	out := make([]string, 0, 16)
	for _, fn := range files {
		if strings.HasSuffix(fn, "_test.go") {
			continue
		}
		src, err := os.ReadFile(fn)
		if err != nil {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			for _, g := range m[1:] {
				if g != "" {
					out = append(out, g)
					break
				}
			}
		}
	}
	return out
}

func TestEveryDetectorStatesItsVerifierStatus(t *testing.T) {
	verifiable := VerifiableTypes()
	for _, ty := range allDetectorTypes() {
		if verifiable[ty] {
			if _, dup := noVerifier[ty]; dup {
				t.Errorf("detector %q is in both verifiableTypes and noVerifier", ty)
			}
			continue
		}
		reason, ok := noVerifier[ty]
		if !ok {
			t.Errorf("detector %q states no verifier status: add it to verifiableTypes, or to noVerifier with the reason", ty)
			continue
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("detector %q is in noVerifier with no reason", ty)
		}
	}
	// The other direction: a verifiable type that no detector declares is a
	// verifier for a type that does not exist.
	known := make(map[string]bool)
	for _, ty := range allDetectorTypes() {
		known[ty] = true
	}
	for ty := range verifiable {
		if !known[ty] {
			t.Errorf("verifiableTypes names %q, which no detector declares", ty)
		}
	}
}

// A type listed as verifiable but never dispatched is a verifier that silently
// does nothing: the row is written, the verdict is "not verified", and the
// reader cannot tell that from a dead credential. The dispatch lives in the
// switch inside check() and in the verifierChecks table, so the check reads the
// switch's source and the table's runtime index.
func TestEveryVerifiableTypeIsDispatched(t *testing.T) {
	src, err := os.ReadFile("verify.go")
	if err != nil {
		t.Fatalf("verify.go unreadable: %v", err)
	}
	text := string(src)
	start := strings.Index(text, "func (c Candidate) check(")
	if start < 0 {
		t.Fatal("verify.go: the check() dispatch is gone — the discipline test cannot see it")
	}
	body := text[start:]
	if end := strings.Index(body, "\nfunc "); end > 0 {
		body = body[:end]
	}
	caseRe := regexp.MustCompile(`case ((?:"[a-z0-9_]+"\s*,?\s*)+):`)
	dispatched := map[string]bool{}
	for _, m := range caseRe.FindAllStringSubmatch(body, -1) {
		for _, ty := range regexp.MustCompile(`"([a-z0-9_]+)"`).FindAllStringSubmatch(m[1], -1) {
			dispatched[ty[1]] = true
		}
	}
	for ty := range verifierByType {
		dispatched[ty] = true
	}
	for ty := range VerifiableTypes() {
		if !dispatched[ty] {
			t.Errorf("verifiableTypes names %q but neither check() nor the table dispatches it — the verifier would report it as unverified", ty)
		}
	}
}

// Every detector the corpus does not exercise must say so, and the list may
// not grow: a new detector ships a bench row or the build fails.
func TestEveryDetectorHasABenchRowOrStatesWhyNot(t *testing.T) {
	exercised := benchExercisedTypes(t)
	for _, ty := range allDetectorTypes() {
		if exercised[ty] {
			if _, dup := noBenchRow[ty]; dup {
				t.Errorf("detector %q is exercised by the bench and is also in noBenchRow", ty)
			}
			continue
		}
		reason, ok := noBenchRow[ty]
		if !ok {
			t.Errorf("detector %q has no bench row: add one to testdata/bench_self.csv", ty)
			continue
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("detector %q is in noBenchRow with no reason", ty)
		}
	}
	if len(noBenchRow) > maxNoBenchRow {
		t.Errorf("the bench exemption list holds %d types, more than the %d it is allowed: a new detector must ship a bench row",
			len(noBenchRow), maxNoBenchRow)
	}
}

// Every detector must carry a shape validator or say why it does not need one.
func TestEveryDetectorHasAValidatorOrStatesWhyNot(t *testing.T) {
	withValidator := map[string]bool{}
	for _, p := range patterns {
		if p.validator != nil {
			withValidator[p.typeName] = true
		}
	}
	for _, ty := range allDetectorTypes() {
		if withValidator[ty] {
			if _, dup := noValidator[ty]; dup {
				t.Errorf("detector %q has a validator and is also in noValidator", ty)
			}
			continue
		}
		reason, ok := noValidator[ty]
		if !ok {
			t.Errorf("detector %q has no shape validator: add one, or add it to noValidator with the reason", ty)
			continue
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("detector %q is in noValidator with no reason", ty)
		}
	}
}

// An exemption that names a type no detector declares is a stale entry: it
// hides the fact that a detector was renamed or removed.
func TestNoExemptionNamesAnUnknownType(t *testing.T) {
	known := make(map[string]bool)
	for _, ty := range allDetectorTypes() {
		known[ty] = true
	}
	for name, list := range map[string]map[string]string{
		"noVerifier":  noVerifier,
		"noBenchRow":  noBenchRow,
		"noValidator": noValidator,
	} {
		for ty := range list {
			if !known[ty] {
				t.Errorf("%s names %q, which no detector declares", name, ty)
			}
		}
	}
}

// benchExercisedTypes runs the self-bench corpus and reports which detector
// types it actually exercises.
func benchExercisedTypes(t *testing.T) map[string]bool {
	t.Helper()
	rows := loadSelfBenchCorpus(t)
	out := map[string]bool{}
	for _, row := range rows {
		body := benchContexts[row.context](row.secret)
		for _, s := range ExtractSecrets(body, "https://example.com/selfbench.js") {
			if benchValueMatch(s.Value, row.secret) {
				out[s.Type] = true
				break
			}
		}
	}
	return out
}
