package secrets

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// This file benchmarks ExtractSecrets against the labelled SecretBench dataset
// (arXiv:2303.06729, github.com/setu1421/SecretBench). Its purpose is measurement,
// not a pass/fail gate: run `scripts/fetch_secretbench.sh` once, then
//
//	go test ./internal/secrets/ -run TestSecretBench -v
//
// prints TP/FP/FN/TN, precision and recall, plus the value categories behind the
// false positives and false negatives. The dataset ships secret *values* rather
// than the files they came from, so each row is re-inserted into one fixed lexical
// context (`var k = "<secret>";`) — that measures the value-shape validators, and
// deliberately not per-context judgement. The dataset is gitignored; never commit
// it. Like the authors themselves, this harness only reads the values, never uses
// them against any provider.

const benchSmokeKey = "k83Kd92LmZqOs01AvTc4Wn5E"

// TestSecretBenchWiring is the only hard assertion here: if the pipeline ever
// reports nothing at all, the benchmark is measuring 0/0 and that must fail.
func TestSecretBenchWiring(t *testing.T) {
	if found := ExtractSecrets([]byte(`var k = "`+benchSmokeKey+`";`), "https://example.com/app.js"); len(found) == 0 {
		t.Fatal("detector returns nothing on a plainly high-entropy value: pipeline is broken")
	}
}

func TestSecretBenchBenchmark(t *testing.T) {
	dir := os.Getenv("SECRETBENCH_DIR")
	if dir == "" {
		// Go tests run in the package directory; prefer the package-relative copy
		// the fetch script produces, but accept an older repo-root download too.
		if _, err := os.Stat(filepath.Join("testdata", "secretbench")); err == nil {
			dir = filepath.Join("testdata", "secretbench")
		} else {
			dir = filepath.Join("..", "..", "testdata", "secretbench")
		}
	}
	rows := loadBenchRows(t, dir)
	if len(rows) == 0 {
		t.Skip("no SecretBench CSV rows found — run scripts/fetch_secretbench.sh first")
	}

	limit := 10000
	if v := os.Getenv("SECRETBENCH_LIMIT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if len(rows) > limit {
		t.Logf("dataset has %d rows; sampling the first %d (set SECRETBENCH_LIMIT to change)", len(rows), limit)
		rows = rows[:limit]
	}

	// Synthetic context shared by every row: one fixed shape, so value-shape
	// machinery is what is measured. Not the JSON column shape, not a URL.
	bodyFor := func(secret string) []byte {
		return []byte("var k0 = \"" + secret + "\";")
	}

	var tp, fp, fn, tn int
	fpCats := map[string]int{}
	fnCats := map[string]int{}
	typeCounts := map[string]int{}

	for i, row := range rows {
		found := ExtractSecrets(bodyFor(row.secret), "https://example.com/bench.js")
		reported := false
		var typ string
		for _, s := range found {
			if s.Value == row.secret {
				reported = true
				typ = s.Type
				break
			}
		}
		switch {
		case reported && row.trueSecret:
			tp++
			typeCounts[typ]++
		case reported && !row.trueSecret:
			fp++
			fpCats[row.cat]++
		case !reported && row.trueSecret:
			fn++
			fnCats[row.cat]++
		default:
			tn++
		}
		// Progress keeps the long run visible in -race mode, where it is slowest.
		if os.Getenv("SECRETBENCH_PROGRESS") != "" && (i+1)%2000 == 0 {
			t.Logf("... %d/%d rows processed (tp=%d fp=%d fn=%d tn=%d)", i+1, len(rows), tp, fp, fn, tn)
		}
	}

	total := tp + fp + fn + tn
	var precision, recall float64
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}
	t.Logf("rows=%d  TP=%d  TP+FN=%d", total, tp, tp+fn)
	t.Logf("precision=%0.4f (%d/%d reported = truth)  recall=%0.4f (%d/%d true secrets found)",
		precision, tp, tp+fp, recall, tp, tp+fn)
	t.Logf("false positives by dataset category: %s", topCats(fpCats))
	t.Logf("false negatives by dataset category: %s", topCats(fnCats))
	t.Logf("hit types by our detector: %v", typeCounts)

	// The one behavioural floor worth asserting: a benchmark run where the
	// detector reported nothing while true secrets existed means the pipeline
	// broke, not merely scored badly (wiring is separately covered by
	// TestSecretBenchWiring, this guards the merge of CSV parsing and rows).
	if tp+fp+fn+tn == 0 {
		t.Fatal("no rows were evaluated — CSV parsing produced nothing usable")
	}
}

type benchRow struct {
	secret     string
	trueSecret bool
	cat        string
}

// loadBenchRows reads every CSV under dir, locates the "secret"/"label"/"category"
// columns by header (case-insensitive), and skips rows without a value. Ground
// truth is the dataset's own manual labelling.
func loadBenchRows(t *testing.T, dir string) []benchRow {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.csv"))
	if err != nil || len(files) == 0 {
		return nil
	}
	var rows []benchRow
	skipped := 0
	for _, file := range files {
		f, err := os.Open(file)
		if err != nil {
			t.Logf("skipping unreadable %s: %v", file, err)
			continue
		}
		r := csv.NewReader(f)
		r.FieldsPerRecord = -1 // dataset columns vary between published versions
		header, err := r.Read()
		if err != nil {
			t.Logf("skipping %s: no header (%v)", file, err)
			f.Close()
			continue
		}
		secretCol, labelCol, catCol := -1, -1, -1
		for i, name := range header {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "secret":
				secretCol = i
			case "label":
				labelCol = i
			case "category":
				catCol = i
			}
		}
		if secretCol < 0 || labelCol < 0 {
			t.Logf("skipping %s: no secret/label columns in header %v", file, header)
			f.Close()
			continue
		}
		for {
			rec, err := r.Read()
			if err != nil {
				break
			}
			if len(rec) <= secretCol {
				continue
			}
			secret := strings.TrimSpace(rec[secretCol])
			if secret == "" || len(secret) > maxLineLength {
				skipped++
				continue
			}
			label := false
			if len(rec) > labelCol {
				label = strings.EqualFold(strings.TrimSpace(rec[labelCol]), "true")
			}
			row := benchRow{secret: secret, trueSecret: label}
			if catCol >= 0 && len(rec) > catCol {
				row.cat = rec[catCol]
			}
			rows = append(rows, row)
		}
		f.Close()
	}
	if skipped > 0 {
		t.Logf("%d rows skipped (empty or over the corpus line limit)", skipped)
	}
	return rows
}

// topCats renders a category histogram as the most frequent pairs first, capped,
// so the -v output stays a readable summary instead of a dump.
func topCats(m map[string]int) string {
	type pair struct {
		k string
		v int
	}
	pairs := make([]pair, 0, len(m))
	for k, v := range m {
		pairs = append(pairs, pair{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].v > pairs[j].v })
	if len(pairs) > 12 {
		pairs = pairs[:12]
	}
	out := make([]string, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, fmt.Sprintf("%s=%d", p.k, p.v))
	}
	return strings.Join(out, ", ")
}
