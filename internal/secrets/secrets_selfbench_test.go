package secrets

import (
	"encoding/csv"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// Interim benchmark: a maintained, self-labelled corpus committed with the repo
// (testdata/bench_self.csv). Every "true" row carries the exact JS shape of the
// detector class it represents (PEM header, provider token, DB URL, env-fallback
// default, signing-call key, in-URL credential, …); every "false" row is hard
// noise a shape-based detector must reject (URLs, source-map runs, data maps,
// digit runs, placeholders, hex ids, sample words). It is NOT a substitute for
// the SecretBench harness once access to the labelled dataset arrives: this
// corpus grows by curation, so it never stretches the detector beyond the noise
// classes we already know. It exists to be a fast regression floor for the
// value-shape machinery and the context tier.
//
// Run: go test ./internal/secrets/ -run TestSelfBenchCorpus -v

var benchContexts = map[string]func(string) []byte{
	"plain":    func(s string) []byte { return []byte(`var k0 = "` + s + `";`) },
	"signcall": func(s string) []byte { return []byte(`jwt.sign(payload, "` + s + `");`) },
	"bearer":   func(s string) []byte { return []byte(`headers = { Authorization: "Bearer ` + s + `" }`) },
	"envfall":  func(s string) []byte { return []byte(`apiKey = process.env.API_KEY || "` + s + `";`) },
	"dburl":    func(s string) []byte { return []byte(`conn = "` + s + `";`) },
	"inurl":    func(s string) []byte { return []byte(`fetch("https://api.example.com/auth?` + s + `")`) },
	// The Razorpay key_secret keyword: that detector only claims a value once it has
	// seen the word, so the row needs the keyword present to exercise it at all.
	"kwsecret": func(s string) []byte { return []byte(`key_secret: "` + s + `";`) },
	"pem": func(s string) []byte {
		// A PEM/armor header carries key material on the lines beneath it. A header on
		// its own is a library constant — the OpenPGP armor strings and several crypto
		// wrappers ship exactly that — and is no longer reported.
		return []byte(s + "\n" + selfBenchPEMBody)
	},
	// The header with no body: the shape that produced every PEM false positive.
	"pemheader": func(s string) []byte { return []byte(s) },
	// A header followed by a placeholder instead of key material.
	"pemplaceholder": func(s string) []byte { return []byte(s + "\nXXXXXXXXXXXXXXXXXXXXXXXXXXXX") },
	// A provider name next to a value of that provider's own length. The
	// keyword-anchored detectors need the word in the body to claim
	// anything, so each one gets its own wrapper.
	"kw:linear":    func(s string) []byte { return []byte(`linear: "` + s + `";`) },
	"kw:bitbucket": func(s string) []byte { return []byte(`bitbucket: "` + s + `";`) },
	"kw:mailchimp": func(s string) []byte { return []byte(`mailchimp: "` + s + `";`) },
	"kw:intercom":  func(s string) []byte { return []byte(`intercom: "` + s + `";`) },
	"kw:hubspot":   func(s string) []byte { return []byte(`hubspot: "` + s + `";`) },
	"kw:datadog":   func(s string) []byte { return []byte(`datadog: "` + s + `";`) },
	"kw:npmrc":     func(s string) []byte { return []byte(`//registry.npmjs.org/:_authToken=` + s) },
	"kw:basicauth": func(s string) []byte { return []byte(`headers = { Authorization: "Basic ` + s + `" }`) },
	// Monday's token is a JWT, so only the keyword can name it.
	"kw:monday": func(s string) []byte { return []byte(`mondayToken: "` + s + `";`) },
	// A Firebase service-account blob: the secret column carries the
	// client_email and the context supplies the other three markers. The
	// -noid variant drops private_key_id, the field that makes it a credential.
	"svcacct": func(s string) []byte {
		return []byte(`{"type":"service_account","project_id":"demo-project","private_key_id":"0123456789abcdef0123456789abcdef01234567","client_email":"` + s + `","private_key":"-----BEGIN RSA PRIVATE KEY-----"}`)
	},
	"svcacct-noid": func(s string) []byte {
		return []byte(`{"type":"service_account","project_id":"demo-project","client_email":"` + s + `","private_key":"-----BEGIN RSA PRIVATE KEY-----"}`)
	},
	// A signing-call argument with no JWT marker: jwt.sign contexts now
	// retype to jwt_signing_secret, so sensitive_call_arg needs its own shape.
	"ecsign": func(s string) []byte { return []byte(`ec.sign(payload, "` + s + `");`) },
	"bearerhost:api.stripe.com": func(s string) []byte {
		return []byte(`fetch("https://api.stripe.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:api.github.com": func(s string) []byte {
		return []byte(`fetch("https://api.github.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:acme.myshopify.com": func(s string) []byte {
		return []byte(`fetch("https://acme.myshopify.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:api.twilio.com": func(s string) []byte {
		return []byte(`fetch("https://api.twilio.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:api.sendgrid.com": func(s string) []byte {
		return []byte(`fetch("https://api.sendgrid.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:us1.api.mailchimp.com": func(s string) []byte {
		return []byte(`fetch("https://us1.api.mailchimp.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:api.hubapi.com": func(s string) []byte {
		return []byte(`fetch("https://api.hubapi.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:api.intercom.io": func(s string) []byte {
		return []byte(`fetch("https://api.intercom.io/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:acme.zendesk.com": func(s string) []byte {
		return []byte(`fetch("https://acme.zendesk.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	"bearerhost:acme.salesforce.com": func(s string) []byte {
		return []byte(`fetch("https://acme.salesforce.com/v1", { headers: { Authorization: "Bearer ` + s + `" } });`)
	},
	// The keyword-anchored batch: each provider's own name next to the value.
	"kw:apollo":         func(s string) []byte { return []byte(`apollo: "` + s + `";`) },
	"kw:autodesk":       func(s string) []byte { return []byte(`autodesk: "` + s + `";`) },
	"kw:autodesksecret": func(s string) []byte { return []byte(`autodeskSecret: "` + s + `";`) },
	"kw:bitly":          func(s string) []byte { return []byte(`bitly: "` + s + `";`) },
	"kw:miro":           func(s string) []byte { return []byte(`miro: "` + s + `";`) },
	"kw:pdfshift":       func(s string) []byte { return []byte(`pdfshift: "` + s + `";`) },
	"kw:pdflayer":       func(s string) []byte { return []byte(`pdflayer: "` + s + `";`) },
	"kw:html2pdf":       func(s string) []byte { return []byte(`html2pdf: "` + s + `";`) },
	"kw:mailerlite":     func(s string) []byte { return []byte(`mailerlite: "` + s + `";`) },
	"kw:convertkit":     func(s string) []byte { return []byte(`convertkit: "` + s + `";`) },
	"kw:algolia":        func(s string) []byte { return []byte(`algolia: "` + s + `";`) },
	"kw:pagerduty":      func(s string) []byte { return []byte(`pagerduty: "` + s + `";`) },
	"kw:circleci":       func(s string) []byte { return []byte(`circleci: "` + s + `";`) },
	"kw:deepseek":       func(s string) []byte { return []byte(`deepseek: "` + s + `";`) },
	"kw:cohere":         func(s string) []byte { return []byte(`cohere: "` + s + `";`) },
	"kw:vercel":         func(s string) []byte { return []byte(`vercel: "` + s + `";`) },
	"kw:mistral":        func(s string) []byte { return []byte(`mistral: "` + s + `";`) },
	"kw:okta":           func(s string) []byte { return []byte(`okta: "` + s + `";`) },
	"kw:netlify":        func(s string) []byte { return []byte(`netlify: "` + s + `";`) },
	// Wave 9: Bitrise has no published token shape, so the keyword is the
	// only thing that names it; Auth0 needs its tenant word near the
	// client_secret label; the Firebase web key needs firebase context on
	// the same line, on either side of the AIza value.
	"kw:bitrise": func(s string) []byte { return []byte(`bitriseToken: "` + s + `";`) },
	"kw:auth0": func(s string) []byte {
		return []byte(`auth0Config={domain:"t.auth0.com",clientId:"0123456789abcdef0123456789abcdef",client_secret:"` + s + `"};`)
	},
	// An Azure storage connection string: the AccountKey label is the tell,
	// so the wrapper supplies it and the secret column is the bare key.
	"acctkey": func(s string) []byte {
		return []byte(`AccountKey="` + s + `";`)
	},
	"kw:firebase": func(s string) []byte {
		return []byte(`firebaseConfig={apiKey:"` + s + `",authDomain:"demo.firebaseapp.com"};`)
	},
	// Wave 10: the Cloudflare API *token* keyword — distinct from the global
	// API key, and the only thing that names the scoped credential.
	"kw:cloudflare_api_token": func(s string) []byte {
		return []byte(`cloudflare_api_token: "` + s + `";`)
	},
}

// selfBenchPEMBody stands in for key material: real base64, mixed character classes.
const selfBenchPEMBody = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDk9x2LmQ\n" +
	"pR3Kx7TqWv2LbF9mZ4cNi6YhJsEoU1DgXcv8zQW0mXa5"

type selfBenchRow struct {
	category string
	context  string
	secret   string
	truth    bool
}

// Floors for a curated corpus. The true rows sit one detector layer each, and the
// noise rows are all shapes the detector already claims to reject — a score below
// this means machinery broke, not that the corpus is hard.
const (
	selfBenchMinPrecision = 0.85
	selfBenchMinRecall    = 0.90
	// selfBenchMinRows is the floor on the corpus's size. A detector that
	// ships without a bench row has nobody trying to break it, and a row that
	// disappears must fail the build rather than quietly shrink the corpus.
	selfBenchMinRows = 77
)

func TestSelfBenchCorpus(t *testing.T) {
	rows := loadSelfBenchCorpus(t)
	if len(rows) < 10 {
		t.Fatalf("corpus degenerate: got %d rows, need >= 10", len(rows))
	}
	if len(rows) < selfBenchMinRows {
		t.Errorf("corpus shrank: got %d rows, want at least %d — every detector needs its own row", len(rows), selfBenchMinRows)
	}

	var tp, fp, fn, tn int
	failed := map[string][]selfBenchRow{}
	typeCounts := map[string]int{}

	for _, row := range rows {
		body := benchContexts[row.context](row.secret)
		found := ExtractSecrets(body, "https://example.com/selfbench.js")
		reported, typ := false, ""
		for _, s := range found {
			if benchValueMatch(s.Value, row.secret) {
				reported = true
				typ = s.Type
				break
			}
		}
		switch {
		case reported && row.truth:
			tp++
			typeCounts[typ]++
		case reported && !row.truth:
			fp++
			failed["FP:"+row.category] = append(failed["FP:"+row.category], row)
		case !reported && row.truth:
			fn++
			failed["FN:"+row.category] = append(failed["FN:"+row.category], row)
		default:
			tn++
		}
	}

	precision := 1.0
	recall := 1.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}
	t.Logf("rows=%d  TP=%d  FP=%d  FN=%d  TN=%d", len(rows), tp, fp, fn, tn)
	t.Logf("precision=%0.4f  recall=%0.4f", precision, recall)
	t.Logf("true-row hits by type: %v", sortedKeys(typeCounts))
	for _, label := range sortedKeysIn(failed) {
		for _, row := range failed[label] {
			t.Errorf("%s [%s/%s]: %s", label, row.category, row.context, row.secret)
		}
	}

	if precision < selfBenchMinPrecision {
		t.Errorf("precision %0.4f below floor %0.2f — a noise rejection broke", precision, selfBenchMinPrecision)
	}
	if recall < selfBenchMinRecall {
		t.Errorf("recall %0.4f below floor %0.2f — a detector layer broke", recall, selfBenchMinRecall)
	}
}

// benchValueMatch accepts the exact value, or a credential-ish capture inside the
// row (DB-URL detectors capture the password, not the URL) or the row captured
// longer than it reported (partial literals).
func benchValueMatch(found, secret string) bool {
	if found == secret {
		return true
	}
	if len(found) >= 8 && strings.Contains(secret, found) {
		return true
	}
	if len(secret) >= 12 && strings.Contains(found, secret) {
		return true
	}
	return false
}

func loadSelfBenchCorpus(t *testing.T) []selfBenchRow {
	t.Helper()
	f, err := os.Open("testdata" + "/bench_self.csv")
	if err != nil {
		t.Fatalf("self-bench corpus missing: %v", err)
	}
	defer f.Close()

	r := csv.NewReader(f)
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("corpus CSV unreadable: %v", err)
	}
	if len(records) < 2 {
		t.Fatalf("corpus CSV has no rows")
	}
	header := records[0]
	col := map[string]int{}
	for i, name := range header {
		col[strings.ToLower(strings.TrimSpace(name))] = i
	}
	need := []string{"label", "category", "context", "secret"}
	for _, k := range need {
		if _, ok := col[k]; !ok {
			t.Fatalf("corpus CSV missing column %q in header %v", k, header)
		}
	}

	rows := make([]selfBenchRow, 0, len(records)-1)
	for n, rec := range records[1:] {
		if len(rec) <= col["secret"] {
			continue
		}
		secret := strings.TrimSpace(rec[col["secret"]])
		if secret == "" || len(secret) > maxLineLength {
			continue
		}
		label := strings.ToLower(strings.TrimSpace(rec[col["label"]]))
		if label != "true" && label != "false" {
			t.Fatalf("corpus row %d: label must be true/false, got %q", n+1, rec[col["label"]])
		}
		ctx := strings.TrimSpace(rec[col["context"]])
		if _, ok := benchContexts[ctx]; !ok {
			t.Fatalf("corpus row %d: unknown context %q (known: %v)", n+1, ctx, knownContexts())
		}
		rows = append(rows, selfBenchRow{
			category: rec[col["category"]],
			context:  ctx,
			secret:   secret,
			truth:    label == "true",
		})
	}
	return rows
}

func knownContexts() []string { return sortedKeysIn(benchContexts) }

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, fmt.Sprintf("%s=%d", k, m[k]))
	}
	sort.Strings(out)
	return out
}

func sortedKeysIn[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
