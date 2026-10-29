package platform

// Ingest-time triage enrichment. As the crawl's detector yields secret rows,
// two cheap passes run over them while the fetched body context is fresh —
// this is the machinery that lets future crawls record binding evidence the
// offline triage stack can consume directly, instead of inheriting a corpus
// whose windows carry no signal (the 116,819-row residual documented in
// docs/PROJECT-CHANGELOG.md §3.33).
//
//  1. AST call-site classification — the stored context window IS the window
//     astsink.AnalyzeWindow needs, so the sink bucket and the dotted config
//     path are recorded here at ingest. Rows whose window classifies as a
//     BARE_LITERAL keep '' — absent means "no observable call site", not
//     "classifier skipped", which keeps the offline correlate joins honest.
//  2. GA4 pairing retype — the bench corpus stored GA4-shaped secrets typed
//     `secret_key` with no pairing context anywhere (changelog §3.33), so the
//     offline engine can never separate public config from a real secret.
//     When a row's own context pairs a G- measurement id with the api_secret
//     key name, the row is retyped `ga4_api_secret` — the paired detector the
//     roadmap planned. The pairing must be visible inside the stored window;
//     the ingest rule never guesses partners it cannot see.

import (
	"regexp"

	"jsscan/internal/astsink"
)

// ga4MeasRe matches GA4 measurement ids (G-XXXXXXXX) with enough tail to be
// meaningful; uppercase per Google's published ids.
var ga4MeasRe = regexp.MustCompile(`\bG-[A-Z0-9_.-]{6,}\b`)

// ga4APIRe matches the api_secret key name in its spellings (apiSecret,
// api_secret, API-SECRET).
var ga4APIRe = regexp.MustCompile(`(?i)api[_-]?secret`)

// EnrichSecretRow fills the ingest-time triage columns of one row in place.
// The GA4 retype runs first so the sink classification describes the retyped
// row. Values are never touched.
func EnrichSecretRow(row *SecretRow) {
	if row == nil || row.Value == "" {
		return
	}
	if ga4Paired(row) {
		row.Type = "ga4_api_secret"
	}
	if site := astsink.AnalyzeWindow(row.Context, row.Value); site.Sink != astsink.Bare {
		row.ASTSinkType = site.Sink
		row.SymbolPath = site.PropPath
	}
}

// EnrichSecretRows applies EnrichSecretRow in place to every row.
func EnrichSecretRows(rows []SecretRow) {
	for i := range rows {
		EnrichSecretRow(&rows[i])
	}
}

func ga4Paired(row *SecretRow) bool {
	if row.Type != "api_key" && row.Type != "secret_key" {
		return false
	}
	ctx := row.Context
	if !ga4APIRe.MatchString(ctx) {
		return false
	}
	return ga4MeasRe.MatchString(ctx)
}
