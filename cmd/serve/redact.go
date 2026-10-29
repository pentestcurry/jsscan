package main

import (
	"jsscan/internal/platform"
)

// redactScan drops the operator's own credentials from a scan's read path.
//
// The project rule is that a *found* secret value is never masked: the store,
// the API, the JSONL stream, the dashboard and every export carry it verbatim
// so it can be verified. That rule is about the findings — a credential the
// scanner found in a JavaScript bundle, which a reader has to be able to
// copy into a provider's key checker.
//
// The operator's own session credentials are a different thing. They live in
// the scan's options because the crawl needs them, and they are the
// credentials of the person running the scan. Echoing them back in every API
// read and writing them into every export is how a live token ends up in a
// file somebody forwards. They are dropped from the read path and kept in the
// store, where the runner reads them — the scan still runs, and still
// replays both identities.
func redactScan(sc *platform.Scan) *platform.Scan {
	if sc == nil {
		return nil
	}
	opts := sc.Options
	opts.AuthConfig = nil
	opts.SecondaryAuth = nil
	sc.Options = opts
	return sc
}
