package crawl

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"jsscan/internal/signals"
)

// AuthDiffResult is one replayed skeleton's behaviour under the scan's
// authenticated client versus an unauthenticated one. `potential_bac` says
// "look here": both contexts answered the same 2xx status with a structurally
// equal response — the shape a missing server-side authorization check takes.
// It is a triage flag, not a confirmed finding; only the requester can decide
// nothing sensitive leaked.
type AuthDiffResult struct {
	Host         string `json:"host"`
	URL          string `json:"url"`
	Method       string `json:"method"`
	AuthStatus   int    `json:"auth_status"`
	UnauthStatus int    `json:"unauth_status"`
	Verdict      string `json:"verdict"`
	Note         string `json:"note,omitempty"`
	// SecondID names the identity the second replay used: "secondary_auth" when the scan
	// supplied one, otherwise "unauthenticated".
	SecondID string `json:"second_identity,omitempty"`
}

// AuthDiffCoverage says what the differential replay did.
//
// A run with no findings still has a coverage, and a reader cannot tell
// "no broken access control" from "the stage never ran" without it. The
// three numbers name the three cases: nothing was replayable (no verified
// route), the crawl ended before the stage, or the replay ran and found
// nothing.
type AuthDiffCoverage struct {
	// Enabled is whether the scan asked for the replay at all.
	Enabled bool `json:"enabled"`
	// Candidates is how many verified routes the replay could have sent.
	Candidates int `json:"candidates"`
	// Replayed is how many it actually sent.
	Replayed int `json:"replayed"`
	// Capped is whether the replay's own cap bound the sweep.
	Capped bool `json:"capped"`
	// SecondIdentity names the identity the second replay used. A scan that
	// compared against an unauthenticated client has not tested broken access
	// control between two real users, and a reader must be able to tell the
	// two apart.
	SecondIdentity string `json:"second_identity,omitempty"`
}

// The two identities a second replay can carry.
const (
	// AuthDiffIdentitySecondary is a second real account, so a difference
	// between the two replays is broken access control.
	AuthDiffIdentitySecondary = "secondary_auth"
	// AuthDiffIdentityUnauthenticated is an anonymous client: it finds an
	// endpoint with no check at all, not one that leaks another user's data.
	AuthDiffIdentityUnauthenticated = "unauthenticated"
)

// Verdict values persisted to the scan record.
const (
	AuthDiffPotentialBAC = "potential_bac"
	AuthDiffAuthWall     = "auth_walls"
	// AuthDiffConfirmedIDOR is a potential_bac whose identifier was mutated and which
	// still answered: a different object came back for a different id, so the endpoint
	// leaked across records rather than merely answering both identities.
	AuthDiffConfirmedIDOR = "confirmed_idor"
)

// maxAuthDiffTargets bounds the number of skeletons replayed per crawl when the
// crawl is capped. The replay doubles its request count, and it is opt-in.
//
// An unlimited crawl lifts it: the whole point of the pass is to compare every
// verified route, and a sample of sixty says nothing about the rest. The
// priority order still decides what is replayed first, so a run cut short by a
// stop covers the administrative and API surface before the rest.
const maxAuthDiffTargets = 60

// authDiffLimit is the cap that applies to this run: none for an unlimited
// crawl.
func authDiffLimit(unlimited bool) int {
	if unlimited {
		return 0
	}
	return maxAuthDiffTargets
}

// authDiffPriority scores a verified route by replay interest. A root or an
// administrative/API surface is where a missing authorization check matters most, so
// those routes are kept ahead of whichever routes verification happened to reach first.
func authDiffPriority(rawURL string) int {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0
	}
	path := strings.ToLower(u.Path)
	score := 0
	if path == "" || path == "/" {
		score += 20
	}
	if strings.Contains(path, "/api/") || strings.Contains(path, "/graphql") ||
		strings.Contains(path, "/admin") || strings.Contains(path, "/auth") ||
		strings.Contains(path, "/internal") || strings.Contains(path, "/webhook") {
		score += 15
	}
	if strings.Contains(path, "/swagger") || strings.Contains(path, "/openapi") ||
		strings.Contains(path, "/metrics") || strings.Contains(path, "/debug") ||
		strings.Contains(path, "/actuator") {
		score += 10
	}
	return score
}

// prioritiseAuthDiffTargets filters routes down to replayable ones, scores them, and
// returns at most limit in descending priority order (no limit when limit is 0).
// Scoring happens before the cap: an /admin route is never dropped in favour of
// a route that merely happened to be verified earlier.
//
// The second return value is the number of replayable routes found, so the
// caller can say how much of the verified set was actually replayed.
func prioritiseAuthDiffTargets(routes []URLRecord, limit int) ([]URLRecord, int) {
	type scored struct {
		rec   URLRecord
		score int
		order int
	}
	seen := make(map[string]bool)
	cands := make([]scored, 0, len(routes))
	for _, r := range routes {
		if r.Unverified || r.URL == "" {
			continue
		}
		if r.StatusCode < 200 || r.StatusCode >= 400 {
			continue
		}
		if seen[r.URL] {
			continue
		}
		seen[r.URL] = true
		cands = append(cands, scored{rec: r, score: authDiffPriority(r.URL), order: len(cands)})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].order < cands[j].order // first-seen wins ties
	})
	// How many routes were replayable before the cap: the caller reports the
	// coverage, so a capped run cannot read like a complete sweep.
	replayable := len(cands)
	if limit > 0 && len(cands) > limit {
		cands = cands[:limit]
	}
	out := make([]URLRecord, len(cands))
	for i, c := range cands {
		out[i] = c.rec
	}
	return out, replayable
}

type authProbe struct {
	status int
	length int
	keys   []string
}

// runAuthDiff replays verified route skeletons under both contexts and
// classifies each pair. Restricted hosts (401/403 roots) may also emit wall
// notes, which the runner surfaces as a warning summary.
//
// The second return value is the number of replayable routes the scan had, so
// the caller can report the coverage: "replayed 412 of 412" is a different
// claim from "replayed 60 of 412".
func runAuthDiff(ctx context.Context, opts Options, authed *http.Client, routes []URLRecord, observed *ObservedValues, bodyShapes, bodyTypes map[string]string) ([]AuthDiffResult, int) {
	if len(routes) == 0 {
		return nil, 0
	}
	// Identity B: an explicit secondary auth config when the scan carries one (two real
	// roles compared against each other), otherwise an anonymous client.
	second := &http.Client{
		Transport: transportWithFallback(nil, opts),
		Timeout:   opts.RequestTimeout,
	}
	if second.Timeout == 0 {
		second.Timeout = 15 * time.Second
	}
	secondIdentity := AuthDiffIdentityUnauthenticated
	if opts.SecondaryAuth != nil {
		opts.SecondaryAuth.ApplyToClient(second)
		secondIdentity = AuthDiffIdentitySecondary
	}

	targets, replayable := prioritiseAuthDiffTargets(routes, authDiffLimit(opts.Unlimited))

	results := make([]AuthDiffResult, 0, len(targets))
	for _, route := range targets {
		method := strings.ToUpper(strings.TrimSpace(route.Method))
		if method == "?" || method == "" {
			method = http.MethodGet
		}
		var payload []byte
		contentType := ""
		if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
			// The shape extraction recorded for this endpoint, so the server routes and
			// validates the request as it would the real one. An empty object is the
			// fallback, and it is what an endpoint with no extracted body gets.
			payload = []byte("{}")
			contentType = "application/json"
			key := bodyShapeKey(method, route.URL)
			if t := bodyTypes[key]; t != "" {
				contentType = t
			}
			if shape, ok := bodyShapes[key]; ok {
				if built, ok := bodyPayloadFor(shape, contentType, observed); ok {
					payload = built
				} else if strings.Contains(contentType, "multipart/") {
					// A multipart boundary and its parts cannot be invented; send no
					// body rather than a JSON object under a multipart type.
					payload = nil
					contentType = ""
				}
			}
		}

		authProbeRes := replayOnce(ctx, authed, method, route.URL, payload, contentType)
		unauthProbeRes := replayOnce(ctx, second, method, route.URL, payload, contentType)
		if authProbeRes == nil || unauthProbeRes == nil {
			continue
		}

		res := AuthDiffResult{
			Host:         route.Host,
			URL:          route.URL,
			Method:       method,
			AuthStatus:   authProbeRes.status,
			UnauthStatus: unauthProbeRes.status,
			SecondID:     secondIdentity,
		}
		res.Verdict, res.Note = classifyAuthDiff(authProbeRes, unauthProbeRes)
		// A potential_bac says the endpoint answered both identities the same way. It
		// becomes a confirmed_idor only when a *different* identifier still returns a
		// matching object — the difference between "the endpoint is open" and "the object
		// leaks". Anything inconclusive leaves the row as potential_bac.
		if res.Verdict == AuthDiffPotentialBAC {
			if confirmIDOR(ctx, authed, method, route.URL, payload, observed, authProbeRes) {
				res.Verdict = AuthDiffConfirmedIDOR
				res.Note = "a different identifier returned a matching object (2xx, same keys, ±5%)"
			}
		}
		results = append(results, res)
	}
	return results, replayable
}

// replayOnce carries out the request and captures what a structural comparison
// needs: status, body length and the top-level JSON keys. Transport failures
// return nil — a route the client cannot reach at all says nothing about auth.
func replayOnce(ctx context.Context, client *http.Client, method, rawURL string, payload []byte, contentType string) *authProbe {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(string(payload)))
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", signals.UserAgentForHost(hostOf(rawURL)))
	req.Header.Set("Accept", "application/json, */*;q=0.8")
	if len(payload) > 0 && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))

	probe := &authProbe{status: resp.StatusCode, length: len(body)}
	keys := topLevelJSONKeys(body)
	if keys != nil {
		probe.keys = keys
	}
	if probe.status < 200 || probe.status >= 300 {
		// Statuses outside 2xx carry their own meaning; keys are irrelevant.
		probe.keys = nil
	}
	return probe
}

// topLevelJSONKeys parses the response as a JSON object and returns its sorted
// key set. A body that is not a JSON object (array, string, HTML) yields nil,
// which callers treat as "structure unknown" rather than "matches everything".
func topLevelJSONKeys(body []byte) []string {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed[0] != '{' {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// classifyAuthDiff ports the classification rule: same 2xx status on both
// sides, matching top-level JSON key sets, and a body length within 5 percent
// means the unauthenticated client saw a body no wall ever stopped — the
// potential-broken-access-control shape. Everything else is recorded without a
// verdict: an auth wall, a size gap, or a non-JSON pair the rule cannot speak for.
func classifyAuthDiff(auth, unauth *authProbe) (verdict, note string) {
	if unauth.status == http.StatusUnauthorized || unauth.status == http.StatusForbidden {
		return AuthDiffAuthWall, fmt.Sprintf("unauthenticated requests are refused (%d)", unauth.status)
	}
	if unauth.status >= 200 && unauth.status < 300 && auth.status == unauth.status {
		if auth.keys == nil || unauth.keys == nil {
			if lenDiffWithin(auth, unauth) {
				return AuthDiffPotentialBAC, "same 2xx, matching body sizes (non-JSON responses)"
			}
			return "", "same 2xx, differing body sizes"
		}
		keysEqual := strings.Join(auth.keys, "\x00") == strings.Join(unauth.keys, "\x00")
		if keysEqual && lenDiffWithin(auth, unauth) {
			return AuthDiffPotentialBAC, "same 2xx, matching top-level keys and sizes (±5%)"
		}
		if keysEqual {
			return "", "same 2xx, matching keys, sizes diverge >5%"
		}
		return "", "same 2xx status, different top-level keys"
	}
	if unauth.status == auth.status {
		return "", fmt.Sprintf("both contexts answer %d", unauth.status)
	}
	return "", fmt.Sprintf("status %d vs %d", auth.status, unauth.status)
}

func lenDiffWithin(a, b *authProbe) bool {
	diff := a.length - b.length
	if diff < 0 {
		diff = -diff
	}
	ref := a.length
	if b.length > ref {
		ref = b.length
	}
	if ref == 0 {
		return true
	}
	return float64(diff) <= float64(ref)*0.05
}

// confirmIDOR distinguishes "the endpoint answers both identities" from "the object
// leaks": it swaps the identifier segment of the route URL for a different value of the
// same kind and replays it authenticated (using the route's own method). A 2xx whose
// top-level JSON keys match the baseline and whose body is within 5 percent is a
// different object handed back for a different id — the IDOR shape.
func confirmIDOR(ctx context.Context, client *http.Client, method, rawURL string, payload []byte, observed *ObservedValues, baseline *authProbe) bool {
	if baseline == nil || ctx.Err() != nil {
		return false
	}
	// Something has to actually change, or a 2xx on the identical request would be read
	// as a confirmed IDOR.
	changed := false
	mutatedURL, urlOK := mutateIdentifier(rawURL, observed)
	if urlOK && mutatedURL != rawURL {
		changed = true
	} else {
		mutatedURL = rawURL
	}
	mutatedBody, bodyOK := mutateBodyIdentifier(payload, observed)
	if bodyOK {
		changed = true
	} else {
		mutatedBody = payload
	}
	if !changed {
		return false
	}
	probe := replayOnce(ctx, client, method, mutatedURL, mutatedBody, "application/json")
	if probe == nil || probe.status < 200 || probe.status >= 300 {
		return false
	}
	if baseline.keys == nil || probe.keys == nil {
		return lenDiffWithin(baseline, probe)
	}
	if strings.Join(baseline.keys, "\x00") != strings.Join(probe.keys, "\x00") {
		return false
	}
	return lenDiffWithin(baseline, probe)
}

// mutateIdentifier rewrites the most identifier-like path segment to a different value of
// the same kind. A bare slug is the weakest signal — an ordinary path word like "users"
// matches it too — so a stronger segment (int, UUID, email, token) is always preferred,
// and a URL carrying only a slug still gets mutated as a last resort.
func mutateIdentifier(rawURL string, observed *ObservedValues) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	segs := strings.Split(u.Path, "/")
	best, bestRank := -1, len(kindPreference)
	for i, seg := range segs {
		rank, ok := kindPreference[classifyValue(seg)]
		if ok && rank < bestRank {
			best, bestRank = i, rank
		}
	}
	if best < 0 {
		return "", false
	}
	next, ok := differentValue(classifyValue(segs[best]), segs[best], observed)
	if !ok {
		return "", false
	}
	segs[best] = next
	u.Path = strings.Join(segs, "/")
	return u.String(), true
}

// kindPreference ranks value kinds by how unambiguously they are identifiers. Lower is
// stronger: an int segment is never a path word, whereas a slug segment usually is.
var kindPreference = map[string]int{
	KindInt:   0,
	KindUUID:  1,
	KindEmail: 2,
	KindToken: 3,
	KindSlug:  4,
}

// differentValue produces a value of the same kind as current that is not current: an int
// is incremented, a UUID is regenerated as a fresh v4, a slug gets a suffix, and an
// email/token picks a different exemplar the crawl actually saw (none known ⇒ no mutation).
func differentValue(kind, current string, observed *ObservedValues) (string, bool) {
	switch kind {
	case KindInt:
		n, err := strconv.Atoi(current)
		if err != nil {
			return "", false
		}
		return strconv.Itoa(n + 1), true
	case KindUUID:
		u := randomUUIDv4()
		return u, u != ""
	case KindSlug:
		return current + "-2", true
	case KindEmail, KindToken:
		if alt := observed.alternative(kind, current); alt != "" {
			return alt, true
		}
		return "", false
	}
	return "", false
}

// randomUUIDv4 renders a version-4 UUID from crypto/rand.
func randomUUIDv4() string {
	var b [16]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return ""
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
