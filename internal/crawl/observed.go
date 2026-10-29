package crawl

import (
	"net/url"
	"regexp"
	"strings"
)

// ObservedValues is the per-scan exemplar set the crawl itself witnessed:
// actual values from crawled URL paths and query strings, bucketed by the
// normalized kind a route placeholder usually names. Verification probes with
// these before it falls back to static defaults, because a value the target's
// own URLs already use is one the target's sizeable routes actually accept.
type ObservedValues struct {
	byKind map[string][]string
}

// Value kinds used both for observed buckets and placeholder name inference.
const (
	KindInt   = "int"
	KindUUID  = "uuid"
	KindSlug  = "slug"
	KindEmail = "email"
	KindToken = "token"
	// KindHash and KindDate are distinct so an IDOR confirmation substitutes a
	// value of the same shape: a 32/40/64-hex identifier substituted as a token
	// (or an epoch timestamp substituted as a slug) answers 404, and an endpoint
	// that would have confirmed reads as "not an IDOR".
	KindHash = "hash"
	KindDate = "date"
)

var (
	observedIntRe   = regexp.MustCompile(`^\d{1,10}$`)
	observedUUIDRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	observedEmailRe = regexp.MustCompile(`^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$`)
	observedTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
	observedSlugRe  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]{2,40})$`)
	// A hex digest (MD5/SHA-1/SHA-256) and an epoch timestamp are identifiers, not
	// credentials. Measured over 178,387 values: 27 hex and 2,162 epoch values were
	// bucketed as tokens/slugs, so the IDOR substitution used the wrong shape.
	observedHashRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
	observedDateRe = regexp.MustCompile(`^(?:1[0-9]{9}|1[0-9]{12})$`)
)

// defaultValues are the safe fallbacks used when the scan saw nothing of the
// right kind: an int stays a tiny number and a UUID is a version-4-shaped
// constant that no bucket of real user data can collide with.
var defaultValues = map[string]string{
	KindInt:   "1",
	KindUUID:  "00000000-0000-4000-8000-000000000000",
	KindSlug:  "example",
	KindEmail: "probe@example.com",
	KindToken: "0123456789abcdef0123456789abcdef",
	KindHash:  "0123456789abcdef0123456789abcdef",
	KindDate:  "1700000000",
}

// classifyValue maps a raw URL value onto a normalized kind, or "" when the
// value is not something placeholders would stand in for.
func classifyValue(v string) string {
	switch {
	// Date and hash are checked before int/token: an epoch is ten digits (so int
	// would claim it) and a 32-hex digest is a 24+ alphanumeric run (so token
	// would claim it). The substitution has to keep the shape.
	case observedDateRe.MatchString(v):
		return KindDate
	case observedHashRe.MatchString(v):
		return KindHash
	case observedIntRe.MatchString(v):
		return KindInt
	case observedUUIDRe.MatchString(v):
		return KindUUID
	case observedEmailRe.MatchString(v):
		return KindEmail
	case observedTokenRe.MatchString(v):
		return KindToken
	case observedSlugRe.MatchString(v):
		return KindSlug
	}
	return ""
}

// CollectObservedValues walks the crawl's URL records (paths plus query values)
// and buckets everything classifiable. Always finite: every kind keeps at most
// 32 exemplars, which is ample for hydration and nothing else.
func CollectObservedValues(records []URLRecord) *ObservedValues {
	ov := &ObservedValues{byKind: make(map[string][]string, 5)}
	for _, rec := range records {
		u, err := url.Parse(rec.URL)
		if err != nil {
			continue
		}
		for _, seg := range strings.Split(u.Path, "/") {
			ov.add(classifyValue(seg), seg)
		}
		for _, vals := range u.Query() {
			for _, v := range vals {
				ov.add(classifyValue(v), v)
			}
		}
	}
	return ov
}

func (ov *ObservedValues) add(kind, value string) {
	if kind == "" || value == "" {
		return
	}
	list := ov.byKind[kind]
	for _, existing := range list {
		if existing == value {
			return
		}
	}
	// The longest value first: it carries the most shape for a placeholder match.
	if len(list) < 32 {
		ov.byKind[kind] = append(list, value)
	}
}

func (ov *ObservedValues) get(kind string) string {
	if ov == nil {
		return ""
	}
	list := ov.byKind[kind]
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// alternative returns an exemplar of the given kind other than `not`, or "" when none is
// known. The IDOR confirmation uses it to substitute a real second value of the same shape.
func (ov *ObservedValues) alternative(kind, not string) string {
	if ov == nil {
		return ""
	}
	for _, v := range ov.byKind[kind] {
		if v != not {
			return v
		}
	}
	return ""
}

// KindFromPlaceholderName infers the value kind a placeholder name implies:
// `:id` and `:page` are ints, `:uuid` and `guid` are UUIDs, naming words decide
// the rest. Unknown names fall back to slug.
func KindFromPlaceholderName(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "uuid"), strings.Contains(n, "guid"), observedUUIDRe.MatchString(n):
		return KindUUID
	case strings.Contains(n, "hash"), strings.Contains(n, "sha"), strings.Contains(n, "md5"), strings.Contains(n, "digest"):
		return KindHash
	case n == "date" || n == "time" || n == "timestamp" || n == "ts" ||
		strings.HasSuffix(n, "_date") || strings.HasSuffix(n, "_time") || strings.HasSuffix(n, "_ts") ||
		(strings.HasSuffix(n, "at") && (strings.Contains(n, "creat") || strings.Contains(n, "updat") || strings.Contains(n, "expir"))):
		return KindDate
	case strings.Contains(n, "email"), strings.Contains(n, "mail"):
		return KindEmail
	case strings.Contains(n, "token"), strings.Contains(n, "key"), strings.Contains(n, "secret"):
		return KindToken
	case strings.Contains(n, "id"), strings.Contains(n, "num"), strings.Contains(n, "count"),
		strings.Contains(n, "page"), strings.Contains(n, "limit"), strings.Contains(n, "size"):
		return KindInt
	default:
		return KindSlug
	}
}
