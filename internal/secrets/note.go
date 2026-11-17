package secrets

import "strings"

// NoteFor returns a short caveat for values that are routinely shipped to browsers on
// purpose. A publishable or test key exists to be embedded in client code, so finding one
// is not the same as finding a credential, and the note says so rather than letting it
// read as one.
//
// It is advisory only. Nothing here changes a secret's stored severity — a credential the
// opt-in verification pass confirmed live stays critical regardless of what this returns.
func NoteFor(secretType, value string) string {
	v := strings.TrimSpace(value)
	switch {
	case strings.HasPrefix(v, "pk_test"):
		return "publishable/test key — confirm before treating it as a secret"
	case strings.HasPrefix(v, "pk_live"):
		return "publishable key (live mode) — designed for the browser, not a server secret"
	case secretType == "stripe_publishable_key", secretType == "stripe_publishable":
		return "publishable key — designed for the browser, not a server secret"
	case strings.HasPrefix(v, "pk_"):
		return "publishable key — designed for the browser, not a server secret"
	case strings.HasPrefix(v, "AIza"):
		return "Google API key — routinely shipped in client code; check its API restrictions before treating it as a secret"
	}
	return ""
}

// IsPublicByDesign reports whether a detected value is issued to browsers on
// purpose and cannot authenticate a principal, with a short reason. The sink
// suppresses it and counts what it dropped in a scan warning; the detector still
// reports it, because the bench measures detection, not policy.
//
// It is deliberately narrow. A Google/Firebase API key can authenticate when its
// API restrictions are open, so those keep the advisory note instead of being
// gated; only keys that cannot authenticate (Stripe/Mapbox publishable, the GA4
// measurement secret) are removed from the findings.
func IsPublicByDesign(secretType, value string) (string, bool) {
	switch {
	case secretType == "stripe_publishable_key", secretType == "stripe_publishable_key_test":
		return "publishable Stripe key", true
	case strings.HasPrefix(value, "pk_live_"), strings.HasPrefix(value, "pk_test_"):
		return "publishable Stripe key", true
	case strings.HasPrefix(value, "pk.") && len(value) > 30 && !strings.Contains(value, " "):
		return "publishable Mapbox key", true
	case secretType == "ga4_api_secret":
		return "GA4 Measurement Protocol secret", true
	case strings.HasPrefix(value, "phc_"):
		// PostHog project API key — the write-only key shipped to browsers.
		return "PostHog public project key", true
	case secretType == "clerk_publishable_key" && strings.HasPrefix(value, "pk_"):
		return "Clerk publishable key", true
	case secretType == "sentry_dsn":
		return "Sentry DSN — public by design", true
	case secretType == "jwt" && jwtClaimString(value, "role") == "anon" &&
		strings.Contains(jwtClaimString(value, "iss"), "supabase"):
		// The Supabase anon JWT is the public half of the project's keys; row
		// level security is what protects the data behind it.
		return "Supabase anon key — public by design", true
	}
	return "", false
}
