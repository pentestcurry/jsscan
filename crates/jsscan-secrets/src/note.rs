//! Advisory notes and the public-by-design gate.
//!
//! Ported from `internal/secrets/note.go`. Both functions are pure and both are
//! deliberately narrow: the note explains a value that is *meant* to be shipped
//! to browsers, and the gate removes only the values that cannot authenticate a
//! principal. A Google API key can authenticate when its API restrictions are
//! open, so it keeps the note instead of being dropped.

/// A short caveat for values that are routinely shipped to browsers on purpose.
///
/// Advisory only: nothing here changes a stored severity. A credential the
/// opt-in verifier confirmed live stays critical regardless of what this says.
pub fn note_for(secret_type: &str, value: &str) -> &'static str {
    let value = value.trim();

    if value.starts_with("pk_test") {
        return "publishable/test key — confirm before treating it as a secret";
    }
    if value.starts_with("pk_live") {
        return "publishable key (live mode) — designed for the browser, not a server secret";
    }
    if secret_type == "stripe_publishable_key" || secret_type == "stripe_publishable" {
        return "publishable key — designed for the browser, not a server secret";
    }
    if value.starts_with("pk_") {
        return "publishable key — designed for the browser, not a server secret";
    }
    if value.starts_with("AIza") {
        return "Google API key — routinely shipped in client code; check its API restrictions before treating it as a secret";
    }
    ""
}

/// Whether a detected value is issued to browsers on purpose and cannot
/// authenticate anyone, with a short reason.
///
/// The sink suppresses it and counts what it dropped in a scan warning; the
/// detector still reports it, because the bench measures detection, not policy.
pub fn is_public_by_design(secret_type: &str, value: &str) -> Option<&'static str> {
    if secret_type == "stripe_publishable_key" || secret_type == "stripe_publishable_key_test" {
        return Some("publishable Stripe key");
    }
    if value.starts_with("pk_live_") || value.starts_with("pk_test_") {
        return Some("publishable Stripe key");
    }
    if value.starts_with("pk.") && value.len() > 30 && !value.contains(' ') {
        return Some("publishable Mapbox key");
    }
    if secret_type == "ga4_api_secret" {
        return Some("GA4 Measurement Protocol secret");
    }
    if value.starts_with("phc_") {
        // PostHog project API key — the write-only key shipped to browsers.
        return Some("PostHog public project key");
    }
    if secret_type == "clerk_publishable_key" && value.starts_with("pk_") {
        return Some("Clerk publishable key");
    }
    if secret_type == "sentry_dsn" {
        return Some("Sentry DSN — public by design");
    }
    if secret_type == "jwt"
        && crate::verify::jwt_claim_string(value, "role") == "anon"
        && crate::verify::jwt_claim_string(value, "iss").contains("supabase")
    {
        // The Supabase anon JWT is the public half of the project's keys; row
        // level security is what protects the data behind it.
        return Some("Supabase anon key — public by design");
    }
    None
}
