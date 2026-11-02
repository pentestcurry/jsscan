//! The Go suite's classification table, transcribed.
//!
//! Ported from `internal/policy/policy_test.go`. This crate shipped with no tests —
//! the recorded gate gap — and these are the cases the reference suite pins: the
//! tier-0 noise families and their immunities, the tier-A public-by-design rows, and
//! the pairing rule that keeps an unpaired GA4-lookalike classified.

use crate::policy::*;

fn finding(kind: &str, value: &str, context: &str) -> Finding {
    Finding {
        r#type: kind.to_string(),
        value: value.to_string(),
        context: context.to_string(),
        ..Finding::default()
    }
}

fn assert_unclassified(got: crate::policy::Result) {
    assert!(
        got.status == STATUS_UNCLASSIFIED || got.status.is_empty(),
        "status={} reason={}",
        got.status,
        got.reason
    );
}

#[test]
fn tier_0_noise_is_demoted_with_its_reason() {
    let cases: &[(&str, Finding, &str)] = &[
        (
            "svg path",
            finding(
                "high_entropy_string",
                "M46.04,12.89c-.53",
                r#"<path class="uuid-ee63728b" d="M46.04...""#,
            ),
            "svg path constant",
        ),
        (
            "akamai",
            finding(
                "high_entropy_string",
                "eyJkZWxheSI6ZmFsc2U",
                r#"!function(e){var n="https://s.go-mpulse.net/boomerang/…""#,
            ),
            "third-party bootstrap config constant",
        ),
        (
            "css module",
            finding(
                "high_entropy_string",
                "TextField__text-field__input__9VzPM_",
                ".TextField__text-field",
            ),
            "bundled CSS-module class name",
        ),
        (
            "module map",
            finding(
                "high_entropy_string",
                "m78_0_content_carousel",
                r#""m78_0_content_carousel":"M 78.0""#,
            ),
            "bundled module map key",
        ),
        (
            "uuid asset",
            finding(
                "high_entropy_string",
                "uuid-ee63728b-90cb-467d-9752-4803b5c80ff1",
                r#"<img class="uuid-…""#,
            ),
            "svg/uuid asset constant",
        ),
        (
            "alphabet sorted",
            finding(
                "high_entropy_string",
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk…",
                r#"crypto.rotor="…""#,
            ),
            "alphabet constant table",
        ),
        (
            "nanoid table",
            finding(
                "high_entropy_string",
                "useandom-26T198340PX75pxJACKVERYMINDBUSHMINDBUSHMINDBUSH",
                "nanoid()",
            ),
            "alphabet constant table",
        ),
        (
            "module alphabet",
            finding(
                "high_entropy_string",
                "ModuleSymbhasOwnPr-0123456789ABCDEFGHJKLMNPQRSTUVWXYZ",
                r#"fallback="…""#,
            ),
            "alphabet constant table",
        ),
    ];
    for (name, finding, reason) in cases {
        let got = classify(finding, &Meta::default());
        assert_eq!(
            got.status, STATUS_DEMOTED,
            "{name}: status={} reason={}",
            got.status, got.reason
        );
        assert_eq!(got.reason, *reason, "{name}");
    }
}

#[test]
fn tier_0_leaves_credentials_and_real_tokens_alone() {
    // A value whose own name looks like a credential is never demoted: the detector
    // does not argue with `prod_secret_key_9fzK2mQ8`.
    let named = classify(
        &finding(
            "high_entropy_string",
            "prod_secret_key_9fzK2mQ8",
            r#"deploy("prod_secret_key_9fzK2mQ8")"#,
        ),
        &Meta::default(),
    );
    assert_unclassified(named);

    // Tier 0 only ever touches the entropy family: a typed finding is never noise.
    let typed = classify(
        &finding("github_token", "ghp_notcssmoduleAAbbCCdd", r#"<path d="x""#),
        &Meta::default(),
    );
    assert_unclassified(typed);

    // A real token in an ordinary call site stays put.
    let real = classify(
        &finding(
            "high_entropy_string",
            "ab3xfQ9zK1mN7pV2wLd5",
            r#"deploy("ab3xfQ9zK1mN7pV2wLd5")"#,
        ),
        &Meta::default(),
    );
    assert_unclassified(real);
}

#[test]
fn tier_a_public_by_design_is_demoted() {
    let cases: &[(&str, Finding)] = &[
        (
            "stripe live",
            finding("stripe_publishable_key", "pk_live_49Nz", ""),
        ),
        (
            "stripe test",
            finding("stripe_publishable_key_test", "pk_test_51H8", ""),
        ),
        (
            "ga4 paired",
            finding("ga4_api_secret", "IZK3pBnTTV65NyLHBUAGVQ", ""),
        ),
        (
            "recaptcha",
            finding(
                "high_entropy_string",
                "6LdA9kYeAAAAAAAAAAAAAAAAAAAAAAAAAAAAb",
                "",
            ),
        ),
        (
            "mapbox public",
            finding(
                "high_entropy_string",
                "pk.eyJ1IjoibWFwYm94In0.signature1234567890",
                "",
            ),
        ),
        (
            "odoo media capability",
            finding(
                "access_token",
                "310a5edd-0641-496f-87d3-50e64f968187",
                r#"<img src="/web/image/24213/IMG.jpg?access_token=310a5edd-0641-496f-87d3-50e64f968187">"#,
            ),
        ),
    ];
    for (name, finding) in cases {
        let got = classify(finding, &Meta::default());
        assert_eq!(got.status, STATUS_DEMOTED, "{name}: {}", got.reason);
    }
}

#[test]
fn tier_a_context_rules_keep_the_rest() {
    // The same access token away from an image URL is not public by design.
    let elsewhere = classify(
        &finding(
            "access_token",
            "310a5edd-0641-496f-87d3-50e64f968187",
            r#"setConfig({access_token:"310a5edd-0641-496f-87d3-50e64f968187"})"#,
        ),
        &Meta::default(),
    );
    assert_unclassified(elsewhere);

    // The unpaired IZK3-style finding stays UNCLASSIFIED: pairing evidence has to
    // arrive at ingest time (measurement_id ↔ api_secret in the same body), not
    // from value shape alone. ga4_api_secret only ever exists as an ingest-side
    // PAIRED type — the lookalike must not match tier A.
    let unpaired = classify(
        &finding(
            "secret_key",
            "IZK3pBnTTV65NyLHBUAGVQ",
            r#""loggedInUserInformationService""#,
        ),
        &Meta::default(),
    );
    assert_unclassified(unpaired);
}
