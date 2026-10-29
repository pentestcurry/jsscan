//! The DoH quorum rule.
//!
//! Ported from `DoHQuorumWith` in `internal/dns/doh.go`. The HTTP call itself needs a
//! client, so the decision rule ships first — it is the part that can be wrong in a
//! way nobody notices: reporting a name as absent when one endpoint simply failed
//! turns a live host into a false negative.
//!
//! The rule, exactly as Go states it:
//!
//! - **Exists** if any endpoint answered `NOERROR`, regardless of what the others did.
//!   One resolver seeing the record is enough.
//! - **NxDomain** only if the endpoints answered and **every** answer was RCODE 3 with
//!   zero failures. A single timeout makes the absence unproven.
//! - **Unknown** otherwise — which the caller must never render as "does not exist".

/// What the endpoints collectively proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existence {
    Exists,
    NxDomain,
    Unknown,
}

/// One endpoint's attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointResult {
    /// The RCODE, when the endpoint answered and the message parsed.
    pub rcode: Option<u8>,
    /// Transport or parse failure — no answer to read.
    pub failed: bool,
}

impl EndpointResult {
    pub fn answered(rcode: u8) -> Self {
        Self {
            rcode: Some(rcode),
            failed: false,
        }
    }

    pub fn failed() -> Self {
        Self {
            rcode: None,
            failed: true,
        }
    }
}

/// Combine endpoint results into one verdict.
pub fn quorum(results: &[EndpointResult]) -> Existence {
    if results.is_empty() {
        return Existence::Unknown;
    }

    if results
        .iter()
        .any(|result| !result.failed && result.rcode == Some(0))
    {
        return Existence::Exists;
    }

    let every_answer_was_nxdomain = results
        .iter()
        .all(|result| !result.failed && result.rcode == Some(3));
    if every_answer_was_nxdomain {
        return Existence::NxDomain;
    }

    Existence::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_noerror_answer_is_enough() {
        let results = [EndpointResult::failed(), EndpointResult::answered(0)];
        assert_eq!(quorum(&results), Existence::Exists);
    }

    #[test]
    fn nxdomain_needs_every_endpoint_to_agree() {
        let results = [EndpointResult::answered(3), EndpointResult::answered(3)];
        assert_eq!(quorum(&results), Existence::NxDomain);
    }

    #[test]
    fn one_failure_makes_the_absence_unproven() {
        let results = [EndpointResult::answered(3), EndpointResult::failed()];
        assert_eq!(
            quorum(&results),
            Existence::Unknown,
            "a timeout must never be reported as 'does not exist'"
        );
    }

    #[test]
    fn a_servfail_is_neither_existence_nor_absence() {
        let results = [EndpointResult::answered(2), EndpointResult::answered(3)];
        assert_eq!(quorum(&results), Existence::Unknown);
    }

    #[test]
    fn no_endpoints_is_unknown_not_nxdomain() {
        assert_eq!(quorum(&[]), Existence::Unknown);
    }
}
