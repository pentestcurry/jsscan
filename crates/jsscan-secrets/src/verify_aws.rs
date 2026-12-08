//! AWS verification: the one check that needs two values.
//!
//! An access key id is public-ish — it names the account — and means nothing without
//! its secret access key. The pair is signed with SigV4 for `sts:GetCallerIdentity`, a
//! read-only call that returns the caller's own identity and changes nothing. Only the
//! pair ever goes on the wire, and the response never echoes it.
//!
//! Two rules are carried in the code rather than left to the caller:
//!
//! - **An `AccessDenied` body still proves the pair exists.** The request was signed
//!   correctly; the identity simply may not call STS. A leakage report cares that the
//!   credential is real, not what it may do, so that case is `verified` with a detail
//!   that says why.
//! - **A bare 401 is not a verdict.** Only the two documented AWS rejection codes
//!   (`InvalidClientTokenId`, `SignatureDoesNotMatch`) mean "AWS refused this pair";
//!   anything else is inconclusive.
//!
//! Ported from `internal/secrets/verify_aws.go`. HMAC is written against `sha2`
//! directly — it is fifteen lines, and the workspace would otherwise carry a crate for
//! one call.

use sha2::{Digest, Sha256};

use crate::verify::{probe_note, ProbeRequest, Transport};

pub const STS_HOST: &str = "sts.amazonaws.com";
pub const STS_ENDPOINT: &str = "https://sts.amazonaws.com/";
pub const REGION: &str = "us-east-1";
pub const SERVICE: &str = "sts";
pub const PAYLOAD: &str = "Action=GetCallerIdentity&Version=2011-06-15";
const SIGNED_HEADERS: &str = "host;x-amz-date";

/// The UTC fields SigV4 needs from a clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

impl Timestamp {
    /// The current UTC time, without a date library.
    pub fn now() -> Self {
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or(0);
        Self::from_unix(seconds)
    }

    /// Build a timestamp from seconds since the Unix epoch (UTC).
    pub fn from_unix(seconds: i64) -> Self {
        let days = seconds.div_euclid(86_400);
        let time = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: (time / 3_600) as u32,
            minute: ((time % 3_600) / 60) as u32,
            second: (time % 60) as u32,
        }
    }

    fn amz_date(&self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    fn date_stamp(&self) -> String {
        format!("{:04}{:02}{:02}", self.year, self.month, self.day)
    }
}

/// Days since 1970-01-01 to a civil date, by Howard Hinnant's algorithm.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = (shifted - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year } as i32, month, day)
}

/// Sign and send `GetCallerIdentity` with the pair.
pub fn verify_pair(
    access_key: &str,
    secret_key: &str,
    transport: &mut dyn Transport,
    timestamp: Timestamp,
) -> (bool, String) {
    if access_key.is_empty() || secret_key.is_empty() {
        return (false, "incomplete pair".to_string());
    }

    let (amz_date, authorization) = signed_headers(access_key, secret_key, timestamp);
    // GET, not POST: the STS Query API accepts the action as a query string,
    // and a read-only probe should be a read.
    let request = ProbeRequest {
        method: "GET".to_string(),
        url: format!("{STS_ENDPOINT}?{PAYLOAD}"),
        headers: vec![
            ("X-Amz-Date".to_string(), amz_date),
            ("Authorization".to_string(), authorization),
        ],
        body: Vec::new(),
    };

    let Some(response) = transport.send(&request) else {
        return (false, "network error".to_string());
    };
    let text = String::from_utf8_lossy(&response.body);

    if response.status == 200 && text.contains("GetCallerIdentityResult") {
        return (true, "sts:GetCallerIdentity accepted the pair".to_string());
    }
    if text.contains("InvalidClientTokenId") || text.contains("SignatureDoesNotMatch") {
        return (false, "aws rejected the pair".to_string());
    }
    if text.contains("AccessDenied") {
        return (true, "signed but denied; the pair exists".to_string());
    }
    (false, probe_note(response.status))
}

/// The `X-Amz-Date` value and the `Authorization` header for this pair.
///
/// One GET: the action parameters are the canonical query string, the body is
/// empty so the payload hash is SHA-256 of nothing, and only host + x-amz-date
/// are signed — exactly what `sts:GetCallerIdentity` requires and no more.
pub fn signed_headers(
    access_key: &str,
    secret_key: &str,
    timestamp: Timestamp,
) -> (String, String) {
    let amz_date = timestamp.amz_date();
    let date_stamp = timestamp.date_stamp();

    let payload_hash = sha256_hex(b"");
    let canonical_headers = format!("host:{STS_HOST}\nx-amz-date:{amz_date}\n");
    let canonical_request =
        format!("GET\n/\n{PAYLOAD}\n{canonical_headers}\n{SIGNED_HEADERS}\n{payload_hash}");
    let scope = format!("{date_stamp}/{REGION}/{SERVICE}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let key_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let key_region = hmac_sha256(&key_date, REGION.as_bytes());
    let key_service = hmac_sha256(&key_region, SERVICE.as_bytes());
    let key_signing = hmac_sha256(&key_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&key_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={SIGNED_HEADERS}, Signature={signature}"
    );
    (amz_date, authorization)
}

/// HMAC-SHA256, RFC 2104.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut normalized = [0u8; BLOCK];
    if key.len() > BLOCK {
        normalized[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut inner = Sha256::new();
    let mut outer = Sha256::new();
    let mut pad = [0u8; BLOCK];
    for (slot, key_byte) in pad.iter_mut().zip(normalized.iter()) {
        *slot = key_byte ^ 0x36;
    }
    inner.update(pad);
    inner.update(data);
    let inner_sum = inner.finalize();

    for (slot, key_byte) in pad.iter_mut().zip(normalized.iter()) {
        *slot = key_byte ^ 0x5c;
    }
    outer.update(pad);
    outer.update(inner_sum);
    outer.finalize().into()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::ProbeResponse;

    struct Fake {
        response: Option<ProbeResponse>,
        last: Option<ProbeRequest>,
    }

    impl Transport for Fake {
        fn send(&mut self, request: &ProbeRequest) -> Option<ProbeResponse> {
            self.last = Some(request.clone());
            self.response.clone()
        }
    }

    #[test]
    fn hmac_matches_rfc_4231_case_2() {
        // Key "Jefe", data "what do ya want for nothing?".
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn the_sigv4_scope_and_signature_have_the_documented_shape() {
        let timestamp = Timestamp {
            year: 2024,
            month: 1,
            day: 2,
            hour: 3,
            minute: 4,
            second: 5,
        };
        let (amz_date, authorization) = signed_headers("AKIAEXAMPLE", "secret", timestamp);

        assert_eq!(amz_date, "20240102T030405Z");
        assert!(authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20240102/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature="
        ));
        let signature = authorization
            .rsplit("Signature=")
            .next()
            .expect("signature");
        assert_eq!(signature.len(), 64, "sha256 hex");
        assert!(signature.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn the_signature_is_stable_for_a_fixed_clock() {
        let timestamp = Timestamp::from_unix(0);
        assert_eq!(
            signed_headers("AKIAEXAMPLE", "secret", timestamp),
            signed_headers("AKIAEXAMPLE", "secret", timestamp)
        );
        assert_ne!(
            signed_headers("AKIAEXAMPLE", "secret", timestamp),
            signed_headers("AKIAEXAMPLE", "other", timestamp)
        );
    }

    #[test]
    fn unix_zero_is_the_first_of_january_1970() {
        assert_eq!(
            Timestamp::from_unix(0),
            Timestamp {
                year: 1970,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0
            }
        );
        assert_eq!(
            Timestamp::from_unix(1_700_000_000),
            Timestamp {
                year: 2023,
                month: 11,
                day: 14,
                hour: 22,
                minute: 13,
                second: 20
            }
        );
    }

    #[test]
    fn a_missing_half_of_the_pair_is_reported_rather_than_signed() {
        let mut fake = Fake {
            response: None,
            last: None,
        };
        let (ok, detail) = verify_pair("AKIA", "", &mut fake, Timestamp::from_unix(0));
        assert!(!ok);
        assert_eq!(detail, "incomplete pair");
        assert!(fake.last.is_none(), "nothing was sent");
    }

    #[test]
    fn get_caller_identity_result_verifies_the_pair() {
        let mut fake = Fake {
            response: Some(ProbeResponse {
                status: 200,
                body: b"<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::1:user/x</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>".to_vec(),
            }),
            last: None,
        };
        let (ok, detail) = verify_pair("AKIA", "secret", &mut fake, Timestamp::from_unix(0));
        assert!(ok, "{detail}");
        assert_eq!(detail, "sts:GetCallerIdentity accepted the pair");

        let request = fake.last.expect("sent");
        assert_eq!(request.method, "GET");
        assert_eq!(request.url, format!("{STS_ENDPOINT}?{PAYLOAD}"));
        assert!(request.body.is_empty(), "a read-only probe sends no body");
    }

    #[test]
    fn a_denied_but_correctly_signed_request_still_proves_the_pair() {
        let mut fake = Fake {
            response: Some(ProbeResponse {
                status: 403,
                body: b"<Error><Code>AccessDenied</Code></Error>".to_vec(),
            }),
            last: None,
        };
        let (ok, detail) = verify_pair("AKIA", "secret", &mut fake, Timestamp::from_unix(0));
        assert!(ok);
        assert_eq!(detail, "signed but denied; the pair exists");
    }

    #[test]
    fn the_two_documented_rejection_codes_mean_refused() {
        for code in ["InvalidClientTokenId", "SignatureDoesNotMatch"] {
            let mut fake = Fake {
                response: Some(ProbeResponse {
                    status: 403,
                    body: format!("<Error><Code>{code}</Code></Error>").into_bytes(),
                }),
                last: None,
            };
            let (ok, detail) = verify_pair("AKIA", "secret", &mut fake, Timestamp::from_unix(0));
            assert!(!ok);
            assert_eq!(detail, "aws rejected the pair");
        }
    }

    #[test]
    fn any_other_failure_is_inconclusive_not_a_dead_credential() {
        let mut fake = Fake {
            response: Some(ProbeResponse {
                status: 500,
                body: b"internal error".to_vec(),
            }),
            last: None,
        };
        let (ok, detail) = verify_pair("AKIA", "secret", &mut fake, Timestamp::from_unix(0));
        assert!(!ok);
        assert_eq!(detail, "http 500");
    }
}
