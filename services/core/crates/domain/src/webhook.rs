//! Webhook signatures (docs/architecture.md §5.9). Delivery is deferred; signing and
//! verification are implemented and tested here.
//!
//! Header: `Truvia-Signature: t=<unix>,v1=<hex>[,v1=<hex>…]`. Each `v1` is
//! `HMAC-SHA256(secret, "{t}.{raw_body}")`, one per active secret during rotation. A verifier
//! accepts if any `v1` matches, comparing in constant time over the raw body bytes, and
//! rejects when `|now − t| > 300 s` in either direction. Receivers also deduplicate on the
//! event `id`.

use subtle::{Choice, ConstantTimeEq};
use time::OffsetDateTime;

use crate::crypto::{decode_hex_32, hmac_sha256, to_hex};

/// The signature header's name.
pub const SIGNATURE_HEADER: &str = "Truvia-Signature";
/// Maximum allowed distance between the signature timestamp and the receiver's clock.
pub const TOLERANCE_SECONDS: u64 = 300;

/// Signing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// No secret was given.
    #[error("at least one webhook signing secret is required")]
    NoSecrets,
}

/// Verification failed. Carries no detail about the expected signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The header does not have the documented shape.
    #[error("malformed Truvia-Signature header")]
    MalformedHeader,
    /// No `v1` signature matched any secret.
    #[error("no webhook signature matched")]
    NoMatch,
    /// The signature is valid but its timestamp is more than 300 s from now.
    #[error("webhook signature timestamp is outside the 300 s tolerance")]
    OutsideTolerance,
}

/// Builds the `Truvia-Signature` header value for `body`, with one `v1` per secret.
pub fn sign(
    secrets: &[&[u8]],
    timestamp: OffsetDateTime,
    body: &[u8],
) -> Result<String, SignError> {
    if secrets.is_empty() {
        return Err(SignError::NoSecrets);
    }
    let t = timestamp.unix_timestamp().to_string();
    let mut header = format!("t={t}");
    for secret in secrets {
        header.push_str(",v1=");
        header.push_str(&to_hex(&signature(secret, &t, body)));
    }
    Ok(header)
}

/// Verifies a `Truvia-Signature` header against the raw `body` and any of `secrets`.
///
/// Every candidate is compared against every secret in constant time, without stopping at
/// the first match. Unknown schemes (e.g. a future `v2=`) are ignored; a `v1` that is not 64
/// hex characters never matches.
pub fn verify(
    secrets: &[&[u8]],
    header: &str,
    body: &[u8],
    now: OffsetDateTime,
) -> Result<(), VerifyError> {
    let parsed = parse_header(header)?;
    let mut matched = Choice::from(0);
    for secret in secrets {
        let expected = signature(secret, parsed.raw_timestamp, body);
        for candidate in &parsed.signatures {
            matched |= expected.as_slice().ct_eq(candidate.as_slice());
        }
    }
    if !bool::from(matched) {
        return Err(VerifyError::NoMatch);
    }
    if now.unix_timestamp().abs_diff(parsed.timestamp) > TOLERANCE_SECONDS {
        return Err(VerifyError::OutsideTolerance);
    }
    Ok(())
}

fn signature(secret: &[u8], timestamp: &str, body: &[u8]) -> [u8; 32] {
    hmac_sha256(secret, &[timestamp.as_bytes(), b".", body])
}

struct ParsedHeader<'a> {
    /// `t` exactly as sent; it is what was signed.
    raw_timestamp: &'a str,
    timestamp: i64,
    signatures: Vec<[u8; 32]>,
}

fn parse_header(header: &str) -> Result<ParsedHeader<'_>, VerifyError> {
    let mut timestamp = None;
    let mut signatures = Vec::new();
    let mut saw_v1 = false;
    for part in header.split(',') {
        let (key, value) = part
            .trim()
            .split_once('=')
            .ok_or(VerifyError::MalformedHeader)?;
        match key {
            "t" => {
                let well_formed = !value.is_empty()
                    && value.len() <= 19
                    && value.bytes().all(|b| b.is_ascii_digit());
                if timestamp.is_some() || !well_formed {
                    return Err(VerifyError::MalformedHeader);
                }
                let parsed = value
                    .parse::<i64>()
                    .map_err(|_| VerifyError::MalformedHeader)?;
                timestamp = Some((value, parsed));
            }
            "v1" => {
                saw_v1 = true;
                if let Some(signature) = decode_hex_32(value) {
                    signatures.push(signature);
                }
            }
            _ => {}
        }
    }
    match timestamp {
        Some((raw_timestamp, timestamp)) if saw_v1 => Ok(ParsedHeader {
            raw_timestamp,
            timestamp,
            signatures,
        }),
        _ => Err(VerifyError::MalformedHeader),
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    // Vectors computed independently with Python's hmac module.
    const SECRET: &[u8] = b"whsec_test_0123456789abcdef";
    const ROTATED: &[u8] = b"whsec_test_rotated_fedcba9876543210";
    const T: i64 = 1_797_069_900;
    const BODY: &[u8] =
        br#"{"id":"evt_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c","type":"verification_session.completed"}"#;
    const SIG: &str = "a43211a5717f18582c2ccd17e5d5b3b9aaa80a8ccb4ebaeb941c84bf4eb2d8f3";
    const SIG_ROTATED: &str = "51c9165ec177ef2fd61f1122a0ab4dfc746cdc4e57e2e53fa88a24feb81b2dd6";

    fn at(unix: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(unix).unwrap()
    }

    #[test]
    fn signs_the_documented_payload() {
        assert_eq!(
            sign(&[SECRET], at(T), BODY).unwrap(),
            format!("t={T},v1={SIG}")
        );
        assert_eq!(SIGNATURE_HEADER, "Truvia-Signature");
    }

    #[test]
    fn signs_once_per_secret_during_rotation() {
        let header = sign(&[SECRET, ROTATED], at(T), BODY).unwrap();
        assert_eq!(header, format!("t={T},v1={SIG},v1={SIG_ROTATED}"));
        assert_eq!(verify(&[SECRET], &header, BODY, at(T)), Ok(()));
        assert_eq!(verify(&[ROTATED], &header, BODY, at(T)), Ok(()));
        assert_eq!(
            verify(&[b"other"], &header, BODY, at(T)),
            Err(VerifyError::NoMatch)
        );
    }

    #[test]
    fn verifier_with_several_secrets_accepts_any() {
        let header = format!("t={T},v1={SIG_ROTATED}");
        assert_eq!(verify(&[SECRET, ROTATED], &header, BODY, at(T)), Ok(()));
        assert_eq!(verify(&[], &header, BODY, at(T)), Err(VerifyError::NoMatch));
    }

    #[test]
    fn signing_requires_a_secret() {
        assert_eq!(sign(&[], at(T), BODY), Err(SignError::NoSecrets));
    }

    #[test]
    fn tolerance_applies_in_both_directions() {
        let header = sign(&[SECRET], at(T), BODY).unwrap();
        let tolerance = i64::try_from(TOLERANCE_SECONDS).unwrap();
        assert_eq!(verify(&[SECRET], &header, BODY, at(T + tolerance)), Ok(()));
        assert_eq!(verify(&[SECRET], &header, BODY, at(T - tolerance)), Ok(()));
        assert_eq!(
            verify(&[SECRET], &header, BODY, at(T + tolerance + 1)),
            Err(VerifyError::OutsideTolerance),
            "receiver clock ahead"
        );
        assert_eq!(
            verify(&[SECRET], &header, BODY, at(T - tolerance - 1)),
            Err(VerifyError::OutsideTolerance),
            "receiver clock behind"
        );
        let later = at(T) + Duration::days(1);
        assert_eq!(
            verify(&[SECRET], &header, BODY, later),
            Err(VerifyError::OutsideTolerance)
        );
    }

    #[test]
    fn tampering_is_detected() {
        let header = sign(&[SECRET], at(T), BODY).unwrap();
        let mut body = BODY.to_vec();
        body[10] ^= 1;
        assert_eq!(
            verify(&[SECRET], &header, &body, at(T)),
            Err(VerifyError::NoMatch)
        );
        let shifted = header.replace(&format!("t={T}"), &format!("t={}", T + 1));
        assert_eq!(
            verify(&[SECRET], &shifted, BODY, at(T)),
            Err(VerifyError::NoMatch)
        );
        let flipped = header.replace(&SIG[..2], "00");
        assert_eq!(
            verify(&[SECRET], &flipped, BODY, at(T)),
            Err(VerifyError::NoMatch)
        );
    }

    #[test]
    fn parsing_is_tolerant_where_safe() {
        let spaced = format!("t={T}, v1={SIG}");
        assert_eq!(verify(&[SECRET], &spaced, BODY, at(T)), Ok(()));
        let upper = format!("t={T},v1={}", SIG.to_ascii_uppercase());
        assert_eq!(verify(&[SECRET], &upper, BODY, at(T)), Ok(()));
        let future_scheme = format!("v2=abc,t={T},v1=nothex,v1={SIG}");
        assert_eq!(verify(&[SECRET], &future_scheme, BODY, at(T)), Ok(()));
    }

    #[test]
    fn malformed_headers_are_rejected() {
        for header in [
            String::new(),
            "garbage".to_owned(),
            format!("v1={SIG}"),
            format!("t={T}"),
            format!("t={T},t={T},v1={SIG}"),
            format!("t=abc,v1={SIG}"),
            format!("t=-{T},v1={SIG}"),
            format!("t=+{T},v1={SIG}"),
            format!("t=,v1={SIG}"),
            format!("t=99999999999999999999,v1={SIG}"),
            format!("t={T},,v1={SIG}"),
            format!("t={T};v1={SIG}"),
        ] {
            assert_eq!(
                verify(&[SECRET], &header, BODY, at(T)),
                Err(VerifyError::MalformedHeader),
                "{header:?}"
            );
        }
    }

    #[test]
    fn a_v1_that_is_not_hex_never_matches() {
        let header = format!("t={T},v1=xyz");
        assert_eq!(
            verify(&[SECRET], &header, BODY, at(T)),
            Err(VerifyError::NoMatch)
        );
    }

    #[test]
    fn extreme_timestamps_do_not_overflow() {
        let raw = i64::MAX.to_string();
        let signature = to_hex(&signature(SECRET, &raw, BODY));
        let header = format!("t={raw},v1={signature}");
        assert_eq!(
            verify(&[SECRET], &header, BODY, at(T)),
            Err(VerifyError::OutsideTolerance)
        );
        let header = format!("t=0,v1={}", to_hex(&super::signature(SECRET, "0", BODY)));
        assert_eq!(
            verify(&[SECRET], &header, BODY, at(T)),
            Err(VerifyError::OutsideTolerance)
        );
    }
}
