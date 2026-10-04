//! Decoding a JWT's header and payload without verifying anything.
//!
//! The output is for routing and diagnostics only, for example picking a tenant
//! or logging a `kid`. It is never an authorization decision: neither the
//! signature nor any claim is checked.

use base64::alphabet::URL_SAFE;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use base64::Engine as _;
use serde_json::Value;

/// Base64url without padding, tolerating trailing bits, as `openidconnect` decodes JWT segments.
pub(crate) const JWT_BASE64: GeneralPurpose =
    GeneralPurpose::new(&URL_SAFE, NO_PAD.with_decode_allow_trailing_bits(true));

/// The JOSE header of `jwt` as JSON, unverified; `None` when it does not decode.
#[must_use]
pub fn unverified_header(jwt: &str) -> Option<Value> {
    segment_json(jwt, 0)
}

/// The payload of `jwt` as JSON, unverified; `None` when it does not decode.
#[must_use]
pub fn unverified_payload(jwt: &str) -> Option<Value> {
    segment_json(jwt, 1)
}

fn segment_json(jwt: &str, index: usize) -> Option<Value> {
    let segments: Vec<&str> = jwt.split('.').collect();
    if segments.len() != 3 {
        return None;
    }
    let bytes = JWT_BASE64.decode(segments[index]).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{id_token_claims, rsa_key, sign_id_token};

    fn token() -> (String, Value) {
        let claims = id_token_claims("https://idp.example.com", "client1", "alice", "n");
        let key = rsa_key();
        (sign_id_token(&key, Some(key.kid()), &claims), claims)
    }

    #[test]
    fn round_trips_header_and_payload() {
        let (jwt, claims) = token();
        let header = unverified_header(&jwt).unwrap();
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["kid"], rsa_key().kid());
        assert_eq!(unverified_payload(&jwt).unwrap(), claims);
    }

    #[test]
    fn rejects_other_than_three_segments() {
        let (jwt, _) = token();
        let mut parts = jwt.split('.');
        let (h, p) = (parts.next().unwrap(), parts.next().unwrap());
        for bad in [
            String::new(),
            h.to_owned(),
            format!("{h}.{p}"),
            format!("{jwt}.extra"),
        ] {
            assert!(unverified_header(&bad).is_none(), "{bad}");
            assert!(unverified_payload(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn rejects_undecodable_segments() {
        assert!(unverified_header("!!!.e30.sig").is_none());
        assert!(unverified_payload("e30.!!!.sig").is_none());
        let not_json = JWT_BASE64.encode("not json");
        assert!(unverified_header(&format!("{not_json}.e30.sig")).is_none());
        assert!(unverified_payload(&format!("e30.{not_json}.sig")).is_none());
    }

    #[test]
    fn ignores_the_signature_segment() {
        let (jwt, claims) = token();
        let (signed, _) = jwt.rsplit_once('.').unwrap();
        let tampered = format!("{signed}.garbage!!");
        assert!(unverified_header(&tampered).is_some());
        assert_eq!(unverified_payload(&tampered).unwrap(), claims);
    }
}
