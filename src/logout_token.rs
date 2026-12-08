//! Back-channel logout-token validation (Back-Channel Logout 1.0 §2.4, §2.6).
//!
//! Remembering `jti`s against replay and deciding which sessions to end are up
//! to the caller.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::algorithms::SigningAlgorithm;
use crate::jwks::{JwksCache, TokenPolicy};
use crate::{Error, Result};

/// The `events` member a logout token must carry.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Header `typ` values accepted, compared case-insensitively; Hydra sends `JWT`.
const ACCEPTED_TYP: [&str; 3] = ["logout+jwt", "application/logout+jwt", "jwt"];

/// What a logout token must match.
#[derive(Clone, Debug)]
pub struct LogoutTokenPolicy {
    /// Expected `iss`, compared exactly.
    pub issuer: String,
    /// This client's id, which `aud` must contain.
    pub client_id: String,
    /// How far `iat` may lie from now, in either direction.
    pub iat_tolerance: Duration,
}

impl LogoutTokenPolicy {
    /// A policy with a 300-second `iat` window.
    pub fn new(issuer: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            iat_tolerance: Duration::from_secs(300),
        }
    }
}

/// The claims of a valid logout token.
#[derive(Clone, Debug)]
pub struct LogoutTokenClaims {
    /// The issuer.
    pub iss: String,
    /// The token id, non-empty; dedupe on it against replay.
    pub jti: String,
    /// Issued-at, seconds since the Unix epoch.
    pub iat: i64,
    /// The subject whose sessions end; `None` when absent or empty.
    pub sub: Option<String>,
    /// The IdP session that ends; `None` when absent or empty.
    pub sid: Option<String>,
}

/// Verifies a back-channel logout token and returns the claims the caller acts on.
///
/// The header `typ`, when present, must be `logout+jwt`, `application/logout+jwt`
/// or `jwt`, case-insensitive. The signature follows the key rules of
/// [`JwksCache::verify`]. `iss` must equal the policy's issuer as one string, `aud`
/// (string or array) must contain the client id, `iat` must lie within
/// `iat_tolerance` of now, `events` must hold the back-channel logout event as a
/// JSON object, `nonce` must be absent (`null` counts as present), at least one of
/// `sub` and `sid` must be a non-empty string, and `jti` must be a non-empty string.
///
/// `exp` is checked with 60 s of leeway when present and not required, because Ory
/// Hydra omits it; the `iat` window and the caller's `jti` store bound replay.
///
/// # Errors
///
/// [`Error::InvalidToken`] for a malformed token, an unaccepted `typ` or `alg`,
/// or a bad signature, [`Error::Key`] when no key fits, [`Error::Claims`] when a
/// claim fails the rules above.
pub async fn validate_logout_token(
    jwks: &JwksCache,
    allowed: &[SigningAlgorithm],
    policy: &LogoutTokenPolicy,
    token: &str,
) -> Result<LogoutTokenClaims> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|_| Error::InvalidToken("malformed JOSE header".into()))?;
    if let Some(typ) = header.typ.as_deref() {
        if !ACCEPTED_TYP.iter().any(|t| typ.eq_ignore_ascii_case(t)) {
            return Err(Error::InvalidToken("typ is not logout+jwt".into()));
        }
    }

    let token_policy = TokenPolicy {
        required_claims: Vec::new(),
        ..TokenPolicy::new(&policy.issuer, &policy.client_id)
    };
    let claims: Value = jwks.verify(token, &token_policy, allowed).await?;
    check_claims(&claims, policy, unix_now())
}

/// The claim rules `jsonwebtoken` can't express, in the order §2.6 lists them.
fn check_claims(claims: &Value, policy: &LogoutTokenPolicy, now: i64) -> Result<LogoutTokenClaims> {
    let reject = |reason: &str| Err(Error::Claims(reason.into()));

    // An `iss` array containing the issuer passes `jsonwebtoken`; §2.6 wants the one string.
    let Some(iss) = claims.get("iss").and_then(Value::as_str) else {
        return reject("iss is not a string");
    };
    if iss != policy.issuer {
        return reject("iss does not match the issuer");
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(aud)) => *aud == policy.client_id,
        Some(Value::Array(auds)) => auds.iter().any(|a| a.as_str() == Some(&policy.client_id)),
        _ => false,
    };
    if !aud_ok {
        return reject("aud does not contain the client id");
    }

    let Some(iat) = claims.get("iat").and_then(Value::as_i64) else {
        return reject("iat is missing or not an integer");
    };
    if now.abs_diff(iat) > policy.iat_tolerance.as_secs() {
        return reject("iat is outside the accepted window");
    }

    match claims
        .get("events")
        .and_then(|events| events.get(BACKCHANNEL_LOGOUT_EVENT))
    {
        Some(Value::Object(_)) => {}
        Some(_) => return reject("back-channel logout event is not a JSON object"),
        None => return reject("no back-channel logout event"),
    }

    if claims.get("nonce").is_some() {
        return reject("logout token carries a nonce");
    }

    let sub = identifier(claims, "sub")?;
    let sid = identifier(claims, "sid")?;
    if sub.is_none() && sid.is_none() {
        return reject("logout token has neither sub nor sid");
    }

    let Some(jti) = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|j| !j.is_empty())
    else {
        return reject("jti is missing or empty");
    };

    Ok(LogoutTokenClaims {
        iss: iss.to_owned(),
        jti: jti.to_owned(),
        iat,
        sub,
        sid,
    })
}

/// `sub` or `sid`: absent, `null` and `""` all name nobody.
fn identifier(claims: &Value, name: &str) -> Result<Option<String>> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::Claims(format!("{name} is not a string"))),
    }
}

/// Seconds since the Unix epoch; 0 before it.
pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::DiscoveryConfig;
    use crate::id_token::tests::{provider, provider_with};
    use crate::test_support::{
        ec_key, jwks, logout_token_claims, rsa_key, sign_hs256, sign_logout_token, unix_now,
        FakeIdp,
    };
    use serde_json::json;

    const ISS: &str = "https://hydra.example.com";
    const AUD: &str = "client1";
    const MARKER: &str = BACKCHANNEL_LOGOUT_EVENT;

    fn check(claims: &Value, now: i64) -> Result<LogoutTokenClaims> {
        check_claims(claims, &LogoutTokenPolicy::new(ISS, AUD), now)
    }

    fn base(now: i64) -> Value {
        json!({ "iss": ISS, "aud": AUD, "iat": now, "jti": "j1", "events": { MARKER: {} } })
    }

    fn with(mut claims: Value, extra: Value) -> Value {
        if let (Some(c), Some(extra)) = (claims.as_object_mut(), extra.as_object()) {
            c.extend(extra.clone());
        }
        claims
    }

    fn without(mut claims: Value, name: &str) -> Value {
        claims.as_object_mut().unwrap().remove(name);
        claims
    }

    #[test]
    fn claims_valid_sub_only_ok() {
        let now = unix_now();
        let out = check(&with(base(now), json!({ "sub": "alice" })), now).unwrap();
        assert_eq!(out.sub.as_deref(), Some("alice"));
        assert_eq!(out.sid, None);
        assert_eq!(
            (out.iss.as_str(), out.jti.as_str(), out.iat),
            (ISS, "j1", now)
        );
    }

    #[test]
    fn claims_valid_sid_only_ok() {
        let now = unix_now();
        let out = check(&with(base(now), json!({ "sid": "session-7" })), now).unwrap();
        assert_eq!(out.sid.as_deref(), Some("session-7"));
        assert_eq!(out.sub, None);
    }

    #[test]
    fn claims_valid_both_sub_and_sid_ok() {
        let now = unix_now();
        let c = with(base(now), json!({ "sub": "alice", "sid": "session-7" }));
        let out = check(&c, now).unwrap();
        assert_eq!(out.sub.as_deref(), Some("alice"));
        assert_eq!(out.sid.as_deref(), Some("session-7"));
    }

    #[test]
    fn claims_nonce_present_rejected() {
        let now = unix_now();
        let c = with(base(now), json!({ "sub": "alice", "nonce": "abc" }));
        assert!(check(&c, now).is_err());
    }

    #[test]
    fn claims_nonce_null_rejected() {
        let now = unix_now();
        let c = with(base(now), json!({ "sub": "alice", "nonce": null }));
        assert!(
            check(&c, now).is_err(),
            "a present nonce key rejects, even null"
        );
    }

    #[test]
    fn claims_nonce_absent_ok() {
        let now = unix_now();
        assert!(check(&with(base(now), json!({ "sub": "alice" })), now).is_ok());
    }

    #[test]
    fn claims_empty_sub_and_sid_rejected() {
        let now = unix_now();
        let c = with(base(now), json!({ "sub": "", "sid": "" }));
        assert!(check(&c, now).is_err());
        let c = with(base(now), json!({ "sub": "", "sid": "s1" }));
        let out = check(&c, now).unwrap();
        assert_eq!(out.sub, None, "an empty sub is reported as absent");
        assert_eq!(out.sid.as_deref(), Some("s1"));
    }

    #[test]
    fn claims_missing_both_sub_and_sid_rejected() {
        let now = unix_now();
        assert!(check(&base(now), now).is_err());
        let c = with(base(now), json!({ "sub": null, "sid": null }));
        assert!(check(&c, now).is_err());
    }

    #[test]
    fn claims_non_string_sub_rejected() {
        let now = unix_now();
        let c = with(base(now), json!({ "sub": 42, "sid": "s1" }));
        assert!(check(&c, now).is_err());
    }

    #[test]
    fn claims_iat_freshness_window() {
        let now = unix_now();
        let mk = |iat: i64| with(base(now), json!({ "iat": iat, "sub": "alice" }));
        assert!(check(&mk(now - 301), now).is_err(), "stale iat rejects");
        assert!(check(&mk(now + 301), now).is_err(), "future iat rejects");
        assert!(
            check(&mk(now - 300), now).is_ok(),
            "stale edge is inclusive"
        );
        assert!(
            check(&mk(now + 300), now).is_ok(),
            "future edge is inclusive"
        );
    }

    #[test]
    fn claims_iat_missing_or_not_an_integer_rejected() {
        let now = unix_now();
        let c = without(with(base(now), json!({ "sub": "alice" })), "iat");
        assert!(check(&c, now).is_err());
        let c = with(base(now), json!({ "sub": "alice", "iat": "now" }));
        assert!(check(&c, now).is_err());
    }

    #[test]
    fn claims_iat_tolerance_is_configurable() {
        let now = unix_now();
        let policy = LogoutTokenPolicy {
            iat_tolerance: Duration::from_secs(60),
            ..LogoutTokenPolicy::new(ISS, AUD)
        };
        let c = with(base(now), json!({ "iat": now - 61, "sub": "alice" }));
        assert!(check_claims(&c, &policy, now).is_err());
        let c = with(base(now), json!({ "iat": now - 60, "sub": "alice" }));
        assert!(check_claims(&c, &policy, now).is_ok());
    }

    #[test]
    fn claims_audience_string_and_array() {
        let now = unix_now();
        let mk = |aud: Value| with(base(now), json!({ "aud": aud, "sub": "alice" }));
        let missing = without(with(base(now), json!({ "sub": "alice" })), "aud");
        assert!(check(&missing, now).is_err(), "missing aud rejects");
        assert!(check(&mk(json!("someone-else")), now).is_err());
        assert!(check(&mk(json!(AUD)), now).is_ok());
        assert!(check(&mk(json!(["x", AUD, "y"])), now).is_ok());
        assert!(check(&mk(json!(["x", "y"])), now).is_err());
        assert!(check(&mk(json!(null)), now).is_err());
    }

    #[test]
    fn claims_wrong_issuer_rejected() {
        let now = unix_now();
        let mk = |iss: Value| with(base(now), json!({ "iss": iss, "sub": "alice" }));
        assert!(check(&mk(json!("https://attacker.example.com")), now).is_err());
        assert!(
            check(&mk(json!(format!("{ISS}/"))), now).is_err(),
            "iss is exact"
        );
        assert!(check(&mk(json!([ISS])), now).is_err(), "iss is one string");
    }

    #[test]
    fn claims_events_marker_variants() {
        let now = unix_now();
        let mk = |events: Value| with(base(now), json!({ "events": events, "sub": "alice" }));
        assert!(
            check(&mk(json!({ "other": {} })), now).is_err(),
            "marker absent"
        );
        assert!(
            check(&mk(json!({ MARKER: "nope" })), now).is_err(),
            "marker scalar"
        );
        assert!(
            check(&mk(json!({ MARKER: null })), now).is_err(),
            "marker null"
        );
        assert!(
            check(&mk(json!({ MARKER: [] })), now).is_err(),
            "marker array"
        );
        assert!(
            check(&mk(json!([MARKER])), now).is_err(),
            "events not an object"
        );
        assert!(check(&mk(json!({ MARKER: {} })), now).is_ok());
        let missing = without(with(base(now), json!({ "sub": "alice" })), "events");
        assert!(check(&missing, now).is_err(), "events absent");
    }

    #[test]
    fn claims_jti_required_and_non_empty() {
        let now = unix_now();
        let c = without(with(base(now), json!({ "sub": "alice" })), "jti");
        assert!(check(&c, now).is_err());
        let c = with(base(now), json!({ "sub": "alice", "jti": "" }));
        assert!(check(&c, now).is_err());
        let c = with(base(now), json!({ "sub": "alice", "jti": 7 }));
        assert!(check(&c, now).is_err());
    }

    #[test]
    fn nonce_is_still_prohibited_while_exp_is_not() {
        let now = unix_now();
        let c = with(
            base(now),
            json!({ "sub": "alice", "exp": now + 300, "nonce": "n" }),
        );
        assert!(check(&c, now).is_err());
    }

    async fn rsa_idp() -> FakeIdp {
        FakeIdp::start(&[SigningAlgorithm::Rs256], &jwks(&[rsa_key()]), json!({})).await
    }

    async fn validate(idp: &FakeIdp, token: &str) -> Result<LogoutTokenClaims> {
        let (discovery, cache) = provider(idp).await;
        let policy = LogoutTokenPolicy::new(idp.issuer(), AUD);
        validate_logout_token(&cache, &discovery.signing_algorithms, &policy, token).await
    }

    fn claims(idp: &FakeIdp) -> Value {
        logout_token_claims(&idp.issuer(), AUD, Some("alice"), Some("sid-1"))
    }

    fn sign_rsa(kid: Option<&str>, typ: Option<&str>, claims: &Value) -> String {
        sign_logout_token(&rsa_key(), kid, typ, claims)
    }

    #[tokio::test]
    async fn signed_valid_logout_token_ok() {
        let idp = rsa_idp().await;
        let c = claims(&idp);
        let token = sign_rsa(Some(rsa_key().kid()), Some("logout+jwt"), &c);
        let out = validate(&idp, &token).await.unwrap();
        assert_eq!(out.iss, idp.issuer());
        assert_eq!(out.sub.as_deref(), Some("alice"));
        assert_eq!(out.sid.as_deref(), Some("sid-1"));
        assert_eq!(out.jti, c["jti"].as_str().unwrap());
        assert_eq!(out.iat, c["iat"].as_i64().unwrap());
    }

    #[tokio::test]
    async fn typ_variants_accepted() {
        let idp = rsa_idp().await;
        for typ in [
            None,
            Some("logout+jwt"),
            Some("application/logout+jwt"),
            Some("Logout+JWT"),
            Some("JWT"),
            Some("jwt"),
        ] {
            let token = sign_rsa(Some(rsa_key().kid()), typ, &claims(&idp));
            validate(&idp, &token)
                .await
                .unwrap_or_else(|e| panic!("typ {typ:?}: {e}"));
        }
    }

    #[tokio::test]
    async fn logout_token_with_another_typ_rejected() {
        let idp = rsa_idp().await;
        for typ in ["at+jwt", "application/jwt", "logout", ""] {
            let token = sign_rsa(Some(rsa_key().kid()), Some(typ), &claims(&idp));
            assert!(
                matches!(validate(&idp, &token).await, Err(Error::InvalidToken(_))),
                "typ {typ:?} must reject"
            );
        }
    }

    #[tokio::test]
    async fn logout_token_without_exp_accepted() {
        let idp = rsa_idp().await;
        let c = without(claims(&idp), "exp");
        let token = sign_rsa(Some(rsa_key().kid()), Some("logout+jwt"), &c);
        let out = validate(&idp, &token).await.expect("exp is optional");
        assert_eq!(out.sid.as_deref(), Some("sid-1"));
    }

    #[tokio::test]
    async fn claims_exp_present_accepted() {
        let idp = rsa_idp().await;
        let c = with(claims(&idp), json!({ "exp": unix_now() + 300 }));
        let token = sign_rsa(Some(rsa_key().kid()), None, &c);
        assert!(validate(&idp, &token).await.is_ok());
    }

    #[tokio::test]
    async fn claims_exp_null_rejected() {
        let idp = rsa_idp().await;
        let c = with(claims(&idp), json!({ "exp": null }));
        let token = sign_rsa(Some(rsa_key().kid()), None, &c);
        assert!(matches!(
            validate(&idp, &token).await,
            Err(Error::Claims(_))
        ));
    }

    #[tokio::test]
    async fn logout_token_expired_exp_rejected() {
        let idp = rsa_idp().await;
        let c = with(claims(&idp), json!({ "exp": unix_now() - 600 }));
        let token = sign_rsa(Some(rsa_key().kid()), None, &c);
        assert!(matches!(
            validate(&idp, &token).await,
            Err(Error::Claims(_))
        ));
    }

    #[tokio::test]
    async fn malformed_exp_rejected() {
        let idp = rsa_idp().await;
        let c = with(claims(&idp), json!({ "exp": "tomorrow" }));
        let token = sign_rsa(Some(rsa_key().kid()), None, &c);
        assert!(validate(&idp, &token).await.is_err());
    }

    #[tokio::test]
    async fn logout_token_iat_outside_window_rejected() {
        let idp = rsa_idp().await;
        let c = with(claims(&idp), json!({ "iat": unix_now() - 330 }));
        let token = sign_rsa(Some(rsa_key().kid()), None, &c);
        assert!(matches!(
            validate(&idp, &token).await,
            Err(Error::Claims(_))
        ));
    }

    #[tokio::test]
    async fn rejects_the_wrong_issuer_or_audience() {
        let idp = rsa_idp().await;
        let c = with(claims(&idp), json!({ "iss": "https://evil.example" }));
        let token = sign_rsa(Some(rsa_key().kid()), None, &c);
        assert!(matches!(
            validate(&idp, &token).await,
            Err(Error::Claims(_))
        ));
        let c = with(claims(&idp), json!({ "aud": "someone-else" }));
        let token = sign_rsa(Some(rsa_key().kid()), None, &c);
        assert!(matches!(
            validate(&idp, &token).await,
            Err(Error::Claims(_))
        ));
        let c = with(claims(&idp), json!({ "aud": ["x", AUD] }));
        let token = sign_rsa(Some(rsa_key().kid()), None, &c);
        assert!(validate(&idp, &token).await.is_ok(), "aud array");
    }

    #[tokio::test]
    async fn signed_but_carries_nonce_invalid() {
        let idp = rsa_idp().await;
        for nonce in [json!("forbidden"), json!(null)] {
            let c = with(claims(&idp), json!({ "nonce": nonce }));
            let token = sign_rsa(Some(rsa_key().kid()), None, &c);
            assert!(matches!(
                validate(&idp, &token).await,
                Err(Error::Claims(_))
            ));
        }
    }

    #[tokio::test]
    async fn signed_unknown_kid_invalid() {
        let idp = rsa_idp().await;
        let token = sign_rsa(Some("not-in-jwks"), None, &claims(&idp));
        assert!(matches!(validate(&idp, &token).await, Err(Error::Key(_))));
    }

    #[tokio::test]
    async fn signed_tampered_signature_invalid() {
        let idp = rsa_idp().await;
        let token = sign_rsa(Some(rsa_key().kid()), None, &claims(&idp));
        let mut bytes = token.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(matches!(
            validate(&idp, &tampered).await,
            Err(Error::InvalidToken(_))
        ));
    }

    #[tokio::test]
    async fn es256_logout_token_verifies() {
        let idp = FakeIdp::start(
            &[SigningAlgorithm::Rs256, SigningAlgorithm::Es256],
            &jwks(&[rsa_key(), ec_key()]),
            json!({}),
        )
        .await;
        let token = sign_logout_token(&ec_key(), Some(ec_key().kid()), None, &claims(&idp));
        assert!(matches!(
            validate(&idp, &token).await,
            Err(Error::InvalidToken(_))
        ));

        let config = DiscoveryConfig {
            signing_algorithms: Some(vec![SigningAlgorithm::Rs256, SigningAlgorithm::Es256]),
            ..DiscoveryConfig::default()
        };
        let (discovery, cache) = provider_with(&idp, &config).await;
        let policy = LogoutTokenPolicy::new(idp.issuer(), AUD);
        validate_logout_token(&cache, &discovery.signing_algorithms, &policy, &token)
            .await
            .expect("ES256 logout token");
    }

    #[tokio::test]
    async fn alg_not_in_discovery_rejected() {
        let idp = FakeIdp::start(
            &[SigningAlgorithm::Rs256],
            &jwks(&[rsa_key(), ec_key()]),
            json!({}),
        )
        .await;
        let token = sign_logout_token(&ec_key(), Some(ec_key().kid()), None, &claims(&idp));
        assert!(matches!(
            validate(&idp, &token).await,
            Err(Error::InvalidToken(_))
        ));
    }

    #[tokio::test]
    async fn hs256_logout_token_rejected() {
        let idp = rsa_idp().await;
        let token = sign_hs256(b"guessed", Some(rsa_key().kid()), &claims(&idp));
        assert!(matches!(
            validate(&idp, &token).await,
            Err(Error::InvalidToken(_))
        ));
    }

    #[tokio::test]
    async fn kidless_single_key_verifies() {
        let idp = FakeIdp::start(
            &[SigningAlgorithm::Rs256],
            &jwks(&[rsa_key(), ec_key()]),
            json!({}),
        )
        .await;
        let token = sign_rsa(None, None, &claims(&idp));
        validate(&idp, &token).await.expect("one RSA key fits");
    }

    #[tokio::test]
    async fn kidless_multiple_keys_rejected() {
        let idp = FakeIdp::start(
            &[SigningAlgorithm::Rs256],
            &jwks(&[rsa_key(), rsa_key().with_kid("test-key-2")]),
            json!({}),
        )
        .await;
        let token = sign_rsa(None, None, &claims(&idp));
        assert!(matches!(validate(&idp, &token).await, Err(Error::Key(_))));
    }

    #[test]
    fn policy_defaults_to_a_300_second_window() {
        let policy = LogoutTokenPolicy::new(ISS, AUD);
        assert_eq!(policy.iat_tolerance, Duration::from_secs(300));
        assert_eq!(
            (policy.issuer.as_str(), policy.client_id.as_str()),
            (ISS, AUD)
        );
    }
}
