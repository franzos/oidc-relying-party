//! ID-token verification and the rules on top of the signature check.

use base64::Engine as _;
use openidconnect::core::{
    CoreIdToken, CoreIdTokenClaims, CoreIdTokenVerifier, CoreJsonWebKey, CoreJwsSigningAlgorithm,
};
use openidconnect::{
    AccessToken, AccessTokenHash, ClaimsVerificationError, ClientId, ClientSecret, IssuerUrl,
    JsonWebKeySet, Nonce, SignatureVerificationError,
};
use serde_json::{Map, Value};
use std::time::Duration;

use crate::discovery::Discovery;
use crate::jwks::JwksCache;
use crate::logout_token::unix_now;
use crate::unverified::JWT_BASE64;
use crate::{Error, Result};

/// Which client the ID token must be for, and which other audiences it may also name.
#[derive(Clone)]
pub struct IdTokenPolicy {
    /// This client's `client_id`; always an accepted audience.
    pub client_id: String,
    /// This client's secret, for a confidential client.
    pub client_secret: Option<String>,
    /// Audiences accepted besides `client_id` (OIDC Core 3.1.3.7 step 3).
    pub trusted_audiences: Vec<String>,
    /// Maximum age of `iat`, with no leeway; an `iat` more than [`FUTURE_SKEW`]
    /// ahead of now is also rejected.
    pub max_iat_age: Option<Duration>,
    /// The `max_age` sent in the request. `auth_time` must be present, no older
    /// than this (no leeway) and at most [`FUTURE_SKEW`] ahead of now.
    pub max_age: Option<Duration>,
}

impl IdTokenPolicy {
    /// A policy for `client_id` with no secret, no extra audiences and no age limits.
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: None,
            trusted_audiences: Vec::new(),
            max_iat_age: None,
            max_age: None,
        }
    }
}

impl std::fmt::Debug for IdTokenPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdTokenPolicy")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("trusted_audiences", &self.trusted_audiences)
            .field("max_iat_age", &self.max_iat_age)
            .field("max_age", &self.max_age)
            .finish()
    }
}

/// The claims of an ID token that passed [`verify_id_token`].
#[derive(Clone, Debug)]
pub struct IdTokenClaims {
    /// `iss`.
    pub issuer: String,
    /// `sub`.
    pub subject: String,
    /// `aud`, one or more.
    pub audiences: Vec<String>,
    /// `iat`, seconds since the Unix epoch.
    pub issued_at: i64,
    /// `exp`, seconds since the Unix epoch.
    pub expires_at: i64,
    /// `auth_time`, seconds since the Unix epoch.
    pub auth_time: Option<i64>,
    /// `email`, only when `email_verified` is `true`.
    pub email: Option<String>,
    /// `name` without a language tag.
    pub name: Option<String>,
    /// `picture` without a language tag.
    pub picture: Option<String>,
    /// `locale`.
    pub locale: Option<String>,
    /// `sid`, the IdP session; `None` when absent or empty.
    pub sid: Option<String>,
    payload: Map<String, Value>,
}

impl IdTokenClaims {
    /// Any claim of the verified payload by name, including those without a field here.
    #[must_use]
    pub fn extra_claim(&self, name: &str) -> Option<&Value> {
        self.payload.get(name)
    }

    fn new(claims: &CoreIdTokenClaims, payload: Map<String, Value>) -> Self {
        let email = claims
            .email()
            .filter(|_| claims.email_verified() == Some(true))
            .map(|e| e.as_str().to_owned());
        let sid = payload
            .get("sid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Self {
            issuer: claims.issuer().as_str().to_owned(),
            subject: claims.subject().as_str().to_owned(),
            audiences: claims
                .audiences()
                .iter()
                .map(|a| a.as_str().to_owned())
                .collect(),
            issued_at: claims.issue_time().timestamp(),
            expires_at: claims.expiration().timestamp(),
            auth_time: claims.auth_time().map(|t| t.timestamp()),
            email,
            name: claims
                .name()
                .and_then(|n| n.get(None))
                .map(|n| n.as_str().to_owned()),
            picture: claims
                .picture()
                .and_then(|p| p.get(None))
                .map(|p| p.as_str().to_owned()),
            locale: claims.locale().map(|l| l.as_str().to_owned()),
            sid,
            payload,
        }
    }
}

/// Verifies an ID token per OIDC Core 3.1.3.7 and returns its claims.
///
/// The signing key comes from `jwks` under its algorithm and key rules. `openidconnect`
/// checks the signature, `iss`, `aud` (extra audiences only when in
/// `policy.trusted_audiences`), `exp` and, when `nonce` is given, `nonce`. On top of
/// that, a token with more than one audience must carry an `azp` equal to the client
/// id, and `at_hash`, when present and `access_token` is given, must match it
/// (3.1.3.6). `policy.max_iat_age` bounds the age of `iat` (step 10) and
/// `policy.max_age` requires an `auth_time` no older than it (step 13); either limit
/// also refuses a timestamp more than [`FUTURE_SKEW`] ahead of now.
///
/// `nonce` is `None` only for an ID token from a refresh response, which carries no
/// nonce of its own (OIDC Core 12.2); the caller then compares `sub` with the
/// session's.
///
/// The payload behind [`IdTokenClaims::extra_claim`] and `sid` is decoded from the
/// same `jwt` string, only after every check above passed.
///
/// # Errors
///
/// [`Error::InvalidToken`] for a malformed token, a disallowed algorithm or a bad
/// signature, [`Error::Key`] when no key fits, [`Error::Claims`] when a claim fails
/// the checks above, [`Error::InvalidUrl`] when the issuer is not a URL.
pub async fn verify_id_token(
    jwks: &JwksCache,
    discovery: &Discovery,
    jwt: &str,
    nonce: Option<&str>,
    access_token: Option<&str>,
    policy: &IdTokenPolicy,
) -> Result<IdTokenClaims> {
    let matched = jwks
        .key_for_token(jwt, &discovery.signing_algorithms)
        .await?;
    let key: CoreJsonWebKey = serde_json::from_value(matched.jwk().clone())
        .map_err(|_| Error::Key("unusable JWK".into()))?;
    let alg = matched.algorithm.to_core();
    let verifier = core_verifier(&discovery.issuer, policy, key.clone(), alg.clone())?;

    let token: CoreIdToken = jwt
        .parse()
        .map_err(|_| Error::InvalidToken("malformed token".into()))?;
    let expected_nonce = nonce.map(|n| Nonce::new(n.to_owned()));
    let claims = match &expected_nonce {
        Some(expected) => token.claims(&verifier, expected),
        None => token.claims(&verifier, |_: Option<&Nonce>| Ok(())),
    }
    .map_err(claims_error)?;

    // openidconnect leaves azp to the caller (OIDC Core 3.1.3.7 steps 4-5).
    if claims.audiences().len() > 1
        && claims
            .authorized_party()
            .is_none_or(|azp| azp.as_str() != policy.client_id)
    {
        return Err(Error::Claims(
            "several audiences and no azp naming this client".into(),
        ));
    }

    if let (Some(expected), Some(access_token)) = (claims.access_token_hash(), access_token) {
        let actual =
            AccessTokenHash::from_token(&AccessToken::new(access_token.to_owned()), &alg, &key)
                .map_err(|_| Error::Claims("at_hash cannot be computed".into()))?;
        if actual != *expected {
            return Err(Error::Claims(
                "at_hash does not match the access token".into(),
            ));
        }
    }

    let now = unix_now();
    if policy
        .max_iat_age
        .is_some_and(|limit| outside_window(now, claims.issue_time().timestamp(), limit))
    {
        return Err(Error::Claims("iat outside max_iat_age".into()));
    }
    if let Some(limit) = policy.max_age {
        let auth_time = claims
            .auth_time()
            .ok_or_else(|| Error::Claims("auth_time missing with max_age".into()))?;
        if outside_window(now, auth_time.timestamp(), limit) {
            return Err(Error::Claims("auth_time outside max_age".into()));
        }
    }

    Ok(IdTokenClaims::new(claims, verified_payload(jwt)?))
}

/// How far ahead of now `iat` or `auth_time` may be when an age limit applies.
pub const FUTURE_SKEW: Duration = Duration::from_secs(60);

fn outside_window(now: i64, then: i64, limit: Duration) -> bool {
    let limit = i64::try_from(limit.as_secs()).unwrap_or(i64::MAX);
    let age = now.saturating_sub(then);
    age > limit || age < -(FUTURE_SKEW.as_secs() as i64)
}

/// The verifier for one key and one algorithm.
fn core_verifier<'a>(
    issuer: &str,
    policy: &'a IdTokenPolicy,
    key: CoreJsonWebKey,
    alg: CoreJwsSigningAlgorithm,
) -> Result<CoreIdTokenVerifier<'a>> {
    let issuer = IssuerUrl::new(issuer.to_owned())
        .map_err(|_| Error::InvalidUrl("issuer is not a URL".into()))?;
    let client_id = ClientId::new(policy.client_id.clone());
    let keys = JsonWebKeySet::new(vec![key]);
    let verifier = match &policy.client_secret {
        Some(secret) => CoreIdTokenVerifier::new_confidential_client(
            client_id,
            ClientSecret::new(secret.clone()),
            issuer,
            keys,
        ),
        None => CoreIdTokenVerifier::new_public_client(client_id, issuer, keys),
    };
    let trusted = &policy.trusted_audiences;
    Ok(verifier
        .set_allowed_algs([alg])
        .require_issuer_match(true)
        .require_audience_match(true)
        .set_other_audience_verifier_fn(move |aud| trusted.iter().any(|t| t == aud.as_str())))
}

/// Call only after `jwt` verified: this decodes without checking anything.
fn verified_payload(jwt: &str) -> Result<Map<String, Value>> {
    let malformed = || Error::InvalidToken("malformed token".into());
    let segment = jwt.split('.').nth(1).ok_or_else(malformed)?;
    let bytes = JWT_BASE64.decode(segment).map_err(|_| malformed())?;
    serde_json::from_slice(&bytes).map_err(|_| malformed())
}

/// Fixed reasons: `openidconnect`'s messages quote claim values.
fn claims_error(err: ClaimsVerificationError) -> Error {
    match err {
        ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::DisallowedAlg(_),
        ) => Error::InvalidToken("signing algorithm not allowed".into()),
        ClaimsVerificationError::SignatureVerification(_) => {
            Error::InvalidToken("signature does not verify".into())
        }
        ClaimsVerificationError::Expired(_) => Error::Claims("token expired".into()),
        ClaimsVerificationError::InvalidAudience(_) => {
            Error::Claims("audience not accepted".into())
        }
        ClaimsVerificationError::InvalidIssuer(_) => Error::Claims("issuer mismatch".into()),
        ClaimsVerificationError::InvalidNonce(_) => {
            Error::Claims("nonce missing or mismatched".into())
        }
        ClaimsVerificationError::Unsupported(_) => {
            Error::InvalidToken("unsupported token header".into())
        }
        _ => Error::Claims("claims rejected".into()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::algorithms::SigningAlgorithm;
    use crate::discovery::{discover, DiscoveryConfig};
    use crate::jwks::JwksCacheConfig;
    use crate::test_support::{
        ec_key, ec_p384_key, id_token_claims, jwks, rsa_3072_key, rsa_key, sign_hs256,
        sign_id_token, unix_now, FakeIdp,
    };
    use serde_json::json;

    const CLIENT_ID: &str = "client1";

    /// Discovery and a JWKS cache for `idp`.
    pub(crate) async fn provider(idp: &FakeIdp) -> (Discovery, JwksCache) {
        provider_with(idp, &DiscoveryConfig::default()).await
    }

    /// Discovery under `config` and a JWKS cache for `idp`.
    pub(crate) async fn provider_with(
        idp: &FakeIdp,
        config: &DiscoveryConfig,
    ) -> (Discovery, JwksCache) {
        let http = reqwest::Client::new();
        let discovery = discover(&http, &idp.issuer(), config).await.unwrap();
        let cache = JwksCache::new(http, discovery.jwks_uri.clone(), JwksCacheConfig::default());
        (discovery, cache)
    }

    async fn rsa_idp() -> FakeIdp {
        FakeIdp::start(&[SigningAlgorithm::Rs256], &jwks(&[rsa_key()]), json!({})).await
    }

    fn policy(trusted: &[&str]) -> IdTokenPolicy {
        IdTokenPolicy {
            trusted_audiences: trusted.iter().map(ToString::to_string).collect(),
            ..IdTokenPolicy::new(CLIENT_ID)
        }
    }

    fn id_claims(idp: &FakeIdp, aud: Value, azp: Option<&str>) -> Value {
        let mut c = id_token_claims(&idp.issuer(), CLIENT_ID, "u1", "n");
        c["aud"] = aud;
        if let Some(azp) = azp {
            c["azp"] = json!(azp);
        }
        c
    }

    fn rs256(claims: &Value) -> String {
        sign_id_token(&rsa_key(), Some(rsa_key().kid()), claims)
    }

    async fn verify(idp: &FakeIdp, jwt: &str, policy: &IdTokenPolicy) -> Result<IdTokenClaims> {
        let (discovery, cache) = provider(idp).await;
        verify_id_token(&cache, &discovery, jwt, Some("n"), None, policy).await
    }

    #[tokio::test]
    async fn es256_id_token_verifies() {
        let idp = FakeIdp::start(
            &[SigningAlgorithm::Rs256, SigningAlgorithm::Es256],
            &jwks(&[ec_key()]),
            json!({}),
        )
        .await;
        let jwt = sign_id_token(
            &ec_key(),
            Some(ec_key().kid()),
            &id_claims(&idp, json!(CLIENT_ID), None),
        );
        let config = DiscoveryConfig {
            signing_algorithms: Some(vec![SigningAlgorithm::Es256]),
            ..DiscoveryConfig::default()
        };
        let (discovery, cache) = provider_with(&idp, &config).await;
        let claims = verify_id_token(&cache, &discovery, &jwt, Some("n"), None, &policy(&[]))
            .await
            .expect("ES256 id_token");
        assert_eq!(claims.subject, "u1");
        assert_eq!(claims.issuer, idp.issuer());
        assert_eq!(claims.audiences, vec![CLIENT_ID.to_string()]);
    }

    #[tokio::test]
    async fn kidless_id_token_with_one_key_verifies() {
        let idp = rsa_idp().await;
        let jwt = sign_id_token(&rsa_key(), None, &id_claims(&idp, json!(CLIENT_ID), None));
        verify(&idp, &jwt, &policy(&[]))
            .await
            .expect("kid-less id_token");
    }

    #[tokio::test]
    async fn extra_audience_requires_trust_and_azp() {
        let idp = rsa_idp().await;
        let aud = json!([CLIENT_ID, "api.example.com"]);
        let with_azp = rs256(&id_claims(&idp, aud.clone(), Some(CLIENT_ID)));
        assert!(matches!(
            verify(&idp, &with_azp, &policy(&[])).await,
            Err(Error::Claims(_))
        ));
        let trusting = policy(&["api.example.com"]);
        verify(&idp, &with_azp, &trusting)
            .await
            .expect("trusted extra audience");

        let no_azp = rs256(&id_claims(&idp, aud.clone(), None));
        assert!(matches!(
            verify(&idp, &no_azp, &trusting).await,
            Err(Error::Claims(_))
        ));
        let other_azp = rs256(&id_claims(&idp, aud, Some("api.example.com")));
        assert!(matches!(
            verify(&idp, &other_azp, &trusting).await,
            Err(Error::Claims(_))
        ));
    }

    #[tokio::test]
    async fn at_hash_binds_the_access_token() {
        let idp = rsa_idp().await;
        let (discovery, cache) = provider(&idp).await;
        let key: CoreJsonWebKey = serde_json::from_value(rsa_key().jwk().clone()).unwrap();
        let at_hash = AccessTokenHash::from_token(
            &AccessToken::new("at".into()),
            &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            &key,
        )
        .unwrap();
        let mut claims = id_claims(&idp, json!(CLIENT_ID), None);
        claims["at_hash"] = json!(at_hash.as_str());
        let jwt = rs256(&claims);
        let p = policy(&[]);

        verify_id_token(&cache, &discovery, &jwt, Some("n"), Some("at"), &p)
            .await
            .expect("matching at_hash");
        assert!(matches!(
            verify_id_token(&cache, &discovery, &jwt, Some("n"), Some("other"), &p).await,
            Err(Error::Claims(_))
        ));
        verify_id_token(&cache, &discovery, &jwt, Some("n"), None, &p)
            .await
            .expect("at_hash is checked only against a given access token");
    }

    #[tokio::test]
    async fn es384_and_sha512_id_tokens_verify_with_their_at_hash() {
        // base64url of the left half of SHA-256, SHA-384 and SHA-512 over "at".
        const SHA256: &str = "sda5G2fCr6XjIpiNlGJjjQ";
        const SHA384: &str = "4hulEO2T04y86FsZK2pA8fxDcRCCi6uc";
        const SHA512: &str = "dTR5nNqNrsxqjWP_lCTH2ESWpeTv9f1yZraJ_wsSjjE";
        for (key, at_hash) in [
            (ec_p384_key(), SHA384),
            (
                rsa_3072_key().with_algorithm(SigningAlgorithm::Rs384),
                SHA384,
            ),
            (
                rsa_3072_key().with_algorithm(SigningAlgorithm::Ps512),
                SHA512,
            ),
        ] {
            let idp = FakeIdp::start(
                &[key.algorithm()],
                &jwks(std::slice::from_ref(&key)),
                json!({}),
            )
            .await;
            let (discovery, cache) = provider(&idp).await;
            let signed = |at_hash: &str| {
                let mut claims = id_claims(&idp, json!(CLIENT_ID), None);
                claims["at_hash"] = json!(at_hash);
                sign_id_token(&key, Some(key.kid()), &claims)
            };
            let p = policy(&[]);
            verify_id_token(
                &cache,
                &discovery,
                &signed(at_hash),
                Some("n"),
                Some("at"),
                &p,
            )
            .await
            .unwrap_or_else(|e| panic!("{:?}: {e}", key.algorithm()));
            let err = verify_id_token(
                &cache,
                &discovery,
                &signed(SHA256),
                Some("n"),
                Some("at"),
                &p,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, Error::Claims(_)),
                "{:?}: {err}",
                key.algorithm()
            );
        }
    }

    #[test]
    fn debug_redacts_the_client_secret() {
        let policy = IdTokenPolicy {
            client_secret: Some("s3cr3t-value".into()),
            ..IdTokenPolicy::new(CLIENT_ID)
        };
        let printed = format!("{policy:?}");
        assert!(!printed.contains("s3cr3t-value"), "{printed}");
        assert!(printed.contains("<redacted>"), "{printed}");
        assert!(printed.contains(CLIENT_ID), "{printed}");
        assert!(format!("{:?}", IdTokenPolicy::new(CLIENT_ID)).contains("client_secret: None"));
    }

    // HS256 JWT: iss=https://id.example.com, aud=client1, no typ.
    const HS256_TOKEN: &str = concat!(
        "eyJhbGciOiJIUzI1NiIsImtpZCI6InRlc3Qta2lkIn0.",
        "eyJpc3MiOiJodHRwczovL2lkLmV4YW1wbGUuY29tIiwic3ViIjoidXNlcjEiLCJhdWQiOiJjbGll",
        "bnQxIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjk5OTk5OTk5OTksIm5vbmNlIjoidGVzdC1ub25j",
        "ZSJ9.",
        "ZmFrZXNpZw"
    );

    #[test]
    fn id_token_verifier_rejects_non_rs256_alg() {
        let key: CoreJsonWebKey = serde_json::from_value(rsa_key().jwk().clone()).unwrap();
        let policy = IdTokenPolicy {
            client_secret: Some("test-secret".into()),
            ..IdTokenPolicy::new(CLIENT_ID)
        };
        let verifier = core_verifier(
            "https://id.example.com",
            &policy,
            key,
            SigningAlgorithm::Rs256.to_core(),
        )
        .unwrap();
        let token: CoreIdToken = HS256_TOKEN
            .parse()
            .expect("HS256 token parses structurally");
        let err = token
            .claims(&verifier, &Nonce::new("test-nonce".into()))
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClaimsVerificationError::SignatureVerification(
                    SignatureVerificationError::DisallowedAlg(_)
                )
            ),
            "expected DisallowedAlg, got: {err:?}"
        );
        assert!(matches!(claims_error(err), Error::InvalidToken(_)));
    }

    #[tokio::test]
    async fn hs256_id_token_is_refused_before_key_lookup() {
        let idp = rsa_idp().await;
        let literal = verify(&idp, HS256_TOKEN, &policy(&[])).await;
        assert!(matches!(literal, Err(Error::InvalidToken(_))));
        let signed = sign_hs256(
            b"client-secret",
            Some(rsa_key().kid()),
            &id_claims(&idp, json!(CLIENT_ID), None),
        );
        assert!(matches!(
            verify(&idp, &signed, &policy(&[])).await,
            Err(Error::InvalidToken(_))
        ));
    }

    #[tokio::test]
    async fn nonce_checked_only_when_given() {
        let idp = rsa_idp().await;
        let (discovery, cache) = provider(&idp).await;
        let p = policy(&[]);
        let jwt = rs256(&id_claims(&idp, json!(CLIENT_ID), None));
        assert!(matches!(
            verify_id_token(&cache, &discovery, &jwt, Some("other"), None, &p).await,
            Err(Error::Claims(_))
        ));

        let mut claims = id_claims(&idp, json!(CLIENT_ID), None);
        claims.as_object_mut().unwrap().remove("nonce");
        let refreshed = rs256(&claims);
        assert!(
            verify_id_token(&cache, &discovery, &refreshed, Some("n"), None, &p)
                .await
                .is_err()
        );
        verify_id_token(&cache, &discovery, &refreshed, None, None, &p)
            .await
            .expect("refresh path takes no nonce");
    }

    #[tokio::test]
    async fn expired_or_foreign_issuer_rejected() {
        let idp = rsa_idp().await;
        let mut expired = id_claims(&idp, json!(CLIENT_ID), None);
        expired["exp"] = json!(expired["iat"].as_i64().unwrap() - 1);
        assert!(matches!(
            verify(&idp, &rs256(&expired), &policy(&[])).await,
            Err(Error::Claims(_))
        ));
        let mut foreign = id_claims(&idp, json!(CLIENT_ID), None);
        foreign["iss"] = json!("https://other.example.com");
        assert!(matches!(
            verify(&idp, &rs256(&foreign), &policy(&[])).await,
            Err(Error::Claims(_))
        ));
    }

    #[tokio::test]
    async fn sid_read_from_verified_token() {
        let idp = rsa_idp().await;
        let mut claims = id_claims(&idp, json!(CLIENT_ID), None);
        claims["sid"] = json!("sid-a");
        let verified = verify(&idp, &rs256(&claims), &policy(&[])).await.unwrap();
        assert_eq!(verified.sid.as_deref(), Some("sid-a"));
    }

    #[tokio::test]
    async fn sid_absent_or_empty_is_none() {
        let idp = rsa_idp().await;
        let mut claims = id_claims(&idp, json!(CLIENT_ID), None);
        let absent = verify(&idp, &rs256(&claims), &policy(&[])).await.unwrap();
        assert_eq!(absent.sid, None);
        claims["sid"] = json!("");
        let empty = verify(&idp, &rs256(&claims), &policy(&[])).await.unwrap();
        assert_eq!(empty.sid, None);
    }

    #[tokio::test]
    async fn extra_claim_reads_the_verified_payload() {
        let idp = rsa_idp().await;
        let mut claims = id_claims(&idp, json!(CLIENT_ID), None);
        claims["orgs"] = json!([{ "id": "acme", "role": "owner" }]);
        claims["orgs_truncated"] = json!(true);
        let verified = verify(&idp, &rs256(&claims), &policy(&[])).await.unwrap();
        assert_eq!(verified.extra_claim("orgs").unwrap()[0]["id"], "acme");
        assert_eq!(verified.extra_claim("orgs_truncated"), Some(&json!(true)));
        assert_eq!(verified.extra_claim("missing"), None);
    }

    #[tokio::test]
    async fn extra_claim_returns_nothing_on_a_token_that_failed_verification() {
        let idp = rsa_idp().await;
        let genuine = rs256(&id_claims(&idp, json!(CLIENT_ID), None));
        let mut forged_claims = id_claims(&idp, json!(CLIENT_ID), None);
        forged_claims["orgs"] = json!([{ "id": "acme", "role": "owner" }]);
        let forged_payload = rs256(&forged_claims).split('.').nth(1).unwrap().to_owned();
        let parts: Vec<&str> = genuine.split('.').collect();
        let spliced = format!("{}.{forged_payload}.{}", parts[0], parts[2]);

        let result = verify(&idp, &spliced, &policy(&[])).await;
        assert!(matches!(result, Err(Error::InvalidToken(_))));
        assert!(result
            .ok()
            .and_then(|c| c.extra_claim("orgs").cloned())
            .is_none());
    }

    #[tokio::test]
    async fn email_kept_only_when_verified() {
        let idp = rsa_idp().await;
        let mut claims = id_claims(&idp, json!(CLIENT_ID), None);
        claims["email"] = json!("a@example.com");
        let absent = verify(&idp, &rs256(&claims), &policy(&[])).await.unwrap();
        assert_eq!(absent.email, None);
        claims["email_verified"] = json!(false);
        let unverified = verify(&idp, &rs256(&claims), &policy(&[])).await.unwrap();
        assert_eq!(unverified.email, None);
        claims["email_verified"] = json!(true);
        let verified = verify(&idp, &rs256(&claims), &policy(&[])).await.unwrap();
        assert_eq!(verified.email.as_deref(), Some("a@example.com"));
    }

    #[tokio::test]
    async fn profile_claims_are_mapped() {
        let idp = rsa_idp().await;
        let mut claims = id_claims(&idp, json!(CLIENT_ID), None);
        claims["name"] = json!("Alice");
        claims["picture"] = json!("https://example.com/a.png");
        claims["locale"] = json!("de-DE");
        claims["auth_time"] = claims["iat"].clone();
        let verified = verify(&idp, &rs256(&claims), &policy(&[])).await.unwrap();
        assert_eq!(verified.name.as_deref(), Some("Alice"));
        assert_eq!(
            verified.picture.as_deref(),
            Some("https://example.com/a.png")
        );
        assert_eq!(verified.locale.as_deref(), Some("de-DE"));
        assert_eq!(verified.auth_time, Some(verified.issued_at));
        assert_eq!(verified.expires_at, verified.issued_at + 300);
    }

    fn aged(idp: &FakeIdp, iat_age: i64, auth_time_age: Option<i64>) -> String {
        let mut c = id_claims(idp, json!(CLIENT_ID), None);
        let now = unix_now();
        c["iat"] = json!(now - iat_age);
        if let Some(age) = auth_time_age {
            c["auth_time"] = json!(now - age);
        }
        rs256(&c)
    }

    fn limits(max_iat_age: Option<u64>, max_age: Option<u64>) -> IdTokenPolicy {
        IdTokenPolicy {
            max_iat_age: max_iat_age.map(Duration::from_secs),
            max_age: max_age.map(Duration::from_secs),
            ..IdTokenPolicy::new(CLIENT_ID)
        }
    }

    #[tokio::test]
    async fn max_age_requires_a_fresh_auth_time() {
        let idp = rsa_idp().await;
        let p = limits(None, Some(300));
        assert!(matches!(
            verify(&idp, &aged(&idp, 0, None), &p).await,
            Err(Error::Claims(_))
        ));
        assert!(matches!(
            verify(&idp, &aged(&idp, 0, Some(600)), &p).await,
            Err(Error::Claims(_))
        ));
        verify(&idp, &aged(&idp, 0, Some(60)), &p)
            .await
            .expect("fresh auth_time");
    }

    #[tokio::test]
    async fn age_limits_reject_timestamps_far_in_the_future() {
        let idp = rsa_idp().await;
        assert!(matches!(
            verify(&idp, &aged(&idp, 0, Some(-120)), &limits(None, Some(300))).await,
            Err(Error::Claims(_))
        ));
        assert!(matches!(
            verify(&idp, &aged(&idp, -120, None), &limits(Some(300), None)).await,
            Err(Error::Claims(_))
        ));
        verify(
            &idp,
            &aged(&idp, -30, Some(-30)),
            &limits(Some(300), Some(300)),
        )
        .await
        .expect("within the future skew");
    }

    #[tokio::test]
    async fn max_iat_age_rejects_a_stale_iat() {
        let idp = rsa_idp().await;
        let p = limits(Some(120), None);
        assert!(matches!(
            verify(&idp, &aged(&idp, 200, None), &p).await,
            Err(Error::Claims(_))
        ));
        verify(&idp, &aged(&idp, 10, None), &p)
            .await
            .expect("fresh iat");
    }

    #[tokio::test]
    async fn no_age_limits_accept_an_old_iat_without_auth_time() {
        let idp = rsa_idp().await;
        verify(&idp, &aged(&idp, 86_400, None), &policy(&[]))
            .await
            .expect("no age limits set");
    }

    #[test]
    fn outside_window_saturates_and_bounds_both_directions() {
        let limit = Duration::from_secs(60);
        assert!(outside_window(0, i64::MAX, limit));
        assert!(outside_window(i64::MAX, i64::MIN, limit));
        assert!(!outside_window(100, 40, limit));
        assert!(outside_window(100, 39, limit));
        assert!(!outside_window(100, 160, limit));
        assert!(outside_window(100, 161, limit));
        assert!(!outside_window(0, i64::MIN, Duration::MAX));
    }
}
