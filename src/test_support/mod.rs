//! Fake IdP, fixture keys and token builders for tests.
//!
//! Helpers panic on failure; for test code only.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

use crate::algorithms::SigningAlgorithm;

/// Path of the authorization endpoint [`FakeIdp`] advertises; nothing is mounted there.
pub const AUTHORIZATION_PATH: &str = "/oauth2/auth";
/// Path of the token endpoint [`FakeIdp`] advertises; mount a mock there to serve it.
pub const TOKEN_PATH: &str = "/oauth2/token";
/// Path tests mount a revocation endpoint on.
pub const REVOCATION_PATH: &str = "/oauth2/revoke";
/// Path [`FakeIdp`] serves its JWKS on.
pub const JWKS_PATH: &str = "/.well-known/jwks.json";
const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

pub use crate::logout_token::BACKCHANNEL_LOGOUT_EVENT;

const RSA_DER: &[u8] = include_bytes!("testdata/test_rsa_priv.der");
const RSA_JWKS: &str = include_str!("testdata/test_jwks.json");
const RSA3072_DER: &[u8] = include_bytes!("testdata/test_rsa3072_priv.der");
const RSA3072_JWKS: &str = include_str!("testdata/test_rsa3072_jwks.json");
const EC_DER: &[u8] = include_bytes!("testdata/test_ec_priv.der");
const EC_JWKS: &str = include_str!("testdata/test_ec_jwks.json");
const EC384_DER: &[u8] = include_bytes!("testdata/test_ec384_priv.der");
const EC384_JWKS: &str = include_str!("testdata/test_ec384_jwks.json");
const ED25519_DER: &[u8] = include_bytes!("testdata/test_ed25519_priv.der");
const ED25519_JWKS: &str = include_str!("testdata/test_ed25519_jwks.json");

/// A private signing key and its public JWK.
#[derive(Clone, Debug)]
pub struct FixtureKey {
    algorithm: SigningAlgorithm,
    der: &'static [u8],
    jwk: Value,
}

impl FixtureKey {
    fn load(algorithm: SigningAlgorithm, der: &'static [u8], jwks: &str) -> Self {
        let set: Value = serde_json::from_str(jwks).expect("fixture JWKS parses");
        Self {
            algorithm,
            der,
            jwk: set["keys"][0].clone(),
        }
    }

    /// The algorithm tokens signed with this key use.
    #[must_use]
    pub fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    /// The `kid` of the public JWK.
    #[must_use]
    pub fn kid(&self) -> &str {
        self.jwk["kid"].as_str().expect("fixture JWK has a kid")
    }

    /// The public JWK.
    #[must_use]
    pub fn jwk(&self) -> &Value {
        &self.jwk
    }

    /// The same key with its public JWK under `kid`.
    #[must_use]
    pub fn with_kid(mut self, kid: &str) -> Self {
        self.jwk["kid"] = json!(kid);
        self
    }

    /// The same key signing with `algorithm`, its JWK pinned to it.
    #[must_use]
    pub fn with_algorithm(mut self, algorithm: SigningAlgorithm) -> Self {
        self.algorithm = algorithm;
        self.jwk["alg"] = json!(algorithm.name());
        self
    }

    fn encoding_key(&self) -> EncodingKey {
        match self.algorithm {
            SigningAlgorithm::Rs256
            | SigningAlgorithm::Rs384
            | SigningAlgorithm::Rs512
            | SigningAlgorithm::Ps256
            | SigningAlgorithm::Ps384
            | SigningAlgorithm::Ps512 => EncodingKey::from_rsa_der(self.der),
            SigningAlgorithm::Es256 | SigningAlgorithm::Es384 => EncodingKey::from_ec_der(self.der),
            SigningAlgorithm::EdDsa => EncodingKey::from_ed_der(self.der),
        }
    }
}

/// The 2048-bit RSA key, RS256, `kid` `test-key-1`.
#[must_use]
pub fn rsa_key() -> FixtureKey {
    FixtureKey::load(SigningAlgorithm::Rs256, RSA_DER, RSA_JWKS)
}

/// The RSA key of [`rsa_key`] signing PS256, its JWK pinned to `PS256`.
#[must_use]
pub fn rsa_pss_key() -> FixtureKey {
    rsa_key().with_algorithm(SigningAlgorithm::Ps256)
}

/// The 3072-bit RSA key, RS256, `kid` `test-rsa3072-1`.
#[must_use]
pub fn rsa_3072_key() -> FixtureKey {
    FixtureKey::load(SigningAlgorithm::Rs256, RSA3072_DER, RSA3072_JWKS)
}

/// The P-256 key, ES256, `kid` `test-ec-1`.
#[must_use]
pub fn ec_key() -> FixtureKey {
    FixtureKey::load(SigningAlgorithm::Es256, EC_DER, EC_JWKS)
}

/// The P-384 key, ES384, `kid` `test-ec384-1`.
#[must_use]
pub fn ec_p384_key() -> FixtureKey {
    FixtureKey::load(SigningAlgorithm::Es384, EC384_DER, EC384_JWKS)
}

/// The Ed25519 key, `EdDSA`, `kid` `test-ed25519-1`.
#[must_use]
pub fn ed25519_key() -> FixtureKey {
    FixtureKey::load(SigningAlgorithm::EdDsa, ED25519_DER, ED25519_JWKS)
}

/// A JWKS document holding the public JWKs of `keys`.
#[must_use]
pub fn jwks(keys: &[FixtureKey]) -> Value {
    json!({ "keys": keys.iter().map(FixtureKey::jwk).collect::<Vec<_>>() })
}

/// Seconds since the Unix epoch.
#[must_use]
pub fn unix_now() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs();
    i64::try_from(secs).expect("time fits i64")
}

/// ID-token claims valid for five minutes: `iss`, `sub`, `aud`, `iat`, `exp`, `nonce`.
#[must_use]
pub fn id_token_claims(issuer: &str, client_id: &str, sub: &str, nonce: &str) -> Value {
    let now = unix_now();
    json!({
        "iss": issuer,
        "sub": sub,
        "aud": client_id,
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
    })
}

/// Logout-token claims with a unique `jti`, the back-channel logout event, and
/// `sub` and `sid` when given.
#[must_use]
pub fn logout_token_claims(
    issuer: &str,
    client_id: &str,
    sub: Option<&str>,
    sid: Option<&str>,
) -> Value {
    static JTI: AtomicU64 = AtomicU64::new(0);
    let now = unix_now();
    let mut claims = json!({
        "iss": issuer,
        "aud": client_id,
        "iat": now,
        "exp": now + 120,
        "jti": format!("jti-{now}-{}", JTI.fetch_add(1, Ordering::Relaxed)),
        "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
    });
    if let Some(sub) = sub {
        claims["sub"] = json!(sub);
    }
    if let Some(sid) = sid {
        claims["sid"] = json!(sid);
    }
    claims
}

/// An ID token signed with `key`, `typ` `JWT`, `kid` in the header when given.
#[must_use]
pub fn sign_id_token(key: &FixtureKey, kid: Option<&str>, claims: &Value) -> String {
    sign_logout_token(key, kid, Some("JWT"), claims)
}

/// A logout token signed with `key`, `kid` and `typ` in the header when given.
#[must_use]
pub fn sign_logout_token(
    key: &FixtureKey,
    kid: Option<&str>,
    typ: Option<&str>,
    claims: &Value,
) -> String {
    let mut header = Header::new(key.algorithm.to_jsonwebtoken());
    header.kid = kid.map(str::to_owned);
    header.typ = typ.map(str::to_owned);
    encode(&header, claims, &key.encoding_key()).expect("fixture key signs")
}

/// An HS256 token keyed with `secret`, for checking that symmetric algorithms are refused.
#[must_use]
pub fn sign_hs256(secret: &[u8], kid: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::HS256);
    header.kid = kid.map(str::to_owned);
    encode(&header, claims, &EncodingKey::from_secret(secret)).expect("HMAC signs")
}

/// An in-process IdP serving discovery and a JWKS over HTTP.
pub struct FakeIdp {
    server: mockito::ServerGuard,
    algs: Vec<SigningAlgorithm>,
    discovery: mockito::Mock,
    jwks: mockito::Mock,
}

impl FakeIdp {
    /// Serves `jwks` on [`JWKS_PATH`] and discovery advertising `algs`, with
    /// `extra_discovery`'s members merged over the defaults.
    pub async fn start(algs: &[SigningAlgorithm], jwks: &Value, extra_discovery: Value) -> Self {
        let mut server = mockito::Server::new_async().await;
        let jwks = mount_jwks(&mut server, jwks).await;
        let discovery = mount_discovery(&mut server, algs, &extra_discovery).await;
        Self {
            server,
            algs: algs.to_vec(),
            discovery,
            jwks,
        }
    }

    /// Replaces the discovery document, merging `extra_discovery` over the defaults.
    pub async fn set_discovery(&mut self, extra_discovery: Value) {
        self.discovery.remove_async().await;
        self.discovery = mount_discovery(&mut self.server, &self.algs, &extra_discovery).await;
    }

    /// Answers discovery requests with `status` and an empty body until
    /// [`Self::set_discovery`] mounts a document again.
    pub async fn fail_discovery(&mut self, status: usize) {
        self.discovery.remove_async().await;
        self.discovery = self
            .server
            .mock("GET", DISCOVERY_PATH)
            .with_status(status)
            .create_async()
            .await;
    }

    /// Replaces the key set served on [`JWKS_PATH`].
    pub async fn set_jwks(&mut self, jwks: &Value) {
        self.jwks.remove_async().await;
        self.jwks = mount_jwks(&mut self.server, jwks).await;
    }

    /// The issuer the default discovery document advertises.
    #[must_use]
    pub fn issuer(&self) -> String {
        self.server.url()
    }

    /// The server's base URL, without a trailing slash.
    #[must_use]
    pub fn url(&self) -> String {
        self.server.url()
    }

    /// The URL the JWKS is served on.
    #[must_use]
    pub fn jwks_url(&self) -> String {
        format!("{}{JWKS_PATH}", self.server.url())
    }

    /// The URL of the advertised token endpoint.
    #[must_use]
    pub fn token_url(&self) -> String {
        format!("{}{TOKEN_PATH}", self.server.url())
    }

    /// The mock server, for mounting further endpoints.
    pub fn server(&mut self) -> &mut mockito::ServerGuard {
        &mut self.server
    }
}

async fn mount_jwks(server: &mut mockito::ServerGuard, jwks: &Value) -> mockito::Mock {
    server
        .mock("GET", JWKS_PATH)
        .with_header("content-type", "application/json")
        .with_body(jwks.to_string())
        .create_async()
        .await
}

async fn mount_discovery(
    server: &mut mockito::ServerGuard,
    algs: &[SigningAlgorithm],
    extra: &Value,
) -> mockito::Mock {
    let issuer = server.url();
    let mut doc = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}{AUTHORIZATION_PATH}"),
        "token_endpoint": format!("{issuer}{TOKEN_PATH}"),
        "jwks_uri": format!("{issuer}{JWKS_PATH}"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": algs.iter().map(|a| a.name()).collect::<Vec<_>>(),
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    });
    if let (Some(base), Some(extra)) = (doc.as_object_mut(), extra.as_object()) {
        base.extend(extra.clone());
    }
    server
        .mock("GET", DISCOVERY_PATH)
        .with_header("content-type", "application/json")
        .with_body(doc.to_string())
        .create_async()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fixture_key_signs_for_its_published_jwk() {
        let rsa_variants = [
            SigningAlgorithm::Rs384,
            SigningAlgorithm::Rs512,
            SigningAlgorithm::Ps384,
            SigningAlgorithm::Ps512,
        ]
        .map(|alg| rsa_3072_key().with_algorithm(alg));
        for key in [
            rsa_key(),
            rsa_pss_key(),
            rsa_3072_key(),
            ec_key(),
            ec_p384_key(),
            ed25519_key(),
        ]
        .into_iter()
        .chain(rsa_variants)
        {
            let token = sign_id_token(&key, Some(key.kid()), &json!({ "sub": "alice" }));
            let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(key.jwk().clone()).unwrap();
            let decoding = jsonwebtoken::DecodingKey::from_jwk(&jwk).unwrap();
            let mut validation = jsonwebtoken::Validation::new(key.algorithm().to_jsonwebtoken());
            validation.required_spec_claims.clear();
            validation.validate_aud = false;
            jsonwebtoken::decode::<Value>(&token, &decoding, &validation)
                .unwrap_or_else(|e| panic!("{:?}: {e}", key.algorithm()));
        }
    }

    #[test]
    fn logout_token_header_carries_the_given_typ() {
        let claims = logout_token_claims("https://idp", "client", None, Some("sid-1"));
        let token = sign_logout_token(&ec_key(), None, Some("logout+jwt"), &claims);
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!(header.typ.as_deref(), Some("logout+jwt"));
        assert!(header.kid.is_none());
        assert!(claims.get("sub").is_none());
        assert_ne!(
            claims["jti"],
            logout_token_claims("https://idp", "client", None, None)["jti"]
        );
    }

    #[tokio::test]
    async fn fake_idp_serves_discovery_and_jwks() {
        let mut idp = FakeIdp::start(
            &[SigningAlgorithm::EdDsa],
            &jwks(&[ed25519_key()]),
            json!({}),
        )
        .await;
        let http = reqwest::Client::new();
        let get = |url: String| {
            let http = http.clone();
            async move {
                http.get(url)
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()
            }
        };
        let doc = get(format!("{}{DISCOVERY_PATH}", idp.url())).await;
        assert_eq!(doc["issuer"], idp.issuer());
        assert_eq!(doc["jwks_uri"], idp.jwks_url());
        assert_eq!(
            doc["id_token_signing_alg_values_supported"],
            json!(["EdDSA"])
        );
        assert_eq!(get(idp.jwks_url()).await, jwks(&[ed25519_key()]));

        let logout = format!("{}/logout", idp.url());
        idp.set_discovery(json!({ "end_session_endpoint": logout }))
            .await;
        let doc = get(format!("{}{DISCOVERY_PATH}", idp.url())).await;
        assert_eq!(doc["end_session_endpoint"], logout);

        idp.set_jwks(&jwks(&[ec_key()])).await;
        assert_eq!(get(idp.jwks_url()).await, jwks(&[ec_key()]));

        idp.fail_discovery(503).await;
        let status = http
            .get(format!("{}{DISCOVERY_PATH}", idp.url()))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status.as_u16(), 503);
        idp.set_discovery(json!({})).await;
        let doc = get(format!("{}{DISCOVERY_PATH}", idp.url())).await;
        assert_eq!(doc["issuer"], idp.issuer());
    }
}
