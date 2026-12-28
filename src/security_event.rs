//! Forseti's account-deletion notices: RFC 8417 security event tokens pushed per RFC 8935.
//!
//! Remembering `jti`s and acting on the account are up to the caller.

use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::OnceCell;
use url::Url;

use crate::algorithms::SigningAlgorithm;
use crate::discovery::{validate_url, Http};
use crate::jwks::{aud_contains, get_capped, JwksCache, JwksCacheConfig};
use crate::unverified::unverified_payload;
use crate::Error;

/// The RISC event type of a deleted account.
pub const ACCOUNT_PURGED_EVENT: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-purged";

pub(crate) const CONFIGURATION_PATH: &str = "/.well-known/forseti-configuration";

/// The algorithms Forseti signs notices with; independent of the ID-token allow-list.
const ALGORITHMS: &[SigningAlgorithm] = &[SigningAlgorithm::EdDsa, SigningAlgorithm::Es384];

/// Header `typ` values accepted, compared case-insensitively.
const ACCEPTED_TYP: [&str; 2] = ["secevent+jwt", "application/secevent+jwt"];

/// What a notice must match.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SecurityEventConfig {
    /// Forseti's own URL, which its notices carry as `iss`; a trailing slash is ignored.
    pub forseti_url: String,
    /// This client's id, which `aud` must contain.
    pub client_id: String,
    /// The OIDC issuer this app signs in against, compared exactly with `sub_id.iss`.
    ///
    /// It differs from `forseti_url` when Hydra is the OIDC provider.
    pub subject_issuer: String,
    /// Accepts an `http` `forseti_url` on any host, not only loopback; for local container setups.
    pub allow_insecure_http: bool,
}

impl SecurityEventConfig {
    /// A configuration that accepts `http` on loopback hosts only.
    pub fn new(
        forseti_url: impl Into<String>,
        client_id: impl Into<String>,
        subject_issuer: impl Into<String>,
    ) -> Self {
        Self {
            forseti_url: forseti_url.into(),
            client_id: client_id.into(),
            subject_issuer: subject_issuer.into(),
            allow_insecure_http: false,
        }
    }
}

/// An authentic notice addressed to this client.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityEvent {
    /// The account was deleted at Forseti.
    AccountPurged {
        /// The `sub` the app knows from the ID token.
        sub: String,
        /// The notice id, the same on every resend.
        jti: String,
    },
    /// An event type this crate doesn't handle; its subject is not checked.
    ///
    /// Answer 202: RFC 8935 §3 leaves recipients free to ignore such events.
    Other {
        /// The notice id, the same on every resend.
        jti: String,
    },
}

/// Error codes of RFC 8935 §2.4.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SecurityEventErrorCode {
    /// The body is not a security event token, or an event is malformed.
    InvalidRequest,
    /// The signing key or its algorithm is not acceptable.
    InvalidKey,
    /// `iss` is not Forseti's URL.
    InvalidIssuer,
    /// `aud` does not contain the client id.
    InvalidAudience,
    /// The signature does not verify.
    AuthenticationFailed,
    /// The subject belongs to an OIDC issuer other than the configured one.
    AccessDenied,
}

impl SecurityEventErrorCode {
    /// The registered code, as it appears in the response body.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidKey => "invalid_key",
            Self::InvalidIssuer => "invalid_issuer",
            Self::InvalidAudience => "invalid_audience",
            Self::AuthenticationFailed => "authentication_failed",
            Self::AccessDenied => "access_denied",
        }
    }
}

/// A refused notice; serializes to the response body of RFC 8935 §2.3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Rejection {
    /// The error code.
    pub err: SecurityEventErrorCode,
    /// The reason in English, without token contents.
    pub description: &'static str,
}

/// Why a notice was not accepted.
#[derive(Debug, thiserror::Error)]
pub enum SecurityEventError {
    /// The notice is refused: answer 400 with the [`Rejection`] as JSON and
    /// `Content-Language: en`.
    #[error("notice refused: {}: {}", .0.err.name(), .0.description)]
    Rejected(Rejection),
    /// Forseti's configuration or keys could not be fetched or used, so the notice
    /// is undecided: answer 503, Forseti sends it again.
    #[error("notice undecided: {0}")]
    Unavailable(#[source] Error),
}

fn rejected(err: SecurityEventErrorCode, description: &'static str) -> SecurityEventError {
    SecurityEventError::Rejected(Rejection { err, description })
}

#[derive(Deserialize)]
struct ForsetiConfiguration {
    issuer: String,
    webhook_jwks_uri: String,
}

/// Verifies the notices Forseti posts to this app. Cheap to clone.
#[derive(Clone)]
pub struct SecurityEventReceiver {
    http: reqwest::Client,
    config: SecurityEventConfig,
    url: Url,
    jwks: Arc<OnceCell<JwksCache>>,
    connect_failed_at: Arc<Mutex<Option<Instant>>>,
}

impl SecurityEventReceiver {
    /// A receiver for the notices of the Forseti at `config.forseti_url`.
    ///
    /// Makes no request; the first notice fetches Forseti's configuration and keys.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] when `forseti_url` is not an `https` URL, or `http` as
    /// far as `allow_insecure_http` permits.
    pub fn new(http: reqwest::Client, mut config: SecurityEventConfig) -> crate::Result<Self> {
        let url = validate_url(&config.forseti_url, http_policy(&config)).ok_or_else(|| {
            Error::InvalidUrl("Forseti's URL must be https, or http on a loopback host".into())
        })?;
        config.forseti_url = config.forseti_url.trim().trim_end_matches('/').to_owned();
        Ok(Self {
            http,
            config,
            url,
            jwks: Arc::default(),
            connect_failed_at: Arc::default(),
        })
    }

    /// Verifies `notice`, the raw `application/secevent+jwt` request body.
    ///
    /// The header `typ` must be `secevent+jwt` or `application/secevent+jwt`,
    /// case-insensitive, `crit` absent, and `alg` EdDSA or ES384; the key follows the rules of
    /// [`JwksCache::verify`]. `iss` must equal Forseti's URL, `aud` (string or array)
    /// must contain the client id, and `jti` must be a non-empty string. An
    /// account-purged event needs a `sub_id` in the `iss_sub` format whose `iss`
    /// equals the configured OIDC issuer. `exp` and `iat` are not checked, because
    /// Forseti resends one token for 72 hours.
    ///
    /// A resent notice verifies again. Answer it like the first one (RFC 8935 §2).
    ///
    /// # Errors
    ///
    /// [`SecurityEventError::Rejected`] when the notice fails the rules above,
    /// [`SecurityEventError::Unavailable`] when Forseti's configuration or keys
    /// can't be fetched or used, for 15 seconds after such a failure, and for an
    /// unknown `kid` until a fetch confirms that Forseti doesn't publish it.
    pub async fn verify(&self, notice: &str) -> Result<SecurityEvent, SecurityEventError> {
        use SecurityEventErrorCode::{AuthenticationFailed, InvalidKey, InvalidRequest};

        let header = jsonwebtoken::decode_header(notice)
            .map_err(|_| rejected(InvalidRequest, "the body is not a signed JWT"))?;
        if !header
            .typ
            .is_some_and(|typ| ACCEPTED_TYP.iter().any(|t| typ.eq_ignore_ascii_case(t)))
        {
            return Err(rejected(InvalidRequest, "typ is not secevent+jwt"));
        }
        if header.crit.is_some() {
            return Err(rejected(InvalidRequest, "crit is not supported"));
        }
        if !unverified_payload(notice).is_some_and(|claims| claims.is_object()) {
            return Err(rejected(InvalidRequest, "the claims are not a JSON object"));
        }
        if !ALGORITHMS.iter().any(|a| a.to_jsonwebtoken() == header.alg) {
            return Err(rejected(InvalidKey, "alg is not EdDSA or ES384"));
        }

        let jwks = self
            .jwks
            .get_or_try_init(|| self.connect())
            .await
            .map_err(SecurityEventError::Unavailable)?;
        let claims = jwks
            .verify_signature(notice, ALGORITHMS)
            .await
            .map_err(|miss| match miss.error {
                error @ Error::Key(_) if miss.undecided => SecurityEventError::Unavailable(error),
                Error::Key(_) => rejected(InvalidKey, "no key fits the kid and alg"),
                _ => rejected(AuthenticationFailed, "the signature does not verify"),
            })?;
        check_claims(&claims, &self.config)
    }

    /// Disarms the cooldowns after a failed connect and a key fetch, so the next notice fetches.
    #[cfg(any(test, feature = "test-support"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-support")))]
    pub fn reset_cooldown(&self) {
        *self.connect_failed_at.lock() = None;
        if let Some(jwks) = self.jwks.get() {
            jwks.reset_cooldown();
        }
    }

    /// Checks the cooldown under the cell's lock, so callers that waited out a failure see it too.
    async fn connect(&self) -> crate::Result<JwksCache> {
        let limits = JwksCacheConfig::default();
        let failed_at = *self.connect_failed_at.lock();
        if failed_at.is_some_and(|t| t.elapsed() < limits.refetch_cooldown) {
            return Err(Error::Discovery(
                "Forseti's configuration or keys failed to load, in cooldown".into(),
            ));
        }
        let result = self.load(limits).await;
        if result.is_err() {
            *self.connect_failed_at.lock() = Some(Instant::now());
        }
        result
    }

    async fn load(&self, limits: JwksCacheConfig) -> crate::Result<JwksCache> {
        let forseti = &self.config.forseti_url;
        let url = Url::parse(&format!("{forseti}{CONFIGURATION_PATH}"))
            .map_err(|_| Error::InvalidUrl("Forseti's URL does not parse".into()))?;
        let body = get_capped(&self.http, &url, &limits, Error::Discovery).await?;
        let document: ForsetiConfiguration = serde_json::from_slice(&body)
            .map_err(|_| Error::Discovery("malformed Forseti configuration".into()))?;
        if document.issuer != *forseti {
            return Err(Error::Discovery(format!(
                "Forseti's configuration names an issuer other than `{forseti}`"
            )));
        }
        let jwks_uri = validate_url(&document.webhook_jwks_uri, http_policy(&self.config))
            .filter(|uri| uri.origin() == self.url.origin())
            .ok_or_else(|| {
                Error::Discovery("webhook_jwks_uri is not on Forseti's origin".into())
            })?;
        let jwks = JwksCache::new(self.http.clone(), jwks_uri, limits);
        jwks.prime().await?;
        Ok(jwks)
    }
}

fn http_policy(config: &SecurityEventConfig) -> Http {
    if config.allow_insecure_http {
        Http::Any
    } else {
        Http::Loopback
    }
}

fn check_claims(
    claims: &Value,
    config: &SecurityEventConfig,
) -> Result<SecurityEvent, SecurityEventError> {
    use SecurityEventErrorCode::{AccessDenied, InvalidAudience, InvalidIssuer, InvalidRequest};

    if text(claims, "iss") != Some(&config.forseti_url) {
        return Err(rejected(InvalidIssuer, "iss is not Forseti's URL"));
    }
    if !aud_contains(claims.get("aud"), &config.client_id) {
        return Err(rejected(
            InvalidAudience,
            "aud does not contain the client id",
        ));
    }
    let Some(jti) = text(claims, "jti") else {
        return Err(rejected(InvalidRequest, "jti is missing or empty"));
    };
    let Some(events) = claims
        .get("events")
        .and_then(Value::as_object)
        .filter(|events| !events.is_empty() && events.values().all(Value::is_object))
    else {
        return Err(rejected(
            InvalidRequest,
            "events is not an object of event objects",
        ));
    };
    if !events.contains_key(ACCOUNT_PURGED_EVENT) {
        return Ok(SecurityEvent::Other { jti: jti.into() });
    }

    let Some(sub_id) = claims
        .get("sub_id")
        .filter(|sub_id| text(sub_id, "format") == Some("iss_sub"))
    else {
        return Err(rejected(
            InvalidRequest,
            "sub_id is missing or not in the iss_sub format",
        ));
    };
    let (Some(iss), Some(sub)) = (text(sub_id, "iss"), text(sub_id, "sub")) else {
        return Err(rejected(InvalidRequest, "sub_id has no iss or no sub"));
    };
    if iss != config.subject_issuer {
        return Err(rejected(
            AccessDenied,
            "sub_id.iss is not the issuer this client signs in against",
        ));
    }
    Ok(SecurityEvent::AccountPurged {
        sub: sub.into(),
        jti: jti.into(),
    })
}

/// The member `name` when it is a non-empty string.
fn text<'a>(object: &'a Value, name: &str) -> Option<&'a str> {
    object.get(name)?.as_str().filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        account_purged_claims, ec_p384_key, ed25519_key, id_token_claims, jwks,
        logout_token_claims, mount_forseti, rsa_key, sign_id_token, sign_logout_token,
        sign_security_event, unix_now, FakeIdp, FixtureKey, WEBHOOK_JWKS_PATH,
    };
    use crate::unverified::{unverified_header, JWT_BASE64};
    use base64::Engine as _;
    use serde_json::json;
    use SecurityEventErrorCode::{
        AccessDenied, AuthenticationFailed, InvalidAudience, InvalidIssuer, InvalidKey,
        InvalidRequest,
    };

    const CLIENT_ID: &str = "client-1";
    const SUB: &str = "user-1";

    async fn forseti(keys: &[FixtureKey]) -> FakeIdp {
        let mut idp = FakeIdp::start(&[SigningAlgorithm::Rs256], &jwks(&[]), json!({})).await;
        idp.serve_forseti(&jwks(keys)).await;
        idp
    }

    fn oidc_issuer(forseti_url: &str) -> String {
        format!("{forseti_url}/hydra")
    }

    fn receiver(forseti_url: &str) -> SecurityEventReceiver {
        let config = SecurityEventConfig::new(forseti_url, CLIENT_ID, oidc_issuer(forseti_url));
        SecurityEventReceiver::new(reqwest::Client::new(), config).unwrap()
    }

    fn claims(forseti_url: &str) -> Value {
        account_purged_claims(forseti_url, CLIENT_ID, &oidc_issuer(forseti_url), SUB)
    }

    fn purged(claims: &Value) -> SecurityEvent {
        SecurityEvent::AccountPurged {
            sub: SUB.into(),
            jti: claims["jti"].as_str().unwrap().into(),
        }
    }

    fn code(result: Result<SecurityEvent, SecurityEventError>) -> SecurityEventErrorCode {
        match result {
            Err(SecurityEventError::Rejected(rejection)) => rejection.err,
            other => panic!("not rejected: {other:?}"),
        }
    }

    fn unavailable(result: &Result<SecurityEvent, SecurityEventError>) -> bool {
        matches!(result, Err(SecurityEventError::Unavailable(_)))
    }

    /// The code for a correctly signed notice whose claims `change` altered.
    async fn code_for(change: impl FnOnce(&mut Value)) -> SecurityEventErrorCode {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let mut claims = claims(&idp.url());
        change(&mut claims);
        let notice = sign_security_event(&key, &claims);
        code(receiver(&idp.url()).verify(&notice).await)
    }

    #[tokio::test]
    async fn eddsa_and_es384_notices_verify() {
        for key in [ed25519_key(), ec_p384_key()] {
            let idp = forseti(&[ed25519_key(), ec_p384_key()]).await;
            let receiver = receiver(&idp.url());
            let claims = claims(&idp.url());
            let notice = sign_security_event(&key, &claims);
            assert_eq!(receiver.verify(&notice).await.unwrap(), purged(&claims));
            assert_eq!(
                receiver.verify(&notice).await.unwrap(),
                purged(&claims),
                "a resend verifies like the first delivery"
            );
        }
    }

    #[tokio::test]
    async fn notices_signed_by_forseti_verify() {
        for fixture in [
            include_str!("../tests/fixtures/forseti/eddsa.json"),
            include_str!("../tests/fixtures/forseti/es384.json"),
        ] {
            let fixture: Value = serde_json::from_str(fixture).unwrap();
            let field = |name: &str| fixture[name].as_str().unwrap();
            let forseti_url = field("forseti_url");
            let configuration = json!({
                "issuer": forseti_url,
                "webhook_jwks_uri": format!("{forseti_url}{WEBHOOK_JWKS_PATH}"),
            });
            let mut server = mockito::Server::new_async().await;
            for (path, body) in [
                (CONFIGURATION_PATH, &configuration),
                (WEBHOOK_JWKS_PATH, &fixture["jwks"]),
            ] {
                let mock = server.mock("GET", path).with_body(body.to_string());
                mock.create_async().await;
            }
            // The notice names a fixed Forseti URL, so the test server stands in as its HTTP proxy.
            let http = reqwest::Client::builder()
                .proxy(reqwest::Proxy::http(server.url()).unwrap())
                .build()
                .unwrap();
            let mut config =
                SecurityEventConfig::new(forseti_url, field("client_id"), field("oidc_issuer"));
            config.allow_insecure_http = true;
            let receiver = SecurityEventReceiver::new(http, config).unwrap();
            assert_eq!(
                receiver.verify(field("notice")).await.unwrap(),
                SecurityEvent::AccountPurged {
                    sub: field("sub").into(),
                    jti: field("jti").into(),
                }
            );
        }
    }

    #[tokio::test]
    async fn typ_spelling_aud_array_and_an_untrimmed_url_are_accepted() {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let mut claims = claims(&idp.url());
        claims["aud"] = json!(["another-client", CLIENT_ID]);
        let notice = sign_logout_token(
            &key,
            Some(key.kid()),
            Some("application/SecEvent+JWT"),
            &claims,
        );
        let config = SecurityEventConfig::new(
            format!(" {}/\n", idp.url()),
            CLIENT_ID,
            oidc_issuer(&idp.url()),
        );
        let receiver = SecurityEventReceiver::new(reqwest::Client::new(), config).unwrap();
        assert_eq!(receiver.verify(&notice).await.unwrap(), purged(&claims));
    }

    #[tokio::test]
    async fn an_old_iat_and_a_past_exp_are_accepted() {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let mut claims = claims(&idp.url());
        claims["iat"] = json!(unix_now() - 72 * 3600);
        claims["exp"] = json!(unix_now() - 3600);
        let notice = sign_security_event(&key, &claims);
        assert_eq!(
            receiver(&idp.url()).verify(&notice).await.unwrap(),
            purged(&claims)
        );
    }

    #[tokio::test]
    async fn invalid_request_for_a_body_that_is_not_a_notice() {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let receiver = receiver(&idp.url());
        let claims = claims(&idp.url());
        for body in [
            String::new(),
            "{\"set\":\"x\"}".into(),
            sign_logout_token(&key, Some(key.kid()), None, &claims),
            sign_logout_token(&key, Some(key.kid()), Some("JWT"), &claims),
            sign_security_event(&key, &json!(["not", "an", "object"])),
        ] {
            assert_eq!(code(receiver.verify(&body).await), InvalidRequest, "{body}");
        }
    }

    #[tokio::test]
    async fn invalid_request_for_a_crit_header() {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let notice = sign_security_event(&key, &claims(&idp.url()));
        let mut header = unverified_header(&notice).unwrap();
        header["crit"] = json!(["b64"]);
        let (_, rest) = notice.split_once('.').unwrap();
        let notice = format!("{}.{rest}", JWT_BASE64.encode(header.to_string()));
        assert_eq!(
            code(receiver(&idp.url()).verify(&notice).await),
            InvalidRequest
        );
    }

    #[tokio::test]
    async fn invalid_request_for_malformed_claims() {
        for (name, value) in [
            ("jti", json!(null)),
            ("jti", json!("")),
            ("events", json!(null)),
            ("events", json!({})),
            ("events", json!({ ACCOUNT_PURGED_EVENT: "x" })),
            ("sub_id", json!(null)),
            ("sub_id", json!({ "format": "opaque", "id": SUB })),
            ("sub_id", json!({ "format": "iss_sub", "sub": SUB })),
        ] {
            let got = code_for(|claims| claims[name] = value.clone()).await;
            assert_eq!(got, InvalidRequest, "{name}: {value}");
        }
        assert_eq!(
            code_for(|claims| claims["sub_id"]["sub"] = json!("")).await,
            InvalidRequest
        );
    }

    #[tokio::test]
    async fn invalid_request_for_the_subject_type_shape() {
        let got = code_for(|claims| {
            let mut subject = claims.as_object_mut().unwrap().remove("sub_id").unwrap();
            subject.as_object_mut().unwrap().remove("format");
            subject["subject_type"] = json!("iss-sub");
            claims["events"][ACCOUNT_PURGED_EVENT] = json!({ "subject": subject });
        })
        .await;
        assert_eq!(got, InvalidRequest);
    }

    #[tokio::test]
    async fn invalid_key_for_an_unfit_key() {
        let key = ed25519_key();
        let mut mislabelled = ec_p384_key().with_kid("mislabelled");
        let signer = mislabelled.clone();
        mislabelled = mislabelled.with_algorithm(SigningAlgorithm::Es256);
        let idp = forseti(&[key, mislabelled, rsa_key()]).await;
        let receiver = receiver(&idp.url());
        let claims = claims(&idp.url());
        for (why, signer) in [
            ("the key states another alg", signer),
            ("alg not used for notices", rsa_key()),
        ] {
            let notice = sign_security_event(&signer, &claims);
            assert_eq!(code(receiver.verify(&notice).await), InvalidKey, "{why}");
        }
    }

    #[tokio::test]
    async fn invalid_key_for_a_kid_once_a_fetch_confirms_it_is_absent() {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let receiver = receiver(&idp.url());
        let claims = claims(&idp.url());
        let unknown = sign_security_event(&key.with_kid("other"), &claims);
        assert!(
            unavailable(&receiver.verify(&unknown).await),
            "the cooldown of the first fetch holds back the refetch"
        );
        receiver.reset_cooldown();
        assert_eq!(code(receiver.verify(&unknown).await), InvalidKey);
        assert_eq!(code(receiver.verify(&unknown).await), InvalidKey);
    }

    #[tokio::test]
    async fn invalid_key_without_a_kid_when_several_keys_fit() {
        let key = ed25519_key();
        let idp = forseti(&[key.clone(), key.clone().with_kid("second")]).await;
        let notice = sign_logout_token(&key, None, Some("secevent+jwt"), &claims(&idp.url()));
        assert_eq!(code(receiver(&idp.url()).verify(&notice).await), InvalidKey);
    }

    #[tokio::test]
    async fn invalid_issuer_for_another_iss() {
        for iss in [json!("https://other.example"), json!(null)] {
            assert_eq!(code_for(|c| c["iss"] = iss).await, InvalidIssuer);
        }
        let got = code_for(|c| c["iss"] = json!(format!("{}/", c["iss"].as_str().unwrap()))).await;
        assert_eq!(got, InvalidIssuer);
    }

    #[tokio::test]
    async fn invalid_audience_for_another_client() {
        for aud in [json!("other"), json!(["other"]), json!(null)] {
            assert_eq!(code_for(|c| c["aud"] = aud).await, InvalidAudience);
        }
    }

    #[tokio::test]
    async fn authentication_failed_for_a_bad_signature() {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let url = idp.url();
        let notice = sign_security_event(&key, &claims(&url));
        let other = sign_security_event(&key, &claims(&url));
        let (signed, _) = notice.rsplit_once('.').unwrap();
        let (_, signature) = other.rsplit_once('.').unwrap();
        let forged = format!("{signed}.{signature}");
        assert_eq!(
            code(receiver(&url).verify(&forged).await),
            AuthenticationFailed
        );
    }

    #[tokio::test]
    async fn access_denied_for_a_subject_of_another_issuer() {
        for change in [
            |iss: &str| iss.trim_end_matches("/hydra").to_owned(),
            |iss: &str| format!("{iss}/"),
        ] {
            let got = code_for(|claims| {
                let iss = change(claims["sub_id"]["iss"].as_str().unwrap());
                claims["sub_id"]["iss"] = json!(iss);
            })
            .await;
            assert_eq!(got, AccessDenied);
        }
    }

    #[tokio::test]
    async fn id_and_logout_tokens_are_refused_even_under_the_notice_key() {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let url = idp.url();
        let receiver = receiver(&url);
        let id_token = id_token_claims(&url, CLIENT_ID, SUB, "n");
        let logout_token = logout_token_claims(&url, CLIENT_ID, Some(SUB), None);
        for token in [
            sign_id_token(&key, Some(key.kid()), &id_token),
            sign_logout_token(&key, Some(key.kid()), Some("logout+jwt"), &logout_token),
        ] {
            assert_eq!(code(receiver.verify(&token).await), InvalidRequest);
        }
    }

    #[tokio::test]
    async fn another_event_type_is_reported_without_a_subject() {
        let key = ed25519_key();
        let idp = forseti(std::slice::from_ref(&key)).await;
        let mut claims = claims(&idp.url());
        claims["events"] =
            json!({ "https://schemas.openid.net/secevent/ssf/event-type/verification": {} });
        claims["sub_id"] = json!({ "format": "opaque", "id": "stream-1" });
        let notice = sign_security_event(&key, &claims);
        assert_eq!(
            receiver(&idp.url()).verify(&notice).await.unwrap(),
            SecurityEvent::Other {
                jti: claims["jti"].as_str().unwrap().into()
            }
        );
    }

    #[tokio::test]
    async fn a_rotated_key_is_fetched_on_its_unknown_kid() {
        let (old, new) = (ed25519_key(), ec_p384_key());
        let mut idp = forseti(std::slice::from_ref(&old)).await;
        let url = idp.url();
        let receiver = receiver(&url);
        let first = sign_security_event(&old, &claims(&url));
        receiver.verify(&first).await.unwrap();

        idp.serve_forseti(&jwks(std::slice::from_ref(&new))).await;
        receiver.reset_cooldown();
        let rotated = sign_security_event(&new, &claims(&url));
        receiver.verify(&rotated).await.unwrap();
        receiver.reset_cooldown();
        assert_eq!(code(receiver.verify(&first).await), InvalidKey);
    }

    #[tokio::test]
    async fn an_unknown_kid_is_undecided_while_the_refetch_fails() {
        let (old, new) = (ed25519_key(), ec_p384_key());
        let mut idp = forseti(std::slice::from_ref(&old)).await;
        let url = idp.url();
        let receiver = receiver(&url);
        let known = sign_security_event(&old, &claims(&url));
        let rotated = sign_security_event(&new, &claims(&url));
        receiver.verify(&known).await.unwrap();

        idp.fail_forseti(503).await;
        receiver.reset_cooldown();
        assert!(unavailable(&receiver.verify(&rotated).await));
        assert!(
            unavailable(&receiver.verify(&rotated).await),
            "undecided within the cooldown too"
        );
        receiver.verify(&known).await.unwrap();

        idp.serve_forseti(&jwks(&[old, new])).await;
        receiver.reset_cooldown();
        receiver.verify(&rotated).await.unwrap();
    }

    #[tokio::test]
    async fn an_unreachable_forseti_is_retried_on_the_next_notice() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let url = format!("http://127.0.0.1:{port}");
        let key = ed25519_key();
        let receiver = receiver(&url);
        let claims = claims(&url);
        let notice = sign_security_event(&key, &claims);
        let refused = receiver.verify(&notice).await;
        assert!(
            matches!(
                refused,
                Err(SecurityEventError::Unavailable(Error::Http(_)))
            ),
            "{refused:?}"
        );

        let mut server = mockito::Server::new_with_opts_async(mockito::ServerOpts {
            port,
            ..Default::default()
        })
        .await;
        let _mocks = mount_forseti(&mut server, &jwks(std::slice::from_ref(&key))).await;
        assert!(
            unavailable(&receiver.verify(&notice).await),
            "within the cooldown"
        );
        receiver.reset_cooldown();
        assert_eq!(receiver.verify(&notice).await.unwrap(), purged(&claims));
    }

    #[tokio::test]
    async fn waiting_notices_share_one_failed_connect() {
        let mut server = mockito::Server::new_async().await;
        let configuration = server
            .mock("GET", CONFIGURATION_PATH)
            .with_status(503)
            .expect(1)
            .create_async()
            .await;
        let receiver = receiver(&server.url());
        let notice = sign_security_event(&ed25519_key(), &claims(&server.url()));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (receiver, notice) = (receiver.clone(), notice.clone());
            tasks.spawn(async move { receiver.verify(&notice).await });
        }
        for result in tasks.join_all().await {
            assert!(unavailable(&result), "{result:?}");
        }
        configuration.assert_async().await;
    }

    #[tokio::test]
    async fn the_configuration_must_name_forseti_and_keys_on_its_origin() {
        let key = ed25519_key();
        let mut idp = FakeIdp::start(
            &[SigningAlgorithm::EdDsa],
            &jwks(std::slice::from_ref(&key)),
            json!({}),
        )
        .await;
        let url = idp.url();
        let notice = sign_security_event(&key, &claims(&url));
        let other_origin = idp.jwks_url().replace("127.0.0.1", "localhost");
        assert_ne!(other_origin, idp.jwks_url());
        let served = reqwest::get(&other_origin).await.unwrap();
        assert!(
            served.status().is_success(),
            "only the origin check refuses it"
        );
        for (issuer, jwks_uri, accepted) in [
            (url.clone(), idp.jwks_url(), true),
            ("https://other.example".into(), idp.jwks_url(), false),
            (url.clone(), other_origin, false),
        ] {
            let document = json!({ "issuer": issuer, "webhook_jwks_uri": jwks_uri });
            let mock = idp
                .server()
                .mock("GET", CONFIGURATION_PATH)
                .with_body(document.to_string())
                .create_async()
                .await;
            let result = receiver(&url).verify(&notice).await;
            assert_eq!(result.is_ok(), accepted, "{document}: {result:?}");
            let refused = matches!(
                result,
                Err(SecurityEventError::Unavailable(Error::Discovery(_)))
            );
            assert_eq!(refused, !accepted, "{document}: {result:?}");
            mock.remove_async().await;
        }
    }

    #[test]
    fn http_is_accepted_on_loopback_or_when_opted_in() {
        let build = |url: &str, allow_insecure_http| {
            let mut config = SecurityEventConfig::new(url, CLIENT_ID, "https://idp.example");
            config.allow_insecure_http = allow_insecure_http;
            SecurityEventReceiver::new(reqwest::Client::new(), config).is_ok()
        };
        assert!(build("https://forseti.example", false));
        assert!(build("http://127.0.0.1:3000", false));
        assert!(!build("http://forseti.example", false));
        assert!(build("http://forseti.example", true));
        assert!(!build("forseti.example", true));
    }

    #[test]
    fn a_rejection_serializes_to_the_response_body() {
        for code in [
            InvalidRequest,
            InvalidKey,
            InvalidIssuer,
            InvalidAudience,
            AuthenticationFailed,
            AccessDenied,
        ] {
            let rejection = Rejection {
                err: code,
                description: "why",
            };
            assert_eq!(
                serde_json::to_value(&rejection).unwrap(),
                json!({ "err": code.name(), "description": "why" })
            );
        }
    }
}
