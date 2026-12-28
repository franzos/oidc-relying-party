//! JWKS cache with strict key selection.
//!
//! One key set per provider, refreshed after its TTL and on an unknown `kid`. A
//! failed refresh keeps the previous set, so known keys keep verifying while the
//! IdP recovers, up to `max_stale` past the TTL when that is set. One refresh
//! runs at a time and at most one fetch attempt runs per cooldown; a `kid` still
//! unknown after a fresh fetch is cached as negative, so forged kids don't cause
//! a fetch per request.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, DecodingKey, Validation};
use parking_lot::{Mutex, RwLock};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use url::Url;

use crate::algorithms::{SigningAlgorithm, ASYMMETRIC_ALGORITHMS};
use crate::unverified::JWT_BASE64;
use crate::{Error, Result};

/// An Ed25519 public key is 32 bytes, 43 unpadded base64url characters.
const ED25519_X_LEN: usize = 43;

/// The map holds at most one entry (cleared on each successful fetch, one insert
/// after); the cap bounds it if that ever stops holding.
const NEGATIVE_KID_CAPACITY: usize = 64;

/// Tuning for [`JwksCache`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct JwksCacheConfig {
    /// How long a fetched key set is used before it is refreshed.
    pub ttl: Duration,
    /// Lower bound applied to `ttl`, so a misconfigured TTL can't refetch on every request.
    pub min_ttl: Duration,
    /// Largest JWKS response body accepted, in bytes.
    pub max_body_bytes: usize,
    /// Timeout for one JWKS request.
    pub fetch_timeout: Duration,
    /// Minimum time between two fetch attempts, successful or not.
    pub refetch_cooldown: Duration,
    /// How long a `kid` absent from a fresh fetch is refused without fetching again.
    pub negative_kid_ttl: Duration,
    /// Smallest RSA modulus a key may have, in bits (RFC 7518 §3.3 sets 2048).
    pub min_rsa_bits: usize,
    /// How long past `ttl` a key set stays in use while refreshes fail; `None` is unbounded.
    pub max_stale: Option<Duration>,
}

impl Default for JwksCacheConfig {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(24 * 60 * 60),
            min_ttl: Duration::from_secs(60),
            max_body_bytes: 1 << 20,
            fetch_timeout: Duration::from_secs(5),
            refetch_cooldown: Duration::from_secs(15),
            negative_kid_ttl: Duration::from_secs(30),
            min_rsa_bits: 2048,
            max_stale: None,
        }
    }
}

/// Claim policy applied after the signature verifies.
///
/// `nbf` is always checked when present. `iss` is always required and must equal
/// `issuer`; `aud` is required and must contain one of `audience` unless
/// `skip_audience_check` is set.
#[derive(Clone, Debug)]
pub struct TokenPolicy {
    /// Expected `iss`.
    pub issuer: String,
    /// Accepted `aud` values; empty is refused unless `skip_audience_check` is set.
    pub audience: Vec<String>,
    /// Claims that must be present and non-null, on top of `iss` and `aud`.
    pub required_claims: Vec<String>,
    /// Whether `exp` is checked when present.
    pub validate_exp: bool,
    /// Clock-skew tolerance on `exp` and `nbf`, in seconds.
    pub leeway: u64,
    /// Refuses tokens shaped like an ID token for this `client_id`: a `nonce` or
    /// `at_hash` claim, or `aud` naming it.
    ///
    /// An ID token and an access token from the same OP can share key, issuer and
    /// algorithm and differ only in these claims. The value is the RP's own login
    /// `client_id`.
    pub refuse_id_token_shape: Option<String>,
    /// Allows an empty `audience`, which leaves `aud` unchecked.
    ///
    /// RFC 9700 §4.10.2 requires audience-restricted access tokens; this is the
    /// explicit opt-out.
    pub skip_audience_check: bool,
}

impl TokenPolicy {
    /// Requires `exp`, checks it with 60 seconds of leeway, and accepts one audience.
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: vec![audience.into()],
            required_claims: vec!["exp".into()],
            validate_exp: true,
            leeway: 60,
            refuse_id_token_shape: None,
            skip_audience_check: false,
        }
    }

    fn validation(&self, alg: SigningAlgorithm) -> Validation {
        let mut validation = Validation::new(alg.to_jsonwebtoken());
        validation.set_issuer(&[&self.issuer]);
        let mut required: Vec<&str> = self.required_claims.iter().map(String::as_str).collect();
        // jsonwebtoken only compares `iss` and `aud` when the token carries them.
        required.push("iss");
        if self.audience.is_empty() {
            validation.validate_aud = false;
        } else {
            validation.set_audience(&self.audience);
            required.push("aud");
        }
        validation.set_required_spec_claims(&required);
        validation.validate_exp = self.validate_exp;
        validation.validate_nbf = true;
        validation.leeway = self.leeway;
        validation
    }
}

/// One JWK as parsed for `jsonwebtoken`, with its JSON kept for other verifiers.
#[derive(Debug)]
struct CachedKey {
    jwk: Jwk,
    raw: serde_json::Value,
}

struct Snapshot {
    keys: Vec<Arc<CachedKey>>,
    fetched_at: Instant,
}

impl Snapshot {
    fn has_kid(&self, kid: &str) -> bool {
        self.keys
            .iter()
            .any(|k| k.jwk.common.key_id.as_deref() == Some(kid))
    }
}

/// The key that verifies a token, and the algorithm it verifies with.
#[derive(Clone, Debug)]
pub(crate) struct MatchedKey {
    key: Arc<CachedKey>,
    pub(crate) algorithm: SigningAlgorithm,
}

impl MatchedKey {
    /// The JWK exactly as the IdP published it.
    pub(crate) fn jwk(&self) -> &serde_json::Value {
        &self.key.raw
    }

    fn decode(&self, token: &str, validation: &Validation) -> Result<serde_json::Value> {
        let key = DecodingKey::from_jwk(&self.key.jwk)
            .map_err(|e| Error::Key(format!("unusable JWK: {e}")))?;
        Ok(decode(token, &key, validation)
            .map_err(decode_error)?
            .claims)
    }
}

/// Why no key was found for a token.
#[derive(Debug)]
pub(crate) struct KeyMiss {
    pub(crate) error: Error,
    /// The set can't settle it: it isn't usable, or no fetch has confirmed that the `kid` is absent.
    pub(crate) undecided: bool,
}

impl From<Error> for KeyMiss {
    fn from(error: Error) -> Self {
        Self {
            error,
            undecided: false,
        }
    }
}

/// A provider's JWKS, fetched lazily and cached. Cheap to clone.
#[derive(Clone)]
pub struct JwksCache {
    inner: Arc<Inner>,
}

/// Where keys are fetched from; `stale` until a fetch from `uri` has been stored.
struct Source {
    uri: Url,
    stale: bool,
}

struct Inner {
    http: reqwest::Client,
    source: Mutex<Source>,
    config: JwksCacheConfig,
    snapshot: RwLock<Option<Arc<Snapshot>>>,
    fetch_lock: tokio::sync::Mutex<()>,
    last_fetch_attempt: Mutex<Option<Instant>>,
    /// kid -> expiry of its negative entry.
    negative_kids: Mutex<HashMap<String, Instant>>,
}

impl JwksCache {
    /// An empty cache for `jwks_uri`; the first verification or [`Self::prime`] fetches.
    ///
    /// A `ttl` below `min_ttl` is raised to `min_ttl`.
    pub fn new(http: reqwest::Client, jwks_uri: Url, mut config: JwksCacheConfig) -> Self {
        if config.ttl < config.min_ttl {
            tracing::warn!(
                configured_secs = config.ttl.as_secs(),
                floor_secs = config.min_ttl.as_secs(),
                url = %jwks_uri,
                "JWKS cache TTL below its floor, using the floor",
            );
            config.ttl = config.min_ttl;
        }
        Self {
            inner: Arc::new(Inner {
                http,
                source: Mutex::new(Source {
                    uri: jwks_uri,
                    stale: false,
                }),
                config,
                snapshot: RwLock::new(None),
                fetch_lock: tokio::sync::Mutex::new(()),
                last_fetch_attempt: Mutex::new(None),
                negative_kids: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Fetches the key set now, ignoring TTL and cooldown.
    ///
    /// # Errors
    ///
    /// [`Error::Http`] when the request fails, [`Error::Jwks`] for a non-success
    /// status, an oversized body or a body that is not a JWKS.
    pub async fn prime(&self) -> Result<()> {
        let cache = self.clone();
        detached(async move {
            let _guard = cache.inner.fetch_lock.lock().await;
            cache.fetch().await.map(drop)
        })
        .await?
    }

    /// The URL keys are fetched from.
    pub(crate) fn jwks_uri(&self) -> Url {
        self.inner.source.lock().uri.clone()
    }

    /// Points the cache at `uri`. The current key set stays in use until the
    /// next check, which fetches from the new URL; an equal URL changes nothing.
    pub(crate) fn set_jwks_uri(&self, uri: Url) {
        let mut source = self.inner.source.lock();
        if source.uri == uri {
            return;
        }
        source.uri = uri;
        source.stale = true;
        drop(source);
        self.inner.negative_kids.lock().clear();
        *self.inner.last_fetch_attempt.lock() = None;
    }

    /// Verifies `token`'s signature against the provider's keys and applies `policy`.
    ///
    /// The header `alg` must be in `allowed` before any key is looked up. With a
    /// `kid`, the key with that `kid` must fit the algorithm; without one, exactly
    /// one key in the set may fit (OIDC Core 10.1).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidToken`] for a malformed token, a disallowed `alg` or a bad
    /// signature, [`Error::Key`] when no key fits, [`Error::Claims`] when the
    /// claims fail `policy` or don't deserialize into `T`.
    pub async fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        policy: &TokenPolicy,
        allowed: &[SigningAlgorithm],
    ) -> Result<T> {
        if policy.audience.is_empty() && !policy.skip_audience_check {
            return Err(Error::Claims(
                "empty audience without skip_audience_check".into(),
            ));
        }
        let matched = self.key_for_token(token, allowed).await?;
        let claims = matched.decode(token, &policy.validation(matched.algorithm))?;
        if let Some(missing) = policy.required_claims.iter().find(|c| {
            claims
                .get(c.as_str())
                .is_none_or(serde_json::Value::is_null)
        }) {
            return Err(Error::Claims(format!("missing required claim `{missing}`")));
        }
        if let Some(client_id) = &policy.refuse_id_token_shape {
            if claims.get("nonce").is_some()
                || claims.get("at_hash").is_some()
                || aud_contains(claims.get("aud"), client_id)
            {
                return Err(Error::Claims("token has the shape of an ID token".into()));
            }
        }
        serde_json::from_value(claims)
            .map_err(|_| Error::Claims("claims do not have the expected shape".into()))
    }

    /// The claims of `token` once its signature verifies; no claim is checked.
    pub(crate) async fn verify_signature(
        &self,
        token: &str,
        allowed: &[SigningAlgorithm],
    ) -> std::result::Result<serde_json::Value, KeyMiss> {
        let matched = self.find_key(token, allowed).await?;
        let mut validation = Validation::new(matched.algorithm.to_jsonwebtoken());
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        Ok(matched.decode(token, &validation)?)
    }

    /// The key that verifies `token`, refreshing the set when the rules allow it.
    pub(crate) async fn key_for_token(
        &self,
        token: &str,
        allowed: &[SigningAlgorithm],
    ) -> Result<MatchedKey> {
        self.find_key(token, allowed)
            .await
            .map_err(|miss| miss.error)
    }

    async fn find_key(
        &self,
        token: &str,
        allowed: &[SigningAlgorithm],
    ) -> std::result::Result<MatchedKey, KeyMiss> {
        let header = decode_header(token)
            .map_err(|_| Error::InvalidToken("malformed JOSE header".into()))?;
        let algorithm = ASYMMETRIC_ALGORITHMS
            .iter()
            .copied()
            .find(|a| a.to_jsonwebtoken() == header.alg)
            .filter(|a| allowed.contains(a))
            .ok_or_else(|| {
                Error::InvalidToken(format!("signing algorithm {:?} not allowed", header.alg))
            })?;
        let kid = header.kid.as_deref();
        self.refresh(kid).await;
        let unusable = |reason: &str| KeyMiss {
            error: Error::Key(reason.into()),
            undecided: true,
        };
        let snapshot = self
            .snapshot()
            .ok_or_else(|| unusable("no JWKS available"))?;
        if self.past_max_stale(&snapshot) {
            return Err(unusable("JWKS is past its max_stale limit"));
        }
        match select(
            &snapshot.keys,
            kid,
            algorithm,
            self.inner.config.min_rsa_bits,
        ) {
            Some(key) => Ok(MatchedKey {
                key: Arc::clone(key),
                algorithm,
            }),
            None => {
                tracing::debug!(kid, alg = algorithm.name(), "no JWK fits the token");
                let error = Error::Key(match kid {
                    Some(kid) if snapshot.has_kid(kid) => {
                        format!("the key named by kid does not fit {}", algorithm.name())
                    }
                    Some(_) => "no key matches the token's kid".into(),
                    None => format!("no kid and not exactly one key fits {}", algorithm.name()),
                });
                let undecided =
                    kid.is_some_and(|kid| !snapshot.has_kid(kid) && !self.negative_kid_fresh(kid));
                Err(KeyMiss { error, undecided })
            }
        }
    }

    fn snapshot(&self) -> Option<Arc<Snapshot>> {
        self.inner.snapshot.read().clone()
    }

    fn past_max_stale(&self, snapshot: &Snapshot) -> bool {
        let config = &self.inner.config;
        config
            .max_stale
            .is_some_and(|max| snapshot.fetched_at.elapsed() > config.ttl.saturating_add(max))
    }

    /// One caller fetches; the others wait on `fetch_lock`, then re-check and find
    /// the fresh set, the negative entry or the cooldown.
    async fn refresh(&self, kid: Option<&str>) {
        if !self.needs_fetch(kid) {
            return;
        }
        let cache = self.clone();
        let kid = kid.map(str::to_owned);
        let refresh = detached(async move { cache.refresh_locked(kid.as_deref()).await });
        if let Err(err) = refresh.await {
            tracing::warn!(error = %err, "JWKS refresh failed");
        }
    }

    async fn refresh_locked(&self, kid: Option<&str>) {
        let _guard = self.inner.fetch_lock.lock().await;
        if !self.needs_fetch(kid) {
            return;
        }
        match self.fetch().await {
            Ok(snapshot) => {
                if let Some(kid) = kid.filter(|kid| !snapshot.has_kid(kid)) {
                    self.remember_negative_kid(kid);
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, url = %self.jwks_uri(), "JWKS fetch failed");
            }
        }
    }

    fn needs_fetch(&self, kid: Option<&str>) -> bool {
        if kid.is_some_and(|kid| self.negative_kid_fresh(kid)) {
            return false;
        }
        let stale = self.inner.source.lock().stale
            || self.snapshot().is_none_or(|s| {
                s.fetched_at.elapsed() > self.inner.config.ttl || kid.is_some_and(|k| !s.has_kid(k))
            });
        stale && !self.in_cooldown()
    }

    fn in_cooldown(&self) -> bool {
        self.inner
            .last_fetch_attempt
            .lock()
            .is_some_and(|t| t.elapsed() < self.inner.config.refetch_cooldown)
    }

    fn negative_kid_fresh(&self, kid: &str) -> bool {
        let mut map = self.inner.negative_kids.lock();
        match map.get(kid) {
            Some(&expires_at) if expires_at > Instant::now() => true,
            Some(_) => {
                map.remove(kid);
                false
            }
            None => false,
        }
    }

    fn remember_negative_kid(&self, kid: &str) {
        let mut map = self.inner.negative_kids.lock();
        if map.len() >= NEGATIVE_KID_CAPACITY {
            map.clear();
        }
        map.insert(
            kid.to_owned(),
            Instant::now() + self.inner.config.negative_kid_ttl,
        );
    }

    /// Callers hold `fetch_lock`.
    async fn fetch(&self) -> Result<Arc<Snapshot>> {
        *self.inner.last_fetch_attempt.lock() = Some(Instant::now());
        let uri = self.jwks_uri();
        let body = get_capped(&self.inner.http, &uri, &self.inner.config, Error::Jwks).await?;
        self.store(&body, Some(&uri))
    }

    /// `fetched_from` is the URL the body came from; a set fetched from a URL the
    /// cache has since moved away from leaves it stale so the next check refetches.
    fn store(&self, body: &[u8], fetched_from: Option<&Url>) -> Result<Arc<Snapshot>> {
        let snapshot = Arc::new(parse_jwks(body)?);
        *self.inner.snapshot.write() = Some(Arc::clone(&snapshot));
        // Negatives from the previous set may be stale against a rotated one.
        self.inner.negative_kids.lock().clear();
        let mut source = self.inner.source.lock();
        if fetched_from.is_none_or(|uri| *uri == source.uri) {
            source.stale = false;
        }
        Ok(snapshot)
    }

    /// Loads `json` as the current key set without a network call.
    ///
    /// # Errors
    ///
    /// [`Error::Jwks`] when `json` is not a JWKS.
    #[cfg(any(test, feature = "test-support"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-support")))]
    pub fn prime_raw(&self, json: &str) -> Result<()> {
        self.store(json.as_bytes(), None).map(drop)
    }

    /// Disarms the refetch cooldown so the next miss fetches.
    #[cfg(any(test, feature = "test-support"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-support")))]
    pub fn reset_cooldown(&self) {
        *self.inner.last_fetch_attempt.lock() = None;
    }
}

/// Spawned, because a fetch cancelled with its caller leaves the cooldown armed and nothing fetched.
async fn detached<T: Send + 'static>(
    task: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T> {
    tokio::spawn(task)
        .await
        .map_err(|e| Error::Jwks(format!("JWKS fetch task ended early: {e}")))
}

/// GETs `uri` within `config`'s timeout and body cap; `refuse` wraps what is wrong with the response.
pub(crate) async fn get_capped(
    http: &reqwest::Client,
    uri: &Url,
    config: &JwksCacheConfig,
    refuse: fn(String) -> Error,
) -> Result<Vec<u8>> {
    let max = config.max_body_bytes;
    let mut resp = http
        .get(uri.clone())
        .timeout(config.fetch_timeout)
        .send()
        .await
        .map_err(|e| Error::Http(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(refuse(format!("{uri} returned {status}")));
    }
    if resp.content_length().is_some_and(|len| len > max as u64) {
        return Err(refuse(format!("{uri} body exceeds {max} bytes")));
    }
    // Content-Length can lie; the cap is enforced on the bytes read.
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| refuse(format!("{uri} body unreadable: {e}")))?
    {
        if body.len() + chunk.len() > max {
            return Err(refuse(format!("{uri} body exceeds {max} bytes")));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Keys `jsonwebtoken` can't parse are skipped; the rest of the set still loads.
fn parse_jwks(body: &[u8]) -> Result<Snapshot> {
    #[derive(Deserialize)]
    struct RawSet {
        keys: Vec<serde_json::Value>,
    }
    let set: RawSet =
        serde_json::from_slice(body).map_err(|_| Error::Jwks("JWKS does not parse".into()))?;
    let keys = set
        .keys
        .into_iter()
        .filter_map(|raw| match Jwk::deserialize(&raw) {
            Ok(jwk) => Some(Arc::new(CachedKey { jwk, raw })),
            Err(err) => {
                tracing::debug!(error = %err, "skipping a JWK that does not parse");
                None
            }
        })
        .collect();
    Ok(Snapshot {
        keys,
        fetched_at: Instant::now(),
    })
}

/// With a `kid`, the key carrying it that fits `alg`; without one, the only key
/// that fits. An unknown `kid` never falls back to trying the other keys.
fn select<'a>(
    keys: &'a [Arc<CachedKey>],
    kid: Option<&str>,
    alg: SigningAlgorithm,
    min_rsa_bits: usize,
) -> Option<&'a Arc<CachedKey>> {
    let mut fitting = keys.iter().filter(|k| key_fits(&k.jwk, alg, min_rsa_bits));
    match kid {
        Some(kid) => fitting.find(|k| k.jwk.common.key_id.as_deref() == Some(kid)),
        None => {
            let only = fitting.next()?;
            fitting.next().is_none().then_some(only)
        }
    }
}

/// A signing key of the algorithm's type and curve, at least `min_rsa_bits` when
/// RSA, whose own `alg`, when stated, is `alg`. Symmetric keys never fit (RFC 8725 §3.1).
fn key_fits(jwk: &Jwk, alg: SigningAlgorithm, min_rsa_bits: usize) -> bool {
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|u| *u != PublicKeyUse::Signature)
    {
        return false;
    }
    if jwk
        .common
        .key_algorithm
        .is_some_and(|declared| declared.to_string() != alg.name())
    {
        return false;
    }
    match (&jwk.algorithm, alg) {
        (AlgorithmParameters::RSA(p), alg) if alg.is_rsa() => {
            rsa_modulus_bits(&p.n) >= min_rsa_bits
        }
        (AlgorithmParameters::EllipticCurve(p), SigningAlgorithm::Es256) => {
            p.curve == EllipticCurve::P256
        }
        (AlgorithmParameters::EllipticCurve(p), SigningAlgorithm::Es384) => {
            p.curve == EllipticCurve::P384
        }
        // jsonwebtoken slices the decoded key to 32 bytes unchecked; a short `x` panics.
        (AlgorithmParameters::OctetKeyPair(p), SigningAlgorithm::EdDsa) => {
            p.curve == EllipticCurve::Ed25519
                && p.x.len() == ED25519_X_LEN
                && p.x
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }
        _ => false,
    }
}

/// Bit length of the base64url modulus `n`; 0 when it does not decode.
fn rsa_modulus_bits(n: &str) -> usize {
    let Ok(bytes) = JWT_BASE64.decode(n) else {
        return 0;
    };
    match bytes.iter().position(|&b| b != 0) {
        Some(start) => (bytes.len() - start) * 8 - bytes[start].leading_zeros() as usize,
        None => 0,
    }
}

pub(crate) fn aud_contains(aud: Option<&serde_json::Value>, expected: &str) -> bool {
    match aud {
        Some(serde_json::Value::String(s)) => s == expected,
        Some(serde_json::Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

fn decode_error(err: jsonwebtoken::errors::Error) -> Error {
    match err.kind() {
        ErrorKind::ExpiredSignature
        | ErrorKind::ImmatureSignature
        | ErrorKind::InvalidIssuer
        | ErrorKind::InvalidAudience
        | ErrorKind::InvalidSubject
        | ErrorKind::MissingRequiredClaim(_)
        | ErrorKind::InvalidClaimFormat(_) => Error::Claims(err.to_string()),
        ErrorKind::InvalidSignature => Error::InvalidToken("signature does not verify".into()),
        // Other kinds can echo token bytes.
        _ => Error::InvalidToken("malformed token".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        ec_key, ec_p384_key, ed25519_key, rsa_3072_key, rsa_key, rsa_pss_key, sign_hs256,
        sign_id_token, unix_now,
    };
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const RSA_KID: &str = "test-key-1";
    const EC_KID: &str = "test-ec-1";

    const ISSUER: &str = "https://idp.example.com";
    const CLIENT_ID: &str = "client-1";
    const UNREACHABLE: &str = "http://127.0.0.1:1/jwks";
    const FAKE_RSA_BODY: &str =
        r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"k1","n":"AQAB","e":"AQAB"}]}"#;

    fn cache(url: &str) -> JwksCache {
        JwksCache::new(
            reqwest::Client::new(),
            Url::parse(url).unwrap(),
            JwksCacheConfig::default(),
        )
    }

    fn primed(keys: &Value) -> JwksCache {
        let cache = cache(UNREACHABLE);
        cache
            .prime_raw(&json!({ "keys": keys }).to_string())
            .unwrap();
        cache
    }

    fn rsa_jwk(kid: &str) -> Value {
        rsa_key().with_kid(kid).jwk().clone()
    }

    fn ec_jwk() -> Value {
        ec_key().jwk().clone()
    }

    fn ed25519(extra: &Value) -> Value {
        let mut key =
            json!({ "kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": ed25519_key().jwk()["x"] });
        let target = key.as_object_mut().unwrap();
        for (name, value) in extra.as_object().cloned().unwrap_or_default() {
            target.insert(name, value);
        }
        key
    }

    fn snapshot(keys: &Value) -> Snapshot {
        parse_jwks(json!({ "keys": keys }).to_string().as_bytes()).unwrap()
    }

    fn selects(keys: &Value, kid: Option<&str>, alg: SigningAlgorithm) -> bool {
        selects_with(keys, kid, alg, JwksCacheConfig::default().min_rsa_bits)
    }

    fn selects_with(
        keys: &Value,
        kid: Option<&str>,
        alg: SigningAlgorithm,
        min_rsa_bits: usize,
    ) -> bool {
        let snapshot = snapshot(keys);
        select(&snapshot.keys, kid, alg, min_rsa_bits)
            .is_some_and(|key| DecodingKey::from_jwk(&key.jwk).is_ok())
    }

    /// An RSA JWK whose modulus is exactly `bits` long.
    fn rsa_of_bits(bits: usize) -> Value {
        let mut n = vec![0xffu8; bits.div_ceil(8)];
        n[0] = 0xff >> (n.len() * 8 - bits);
        json!({ "kty": "RSA", "kid": "k1", "n": JWT_BASE64.encode(n), "e": "AQAB" })
    }

    fn claims() -> Value {
        json!({ "iss": ISSUER, "aud": CLIENT_ID, "sub": "alice", "iat": unix_now(), "exp": unix_now() + 300 })
    }

    async fn verify(cache: &JwksCache, token: &str) -> Result<Value> {
        cache
            .verify(
                token,
                &TokenPolicy::new(ISSUER, CLIENT_ID),
                ASYMMETRIC_ALGORITHMS,
            )
            .await
    }

    async fn knows(cache: &JwksCache, kid: &str) -> bool {
        cache.refresh(Some(kid)).await;
        cache.snapshot().is_some_and(|s| s.has_kid(kid))
    }

    /// Serves `bodies[n]` on the n-th request (the last one from then on) and counts requests.
    fn spawn_counting_jwks_server(bodies: &'static [&'static str]) -> (String, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            while let Ok((mut sock, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let n = hits.fetch_add(1, Ordering::SeqCst);
                    let body = bodies[n.min(bodies.len() - 1)];
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (format!("http://{addr}/jwks"), hits)
    }

    #[tokio::test]
    async fn refetch_on_kid_miss_returns_rotated_key() {
        const OLD: &str = r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"old","n":"AQAB","e":"AQAB"}]}"#;
        const NEW: &str = r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"new","n":"AQAB","e":"AQAB"}]}"#;
        let (url, hits) = spawn_counting_jwks_server(&[OLD, NEW]);
        let cache = cache(&url);

        assert!(knows(&cache, "old").await);
        cache.reset_cooldown();
        assert!(knows(&cache, "new").await);
        assert!(!knows(&cache, "old").await, "rotation replaces the set");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn prime_warms_cache_one_hit() {
        let (url, hits) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let cache = cache(&url);
        cache.prime().await.expect("prime succeeds");
        assert!(knows(&cache, "k1").await);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn prime_surfaces_error_on_failure() {
        let err = cache(UNREACHABLE).prime().await.unwrap_err();
        assert!(matches!(err, Error::Http(_)), "{err}");
    }

    #[tokio::test]
    async fn prime_rejects_non_success_and_garbage() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/status")
            .with_status(500)
            .create_async()
            .await;
        server
            .mock("GET", "/garbage")
            .with_body("not json")
            .create_async()
            .await;
        for path in ["/status", "/garbage"] {
            let err = cache(&format!("{}{path}", server.url()))
                .prime()
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Jwks(_)), "{path}: {err}");
        }
    }

    #[tokio::test]
    async fn oversized_body_is_refused() {
        let (url, _) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let cache = JwksCache::new(
            reqwest::Client::new(),
            Url::parse(&url).unwrap(),
            JwksCacheConfig {
                max_body_bytes: FAKE_RSA_BODY.len() - 1,
                ..JwksCacheConfig::default()
            },
        );
        let err = cache.prime().await.unwrap_err();
        assert!(matches!(err, Error::Jwks(_)), "{err}");
        assert!(cache.snapshot().is_none());
    }

    #[test]
    fn ttl_below_floor_is_raised() {
        let cache = JwksCache::new(
            reqwest::Client::new(),
            Url::parse(UNREACHABLE).unwrap(),
            JwksCacheConfig {
                ttl: Duration::from_secs(1),
                ..JwksCacheConfig::default()
            },
        );
        assert_eq!(cache.inner.config.ttl, Duration::from_secs(60));
    }

    #[test]
    fn unparseable_keys_are_skipped() {
        let snapshot = snapshot(&json!([
            { "kty": "RSA", "kid": 7, "n": "AQAB", "e": "AQAB" },
            rsa_jwk("k1"),
        ]));
        assert_eq!(snapshot.keys.len(), 1);
        assert!(snapshot.has_kid("k1"));
    }

    #[tokio::test]
    async fn key_for_token_returns_raw_jwk_on_match() {
        let raw = rsa_jwk(RSA_KID);
        let cache = primed(&json!([raw, ec_jwk()]));
        let token = sign_id_token(&rsa_key(), Some(RSA_KID), &claims());
        let matched = cache
            .key_for_token(&token, ASYMMETRIC_ALGORITHMS)
            .await
            .unwrap();
        assert_eq!(matched.jwk(), &raw);
        assert_eq!(matched.algorithm, SigningAlgorithm::Rs256);

        let unknown = sign_id_token(&rsa_key(), Some("missing"), &claims());
        let err = cache
            .key_for_token(&unknown, ASYMMETRIC_ALGORITHMS)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
    }

    #[tokio::test]
    async fn keep_stale_on_refetch_failure() {
        let cache = JwksCache::new(
            reqwest::Client::new(),
            Url::parse(UNREACHABLE).unwrap(),
            JwksCacheConfig {
                ttl: Duration::from_millis(200),
                min_ttl: Duration::ZERO,
                ..JwksCacheConfig::default()
            },
        );
        cache.prime_raw(FAKE_RSA_BODY).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert!(cache.needs_fetch(Some("k1")), "past TTL");
        assert!(
            knows(&cache, "k1").await,
            "known kid survives a failed refetch"
        );
        assert!(cache.in_cooldown(), "the failed attempt arms the cooldown");
    }

    #[tokio::test]
    async fn max_stale_fails_closed_once_refreshes_keep_failing() {
        let cache = JwksCache::new(
            reqwest::Client::new(),
            Url::parse(UNREACHABLE).unwrap(),
            JwksCacheConfig {
                ttl: Duration::from_millis(200),
                min_ttl: Duration::ZERO,
                refetch_cooldown: Duration::ZERO,
                max_stale: Some(Duration::from_secs(1)),
                ..JwksCacheConfig::default()
            },
        );
        let token = sign_id_token(&rsa_key(), Some(RSA_KID), &claims());
        cache
            .prime_raw(&json!({ "keys": [rsa_jwk(RSA_KID)] }).to_string())
            .unwrap();

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(cache.needs_fetch(Some(RSA_KID)), "past TTL");
        verify(&cache, &token)
            .await
            .expect("past TTL but within max_stale");

        tokio::time::sleep(Duration::from_secs(1)).await;
        let err = verify(&cache, &token).await.unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
        assert!(cache.snapshot().is_some(), "the set is kept for a recovery");
    }

    #[tokio::test]
    async fn forged_kids_during_cooldown_do_not_refetch() {
        let (url, hits) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let cache = cache(&url);

        assert!(knows(&cache, "k1").await);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        for i in 0..20 {
            assert!(!knows(&cache, &format!("forged-{i}")).await);
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(knows(&cache, "k1").await);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn negative_kid_cache_skips_fetch() {
        let (url, hits) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let cache = cache(&url);
        cache.prime_raw(FAKE_RSA_BODY).unwrap();

        assert!(!knows(&cache, "ghost").await);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        cache.reset_cooldown();
        assert!(!knows(&cache, "ghost").await);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "negative-cached kid must not fetch"
        );

        assert!(!knows(&cache, "ghost2").await);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_unknown_kids_fetch_once() {
        let (url, hits) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let cache = cache(&url);
        cache.prime_raw(FAKE_RSA_BODY).unwrap();

        let tasks: Vec<_> = (0..32)
            .map(|i| {
                let cache = cache.clone();
                tokio::spawn(async move { knows(&cache, &format!("forged-{}", i % 4)).await })
            })
            .collect();
        for task in tasks {
            assert!(!task.await.unwrap());
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_dropped_caller_does_not_cancel_the_fetch() {
        let rotated = rsa_key().with_kid("rotated");
        let body = json!({ "keys": [rotated.jwk()] }).to_string();
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/jwks")
            .with_chunked_body(move |w| {
                std::thread::sleep(Duration::from_millis(500));
                w.write_all(body.as_bytes())
            })
            .expect(1)
            .create_async()
            .await;
        let cache = cache(&format!("{}/jwks", server.url()));
        cache.prime_raw(FAKE_RSA_BODY).unwrap();
        let token = sign_id_token(&rotated, Some("rotated"), &claims());

        let dropped = tokio::time::timeout(Duration::from_millis(50), verify(&cache, &token));
        assert!(dropped.await.is_err(), "dropped while the fetch runs");

        let deadline = Instant::now() + JwksCacheConfig::default().refetch_cooldown / 2;
        while verify(&cache, &token).await.is_err() {
            assert!(Instant::now() < deadline, "the fetch was cancelled");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn set_jwks_uri_same_url_changes_nothing() {
        let (url, hits) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let cache = cache(&url);
        assert!(knows(&cache, "k1").await);
        cache.reset_cooldown();
        assert!(!knows(&cache, "ghost").await, "arms a negative entry");
        assert!(cache.negative_kid_fresh("ghost"));
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        cache.set_jwks_uri(Url::parse(&url).unwrap());
        assert_eq!(cache.jwks_uri().as_str(), url);
        assert!(!cache.inner.source.lock().stale);
        assert!(cache.in_cooldown(), "cooldown is kept");
        assert!(cache.negative_kid_fresh("ghost"), "negative entry is kept");
        assert!(!cache.needs_fetch(Some("k1")));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn set_jwks_uri_moves_the_source_and_keeps_the_old_keys_until_fetched() {
        const OTHER: &str = r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"k2","n":"AQAB","e":"AQAB"}]}"#;
        let (old_url, old_hits) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let (new_url, new_hits) = spawn_counting_jwks_server(&[OTHER]);
        let cache = cache(&old_url);
        assert!(knows(&cache, "k1").await);
        cache.reset_cooldown();
        assert!(!knows(&cache, "ghost").await);
        assert!(cache.negative_kid_fresh("ghost"));
        assert!(cache.in_cooldown());

        cache.set_jwks_uri(Url::parse(&new_url).unwrap());
        assert_eq!(cache.jwks_uri().as_str(), new_url);
        assert!(cache.inner.source.lock().stale);
        assert!(!cache.in_cooldown(), "cooldown is cleared");
        assert!(!cache.negative_kid_fresh("ghost"), "negatives are cleared");
        assert!(
            cache.snapshot().is_some_and(|s| s.has_kid("k1")),
            "old set stays until the new one is fetched"
        );
        assert!(cache.needs_fetch(Some("k1")), "a known kid still refetches");

        assert!(knows(&cache, "k2").await);
        assert!(!cache.inner.source.lock().stale);
        assert!(!knows(&cache, "k1").await);
        assert_eq!(old_hits.load(Ordering::SeqCst), 2);
        assert_eq!(new_hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn store_from_a_superseded_url_stays_stale() {
        let old = Url::parse("http://127.0.0.1:1/old").unwrap();
        let new = Url::parse("http://127.0.0.1:1/new").unwrap();
        let cache = JwksCache::new(
            reqwest::Client::new(),
            old.clone(),
            JwksCacheConfig::default(),
        );
        cache.set_jwks_uri(new.clone());
        assert!(cache.inner.source.lock().stale);

        cache
            .store(FAKE_RSA_BODY.as_bytes(), Some(&old))
            .expect("body parses");
        assert!(
            cache.inner.source.lock().stale,
            "a fetch that started before the move does not satisfy it"
        );
        assert!(cache.snapshot().is_some_and(|s| s.has_kid("k1")));

        cache
            .store(FAKE_RSA_BODY.as_bytes(), Some(&new))
            .expect("body parses");
        assert!(!cache.inner.source.lock().stale);

        cache.set_jwks_uri(old);
        cache.prime_raw(FAKE_RSA_BODY).unwrap();
        assert!(
            !cache.inner.source.lock().stale,
            "prime_raw sets the current set"
        );
    }

    #[test]
    fn accepts_a_signing_key_that_matches_the_algorithm() {
        let declared = json!([ed25519(&json!({ "use": "sig", "alg": "EdDSA" }))]);
        assert!(selects(&declared, Some("k1"), SigningAlgorithm::EdDsa));
        let bare = json!([ed25519(&json!({}))]);
        assert!(selects(&bare, Some("k1"), SigningAlgorithm::EdDsa));
    }

    #[test]
    fn refuses_a_key_meant_for_something_else() {
        let encryption = json!([ed25519(&json!({ "use": "enc" }))]);
        assert!(!selects(&encryption, Some("k1"), SigningAlgorithm::EdDsa));

        let pinned = json!([ed25519(&json!({ "alg": "RS256" }))]);
        assert!(!selects(&pinned, Some("k1"), SigningAlgorithm::EdDsa));

        let rsa_pinned_rs256 = json!([rsa_jwk("k1")]);
        assert!(selects(
            &rsa_pinned_rs256,
            Some("k1"),
            SigningAlgorithm::Rs256
        ));
        assert!(!selects(
            &rsa_pinned_rs256,
            Some("k1"),
            SigningAlgorithm::Ps256
        ));

        let wrong_curve = json!([{
            "kty": "EC", "crv": "P-256", "kid": "k1",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
        }]);
        assert!(!selects(&wrong_curve, Some("k1"), SigningAlgorithm::EdDsa));
        assert!(selects(&wrong_curve, Some("k1"), SigningAlgorithm::Es256));

        let rsa_for_ec = json!([rsa_jwk("k1")]);
        assert!(!selects(&rsa_for_ec, Some("k1"), SigningAlgorithm::Es256));
    }

    #[test]
    fn es384_needs_a_p384_key() {
        let p384 = json!([ec_p384_key().with_kid("k1").jwk()]);
        assert!(selects(&p384, Some("k1"), SigningAlgorithm::Es384));
        assert!(!selects(&p384, Some("k1"), SigningAlgorithm::Es256));

        let mut p256 = ec_key().with_kid("k1").jwk().clone();
        p256.as_object_mut().unwrap().remove("alg");
        assert!(!selects(
            &json!([p256]),
            Some("k1"),
            SigningAlgorithm::Es384
        ));
    }

    #[test]
    fn rsa_keys_below_min_rsa_bits_never_fit() {
        assert_eq!(
            rsa_modulus_bits(rsa_of_bits(2047)["n"].as_str().unwrap()),
            2047
        );
        let leading_zero = JWT_BASE64.encode([&[0u8][..], &[0x80; 256]].concat());
        assert_eq!(rsa_modulus_bits(&leading_zero), 2048);
        assert_eq!(rsa_modulus_bits("not base64!"), 0);

        let short = json!([rsa_of_bits(2047)]);
        let enough = json!([rsa_of_bits(2048)]);
        for &alg in ASYMMETRIC_ALGORITHMS.iter().filter(|a| a.is_rsa()) {
            assert!(!selects(&short, Some("k1"), alg), "{alg:?}");
            assert!(selects(&enough, Some("k1"), alg), "{alg:?}");
            assert!(!selects_with(&enough, Some("k1"), alg, 3072), "{alg:?}");
        }
        let large = json!([rsa_3072_key().with_kid("k1").jwk()]);
        assert!(selects_with(
            &large,
            Some("k1"),
            SigningAlgorithm::Rs256,
            3072
        ));
    }

    #[tokio::test]
    async fn min_rsa_bits_3072_refuses_a_2048_bit_key() {
        let cache = JwksCache::new(
            reqwest::Client::new(),
            Url::parse(UNREACHABLE).unwrap(),
            JwksCacheConfig {
                min_rsa_bits: 3072,
                ..JwksCacheConfig::default()
            },
        );
        cache
            .prime_raw(&json!({ "keys": [rsa_jwk(RSA_KID), rsa_3072_key().jwk()] }).to_string())
            .unwrap();
        let err = verify(&cache, &sign_id_token(&rsa_key(), Some(RSA_KID), &claims()))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
        let large = rsa_3072_key();
        verify(&cache, &sign_id_token(&large, Some(large.kid()), &claims()))
            .await
            .expect("3072-bit key fits");
    }

    #[test]
    fn a_symmetric_key_never_fits() {
        let symmetric = json!([{ "kty": "oct", "kid": "k1", "k": "c2VjcmV0" }]);
        for &alg in ASYMMETRIC_ALGORITHMS {
            assert!(!selects(&symmetric, Some("k1"), alg));
            assert!(!selects(&symmetric, None, alg));
        }
    }

    #[test]
    fn refuses_a_malformed_ed25519_key() {
        for x in [
            "AA",
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo1",
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHUR=",
            "11qYAYKxCrfVS+7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        ] {
            let keys = json!([ed25519(&json!({ "x": x }))]);
            assert!(!selects(&keys, Some("k1"), SigningAlgorithm::EdDsa), "{x}");
        }
    }

    #[tokio::test]
    async fn malformed_ed25519_key_is_an_error_not_a_panic() {
        let cache = primed(&json!([ed25519(&json!({ "x": "AA" }))]));
        let token = sign_id_token(&ed25519_key(), Some("k1"), &claims());
        let err = verify(&cache, &token).await.unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
    }

    #[test]
    fn an_unknown_kid_matches_nothing() {
        let keys = json!([ed25519(&json!({}))]);
        assert!(!selects(
            &keys,
            Some("some-other-key"),
            SigningAlgorithm::EdDsa
        ));
        assert!(selects(&keys, None, SigningAlgorithm::EdDsa));
    }

    #[test]
    fn several_keys_and_no_kid_is_ambiguous() {
        let two = json!([
            ed25519(&json!({ "kid": "k1" })),
            ed25519(&json!({ "kid": "k2" }))
        ]);
        assert!(!selects(&two, None, SigningAlgorithm::EdDsa));

        let mixed = json!([
            ed25519(&json!({ "kid": "k1" })),
            ed25519(&json!({ "kid": "k2", "use": "enc" })),
        ]);
        assert!(selects(&mixed, None, SigningAlgorithm::EdDsa));
    }

    #[tokio::test]
    async fn rs256_ps256_es256_and_eddsa_tokens_verify() {
        let cache = primed(&json!([
            rsa_jwk(RSA_KID),
            json!({ "kty": "RSA", "kid": "rsa-any", "n": rsa_jwk(RSA_KID)["n"], "e": "AQAB" }),
            ec_jwk(),
            ed25519(&json!({ "kid": "ed" })),
        ]));
        for (key, kid) in [
            (rsa_key(), RSA_KID),
            (rsa_pss_key(), "rsa-any"),
            (ec_key(), EC_KID),
            (ed25519_key(), "ed"),
        ] {
            let claims = verify(&cache, &sign_id_token(&key, Some(kid), &claims()))
                .await
                .unwrap_or_else(|e| panic!("{:?}: {e}", key.algorithm()));
            assert_eq!(claims["sub"], "alice");
        }
    }

    #[tokio::test]
    async fn es384_and_sha384_sha512_rsa_tokens_verify() {
        let rsa = [
            SigningAlgorithm::Rs384,
            SigningAlgorithm::Rs512,
            SigningAlgorithm::Ps384,
            SigningAlgorithm::Ps512,
        ]
        .map(|alg| {
            rsa_3072_key()
                .with_algorithm(alg)
                .with_kid(&format!("rsa-{}", alg.name()))
        });
        let mut keys: Vec<Value> = rsa.iter().map(|k| k.jwk().clone()).collect();
        keys.push(ec_p384_key().jwk().clone());
        let cache = primed(&Value::Array(keys));
        for key in rsa.into_iter().chain([ec_p384_key()]) {
            let token = sign_id_token(&key, Some(key.kid()), &claims());
            let claims = verify(&cache, &token)
                .await
                .unwrap_or_else(|e| panic!("{:?}: {e}", key.algorithm()));
            assert_eq!(claims["sub"], "alice");
        }
    }

    #[tokio::test]
    async fn kidless_single_key_verifies() {
        let cache = primed(&json!([rsa_jwk(RSA_KID), ec_jwk()]));
        let token = sign_id_token(&rsa_key(), None, &claims());
        verify(&cache, &token).await.expect("one RSA key fits");
    }

    #[tokio::test]
    async fn kidless_multiple_keys_rejected() {
        let cache = primed(&json!([rsa_jwk(RSA_KID), rsa_jwk("test-rsa-2")]));
        let token = sign_id_token(&rsa_key(), None, &claims());
        let err = verify(&cache, &token).await.unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
    }

    #[tokio::test]
    async fn alg_not_in_discovery_rejected() {
        let cache = primed(&json!([rsa_jwk(RSA_KID), ec_jwk()]));
        let token = sign_id_token(&ec_key(), Some(EC_KID), &claims());
        let err = cache
            .verify::<Value>(
                &token,
                &TokenPolicy::new(ISSUER, CLIENT_ID),
                &[SigningAlgorithm::Rs256],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidToken(_)), "{err}");
    }

    #[tokio::test]
    async fn hmac_token_refused_before_any_key_lookup() {
        let (url, hits) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let cache = cache(&url);
        let token = sign_hs256(b"secret", Some("k1"), &claims());
        let err = verify(&cache, &token).await.unwrap_err();
        assert!(matches!(err, Error::InvalidToken(_)), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejects_bad_tokens() {
        let cache = primed(&json!([rsa_jwk(RSA_KID)]));
        let with = |field: &str, value: Value| {
            let mut c = claims();
            c[field] = value;
            c
        };
        let without = |field: &str| {
            let mut c = claims();
            c.as_object_mut().unwrap().remove(field);
            c
        };
        for (claims, kid, why) in [
            (
                with("aud", json!("some-other-service")),
                RSA_KID,
                "another audience",
            ),
            (with("exp", json!(unix_now() - 600)), RSA_KID, "expired"),
            (
                with("nbf", json!(unix_now() + 600)),
                RSA_KID,
                "not yet valid",
            ),
            (
                with("iss", json!("https://evil.example.com")),
                RSA_KID,
                "another issuer",
            ),
            (without("iss"), RSA_KID, "no issuer"),
            (without("aud"), RSA_KID, "no audience"),
            (without("exp"), RSA_KID, "no exp"),
            (claims(), "not-a-published-kid", "unknown kid"),
        ] {
            let token = sign_id_token(&rsa_key(), Some(kid), &claims);
            assert!(
                verify(&cache, &token).await.is_err(),
                "{why} must be rejected"
            );
        }

        let mut token = sign_id_token(&rsa_key(), Some(RSA_KID), &claims());
        token.push('A');
        let err = verify(&cache, &token).await.unwrap_err();
        assert!(matches!(err, Error::InvalidToken(_)), "{err}");
    }

    #[tokio::test]
    async fn policy_knobs_apply() {
        let cache = primed(&json!([rsa_jwk(RSA_KID)]));
        let mut no_exp = claims();
        no_exp.as_object_mut().unwrap().remove("exp");
        let token = sign_id_token(&rsa_key(), Some(RSA_KID), &no_exp);
        let lenient = TokenPolicy {
            required_claims: vec![],
            validate_exp: false,
            ..TokenPolicy::new(ISSUER, CLIENT_ID)
        };
        cache
            .verify::<Value>(&token, &lenient, ASYMMETRIC_ALGORITHMS)
            .await
            .expect("exp is optional under this policy");

        let any_audience = TokenPolicy {
            audience: vec![],
            skip_audience_check: true,
            ..TokenPolicy::new(ISSUER, CLIENT_ID)
        };
        let other_aud = {
            let mut c = claims();
            c["aud"] = json!("someone-else");
            sign_id_token(&rsa_key(), Some(RSA_KID), &c)
        };
        cache
            .verify::<Value>(&other_aud, &any_audience, ASYMMETRIC_ALGORITHMS)
            .await
            .expect("audience unchecked");

        let needs_sid = TokenPolicy {
            required_claims: vec!["exp".into(), "sid".into()],
            ..TokenPolicy::new(ISSUER, CLIENT_ID)
        };
        let token = sign_id_token(&rsa_key(), Some(RSA_KID), &claims());
        let err = cache
            .verify::<Value>(&token, &needs_sid, ASYMMETRIC_ALGORITHMS)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Claims(_)), "{err}");
    }

    #[tokio::test]
    async fn id_token_shape_is_refused() {
        const RESOURCE: &str = "resource-api";
        let cache = primed(&json!([rsa_jwk(RSA_KID)]));
        let token_with = |field: &str, value: Value| {
            let mut c = claims();
            c["aud"] = json!(RESOURCE);
            c[field] = value;
            sign_id_token(&rsa_key(), Some(RSA_KID), &c)
        };
        let refusing = TokenPolicy {
            audience: vec![RESOURCE.into(), CLIENT_ID.into()],
            refuse_id_token_shape: Some(CLIENT_ID.into()),
            ..TokenPolicy::new(ISSUER, RESOURCE)
        };
        for (token, why) in [
            (token_with("nonce", json!("n-1")), "nonce"),
            (token_with("at_hash", json!("abc")), "at_hash"),
            (token_with("aud", json!(CLIENT_ID)), "aud string"),
            (token_with("aud", json!([RESOURCE, CLIENT_ID])), "aud array"),
        ] {
            let err = cache
                .verify::<Value>(&token, &refusing, ASYMMETRIC_ALGORITHMS)
                .await
                .expect_err(why);
            assert!(matches!(err, Error::Claims(_)), "{why}: {err}");
        }
        cache
            .verify::<Value>(
                &token_with("sub", json!("alice")),
                &refusing,
                ASYMMETRIC_ALGORITHMS,
            )
            .await
            .expect("plain access token");

        let unchecked = TokenPolicy {
            refuse_id_token_shape: None,
            ..refusing.clone()
        };
        cache
            .verify::<Value>(
                &token_with("nonce", json!("n-1")),
                &unchecked,
                ASYMMETRIC_ALGORITHMS,
            )
            .await
            .expect("shape not checked");

        let any_audience = TokenPolicy {
            audience: vec![],
            skip_audience_check: true,
            ..refusing
        };
        for field in ["nonce", "at_hash"] {
            let mut c = claims();
            c.as_object_mut().unwrap().remove("aud");
            c[field] = json!("x");
            let token = sign_id_token(&rsa_key(), Some(RSA_KID), &c);
            let err = cache
                .verify::<Value>(&token, &any_audience, ASYMMETRIC_ALGORITHMS)
                .await
                .expect_err(field);
            assert!(matches!(err, Error::Claims(_)), "{field}: {err}");
        }
    }

    #[tokio::test]
    async fn empty_audience_needs_the_opt_in() {
        let (url, hits) = spawn_counting_jwks_server(&[FAKE_RSA_BODY]);
        let token = sign_id_token(&rsa_key(), Some(RSA_KID), &claims());
        let empty = TokenPolicy {
            audience: vec![],
            ..TokenPolicy::new(ISSUER, CLIENT_ID)
        };
        let err = cache(&url)
            .verify::<Value>(&token, &empty, ASYMMETRIC_ALGORITHMS)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Claims(_)), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let opted_in = TokenPolicy {
            skip_audience_check: true,
            ..empty
        };
        primed(&json!([rsa_jwk(RSA_KID)]))
            .verify::<Value>(&token, &opted_in, ASYMMETRIC_ALGORITHMS)
            .await
            .expect("audience unchecked by opt-in");
    }

    #[test]
    fn validation_pins_exactly_one_algorithm() {
        for &alg in ASYMMETRIC_ALGORITHMS {
            let validation = TokenPolicy::new(ISSUER, CLIENT_ID).validation(alg);
            assert_eq!(validation.algorithms, vec![alg.to_jsonwebtoken()]);
        }
    }
}
