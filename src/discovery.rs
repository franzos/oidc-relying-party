//! Provider metadata fetch and validation, and a handle that keeps it current.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::algorithms::{allowed_signing_algorithms, SigningAlgorithm, DEFAULT_ALGORITHMS};
use crate::jwks::{JwksCache, JwksCacheConfig};
use crate::{Error, Result};

/// Token-endpoint client authentication method.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClientAuthMethod {
    /// `client_secret_basic`: credentials in the `Authorization` header (RFC 6749 §2.3.1).
    #[default]
    #[serde(rename = "client_secret_basic", alias = "basic")]
    Basic,
    /// `client_secret_post`: credentials in the request body.
    #[serde(rename = "client_secret_post", alias = "post")]
    Post,
}

impl ClientAuthMethod {
    /// The registered method name, as it appears in discovery.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Basic => "client_secret_basic",
            Self::Post => "client_secret_post",
        }
    }

    /// Parses a configured method name: `client_secret_basic`, `basic`,
    /// `client_secret_post` or `post`, trimmed and case-insensitive.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidAuthMethod`] for any other value.
    pub fn parse(raw: &str) -> Result<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        serde_json::from_value(serde_json::Value::String(normalized))
            .map_err(|_| Error::InvalidAuthMethod(raw.to_owned()))
    }
}

/// Options for [`discover`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct DiscoveryConfig {
    /// Forces the token-endpoint auth method instead of negotiating it from discovery.
    pub token_endpoint_auth_method: Option<ClientAuthMethod>,
    /// Accepted signing algorithms, intersected with the advertised ones; `None` uses [`DEFAULT_ALGORITHMS`].
    pub signing_algorithms: Option<Vec<SigningAlgorithm>>,
    /// Accepts an `http` issuer and its endpoints on any host, not only loopback; for local container setups.
    pub allow_insecure_http: bool,
}

/// Validated provider metadata.
#[derive(Clone, Debug)]
pub struct Discovery {
    /// Issuer identifier, byte-equal to the configured issuer.
    pub issuer: String,
    /// Authorization endpoint.
    pub authorization_endpoint: Url,
    /// Token endpoint.
    pub token_endpoint: Url,
    /// JWKS document URL.
    pub jwks_uri: Url,
    /// `UserInfo` endpoint, if advertised and valid.
    pub userinfo_endpoint: Option<Url>,
    /// RP-initiated logout endpoint, if advertised and valid.
    pub end_session_endpoint: Option<Url>,
    /// RFC 7009 revocation endpoint, if advertised and valid.
    pub revocation_endpoint: Option<Url>,
    /// RFC 7662 introspection endpoint, if advertised and valid.
    pub introspection_endpoint: Option<Url>,
    /// `id_token_signing_alg_values_supported` as advertised, unknown values included.
    pub id_token_signing_alg_values_supported: Vec<String>,
    /// Algorithms accepted on tokens from this provider; never empty.
    pub signing_algorithms: Vec<SigningAlgorithm>,
    /// Token-endpoint auth method, negotiated or overridden.
    pub token_endpoint_auth_method: ClientAuthMethod,
    /// RFC 9207 `authorization_response_iss_parameter_supported`; `false` when absent.
    pub authorization_response_iss_parameter_supported: bool,
    /// Upstream providers the IdP accepts as an `idp_hint`; empty when absent or malformed.
    pub idp_hints_supported: Vec<IdpHint>,
}

impl Discovery {
    /// Whether `id` is one of the advertised [`Self::idp_hints_supported`].
    #[must_use]
    pub fn supports_idp_hint(&self, id: &str) -> bool {
        self.idp_hints_supported.iter().any(|h| h.id == id)
    }
}

/// An upstream provider advertised in `idp_hints_supported`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdpHint {
    /// Value to send as the `idp_hint` authorization parameter.
    pub id: String,
    /// Display name; the id when the IdP gives none.
    pub name: String,
}

const MAX_IDP_HINTS: usize = 32;
const MAX_IDP_HINT_LEN: usize = 64;

fn valid_idp_hint_id(id: &str) -> bool {
    (1..=MAX_IDP_HINT_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Keeps well-formed `{id, name}` entries, deduped by id; anything else is dropped.
fn parse_idp_hints(raw: Option<serde_json::Value>) -> Vec<IdpHint> {
    let Some(serde_json::Value::Array(entries)) = raw else {
        return Vec::new();
    };
    let mut hints: Vec<IdpHint> = Vec::new();
    for entry in entries {
        let Some(id) = entry.get("id").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if !valid_idp_hint_id(id) || hints.iter().any(|h| h.id == id) {
            continue;
        }
        let name = entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .unwrap_or(id);
        hints.push(IdpHint {
            id: id.to_owned(),
            name: name.to_owned(),
        });
        if hints.len() == MAX_IDP_HINTS {
            break;
        }
    }
    hints
}

#[derive(Deserialize)]
struct ProviderMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: Option<String>,
    end_session_endpoint: Option<String>,
    revocation_endpoint: Option<String>,
    introspection_endpoint: Option<String>,
    id_token_signing_alg_values_supported: Option<Vec<String>>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    authorization_response_iss_parameter_supported: Option<bool>,
    idp_hints_supported: Option<serde_json::Value>,
}

/// Fetches `{issuer}/.well-known/openid-configuration` once and validates it.
///
/// The advertised `issuer` must equal `issuer` exactly. An `http` issuer is
/// accepted only on a loopback host unless [`DiscoveryConfig::allow_insecure_http`]
/// is set. Required endpoints that fail URL validation
/// are an error; optional ones are dropped with a warning. The signing algorithms
/// are the supported ones the IdP advertises that are in
/// [`DiscoveryConfig::signing_algorithms`], or in [`DEFAULT_ALGORITHMS`] when it is `None`.
///
/// # Errors
///
/// [`Error::InvalidUrl`] for an unusable issuer or required endpoint,
/// [`Error::Http`] when the request fails, [`Error::Discovery`] for a non-success
/// status, malformed metadata, an issuer mismatch or no acceptable signing algorithm.
pub async fn discover(
    http: &reqwest::Client,
    issuer: &str,
    config: &DiscoveryConfig,
) -> Result<Discovery> {
    let issuer_http = if config.allow_insecure_http {
        Http::Any
    } else {
        Http::Loopback
    };
    let issuer_url = validate_url(issuer, issuer_http).ok_or_else(|| {
        Error::InvalidUrl("issuer must be an https URL, or http on a loopback host".into())
    })?;
    let allow_http = if issuer_url.scheme() == "http" {
        issuer_http
    } else {
        Http::Never
    };

    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let resp = http
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| Error::Http(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(Error::Discovery(format!("{url} returned {status}")));
    }
    let meta: ProviderMetadata = resp
        .json()
        .await
        .map_err(|_| Error::Discovery("malformed provider metadata".into()))?;

    if meta.issuer != issuer {
        return Err(Error::Discovery(format!(
            "advertised issuer does not equal `{issuer}`"
        )));
    }

    let required = |field: &str, raw: &str| {
        validate_url(raw, allow_http)
            .ok_or_else(|| Error::InvalidUrl(format!("discovery {field} is not a valid URL")))
    };
    let optional = |field: &str, raw: Option<&str>| {
        let raw = raw?;
        let url = validate_url(raw, allow_http);
        if url.is_none() {
            tracing::warn!(field, "discovery endpoint is not a valid URL, dropping it");
        }
        url
    };

    let id_token_signing_alg_values_supported = meta
        .id_token_signing_alg_values_supported
        .unwrap_or_default();
    let mut signing_algorithms = allowed_signing_algorithms(&id_token_signing_alg_values_supported);
    if signing_algorithms.is_empty() {
        return Err(Error::Discovery(
            "no acceptable id_token signing algorithm advertised".into(),
        ));
    }
    if let Some(allowed) = &config.signing_algorithms {
        signing_algorithms.retain(|a| allowed.contains(a));
        if signing_algorithms.is_empty() {
            return Err(Error::Discovery(
                "no advertised id_token signing algorithm is in the configured signing_algorithms"
                    .into(),
            ));
        }
    } else {
        if !signing_algorithms
            .iter()
            .any(|a| DEFAULT_ALGORITHMS.contains(a))
        {
            let names: Vec<&str> = signing_algorithms.iter().map(|a| a.name()).collect();
            return Err(Error::Discovery(format!(
                "the IdP advertises only {}; 256-bit curve algorithms are accepted only when listed in DiscoveryConfig::signing_algorithms",
                names.join(" and ")
            )));
        }
        signing_algorithms.retain(|a| DEFAULT_ALGORITHMS.contains(a));
    }

    Ok(Discovery {
        authorization_endpoint: required("authorization_endpoint", &meta.authorization_endpoint)?,
        token_endpoint: required("token_endpoint", &meta.token_endpoint)?,
        jwks_uri: required("jwks_uri", &meta.jwks_uri)?,
        userinfo_endpoint: optional("userinfo_endpoint", meta.userinfo_endpoint.as_deref()),
        end_session_endpoint: optional(
            "end_session_endpoint",
            meta.end_session_endpoint.as_deref(),
        ),
        revocation_endpoint: optional("revocation_endpoint", meta.revocation_endpoint.as_deref()),
        introspection_endpoint: optional(
            "introspection_endpoint",
            meta.introspection_endpoint.as_deref(),
        ),
        token_endpoint_auth_method: resolve_token_auth_method(
            meta.token_endpoint_auth_methods_supported.as_deref(),
            config.token_endpoint_auth_method,
        ),
        authorization_response_iss_parameter_supported: meta
            .authorization_response_iss_parameter_supported
            .unwrap_or(false),
        idp_hints_supported: parse_idp_hints(meta.idp_hints_supported),
        id_token_signing_alg_values_supported,
        signing_algorithms,
        issuer: meta.issuer,
    })
}

/// Options for [`DiscoveryHandle::connect`].
#[derive(Clone, Debug)]
pub struct DiscoveryHandleConfig {
    /// Options applied to every discovery fetch.
    pub discovery: DiscoveryConfig,
    /// Tuning for the key cache the handle owns.
    pub jwks: JwksCacheConfig,
    /// Time between two successful discovery refreshes.
    pub ttl: Duration,
    /// Lower bound applied to `ttl`, and the wait before retrying a failed refresh.
    pub min_ttl: Duration,
}

impl Default for DiscoveryHandleConfig {
    fn default() -> Self {
        Self {
            discovery: DiscoveryConfig::default(),
            jwks: JwksCacheConfig::default(),
            ttl: Duration::from_secs(24 * 60 * 60),
            min_ttl: Duration::from_secs(60),
        }
    }
}

/// Provider metadata kept current by periodic re-discovery. Cheap to clone.
///
/// [`Self::current`] returns the last document that passed validation. A refresh
/// that fails, or that yields a document whose `issuer` differs from the
/// configured one, leaves the current document in place. The key cache follows
/// `jwks_uri` when it moves.
#[derive(Clone)]
pub struct DiscoveryHandle {
    inner: Arc<HandleInner>,
}

impl std::fmt::Debug for DiscoveryHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryHandle")
            .field("issuer", &self.inner.issuer)
            .field("ttl", &self.inner.ttl)
            .field("failing", &self.inner.failing.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

struct HandleInner {
    http: reqwest::Client,
    issuer: String,
    config: DiscoveryConfig,
    ttl: Duration,
    min_ttl: Duration,
    current: RwLock<Arc<Discovery>>,
    jwks: JwksCache,
    failing: AtomicBool,
}

impl DiscoveryHandle {
    /// Discovers `issuer` once and builds the key cache for its `jwks_uri`.
    ///
    /// A `ttl` below `min_ttl` is raised to `min_ttl`. Nothing is spawned; call
    /// [`Self::run_refresh`] from a task to keep the document current.
    ///
    /// # Errors
    ///
    /// Whatever [`discover`] fails with; nothing is retried.
    pub async fn connect(
        http: reqwest::Client,
        issuer: &str,
        config: DiscoveryHandleConfig,
    ) -> Result<Self> {
        let discovery = discover(&http, issuer, &config.discovery).await?;
        let jwks = JwksCache::new(http.clone(), discovery.jwks_uri.clone(), config.jwks);
        let ttl = if config.ttl < config.min_ttl {
            tracing::warn!(
                configured_secs = config.ttl.as_secs(),
                floor_secs = config.min_ttl.as_secs(),
                issuer,
                "discovery refresh TTL below its floor, using the floor",
            );
            config.min_ttl
        } else {
            config.ttl
        };
        Ok(Self {
            inner: Arc::new(HandleInner {
                http,
                issuer: issuer.to_owned(),
                config: config.discovery,
                ttl,
                min_ttl: config.min_ttl,
                current: RwLock::new(Arc::new(discovery)),
                jwks,
                failing: AtomicBool::new(false),
            }),
        })
    }

    /// A handle over `discovery` and `jwks` as given, with default refresh settings.
    ///
    /// [`Self::refresh`] runs discovery against `discovery.issuer`.
    #[cfg(any(test, feature = "test-support"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-support")))]
    #[must_use]
    pub fn fixed(discovery: Discovery, jwks: JwksCache) -> Self {
        let config = DiscoveryHandleConfig::default();
        Self {
            inner: Arc::new(HandleInner {
                http: reqwest::Client::new(),
                issuer: discovery.issuer.clone(),
                config: config.discovery,
                ttl: config.ttl,
                min_ttl: config.min_ttl,
                current: RwLock::new(Arc::new(discovery)),
                jwks,
                failing: AtomicBool::new(false),
            }),
        }
    }

    /// The last validated document.
    #[must_use]
    pub fn current(&self) -> Arc<Discovery> {
        Arc::clone(&self.inner.current.read())
    }

    /// The configured issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.inner.issuer
    }

    /// The key cache, pointed at the current document's `jwks_uri`.
    #[must_use]
    pub fn jwks(&self) -> JwksCache {
        self.inner.jwks.clone()
    }

    /// Re-fetches discovery and swaps in the document when it validates.
    ///
    /// The first failure after a success is logged at warn, later ones at debug,
    /// and the recovery at info.
    ///
    /// # Errors
    ///
    /// Whatever [`discover`] fails with; the current document is kept.
    pub async fn refresh(&self) -> Result<()> {
        let inner = &self.inner;
        match discover(&inner.http, &inner.issuer, &inner.config).await {
            Ok(fresh) => {
                inner.jwks.set_jwks_uri(fresh.jwks_uri.clone());
                *inner.current.write() = Arc::new(fresh);
                if inner.failing.swap(false, Ordering::AcqRel) {
                    tracing::info!(issuer = %inner.issuer, "discovery refresh recovered");
                }
                Ok(())
            }
            Err(err) => {
                if inner.failing.swap(true, Ordering::AcqRel) {
                    tracing::debug!(error = %err, issuer = %inner.issuer, "discovery refresh still failing");
                } else {
                    tracing::warn!(error = %err, issuer = %inner.issuer, "discovery refresh failed, keeping the current document");
                }
                Err(err)
            }
        }
    }

    /// Refreshes forever: after `ttl` following a success, after `min_ttl`
    /// following a failure. Never returns; spawn it.
    pub async fn run_refresh(&self) {
        let mut wait = self.inner.ttl;
        loop {
            tokio::time::sleep(wait).await;
            wait = match self.refresh().await {
                Ok(()) => self.inner.ttl,
                Err(_) => self.inner.min_ttl,
            };
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Http {
    Never,
    Loopback,
    Any,
}

/// An absolute https URL, or http as far as `http` allows, with a host and no userinfo.
pub(crate) fn validate_url(raw: &str, http: Http) -> Option<Url> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let http_ok = match http {
        Http::Never => false,
        Http::Loopback => is_loopback(&parsed),
        Http::Any => true,
    };
    let scheme_ok = parsed.scheme() == "https" || (parsed.scheme() == "http" && http_ok);
    if !scheme_ok || parsed.host_str().is_none_or(str::is_empty) {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(parsed)
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Override wins; otherwise basic is preferred, then post. `openidconnect` can only
/// send basic or post, so anything else falls back to basic.
fn resolve_token_auth_method(
    supported: Option<&[String]>,
    override_method: Option<ClientAuthMethod>,
) -> ClientAuthMethod {
    if let Some(method) = override_method {
        return method;
    }
    let Some(methods) = supported.filter(|m| !m.is_empty()) else {
        return ClientAuthMethod::Basic;
    };
    let advertises = |m: ClientAuthMethod| methods.iter().any(|s| s == m.name());
    if advertises(ClientAuthMethod::Basic) {
        ClientAuthMethod::Basic
    } else if advertises(ClientAuthMethod::Post) {
        ClientAuthMethod::Post
    } else {
        tracing::warn!(
            advertised = ?methods,
            "IdP advertises neither client_secret_basic nor client_secret_post, using client_secret_basic"
        );
        ClientAuthMethod::Basic
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::ASYMMETRIC_ALGORITHMS;
    use crate::jwks::TokenPolicy;
    use crate::test_support::{
        ec_key, ed25519_key, id_token_claims, jwks, rsa_key, sign_id_token, FakeIdp, FixtureKey,
    };
    use serde_json::{json, Value};

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn validate_discovery_url_https_always_ok() {
        assert!(validate_url("https://idp.example.com/logout", Http::Never).is_some());
        assert!(validate_url("https://idp.example.com/logout", Http::Loopback).is_some());
    }

    #[test]
    fn validate_discovery_url_http_only_when_allowed() {
        assert!(validate_url("http://127.0.0.1:4444/x", Http::Never).is_none());
        assert!(validate_url("http://127.0.0.1:4444/x", Http::Loopback).is_some());
    }

    #[test]
    fn validate_discovery_url_http_only_on_loopback() {
        for url in [
            "http://localhost:4444/x",
            "http://LOCALHOST/x",
            "http://127.0.0.1/x",
            "http://127.10.0.2:80/x",
            "http://[::1]:4444/x",
        ] {
            assert!(validate_url(url, Http::Loopback).is_some(), "{url}");
        }
        for url in [
            "http://host.containers.internal:4444/x",
            "http://idp.example.com/x",
            "http://localhost.example.com/x",
            "http://10.0.0.1/x",
            "http://[::ffff:127.0.0.1]/x",
        ] {
            assert!(validate_url(url, Http::Loopback).is_none(), "{url}");
        }
    }

    #[test]
    fn validate_discovery_url_http_on_any_host_when_opted_in() {
        assert!(validate_url("http://host.containers.internal:4444/x", Http::Any).is_some());
        assert!(validate_url("http://user@idp.example.com/x", Http::Any).is_none());
    }

    #[tokio::test]
    async fn discover_accepts_an_http_issuer_off_loopback_when_opted_in() {
        let config = DiscoveryConfig {
            allow_insecure_http: true,
            ..Default::default()
        };
        let err = discover(&reqwest::Client::new(), "http://idp.invalid", &config)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Http(_)), "{err}");
    }

    #[tokio::test]
    async fn discover_rejects_an_http_issuer_off_loopback() {
        let err = discover(
            &reqwest::Client::new(),
            "http://idp.example.com",
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::InvalidUrl(_)), "{err}");
        assert!(err.to_string().contains("loopback"), "{err}");
    }

    #[tokio::test]
    async fn discover_drops_http_endpoints_off_loopback() {
        let err = discover_with(
            json!({ "jwks_uri": "http://idp.example.com/jwks" }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::InvalidUrl(_)), "{err}");
    }

    #[test]
    fn validate_discovery_url_rejects_non_web_schemes_and_userinfo() {
        assert!(validate_url("javascript:alert(1)", Http::Loopback).is_none());
        assert!(validate_url("data:text/html,x", Http::Loopback).is_none());
        assert!(validate_url("https://user:pw@idp.example.com/x", Http::Loopback).is_none());
        assert!(validate_url("https://user@idp.example.com/x", Http::Loopback).is_none());
        assert!(validate_url("", Http::Loopback).is_none());
        assert!(validate_url("/relative/path", Http::Loopback).is_none());
    }

    #[test]
    fn resolve_token_auth_type_override_post_wins() {
        let supported = strs(&["client_secret_basic"]);
        assert_eq!(
            resolve_token_auth_method(Some(&supported), Some(ClientAuthMethod::Post)),
            ClientAuthMethod::Post
        );
    }

    #[test]
    fn resolve_token_auth_type_override_basic_wins() {
        let supported = strs(&["client_secret_post"]);
        assert_eq!(
            resolve_token_auth_method(Some(&supported), Some(ClientAuthMethod::Basic)),
            ClientAuthMethod::Basic
        );
    }

    #[test]
    fn resolve_token_auth_type_override_aliases_parse() {
        for (raw, want) in [
            ("post", ClientAuthMethod::Post),
            ("client_secret_post", ClientAuthMethod::Post),
            ("basic", ClientAuthMethod::Basic),
            ("client_secret_basic", ClientAuthMethod::Basic),
        ] {
            assert_eq!(ClientAuthMethod::parse(raw).unwrap(), want);
        }
    }

    #[test]
    fn client_auth_method_parse_trims_and_ignores_case() {
        for (raw, want) in [
            ("  Post ", ClientAuthMethod::Post),
            ("\tCLIENT_SECRET_POST\n", ClientAuthMethod::Post),
            (" BASIC", ClientAuthMethod::Basic),
            ("Client_Secret_Basic  ", ClientAuthMethod::Basic),
        ] {
            assert_eq!(ClientAuthMethod::parse(raw).unwrap(), want, "{raw:?}");
        }
    }

    #[test]
    fn client_auth_method_parse_rejects_unsupported() {
        for raw in ["private_key_jwt", "", "client_secret_jwt"] {
            let err = ClientAuthMethod::parse(raw).unwrap_err();
            assert!(matches!(err, Error::InvalidAuthMethod(_)), "{err}");
        }
    }

    #[test]
    fn resolve_token_auth_type_discovery_post_only() {
        let supported = strs(&["client_secret_post"]);
        assert_eq!(
            resolve_token_auth_method(Some(&supported), None),
            ClientAuthMethod::Post
        );
    }

    #[test]
    fn resolve_token_auth_type_discovery_prefers_basic_over_post() {
        let supported = strs(&["client_secret_post", "client_secret_basic"]);
        assert_eq!(
            resolve_token_auth_method(Some(&supported), None),
            ClientAuthMethod::Basic
        );
    }

    #[test]
    fn resolve_token_auth_type_discovery_none_defaults_to_basic() {
        assert_eq!(
            resolve_token_auth_method(None, None),
            ClientAuthMethod::Basic
        );
        assert_eq!(
            resolve_token_auth_method(Some(&[]), None),
            ClientAuthMethod::Basic
        );
    }

    #[test]
    fn resolve_token_auth_type_discovery_unsupported_only_defaults_to_basic() {
        let supported = strs(&["client_secret_jwt", "private_key_jwt"]);
        assert_eq!(
            resolve_token_auth_method(Some(&supported), None),
            ClientAuthMethod::Basic
        );
    }

    async fn idp(extra: Value) -> FakeIdp {
        FakeIdp::start(&[SigningAlgorithm::Rs256], &jwks(&[]), extra).await
    }

    async fn discover_with(extra: Value, config: &DiscoveryConfig) -> Result<Discovery> {
        let idp = idp(extra).await;
        discover(&reqwest::Client::new(), &idp.issuer(), config).await
    }

    #[tokio::test]
    async fn discover_reads_core_fields_and_extras() {
        let mut idp = idp(json!({})).await;
        let issuer = idp.issuer();
        idp.set_discovery(json!({
            "userinfo_endpoint": format!("{issuer}/userinfo"),
            "end_session_endpoint": format!("{issuer}/oauth2/sessions/logout"),
            "revocation_endpoint": format!("{issuer}/oauth2/revoke"),
            "introspection_endpoint": format!("{issuer}/oauth2/introspect"),
            "id_token_signing_alg_values_supported": ["HS256", "ES256", "RS256", "XS999"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        }))
        .await;
        let d = discover(
            &reqwest::Client::new(),
            &issuer,
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(d.issuer, issuer);
        assert_eq!(
            d.authorization_endpoint.as_str(),
            format!("{issuer}/oauth2/auth")
        );
        assert_eq!(d.token_endpoint.as_str(), idp.token_url());
        assert_eq!(d.jwks_uri.as_str(), idp.jwks_url());
        assert_eq!(
            d.userinfo_endpoint.unwrap().as_str(),
            format!("{issuer}/userinfo")
        );
        assert_eq!(
            d.end_session_endpoint.unwrap().as_str(),
            format!("{issuer}/oauth2/sessions/logout")
        );
        assert_eq!(
            d.revocation_endpoint.unwrap().as_str(),
            format!("{issuer}/oauth2/revoke")
        );
        assert_eq!(
            d.introspection_endpoint.unwrap().as_str(),
            format!("{issuer}/oauth2/introspect")
        );
        assert_eq!(
            d.id_token_signing_alg_values_supported,
            strs(&["HS256", "ES256", "RS256", "XS999"])
        );
        assert_eq!(d.signing_algorithms, vec![SigningAlgorithm::Rs256]);
        assert_eq!(d.token_endpoint_auth_method, ClientAuthMethod::Basic);
    }

    #[tokio::test]
    async fn discover_absent_extras_are_none() {
        let d = discover_with(json!({}), &DiscoveryConfig::default())
            .await
            .unwrap();
        assert!(d.userinfo_endpoint.is_none());
        assert!(d.end_session_endpoint.is_none());
        assert!(d.revocation_endpoint.is_none());
        assert!(d.introspection_endpoint.is_none());
        assert_eq!(d.token_endpoint_auth_method, ClientAuthMethod::Basic);
        assert!(!d.authorization_response_iss_parameter_supported);
    }

    #[tokio::test]
    async fn discover_reads_iss_parameter_supported() {
        let d = discover_with(
            json!({ "authorization_response_iss_parameter_supported": true }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap();
        assert!(d.authorization_response_iss_parameter_supported);
    }

    fn hint(id: &str, name: &str) -> IdpHint {
        IdpHint {
            id: id.into(),
            name: name.into(),
        }
    }

    #[tokio::test]
    async fn discover_reads_idp_hints_supported() {
        let d = discover_with(
            json!({ "idp_hints_supported": [
                { "id": "github", "name": "GitHub" },
                { "id": "playground", "name": "Playground" },
            ] }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            d.idp_hints_supported,
            vec![hint("github", "GitHub"), hint("playground", "Playground")]
        );
        assert!(d.supports_idp_hint("github"));
        assert!(!d.supports_idp_hint("google"));
    }

    #[tokio::test]
    async fn discover_reads_idp_hints_from_a_forseti_document() {
        let mut doc: Value =
            serde_json::from_str(include_str!("../tests/fixtures/forseti-discovery.json")).unwrap();
        let doc = doc.as_object_mut().unwrap();
        // The fake IdP serves its own issuer and endpoints.
        for key in [
            "issuer",
            "authorization_endpoint",
            "token_endpoint",
            "jwks_uri",
        ] {
            doc.remove(key);
        }
        let d = discover_with(Value::Object(doc.clone()), &DiscoveryConfig::default())
            .await
            .unwrap();
        assert_eq!(
            d.idp_hints_supported,
            vec![hint("playground", "Playground")]
        );
        assert!(d.supports_idp_hint("playground"));
    }

    #[tokio::test]
    async fn discover_absent_idp_hints_is_empty() {
        let d = discover_with(json!({}), &DiscoveryConfig::default())
            .await
            .unwrap();
        assert!(d.idp_hints_supported.is_empty());
        assert!(!d.supports_idp_hint("github"));
    }

    #[tokio::test]
    async fn discover_drops_malformed_idp_hints() {
        let long = "a".repeat(65);
        let d = discover_with(
            json!({ "idp_hints_supported": [
                { "id": "github", "name": "GitHub" },
                { "id": "github", "name": "Duplicate" },
                { "id": "bad id", "name": "Space" },
                { "id": long, "name": "Too long" },
                { "id": "", "name": "Empty" },
                { "id": 7, "name": "Number" },
                { "name": "No id" },
                "google",
                { "id": "google" },
                { "id": "apple", "name": "  " },
                { "id": "a.b_c-1", "name": " Custom " },
            ] }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            d.idp_hints_supported,
            vec![
                hint("github", "GitHub"),
                hint("google", "google"),
                hint("apple", "apple"),
                hint("a.b_c-1", "Custom"),
            ]
        );
    }

    #[tokio::test]
    async fn discover_tolerates_non_array_idp_hints() {
        for value in [
            json!("github"),
            json!({ "id": "github" }),
            json!(42),
            json!(null),
        ] {
            let d = discover_with(
                json!({ "idp_hints_supported": value }),
                &DiscoveryConfig::default(),
            )
            .await
            .unwrap();
            assert!(d.idp_hints_supported.is_empty());
        }
    }

    #[test]
    fn idp_hints_are_capped() {
        let entries: Vec<Value> = (0..40).map(|i| json!({ "id": format!("p{i}") })).collect();
        let hints = parse_idp_hints(Some(Value::Array(entries)));
        assert_eq!(hints.len(), MAX_IDP_HINTS);
        assert_eq!(hints[31].id, "p31");
    }

    #[tokio::test]
    async fn discover_missing_algs_defaults_to_rs256() {
        let d = discover_with(
            json!({ "id_token_signing_alg_values_supported": null }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap();
        assert!(d.id_token_signing_alg_values_supported.is_empty());
        assert_eq!(d.signing_algorithms, vec![SigningAlgorithm::Rs256]);
    }

    #[tokio::test]
    async fn discover_rejects_symmetric_only_algs() {
        let err = discover_with(
            json!({ "id_token_signing_alg_values_supported": ["HS256", "none"] }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Discovery(_)), "{err}");
        assert!(err.to_string().contains("no acceptable"), "{err}");
    }

    fn all_supported() -> Value {
        let names: Vec<&str> = ASYMMETRIC_ALGORITHMS.iter().map(|a| a.name()).collect();
        json!({ "id_token_signing_alg_values_supported": names })
    }

    #[tokio::test]
    async fn discover_default_excludes_es256_and_eddsa() {
        let d = discover_with(all_supported(), &DiscoveryConfig::default())
            .await
            .unwrap();
        assert_eq!(d.signing_algorithms, DEFAULT_ALGORITHMS.to_vec());
        assert!(!d.signing_algorithms.contains(&SigningAlgorithm::Es256));
        assert!(!d.signing_algorithms.contains(&SigningAlgorithm::EdDsa));
    }

    #[tokio::test]
    async fn discover_allowlist_opts_into_es256_and_eddsa() {
        let d = discover_with(
            all_supported(),
            &allowlist(&[SigningAlgorithm::EdDsa, SigningAlgorithm::Es256]),
        )
        .await
        .unwrap();
        assert_eq!(
            d.signing_algorithms,
            vec![SigningAlgorithm::Es256, SigningAlgorithm::EdDsa]
        );
    }

    #[tokio::test]
    async fn discover_with_only_256_bit_curves_advertised_names_the_opt_in() {
        for (advertised, names) in [
            (json!(["ES256"]), "only ES256;"),
            (json!(["ES256", "HS256", "EdDSA"]), "only ES256 and EdDSA;"),
        ] {
            let extra = json!({ "id_token_signing_alg_values_supported": advertised });
            let err = discover_with(extra.clone(), &DiscoveryConfig::default())
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Discovery(_)), "{err}");
            let msg = err.to_string();
            assert!(msg.contains(names), "{msg}");
            assert!(msg.contains("DiscoveryConfig::signing_algorithms"), "{msg}");

            let d = discover_with(extra, &allowlist(&[SigningAlgorithm::Es256]))
                .await
                .unwrap();
            assert_eq!(d.signing_algorithms, vec![SigningAlgorithm::Es256]);
        }
    }

    #[tokio::test]
    async fn discover_negotiates_post_and_honours_override() {
        let post_only = json!({ "token_endpoint_auth_methods_supported": ["client_secret_post"] });
        let d = discover_with(post_only.clone(), &DiscoveryConfig::default())
            .await
            .unwrap();
        assert_eq!(d.token_endpoint_auth_method, ClientAuthMethod::Post);

        let config = DiscoveryConfig {
            token_endpoint_auth_method: Some(ClientAuthMethod::Basic),
            ..DiscoveryConfig::default()
        };
        let d = discover_with(post_only, &config).await.unwrap();
        assert_eq!(d.token_endpoint_auth_method, ClientAuthMethod::Basic);
    }

    fn allowlist(algs: &[SigningAlgorithm]) -> DiscoveryConfig {
        DiscoveryConfig {
            signing_algorithms: Some(algs.to_vec()),
            ..DiscoveryConfig::default()
        }
    }

    #[tokio::test]
    async fn discover_allowlist_narrows_and_never_widens() {
        let advertised = json!({ "id_token_signing_alg_values_supported": ["RS256", "ES256", "ES384", "EdDSA"] });
        let config = allowlist(&[
            SigningAlgorithm::Rs256,
            SigningAlgorithm::Ps256,
            SigningAlgorithm::Es384,
        ]);
        let d = discover_with(advertised, &config).await.unwrap();
        assert_eq!(
            d.signing_algorithms,
            vec![SigningAlgorithm::Rs256, SigningAlgorithm::Es384]
        );

        let d = discover_with(
            json!({ "id_token_signing_alg_values_supported": null }),
            &allowlist(&[SigningAlgorithm::Rs256, SigningAlgorithm::Es384]),
        )
        .await
        .unwrap();
        assert_eq!(d.signing_algorithms, vec![SigningAlgorithm::Rs256]);
    }

    #[tokio::test]
    async fn discover_fails_when_the_allowlist_leaves_nothing() {
        for config in [allowlist(&[SigningAlgorithm::Es384]), allowlist(&[])] {
            let err = discover_with(
                json!({ "id_token_signing_alg_values_supported": ["RS256", "ES256"] }),
                &config,
            )
            .await
            .unwrap_err();
            assert!(matches!(err, Error::Discovery(_)), "{err}");
            assert!(err.to_string().contains("signing_algorithms"), "{err}");
        }
    }

    #[tokio::test]
    async fn discover_drops_invalid_optional_endpoints() {
        let d = discover_with(
            json!({
                "end_session_endpoint": "javascript:alert(1)",
                "revocation_endpoint": "https://user:pw@idp.example.com/revoke",
                "userinfo_endpoint": "/userinfo",
            }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap();
        assert!(d.end_session_endpoint.is_none());
        assert!(d.revocation_endpoint.is_none());
        assert!(d.userinfo_endpoint.is_none());
    }

    #[tokio::test]
    async fn discover_rejects_invalid_jwks_uri() {
        let err = discover_with(
            json!({ "jwks_uri": "data:application/json,{}" }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::InvalidUrl(_)), "{err}");
    }

    #[tokio::test]
    async fn discover_rejects_issuer_mismatch() {
        let err = discover_with(
            json!({ "issuer": "https://evil.example.com" }),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Discovery(_)), "{err}");
        assert!(!err.to_string().contains("evil.example.com"), "{err}");
    }

    #[tokio::test]
    async fn discover_issuer_with_trailing_slash() {
        let mut idp = idp(json!({})).await;
        let issuer = format!("{}/", idp.url());
        idp.set_discovery(json!({ "issuer": issuer })).await;
        let d = discover(
            &reqwest::Client::new(),
            &issuer,
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(d.issuer, issuer);
    }

    #[tokio::test]
    async fn discover_trailing_slash_mismatch_is_rejected() {
        let mut idp = idp(json!({})).await;
        idp.set_discovery(json!({ "issuer": format!("{}/", idp.url()) }))
            .await;
        let err = discover(
            &reqwest::Client::new(),
            &idp.issuer(),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Discovery(_)), "{err}");
    }

    #[tokio::test]
    async fn discover_non_success_status_is_an_error() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(503)
            .create_async()
            .await;
        let err = discover(
            &reqwest::Client::new(),
            &server.url(),
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Discovery(_)), "{err}");
    }

    #[tokio::test]
    async fn discover_malformed_metadata_is_an_error() {
        let err = discover_with(json!({ "jwks_uri": null }), &DiscoveryConfig::default())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Discovery(_)), "{err}");
        assert!(!err.to_string().contains("jwks_uri"), "{err}");
    }

    #[tokio::test]
    async fn discover_rejects_non_http_issuer() {
        let err = discover(
            &reqwest::Client::new(),
            "ftp://idp.example.com",
            &DiscoveryConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::InvalidUrl(_)), "{err}");
    }

    const CLIENT_ID: &str = "client-1";

    async fn rsa_idp(algs: &[SigningAlgorithm]) -> FakeIdp {
        FakeIdp::start(algs, &jwks(&[rsa_key()]), json!({})).await
    }

    async fn connect(idp: &FakeIdp, config: DiscoveryHandleConfig) -> DiscoveryHandle {
        DiscoveryHandle::connect(reqwest::Client::new(), &idp.issuer(), config)
            .await
            .unwrap()
    }

    fn failing(handle: &DiscoveryHandle) -> bool {
        handle.inner.failing.load(Ordering::Acquire)
    }

    fn end_session(issuer: &str, name: &str) -> Value {
        json!({ "end_session_endpoint": format!("{issuer}/{name}") })
    }

    fn has_end_session(handle: &DiscoveryHandle, name: &str) -> bool {
        handle
            .current()
            .end_session_endpoint
            .as_ref()
            .is_some_and(|url| url.path() == format!("/{name}"))
    }

    async fn verify_with(handle: &DiscoveryHandle, key: &FixtureKey) -> Result<Value> {
        let discovery = handle.current();
        let claims = id_token_claims(&discovery.issuer, CLIENT_ID, "alice", "nonce");
        let token = sign_id_token(key, Some(key.kid()), &claims);
        handle
            .jwks()
            .verify(
                &token,
                &TokenPolicy::new(&discovery.issuer, CLIENT_ID),
                &discovery.signing_algorithms,
            )
            .await
    }

    async fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
        for _ in 0..200 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what} did not happen within 2 s");
    }

    #[test]
    fn handle_is_clone_send_and_sync() {
        fn assert_shared<T: Clone + Send + Sync + 'static>() {}
        assert_shared::<DiscoveryHandle>();
    }

    #[tokio::test]
    async fn handle_connect_serves_the_document_and_the_key_cache() {
        let idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(&idp, DiscoveryHandleConfig::default()).await;

        assert_eq!(handle.issuer(), idp.issuer());
        let discovery = handle.current();
        assert_eq!(discovery.issuer, idp.issuer());
        assert_eq!(discovery.jwks_uri.as_str(), idp.jwks_url());
        assert_eq!(handle.jwks().jwks_uri().as_str(), idp.jwks_url());
        assert_eq!(handle.inner.ttl, Duration::from_secs(24 * 60 * 60));
        assert!(!failing(&handle));

        handle.jwks().prime().await.unwrap();
        verify_with(&handle, &rsa_key()).await.unwrap();
    }

    #[tokio::test]
    async fn handle_connect_makes_one_attempt() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        idp.fail_discovery(503).await;
        let err = DiscoveryHandle::connect(
            reqwest::Client::new(),
            &idp.issuer(),
            DiscoveryHandleConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Discovery(_)), "{err}");
    }

    #[tokio::test]
    async fn handle_fixed_serves_the_given_document_and_cache() {
        let idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let http = reqwest::Client::new();
        let discovery = discover(&http, &idp.issuer(), &DiscoveryConfig::default())
            .await
            .unwrap();
        let cache = JwksCache::new(
            http,
            Url::parse("http://127.0.0.1:1/jwks").unwrap(),
            JwksCacheConfig::default(),
        );
        let handle = DiscoveryHandle::fixed(discovery, cache.clone());

        assert_eq!(handle.issuer(), idp.issuer());
        assert_eq!(handle.current().issuer, idp.issuer());
        cache.prime_raw(&jwks(&[rsa_key()]).to_string()).unwrap();
        verify_with(&handle, &rsa_key()).await.unwrap();
    }

    #[tokio::test]
    async fn handle_refresh_swaps_a_rotated_document() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(&idp, DiscoveryHandleConfig::default()).await;
        let before = handle.current();
        assert!(before.end_session_endpoint.is_none());

        idp.set_discovery(end_session(&idp.issuer(), "logout"))
            .await;
        handle.refresh().await.unwrap();

        let after = handle.current();
        assert!(!Arc::ptr_eq(&before, &after));
        assert!(has_end_session(&handle, "logout"));
        assert!(
            before.end_session_endpoint.is_none(),
            "old Arc is untouched"
        );
    }

    fn with_es256() -> DiscoveryHandleConfig {
        DiscoveryHandleConfig {
            discovery: allowlist(&[SigningAlgorithm::Rs256, SigningAlgorithm::Es256]),
            ..DiscoveryHandleConfig::default()
        }
    }

    #[tokio::test]
    async fn handle_refresh_moves_the_key_cache_with_jwks_uri() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256, SigningAlgorithm::Es256]).await;
        let handle = connect(&idp, with_es256()).await;
        verify_with(&handle, &rsa_key()).await.unwrap();

        let mut other = mockito::Server::new_async().await;
        other
            .mock("GET", "/keys")
            .with_body(jwks(&[ec_key()]).to_string())
            .create_async()
            .await;
        let moved = format!("{}/keys", other.url());
        idp.set_discovery(json!({ "jwks_uri": moved })).await;
        handle.refresh().await.unwrap();

        assert_eq!(handle.current().jwks_uri.as_str(), moved);
        assert_eq!(handle.jwks().jwks_uri().as_str(), moved);
        verify_with(&handle, &ec_key()).await.unwrap();
        let err = verify_with(&handle, &rsa_key()).await.unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
    }

    #[tokio::test]
    async fn handle_refresh_with_the_same_jwks_uri_keeps_the_key_set() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256, SigningAlgorithm::Es256]).await;
        let handle = connect(&idp, with_es256()).await;
        verify_with(&handle, &rsa_key()).await.unwrap();

        idp.set_jwks(&jwks(&[ec_key()])).await;
        idp.set_discovery(end_session(&idp.issuer(), "logout"))
            .await;
        handle.refresh().await.unwrap();

        assert!(has_end_session(&handle, "logout"));
        assert_eq!(handle.jwks().jwks_uri().as_str(), idp.jwks_url());
        verify_with(&handle, &rsa_key())
            .await
            .expect("no refetch, so the RSA key is still the current set");

        handle.jwks().reset_cooldown();
        verify_with(&handle, &ec_key())
            .await
            .expect("a kid miss fetches the served set");
    }

    #[tokio::test]
    async fn handle_refresh_refuses_an_issuer_mismatch_and_keeps_the_document() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(&idp, DiscoveryHandleConfig::default()).await;
        let before = handle.current();

        idp.set_discovery(json!({ "issuer": "https://evil.example.com" }))
            .await;
        let err = handle.refresh().await.unwrap_err();

        assert!(matches!(err, Error::Discovery(_)), "{err}");
        assert!(!err.to_string().contains("evil.example.com"), "{err}");
        assert!(Arc::ptr_eq(&before, &handle.current()));
        assert!(failing(&handle));
    }

    #[tokio::test]
    async fn handle_refresh_refuses_a_bad_jwks_uri_and_keeps_the_cache() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(&idp, DiscoveryHandleConfig::default()).await;
        let before = handle.current();

        idp.set_discovery(json!({ "jwks_uri": "data:application/json,{}" }))
            .await;
        let err = handle.refresh().await.unwrap_err();

        assert!(matches!(err, Error::InvalidUrl(_)), "{err}");
        assert!(Arc::ptr_eq(&before, &handle.current()));
        assert_eq!(handle.jwks().jwks_uri().as_str(), idp.jwks_url());
    }

    #[tokio::test]
    async fn handle_refresh_refuses_a_symmetric_only_algorithm_set() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(&idp, DiscoveryHandleConfig::default()).await;
        let before = handle.current();

        idp.set_discovery(json!({ "id_token_signing_alg_values_supported": ["HS256"] }))
            .await;
        let err = handle.refresh().await.unwrap_err();

        assert!(matches!(err, Error::Discovery(_)), "{err}");
        assert!(Arc::ptr_eq(&before, &handle.current()));
        assert_eq!(
            handle.current().signing_algorithms,
            vec![SigningAlgorithm::Rs256]
        );
    }

    #[tokio::test]
    async fn handle_refresh_rederives_the_algorithm_set() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(&idp, with_es256()).await;
        assert_eq!(
            handle.current().signing_algorithms,
            vec![SigningAlgorithm::Rs256]
        );

        idp.set_discovery(
            json!({ "id_token_signing_alg_values_supported": ["RS256", "ES256", "HS256"] }),
        )
        .await;
        handle.refresh().await.unwrap();

        assert_eq!(
            handle.current().signing_algorithms,
            vec![SigningAlgorithm::Rs256, SigningAlgorithm::Es256]
        );
    }

    #[tokio::test]
    async fn handle_refresh_keeps_the_configured_allowlist() {
        let mut idp = FakeIdp::start(
            &[SigningAlgorithm::Rs256],
            &jwks(&[rsa_key(), ec_key()]),
            json!({}),
        )
        .await;
        let handle = connect(
            &idp,
            DiscoveryHandleConfig {
                discovery: allowlist(&[SigningAlgorithm::Rs256]),
                ..DiscoveryHandleConfig::default()
            },
        )
        .await;

        idp.set_discovery(json!({ "id_token_signing_alg_values_supported": ["RS256", "ES256"] }))
            .await;
        handle.refresh().await.unwrap();

        assert_eq!(
            handle.current().signing_algorithms,
            vec![SigningAlgorithm::Rs256]
        );
        verify_with(&handle, &rsa_key()).await.unwrap();
        let err = verify_with(&handle, &ec_key()).await.unwrap_err();
        assert!(matches!(err, Error::InvalidToken(_)), "{err}");
    }

    #[tokio::test]
    async fn handle_refresh_keeps_the_default_exclusion() {
        let mut idp = FakeIdp::start(
            &[SigningAlgorithm::Rs256],
            &jwks(&[rsa_key(), ec_key(), ed25519_key()]),
            json!({}),
        )
        .await;
        let handle = connect(&idp, DiscoveryHandleConfig::default()).await;

        idp.set_discovery(all_supported()).await;
        handle.refresh().await.unwrap();
        assert_eq!(
            handle.current().signing_algorithms,
            DEFAULT_ALGORITHMS.to_vec()
        );
        verify_with(&handle, &rsa_key()).await.unwrap();
        for key in [ec_key(), ed25519_key()] {
            let err = verify_with(&handle, &key).await.unwrap_err();
            assert!(matches!(err, Error::InvalidToken(_)), "{err}");
        }

        let before = handle.current();
        idp.set_discovery(json!({ "id_token_signing_alg_values_supported": ["ES256", "EdDSA"] }))
            .await;
        let err = handle.refresh().await.unwrap_err();
        assert!(
            err.to_string()
                .contains("DiscoveryConfig::signing_algorithms"),
            "{err}"
        );
        assert!(Arc::ptr_eq(&before, &handle.current()));
    }

    #[tokio::test]
    async fn handle_refresh_recovers_after_a_server_error() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(&idp, DiscoveryHandleConfig::default()).await;
        let before = handle.current();

        idp.fail_discovery(500).await;
        let err = handle.refresh().await.unwrap_err();
        assert!(matches!(err, Error::Discovery(_)), "{err}");
        assert!(Arc::ptr_eq(&before, &handle.current()));
        assert!(failing(&handle));

        idp.set_discovery(end_session(&idp.issuer(), "logout"))
            .await;
        handle.refresh().await.unwrap();
        assert!(!failing(&handle));
        assert!(has_end_session(&handle, "logout"));
    }

    #[tokio::test]
    async fn handle_failing_flag_flips_once_per_outage() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(&idp, DiscoveryHandleConfig::default()).await;

        idp.fail_discovery(500).await;
        handle.refresh().await.unwrap_err();
        assert!(failing(&handle));
        handle.refresh().await.unwrap_err();
        assert!(failing(&handle), "stays set through the outage");

        idp.set_discovery(json!({})).await;
        handle.refresh().await.unwrap();
        assert!(!failing(&handle));
        handle.refresh().await.unwrap();
        assert!(!failing(&handle), "stays clear while healthy");

        idp.fail_discovery(502).await;
        handle.refresh().await.unwrap_err();
        assert!(failing(&handle), "a new outage sets it again");
    }

    #[tokio::test]
    async fn handle_ttl_below_the_floor_is_raised() {
        let idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(
            &idp,
            DiscoveryHandleConfig {
                ttl: Duration::from_secs(1),
                ..DiscoveryHandleConfig::default()
            },
        )
        .await;
        assert_eq!(handle.inner.ttl, Duration::from_secs(60));
        assert_eq!(handle.inner.min_ttl, Duration::from_secs(60));

        let handle = connect(
            &idp,
            DiscoveryHandleConfig {
                ttl: Duration::from_millis(50),
                min_ttl: Duration::from_millis(10),
                ..DiscoveryHandleConfig::default()
            },
        )
        .await;
        assert_eq!(handle.inner.ttl, Duration::from_millis(50));
    }

    #[tokio::test]
    async fn handle_run_refresh_follows_the_ttl_and_retries_after_a_failure() {
        let mut idp = rsa_idp(&[SigningAlgorithm::Rs256]).await;
        let handle = connect(
            &idp,
            DiscoveryHandleConfig {
                ttl: Duration::from_millis(50),
                min_ttl: Duration::from_millis(20),
                ..DiscoveryHandleConfig::default()
            },
        )
        .await;
        let driver = {
            let handle = handle.clone();
            tokio::spawn(async move { handle.run_refresh().await })
        };

        idp.set_discovery(end_session(&idp.issuer(), "first")).await;
        wait_for("the first refresh", || has_end_session(&handle, "first")).await;

        idp.fail_discovery(500).await;
        wait_for("the failure to be noticed", || failing(&handle)).await;
        assert!(has_end_session(&handle, "first"), "last good document kept");

        idp.set_discovery(end_session(&idp.issuer(), "second"))
            .await;
        wait_for("the recovery", || has_end_session(&handle, "second")).await;
        assert!(!failing(&handle));

        driver.abort();
    }
}
