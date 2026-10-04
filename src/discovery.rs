//! Provider metadata fetch and validation.

use serde::{Deserialize, Serialize};
use url::Url;

use crate::algorithms::{allowed_signing_algorithms, SigningAlgorithm};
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
pub struct DiscoveryConfig {
    /// Forces the token-endpoint auth method instead of negotiating it from discovery.
    pub token_endpoint_auth_method: Option<ClientAuthMethod>,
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
}

/// Fetches `{issuer}/.well-known/openid-configuration` once and validates it.
///
/// The advertised `issuer` must equal `issuer` exactly. Required endpoints that
/// fail URL validation are an error; optional ones are dropped with a warning.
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
    let issuer_url = validate_url(issuer, true)
        .ok_or_else(|| Error::InvalidUrl("issuer must be an http(s) URL with a host".into()))?;
    let allow_http = issuer_url.scheme() == "http";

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
    let signing_algorithms = allowed_signing_algorithms(&id_token_signing_alg_values_supported);
    if signing_algorithms.is_empty() {
        return Err(Error::Discovery(
            "no acceptable id_token signing algorithm advertised".into(),
        ));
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
        id_token_signing_alg_values_supported,
        signing_algorithms,
        issuer: meta.issuer,
    })
}

/// An absolute https URL, or http when `allow_http`, with a host and no userinfo.
fn validate_url(raw: &str, allow_http: bool) -> Option<Url> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let scheme_ok = parsed.scheme() == "https" || (allow_http && parsed.scheme() == "http");
    if !scheme_ok || parsed.host_str().is_none_or(str::is_empty) {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(parsed)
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
    use crate::test_support::{jwks, FakeIdp};
    use serde_json::{json, Value};

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn validate_discovery_url_https_always_ok() {
        assert!(validate_url("https://idp.example.com/logout", false).is_some());
        assert!(validate_url("https://idp.example.com/logout", true).is_some());
    }

    #[test]
    fn validate_discovery_url_http_only_when_allowed() {
        assert!(validate_url("http://host.containers.internal:4444/x", false).is_none());
        assert!(validate_url("http://host.containers.internal:4444/x", true).is_some());
    }

    #[test]
    fn validate_discovery_url_rejects_non_web_schemes_and_userinfo() {
        assert!(validate_url("javascript:alert(1)", true).is_none());
        assert!(validate_url("data:text/html,x", true).is_none());
        assert!(validate_url("https://user:pw@idp.example.com/x", true).is_none());
        assert!(validate_url("https://user@idp.example.com/x", true).is_none());
        assert!(validate_url("", true).is_none());
        assert!(validate_url("/relative/path", true).is_none());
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
        assert_eq!(
            d.signing_algorithms,
            vec![SigningAlgorithm::Rs256, SigningAlgorithm::Es256]
        );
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
        };
        let d = discover_with(post_only, &config).await.unwrap();
        assert_eq!(d.token_endpoint_auth_method, ClientAuthMethod::Basic);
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
}
