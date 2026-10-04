//! Code exchange and refresh.

use std::time::Duration;

use openidconnect::core::{CoreClient, CoreErrorResponseType, CoreTokenResponse};
use openidconnect::{
    AuthType, AuthUrl, AuthorizationCode, ClientId, ClientSecret, EndpointNotSet, EndpointSet,
    IssuerUrl, JsonWebKeySet, OAuth2TokenResponse, PkceCodeVerifier, RedirectUrl, RefreshToken,
    RequestTokenError, StandardErrorResponse, TokenResponse as _, TokenUrl,
};
use url::Url;

use crate::discovery::{ClientAuthMethod, Discovery};
use crate::id_token::{verify_id_token, IdTokenPolicy};
use crate::jwks::JwksCache;
use crate::{Error, Result};

/// Access-token lifetime assumed when the response has no `expires_in` (RFC 6749 §5.1
/// only recommends it); short, so the refresh path runs soon.
pub const DEFAULT_EXPIRES_IN: Duration = Duration::from_secs(300);

/// A successful token-endpoint response.
pub struct TokenResponse {
    /// The access token.
    pub access_token: String,
    /// The refresh token; on refresh, `None` means the IdP did not rotate it.
    pub refresh_token: Option<String>,
    /// The ID token exactly as received, not yet verified.
    pub id_token: Option<String>,
    /// Access-token lifetime, [`DEFAULT_EXPIRES_IN`] when the IdP left it out.
    pub expires_in: Duration,
    /// Granted scopes; empty when the response did not list them.
    pub scopes: Vec<String>,
}

impl From<CoreTokenResponse> for TokenResponse {
    fn from(resp: CoreTokenResponse) -> Self {
        Self {
            access_token: resp.access_token().secret().clone(),
            refresh_token: resp.refresh_token().map(|t| t.secret().clone()),
            id_token: resp.id_token().map(ToString::to_string),
            expires_in: resp.expires_in().unwrap_or(DEFAULT_EXPIRES_IN),
            scopes: resp
                .scopes()
                .map(|s| s.iter().map(|s| s.as_str().to_owned()).collect())
                .unwrap_or_default(),
        }
    }
}

/// How a refresh-token exchange ended.
#[non_exhaustive]
pub enum RefreshOutcome {
    /// New tokens; the ID token, when present, is verified and carries the expected subject.
    Refreshed(TokenResponse),
    /// The IdP answered `invalid_grant`: the grant is expired, revoked or rotated.
    InvalidGrant,
    /// The response carried an ID token that failed verification or named a different
    /// subject; handled like [`RefreshOutcome::InvalidGrant`].
    IdTokenRejected(Error),
    /// Any other failure; the session stays valid and the refresh can be retried.
    Transient(Error),
}

pub(crate) type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointNotSet,
>;

/// An `openidconnect` client for `discovery`'s endpoints, built per call.
pub(crate) fn core_client(
    discovery: &Discovery,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<Client> {
    let issuer = IssuerUrl::new(discovery.issuer.clone())
        .map_err(|_| Error::InvalidUrl("issuer is not a URL".into()))?;
    let auth_type = match discovery.token_endpoint_auth_method {
        ClientAuthMethod::Basic => AuthType::BasicAuth,
        ClientAuthMethod::Post => AuthType::RequestBody,
    };
    let client = CoreClient::new(
        ClientId::new(client_id.to_owned()),
        issuer,
        JsonWebKeySet::new(vec![]),
    )
    .set_auth_uri(AuthUrl::from_url(discovery.authorization_endpoint.clone()))
    .set_token_uri(TokenUrl::from_url(discovery.token_endpoint.clone()))
    .set_auth_type(auth_type);
    Ok(match client_secret {
        Some(secret) => client.set_client_secret(ClientSecret::new(secret.to_owned())),
        None => client,
    })
}

/// Exchanges an authorization code with its PKCE verifier.
///
/// `id_token` in the result is always `Some`; verify it with [`verify_id_token`],
/// passing the nonce and the access token. `http` must not follow redirects.
///
/// # Errors
///
/// [`Error::TokenEndpoint`] for an OAuth error (its error code only), an
/// unparseable response or a response without an ID token, [`Error::Http`] when the
/// request fails, [`Error::InvalidUrl`] when the issuer is not a URL.
pub async fn exchange_code(
    http: &reqwest::Client,
    discovery: &Discovery,
    client_id: &str,
    client_secret: Option<&str>,
    redirect_uri: &Url,
    code: &str,
    pkce_verifier: &str,
) -> Result<TokenResponse> {
    let tokens: TokenResponse = core_client(discovery, client_id, client_secret)?
        .set_redirect_uri(RedirectUrl::from_url(redirect_uri.clone()))
        .exchange_code(AuthorizationCode::new(code.to_owned()))
        .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_owned()))
        .request_async(http)
        .await
        .map_err(token_error)?
        .into();
    if tokens.id_token.is_none() {
        return Err(Error::TokenEndpoint(
            "no id_token in the token response".into(),
        ));
    }
    Ok(tokens)
}

/// Exchanges a refresh token and classifies the result.
///
/// `invalid_grant` (RFC 6749 §5.2: expired, revoked or already rotated) is
/// [`RefreshOutcome::InvalidGrant`]; every other token-endpoint failure, network and
/// server errors included, is [`RefreshOutcome::Transient`].
///
/// The ID token is optional in a refresh response. When present it is verified with
/// [`verify_id_token`] (no nonce, no `at_hash` binding) and its `sub` must equal
/// `expected_subject` (OIDC Core 12.2); otherwise the result is
/// [`RefreshOutcome::IdTokenRejected`]. `http` must not follow redirects.
#[expect(
    clippy::too_many_arguments,
    reason = "flat parameters keep the call site free of a config struct"
)]
pub async fn exchange_refresh_token(
    http: &reqwest::Client,
    discovery: &Discovery,
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
    jwks: &JwksCache,
    id_token_policy: &IdTokenPolicy,
    expected_subject: &str,
) -> RefreshOutcome {
    let client = match core_client(discovery, client_id, client_secret) {
        Ok(client) => client,
        Err(err) => return RefreshOutcome::Transient(err),
    };
    let refresh_token = RefreshToken::new(refresh_token.to_owned());
    let resp: TokenResponse = match client
        .exchange_refresh_token(&refresh_token)
        .request_async(http)
        .await
    {
        Ok(resp) => resp.into(),
        Err(RequestTokenError::ServerResponse(resp))
            if *resp.error() == CoreErrorResponseType::InvalidGrant =>
        {
            return RefreshOutcome::InvalidGrant;
        }
        Err(err) => return RefreshOutcome::Transient(token_error(err)),
    };
    if let Some(jwt) = resp.id_token.as_deref() {
        match verify_id_token(jwks, discovery, jwt, None, None, id_token_policy).await {
            Ok(claims) if claims.subject == expected_subject => {}
            Ok(_) => {
                return RefreshOutcome::IdTokenRejected(Error::Claims(
                    "refreshed ID token names a different subject".into(),
                ));
            }
            Err(err) => return RefreshOutcome::IdTokenRejected(err),
        }
    }
    RefreshOutcome::Refreshed(resp)
}

/// Never includes the response body or `error_description`.
fn token_error<RE: std::error::Error + 'static>(
    err: RequestTokenError<RE, StandardErrorResponse<CoreErrorResponseType>>,
) -> Error {
    match err {
        RequestTokenError::ServerResponse(resp) => Error::TokenEndpoint(resp.error().to_string()),
        RequestTokenError::Request(err) => {
            let mut reason = err.to_string();
            let mut source = err.source();
            while let Some(cause) = source {
                reason = format!("{reason}: {cause}");
                source = cause.source();
            }
            Error::Http(reason)
        }
        RequestTokenError::Parse(..) => {
            Error::TokenEndpoint("token endpoint response does not parse".into())
        }
        RequestTokenError::Other(reason) => Error::TokenEndpoint(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::SigningAlgorithm;
    use crate::id_token::tests::provider;
    use crate::test_support::{id_token_claims, jwks, rsa_key, sign_id_token, FakeIdp, TOKEN_PATH};
    use mockito::Matcher;
    use serde_json::{json, Value};

    const CLIENT_ID: &str = "client1";

    async fn idp() -> FakeIdp {
        FakeIdp::start(&[SigningAlgorithm::Rs256], &jwks(&[rsa_key()]), json!({})).await
    }

    async fn serve_token(idp: &mut FakeIdp, status: usize, body: &Value) -> mockito::Mock {
        idp.server()
            .mock("POST", TOKEN_PATH)
            .with_status(status)
            .with_header("content-type", "application/json")
            .with_body(body.to_string())
            .create_async()
            .await
    }

    fn redirect() -> Url {
        Url::parse("http://localhost/callback").unwrap()
    }

    async fn exchange(discovery: &Discovery) -> Result<TokenResponse> {
        exchange_code(
            &reqwest::Client::new(),
            discovery,
            CLIENT_ID,
            Some("secret"),
            &redirect(),
            "code",
            "verifier",
        )
        .await
    }

    async fn refresh(discovery: &Discovery, jwks: &JwksCache) -> RefreshOutcome {
        exchange_refresh_token(
            &reqwest::Client::new(),
            discovery,
            CLIENT_ID,
            Some("secret"),
            "rt",
            jwks,
            &IdTokenPolicy::new(CLIENT_ID),
            "u1",
        )
        .await
    }

    fn refresh_id_token(issuer: &str, sub: &str) -> String {
        let mut claims = id_token_claims(issuer, CLIENT_ID, sub, "n");
        claims.as_object_mut().unwrap().remove("nonce");
        sign_id_token(&rsa_key(), Some(rsa_key().kid()), &claims)
    }

    async fn serve_id_token(idp: &mut FakeIdp, id_token: &str) {
        serve_token(
            idp,
            200,
            &json!({ "access_token": "at", "token_type": "Bearer", "id_token": id_token }),
        )
        .await;
    }

    #[test]
    fn missing_expires_in_defaults() {
        let resp: CoreTokenResponse =
            serde_json::from_value(json!({ "access_token": "at", "token_type": "Bearer" }))
                .unwrap();
        let tokens = TokenResponse::from(resp);
        assert_eq!(tokens.expires_in, Duration::from_secs(300));
        assert!(tokens.refresh_token.is_none());
        assert!(tokens.id_token.is_none());
        assert!(tokens.scopes.is_empty());
    }

    #[tokio::test]
    async fn exchange_code_sends_pkce_verifier_redirect_and_basic_auth() {
        let mut idp = idp().await;
        let (discovery, _) = provider(&idp).await;
        let id_token = sign_id_token(
            &rsa_key(),
            Some(rsa_key().kid()),
            &id_token_claims(&idp.issuer(), CLIENT_ID, "u1", "n"),
        );
        let mock = idp
            .server()
            .mock("POST", TOKEN_PATH)
            .match_header("authorization", Matcher::Regex("^Basic ".into()))
            .match_body(Matcher::AllOf(vec![
                Matcher::UrlEncoded("grant_type".into(), "authorization_code".into()),
                Matcher::UrlEncoded("code".into(), "code".into()),
                Matcher::UrlEncoded("code_verifier".into(), "verifier".into()),
                Matcher::UrlEncoded("redirect_uri".into(), redirect().to_string()),
            ]))
            .with_header("content-type", "application/json")
            .with_body(
                json!({
                    "access_token": "at", "token_type": "Bearer", "expires_in": 60,
                    "refresh_token": "rt", "scope": "openid email", "id_token": id_token,
                })
                .to_string(),
            )
            .create_async()
            .await;

        let tokens = exchange(&discovery).await.unwrap();
        mock.assert_async().await;
        assert_eq!(tokens.access_token, "at");
        assert_eq!(tokens.refresh_token.as_deref(), Some("rt"));
        assert_eq!(tokens.id_token.as_deref(), Some(id_token.as_str()));
        assert_eq!(tokens.expires_in, Duration::from_secs(60));
        assert_eq!(
            tokens.scopes,
            vec!["openid".to_string(), "email".to_string()]
        );
    }

    #[tokio::test]
    async fn client_secret_post_sends_credentials_in_body() {
        let mut idp = idp().await;
        let (mut discovery, _) = provider(&idp).await;
        discovery.token_endpoint_auth_method = ClientAuthMethod::Post;
        let id_token = sign_id_token(
            &rsa_key(),
            None,
            &id_token_claims(&idp.issuer(), CLIENT_ID, "u1", "n"),
        );
        let mock = idp
            .server()
            .mock("POST", TOKEN_PATH)
            .match_header("authorization", Matcher::Missing)
            .match_body(Matcher::AllOf(vec![
                Matcher::UrlEncoded("client_id".into(), CLIENT_ID.into()),
                Matcher::UrlEncoded("client_secret".into(), "secret".into()),
            ]))
            .with_header("content-type", "application/json")
            .with_body(
                json!({ "access_token": "at", "token_type": "Bearer", "id_token": id_token })
                    .to_string(),
            )
            .create_async()
            .await;
        exchange(&discovery).await.unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn exchange_code_without_id_token_fails() {
        let mut idp = idp().await;
        let (discovery, _) = provider(&idp).await;
        serve_token(
            &mut idp,
            200,
            &json!({ "access_token": "at", "token_type": "Bearer" }),
        )
        .await;
        assert!(matches!(
            exchange(&discovery).await,
            Err(Error::TokenEndpoint(_))
        ));
    }

    #[tokio::test]
    async fn token_endpoint_error_carries_the_code_only() {
        let mut idp = idp().await;
        let (discovery, _) = provider(&idp).await;
        serve_token(
            &mut idp,
            400,
            &json!({ "error": "invalid_grant", "error_description": "code abc123 expired" }),
        )
        .await;
        match exchange(&discovery).await {
            Err(Error::TokenEndpoint(reason)) => assert_eq!(reason, "invalid_grant"),
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("exchange succeeded"),
        }
    }

    #[tokio::test]
    async fn refresh_invalid_grant_ends_the_session() {
        let mut idp = idp().await;
        let (discovery, cache) = provider(&idp).await;
        serve_token(&mut idp, 400, &json!({ "error": "invalid_grant" })).await;
        assert!(matches!(
            refresh(&discovery, &cache).await,
            RefreshOutcome::InvalidGrant
        ));
    }

    #[tokio::test]
    async fn refresh_other_oauth_error_is_transient() {
        let mut idp = idp().await;
        let (discovery, cache) = provider(&idp).await;
        serve_token(&mut idp, 401, &json!({ "error": "invalid_client" })).await;
        assert!(matches!(
            refresh(&discovery, &cache).await,
            RefreshOutcome::Transient(Error::TokenEndpoint(_))
        ));
    }

    #[tokio::test]
    async fn refresh_server_error_is_transient() {
        let mut idp = idp().await;
        let (discovery, cache) = provider(&idp).await;
        idp.server()
            .mock("POST", TOKEN_PATH)
            .with_status(503)
            .with_body("<html>maintenance</html>")
            .create_async()
            .await;
        match refresh(&discovery, &cache).await {
            RefreshOutcome::Transient(Error::TokenEndpoint(reason)) => {
                assert!(!reason.contains("maintenance"));
            }
            _ => panic!("expected a transient token-endpoint error"),
        }
    }

    #[tokio::test]
    async fn refresh_network_error_is_transient() {
        let idp = idp().await;
        let (mut discovery, cache) = provider(&idp).await;
        discovery.token_endpoint = Url::parse("http://127.0.0.1:1/oauth2/token").unwrap();
        assert!(matches!(
            refresh(&discovery, &cache).await,
            RefreshOutcome::Transient(Error::Http(_))
        ));
    }

    #[tokio::test]
    async fn refresh_returns_rotated_tokens() {
        let mut idp = idp().await;
        let (discovery, cache) = provider(&idp).await;
        let mock = idp
            .server()
            .mock("POST", TOKEN_PATH)
            .match_body(Matcher::AllOf(vec![
                Matcher::UrlEncoded("grant_type".into(), "refresh_token".into()),
                Matcher::UrlEncoded("refresh_token".into(), "rt".into()),
            ]))
            .with_header("content-type", "application/json")
            .with_body(
                json!({ "access_token": "at2", "token_type": "Bearer", "refresh_token": "rt2" })
                    .to_string(),
            )
            .create_async()
            .await;
        let RefreshOutcome::Refreshed(tokens) = refresh(&discovery, &cache).await else {
            panic!("refresh failed");
        };
        mock.assert_async().await;
        assert_eq!(tokens.access_token, "at2");
        assert_eq!(tokens.refresh_token.as_deref(), Some("rt2"));
        assert!(tokens.id_token.is_none());
    }

    #[tokio::test]
    async fn refresh_rejects_id_token_for_another_subject() {
        let mut idp = idp().await;
        let (discovery, cache) = provider(&idp).await;
        let id_token = refresh_id_token(&idp.issuer(), "u2");
        serve_id_token(&mut idp, &id_token).await;
        assert!(matches!(
            refresh(&discovery, &cache).await,
            RefreshOutcome::IdTokenRejected(Error::Claims(_))
        ));
    }

    #[tokio::test]
    async fn refresh_rejects_tampered_id_token() {
        let mut idp = idp().await;
        let (discovery, cache) = provider(&idp).await;
        let genuine = refresh_id_token(&idp.issuer(), "u1");
        let other = refresh_id_token(&idp.issuer(), "u2");
        let (signed, _) = genuine.rsplit_once('.').unwrap();
        let (_, foreign_sig) = other.rsplit_once('.').unwrap();
        serve_id_token(&mut idp, &format!("{signed}.{foreign_sig}")).await;
        assert!(matches!(
            refresh(&discovery, &cache).await,
            RefreshOutcome::IdTokenRejected(Error::InvalidToken(_))
        ));
    }

    #[tokio::test]
    async fn refresh_keeps_id_token_for_the_same_subject() {
        let mut idp = idp().await;
        let (discovery, cache) = provider(&idp).await;
        let id_token = refresh_id_token(&idp.issuer(), "u1");
        serve_id_token(&mut idp, &id_token).await;
        let RefreshOutcome::Refreshed(tokens) = refresh(&discovery, &cache).await else {
            panic!("refresh failed");
        };
        assert_eq!(tokens.id_token.as_deref(), Some(id_token.as_str()));
    }
}
