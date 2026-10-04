//! Authorization request with PKCE, nonce and state.

use openidconnect::core::CoreAuthenticationFlow;
use openidconnect::{CsrfToken, Nonce, PkceCodeChallenge, RedirectUrl, Scope};
use url::Url;

use crate::discovery::Discovery;
use crate::token::core_client;
use crate::Result;

/// The scopes for a login: `configured`, or `openid email profile` when it is empty.
///
/// `offline_access` is requested only when configured: Keycloak keeps only an
/// offline session when that is all a client asks for, which ends its SSO session
/// and RP-initiated logout.
#[must_use]
pub fn login_scopes(configured: &[String]) -> Vec<String> {
    if configured.is_empty() {
        ["openid", "email", "profile"].map(String::from).to_vec()
    } else {
        configured.to_vec()
    }
}

/// An authorize URL and the values the callback needs; storing them is up to the caller.
pub struct AuthorizationRequest {
    /// Where to send the browser.
    pub url: Url,
    /// The `state` sent; the callback must carry the same value.
    pub state: String,
    /// The `nonce` sent; pass it to [`verify_id_token`](crate::id_token::verify_id_token).
    pub nonce: String,
    /// The PKCE S256 verifier; pass it to [`exchange_code`](crate::token::exchange_code).
    pub pkce_verifier: String,
}

/// Builds an authorization-code request with PKCE S256 and a fresh `state` and `nonce`.
///
/// `openid` is always requested once, whether or not `scopes` lists it.
/// `extra_params` are appended as given (Hydra's `audience`, `prompt`, `max_age`);
/// they must not repeat a parameter the request already sets.
///
/// # Errors
///
/// [`Error::InvalidUrl`](crate::Error::InvalidUrl) when the issuer is not a URL.
pub fn build_authorization_request(
    discovery: &Discovery,
    client_id: &str,
    redirect_uri: &Url,
    scopes: &[String],
    extra_params: &[(String, String)],
) -> Result<AuthorizationRequest> {
    let client = core_client(discovery, client_id, None)?
        .set_redirect_uri(RedirectUrl::from_url(redirect_uri.clone()));
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut request = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(challenge);
    for scope in scopes.iter().filter(|s| *s != "openid") {
        request = request.add_scope(Scope::new(scope.clone()));
    }
    for (name, value) in extra_params {
        request = request.add_extra_param(name.as_str(), value.as_str());
    }
    let (url, state, nonce) = request.url();
    Ok(AuthorizationRequest {
        url,
        state: state.secret().clone(),
        nonce: nonce.secret().clone(),
        pkce_verifier: verifier.secret().clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::SigningAlgorithm;
    use crate::id_token::tests::provider;
    use crate::test_support::{jwks, rsa_key, FakeIdp};
    use serde_json::json;
    use std::collections::HashMap;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(ToString::to_string).collect()
    }

    async fn discovery() -> Discovery {
        let idp = FakeIdp::start(&[SigningAlgorithm::Rs256], &jwks(&[rsa_key()]), json!({})).await;
        provider(&idp).await.0
    }

    fn params(req: &AuthorizationRequest) -> HashMap<String, Vec<String>> {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for (k, v) in req.url.query_pairs().into_owned() {
            map.entry(k).or_default().push(v);
        }
        map
    }

    fn build(
        discovery: &Discovery,
        scopes: &[String],
        extra: &[(String, String)],
    ) -> AuthorizationRequest {
        let redirect = Url::parse("http://localhost/callback").unwrap();
        build_authorization_request(discovery, "client1", &redirect, scopes, extra).unwrap()
    }

    #[test]
    fn offline_access_only_when_configured() {
        assert_eq!(login_scopes(&[]), strs(&["openid", "email", "profile"]));
        assert_eq!(
            login_scopes(&strs(&["openid", "orgs", "offline_access"])),
            strs(&["openid", "orgs", "offline_access"])
        );
    }

    #[tokio::test]
    async fn audience_param_absent_by_default() {
        let discovery = discovery().await;
        let req = build(&discovery, &login_scopes(&[]), &[]);
        let params = params(&req);
        assert!(!params.contains_key("audience"));
        assert!(!params.contains_key("organization_id"));
        assert_eq!(params["scope"], ["openid email profile"]);
    }

    #[tokio::test]
    async fn audience_param_only_when_configured() {
        let discovery = discovery().await;
        let extra = [
            ("audience".to_string(), "formshive".to_string()),
            ("organization_id".to_string(), "org-1".to_string()),
        ];
        let params = params(&build(&discovery, &strs(&["openid"]), &extra));
        assert_eq!(params["audience"], ["formshive"]);
        assert_eq!(params["organization_id"], ["org-1"]);
    }

    #[tokio::test]
    async fn openid_requested_once() {
        let discovery = discovery().await;
        for scopes in [strs(&["openid", "email"]), strs(&["email"])] {
            let params = params(&build(&discovery, &scopes, &[]));
            assert_eq!(params["scope"], ["openid email"]);
        }
    }

    #[tokio::test]
    async fn request_carries_pkce_s256_state_and_nonce() {
        let discovery = discovery().await;
        let req = build(&discovery, &login_scopes(&[]), &[]);
        let params = params(&req);
        assert!(req
            .url
            .as_str()
            .starts_with(discovery.authorization_endpoint.as_str()));
        assert_eq!(params["response_type"], ["code"]);
        assert_eq!(params["client_id"], ["client1"]);
        assert_eq!(params["redirect_uri"], ["http://localhost/callback"]);
        assert_eq!(params["code_challenge_method"], ["S256"]);
        assert_eq!(params["state"], std::slice::from_ref(&req.state));
        assert_eq!(params["nonce"], std::slice::from_ref(&req.nonce));
        assert!(!params.contains_key("code_verifier"));
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(
            &openidconnect::PkceCodeVerifier::new(req.pkce_verifier.clone()),
        );
        assert_eq!(params["code_challenge"], [challenge.as_str().to_owned()]);

        let other = build(&discovery, &login_scopes(&[]), &[]);
        assert_ne!(other.state, req.state);
        assert_ne!(other.nonce, req.nonce);
        assert_ne!(other.pkce_verifier, req.pkce_verifier);
    }
}
