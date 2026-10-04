//! Best-effort refresh-token revocation (RFC 7009).

use base64::prelude::{Engine as _, BASE64_STANDARD};
use url::form_urlencoded;

use crate::discovery::{ClientAuthMethod, Discovery};
use crate::{Error, Result};

/// Revokes `token` as a refresh token at the IdP's `revocation_endpoint`.
///
/// `auth` is usually `discovery.token_endpoint_auth_method`. With
/// [`ClientAuthMethod::Basic`] and a secret, the id and secret are form-urlencoded
/// before base64 (RFC 6749 §2.3.1); otherwise `client_id`, and `client_secret`
/// when given, go in the body. Any 2xx is success, an unknown token included
/// (RFC 7009 §2.2).
///
/// # Errors
///
/// [`Error::Discovery`] when the IdP advertises no revocation endpoint,
/// [`Error::Http`] when the request fails, [`Error::Revocation`] with the status
/// for a non-2xx answer; the response body is never read.
pub async fn revoke_refresh_token(
    http: &reqwest::Client,
    discovery: &Discovery,
    client_id: &str,
    client_secret: Option<&str>,
    auth: ClientAuthMethod,
    token: &str,
) -> Result<()> {
    let endpoint = discovery
        .revocation_endpoint
        .clone()
        .ok_or_else(|| Error::Discovery("provider advertises no revocation_endpoint".into()))?;

    let mut form = vec![("token", token), ("token_type_hint", "refresh_token")];
    let mut request = http.post(endpoint);
    match (auth, client_secret) {
        (ClientAuthMethod::Basic, Some(secret)) => {
            let id: String = form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
            let secret: String = form_urlencoded::byte_serialize(secret.as_bytes()).collect();
            let credential = BASE64_STANDARD.encode(format!("{id}:{secret}"));
            request = request.header(
                reqwest::header::AUTHORIZATION,
                format!("Basic {credential}"),
            );
        }
        (ClientAuthMethod::Post, _) | (ClientAuthMethod::Basic, None) => {
            form.push(("client_id", client_id));
            if let Some(secret) = client_secret {
                form.push(("client_secret", secret));
            }
        }
    }

    let response = request
        .form(&form)
        .send()
        .await
        .map_err(|e| Error::Http(e.to_string()))?;
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(Error::Revocation(status.as_u16()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::SigningAlgorithm;
    use crate::id_token::tests::provider;
    use crate::test_support::{jwks, rsa_key, FakeIdp, REVOCATION_PATH};
    use mockito::Matcher;
    use serde_json::json;

    const CLIENT_ID: &str = "client 1";
    const SECRET: &str = "s3cr:t/+";

    async fn idp_with_revocation() -> (FakeIdp, Discovery) {
        let mut idp =
            FakeIdp::start(&[SigningAlgorithm::Rs256], &jwks(&[rsa_key()]), json!({})).await;
        let endpoint = format!("{}{REVOCATION_PATH}", idp.url());
        idp.set_discovery(json!({ "revocation_endpoint": endpoint }))
            .await;
        let (discovery, _) = provider(&idp).await;
        (idp, discovery)
    }

    async fn revoke(
        discovery: &Discovery,
        secret: Option<&str>,
        auth: ClientAuthMethod,
    ) -> Result<()> {
        revoke_refresh_token(
            &reqwest::Client::new(),
            discovery,
            CLIENT_ID,
            secret,
            auth,
            "rt-1",
        )
        .await
    }

    fn token_params() -> Vec<Matcher> {
        vec![
            Matcher::UrlEncoded("token".into(), "rt-1".into()),
            Matcher::UrlEncoded("token_type_hint".into(), "refresh_token".into()),
        ]
    }

    #[tokio::test]
    async fn revokes_with_basic_auth_urlencoding_the_credentials() {
        let (mut idp, discovery) = idp_with_revocation().await;
        let expected = format!(
            "Basic {}",
            BASE64_STANDARD.encode("client+1:s3cr%3At%2F%2B")
        );
        let mock = idp
            .server()
            .mock("POST", REVOCATION_PATH)
            .match_header("authorization", expected.as_str())
            .match_header("content-type", "application/x-www-form-urlencoded")
            .match_body(Matcher::AllOf(token_params()))
            .with_status(200)
            .create_async()
            .await;
        revoke(&discovery, Some(SECRET), ClientAuthMethod::Basic)
            .await
            .unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn revokes_with_credentials_in_the_body_for_post() {
        let (mut idp, discovery) = idp_with_revocation().await;
        let mut body = token_params();
        body.push(Matcher::UrlEncoded("client_id".into(), CLIENT_ID.into()));
        body.push(Matcher::UrlEncoded("client_secret".into(), SECRET.into()));
        let mock = idp
            .server()
            .mock("POST", REVOCATION_PATH)
            .match_header("authorization", Matcher::Missing)
            .match_body(Matcher::AllOf(body))
            .with_status(200)
            .create_async()
            .await;
        revoke(&discovery, Some(SECRET), ClientAuthMethod::Post)
            .await
            .unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn basic_without_a_secret_sends_the_client_id_in_the_body() {
        let (mut idp, discovery) = idp_with_revocation().await;
        let mut body = token_params();
        body.push(Matcher::UrlEncoded("client_id".into(), CLIENT_ID.into()));
        let mock = idp
            .server()
            .mock("POST", REVOCATION_PATH)
            .match_header("authorization", Matcher::Missing)
            .match_body(Matcher::AllOf(body))
            .with_status(200)
            .create_async()
            .await;
        revoke(&discovery, None, ClientAuthMethod::Basic)
            .await
            .unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn any_2xx_is_success() {
        let (mut idp, discovery) = idp_with_revocation().await;
        idp.server()
            .mock("POST", REVOCATION_PATH)
            .with_status(204)
            .create_async()
            .await;
        assert!(revoke(&discovery, Some(SECRET), ClientAuthMethod::Basic)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn non_2xx_reports_the_status_without_the_body() {
        let (mut idp, discovery) = idp_with_revocation().await;
        idp.server()
            .mock("POST", REVOCATION_PATH)
            .with_status(401)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"invalid_client","error_description":"rt-1 leaked"}"#)
            .create_async()
            .await;
        let err = revoke(&discovery, Some(SECRET), ClientAuthMethod::Basic)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Revocation(401)), "{err:?}");
        let shown = format!("{err} {err:?}");
        assert!(
            !shown.contains("rt-1") && !shown.contains("invalid_client"),
            "{shown}"
        );
    }

    #[tokio::test]
    async fn no_revocation_endpoint_is_an_error() {
        let idp = FakeIdp::start(&[SigningAlgorithm::Rs256], &jwks(&[rsa_key()]), json!({})).await;
        let (discovery, _) = provider(&idp).await;
        assert!(discovery.revocation_endpoint.is_none());
        assert!(matches!(
            revoke(&discovery, Some(SECRET), ClientAuthMethod::Basic).await,
            Err(Error::Discovery(_))
        ));
    }
}
