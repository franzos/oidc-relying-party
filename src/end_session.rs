//! RP-initiated logout URL (RP-Initiated Logout 1.0 §2).

use url::Url;

use crate::discovery::Discovery;

/// The parameters of an end-session request; each is sent only when present.
#[derive(Clone, Debug, Default)]
pub struct EndSessionRequest<'a> {
    /// The ID token last issued to the user.
    pub id_token_hint: Option<&'a str>,
    /// This client's id.
    pub client_id: Option<&'a str>,
    /// Where the IdP sends the browser afterwards, sent exactly as given so it
    /// matches the string registered with the IdP.
    pub post_logout_redirect_uri: Option<&'a str>,
    /// Opaque value the IdP passes back on the post-logout redirect.
    pub state: Option<&'a str>,
}

/// The IdP's `end_session_endpoint` with `req`'s parameters appended, or `None`
/// when the IdP advertises no endpoint and logout stays local.
#[must_use]
pub fn build_end_session_url(discovery: &Discovery, req: &EndSessionRequest) -> Option<Url> {
    let mut url = discovery.end_session_endpoint.clone()?;
    let params = [
        ("id_token_hint", req.id_token_hint),
        ("client_id", req.client_id),
        ("post_logout_redirect_uri", req.post_logout_redirect_uri),
        ("state", req.state),
    ];
    let present: Vec<_> = params
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect();
    // An empty `query_pairs_mut` would leave a bare `?` behind.
    if !present.is_empty() {
        url.query_pairs_mut().extend_pairs(present);
    }
    Some(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::SigningAlgorithm;
    use crate::discovery::ClientAuthMethod;

    fn discovery(end_session: Option<&str>) -> Discovery {
        let url = |p: &str| Url::parse(&format!("https://idp.example.com{p}")).unwrap();
        Discovery {
            issuer: "https://idp.example.com".into(),
            authorization_endpoint: url("/auth"),
            token_endpoint: url("/token"),
            jwks_uri: url("/jwks"),
            userinfo_endpoint: None,
            end_session_endpoint: end_session.map(|s| Url::parse(s).unwrap()),
            revocation_endpoint: None,
            introspection_endpoint: None,
            id_token_signing_alg_values_supported: vec!["RS256".into()],
            signing_algorithms: vec![SigningAlgorithm::Rs256],
            token_endpoint_auth_method: ClientAuthMethod::Basic,
            authorization_response_iss_parameter_supported: false,
            idp_hints_supported: Vec::new(),
        }
    }

    fn pairs(url: &Url) -> Vec<(String, String)> {
        url.query_pairs().into_owned().collect()
    }

    #[test]
    fn end_session_absent_logs_out_locally() {
        let req = EndSessionRequest {
            id_token_hint: Some("hint"),
            client_id: Some("client1"),
            ..EndSessionRequest::default()
        };
        assert_eq!(build_end_session_url(&discovery(None), &req), None);

        let d = discovery(Some("https://idp.example.com/logout"));
        let url = build_end_session_url(&d, &req).unwrap();
        assert_eq!(
            url.as_str(),
            "https://idp.example.com/logout?id_token_hint=hint&client_id=client1"
        );
    }

    #[test]
    fn end_session_url_encodes_every_parameter() {
        let d = discovery(Some("https://idp.example.com/oauth2/sessions/logout"));
        let back = "https://app.example.com/after logout?x=1&y=2#frag";
        let req = EndSessionRequest {
            id_token_hint: Some("a.b+c/d=="),
            client_id: Some("client one&two"),
            post_logout_redirect_uri: Some(back),
            state: Some("s t&=?"),
        };
        let url = build_end_session_url(&d, &req).unwrap();
        assert_eq!(url.path(), "/oauth2/sessions/logout");
        assert_eq!(
            pairs(&url),
            vec![
                ("id_token_hint".into(), "a.b+c/d==".into()),
                ("client_id".into(), "client one&two".into()),
                ("post_logout_redirect_uri".into(), back.into()),
                ("state".into(), "s t&=?".into()),
            ]
        );
        let query = url.query().unwrap();
        assert!(!query.contains("&two"), "{query}");
        assert!(query.contains("id_token_hint=a.b%2Bc%2Fd%3D%3D"), "{query}");
        assert!(url.fragment().is_none());
    }

    #[test]
    fn post_logout_redirect_uri_is_sent_verbatim() {
        let d = discovery(Some("https://idp.example.com/logout"));
        let req = EndSessionRequest {
            post_logout_redirect_uri: Some("https://app.example"),
            ..EndSessionRequest::default()
        };
        let url = build_end_session_url(&d, &req).unwrap();
        assert_eq!(
            pairs(&url),
            vec![(
                "post_logout_redirect_uri".into(),
                "https://app.example".into()
            )]
        );
    }

    #[test]
    fn end_session_url_keeps_the_endpoint_query() {
        let d = discovery(Some("https://idp.example.com/logout?tenant=a"));
        let req = EndSessionRequest {
            state: Some("s1"),
            ..EndSessionRequest::default()
        };
        let url = build_end_session_url(&d, &req).unwrap();
        assert_eq!(url.query(), Some("tenant=a&state=s1"));
    }

    #[test]
    fn end_session_url_without_parameters_is_the_bare_endpoint() {
        let d = discovery(Some("https://idp.example.com/logout"));
        let url = build_end_session_url(&d, &EndSessionRequest::default()).unwrap();
        assert_eq!(url.as_str(), "https://idp.example.com/logout");
    }
}
