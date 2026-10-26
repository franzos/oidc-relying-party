//! Checks on the authorization response: its `error` codes and the RFC 9207 `iss` parameter.

use crate::discovery::Discovery;
use crate::{Error, Result};

/// An `error` code from an authorization response (RFC 6749 §4.1.2.1, OIDC Core
/// 3.1.2.6).
///
/// The parameter is attacker-controlled; an unknown code becomes [`Self::Other`]
/// and its text is dropped, so it can't be echoed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthorizationErrorCode {
    /// `invalid_request`.
    InvalidRequest,
    /// `unauthorized_client`.
    UnauthorizedClient,
    /// `access_denied`.
    AccessDenied,
    /// `unsupported_response_type`.
    UnsupportedResponseType,
    /// `invalid_scope`.
    InvalidScope,
    /// `server_error`.
    ServerError,
    /// `temporarily_unavailable`.
    TemporarilyUnavailable,
    /// `interaction_required`.
    InteractionRequired,
    /// `login_required`.
    LoginRequired,
    /// `account_selection_required`.
    AccountSelectionRequired,
    /// `consent_required`.
    ConsentRequired,
    /// `invalid_request_uri`.
    InvalidRequestUri,
    /// `invalid_request_object`.
    InvalidRequestObject,
    /// `request_not_supported`.
    RequestNotSupported,
    /// `request_uri_not_supported`.
    RequestUriNotSupported,
    /// `registration_not_supported`.
    RegistrationNotSupported,
    /// Any other value, including an empty one.
    Other,
}

const KNOWN: [AuthorizationErrorCode; 16] = [
    AuthorizationErrorCode::InvalidRequest,
    AuthorizationErrorCode::UnauthorizedClient,
    AuthorizationErrorCode::AccessDenied,
    AuthorizationErrorCode::UnsupportedResponseType,
    AuthorizationErrorCode::InvalidScope,
    AuthorizationErrorCode::ServerError,
    AuthorizationErrorCode::TemporarilyUnavailable,
    AuthorizationErrorCode::InteractionRequired,
    AuthorizationErrorCode::LoginRequired,
    AuthorizationErrorCode::AccountSelectionRequired,
    AuthorizationErrorCode::ConsentRequired,
    AuthorizationErrorCode::InvalidRequestUri,
    AuthorizationErrorCode::InvalidRequestObject,
    AuthorizationErrorCode::RequestNotSupported,
    AuthorizationErrorCode::RequestUriNotSupported,
    AuthorizationErrorCode::RegistrationNotSupported,
];

impl AuthorizationErrorCode {
    /// The code for `raw`, matched exactly; anything unregistered is [`Self::Other`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        KNOWN
            .into_iter()
            .find(|code| code.as_str() == Some(raw))
            .unwrap_or(Self::Other)
    }

    /// The registered code, or `None` for [`Self::Other`].
    #[must_use]
    pub fn as_str(self) -> Option<&'static str> {
        Some(match self {
            Self::InvalidRequest => "invalid_request",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::AccessDenied => "access_denied",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::InvalidScope => "invalid_scope",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::InteractionRequired => "interaction_required",
            Self::LoginRequired => "login_required",
            Self::AccountSelectionRequired => "account_selection_required",
            Self::ConsentRequired => "consent_required",
            Self::InvalidRequestUri => "invalid_request_uri",
            Self::InvalidRequestObject => "invalid_request_object",
            Self::RequestNotSupported => "request_not_supported",
            Self::RequestUriNotSupported => "request_uri_not_supported",
            Self::RegistrationNotSupported => "registration_not_supported",
            Self::Other => return None,
        })
    }
}

/// Checks the authorization response `iss` parameter per RFC 9207 §2.4.
///
/// A present `iss` must equal `discovery.issuer` byte for byte. An absent one is
/// accepted unless the provider advertises
/// `authorization_response_iss_parameter_supported`.
///
/// # Errors
///
/// [`Error::Claims`] when `iss` differs from the issuer, or is absent while advertised.
pub fn check_authorization_response_iss(discovery: &Discovery, iss: Option<&str>) -> Result<()> {
    match iss {
        Some(iss) if iss == discovery.issuer => Ok(()),
        Some(_) => Err(Error::Claims(
            "authorization response iss does not match the issuer".into(),
        )),
        None if discovery.authorization_response_iss_parameter_supported => Err(Error::Claims(
            "authorization response iss is missing".into(),
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::SigningAlgorithm;
    use crate::discovery::ClientAuthMethod;
    use url::Url;

    const ISSUER: &str = "https://idp.example.com";

    fn discovery(iss_supported: bool) -> Discovery {
        let url = |p: &str| Url::parse(&format!("{ISSUER}{p}")).unwrap();
        Discovery {
            issuer: ISSUER.into(),
            authorization_endpoint: url("/auth"),
            token_endpoint: url("/token"),
            jwks_uri: url("/jwks"),
            userinfo_endpoint: None,
            end_session_endpoint: None,
            revocation_endpoint: None,
            introspection_endpoint: None,
            id_token_signing_alg_values_supported: vec!["RS256".into()],
            signing_algorithms: vec![SigningAlgorithm::Rs256],
            token_endpoint_auth_method: ClientAuthMethod::Basic,
            authorization_response_iss_parameter_supported: iss_supported,
            idp_hints_supported: Vec::new(),
        }
    }

    #[test]
    fn iss_absent_and_not_advertised_is_ok() {
        check_authorization_response_iss(&discovery(false), None).unwrap();
    }

    #[test]
    fn iss_absent_and_advertised_is_rejected() {
        let err = check_authorization_response_iss(&discovery(true), None).unwrap_err();
        assert!(matches!(err, Error::Claims(_)), "{err}");
    }

    #[test]
    fn iss_present_and_matching_is_ok() {
        for advertised in [false, true] {
            check_authorization_response_iss(&discovery(advertised), Some(ISSUER)).unwrap();
        }
    }

    #[test]
    fn iss_present_and_mismatching_is_rejected() {
        for advertised in [false, true] {
            for bad in ["https://evil.example.com", "https://idp.example.com/", ""] {
                let err = check_authorization_response_iss(&discovery(advertised), Some(bad))
                    .unwrap_err();
                assert!(matches!(err, Error::Claims(_)), "{err}");
                assert!(!err.to_string().contains("evil"), "{err}");
            }
        }
    }

    #[test]
    fn every_known_code_round_trips() {
        for code in KNOWN {
            let name = code.as_str().unwrap();
            assert_eq!(AuthorizationErrorCode::parse(name), code);
        }
        assert_eq!(AuthorizationErrorCode::Other.as_str(), None);
    }

    #[test]
    fn known_oauth_error_codes_pass_through() {
        for known in ["access_denied", "server_error", "login_required"] {
            assert_eq!(AuthorizationErrorCode::parse(known).as_str(), Some(known));
        }
    }

    #[test]
    fn unknown_code_maps_to_other() {
        let long_garbage = "x".repeat(8192);
        for hostile in [
            "evil\r\nSet-Cookie: pwned=1",
            "a\u{0}b",
            "access_denied&admin=1",
            "<script>alert(1)</script>",
            "",
            "ACCESS_DENIED",
            " access_denied",
            "invalid_grant",
            long_garbage.as_str(),
        ] {
            assert_eq!(
                AuthorizationErrorCode::parse(hostile),
                AuthorizationErrorCode::Other,
                "{hostile:?}"
            );
        }
    }
}
