/// Everything this crate can fail with.
///
/// Variants carry a short, log-safe reason. Token contents and IdP response
/// bodies are never included.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Provider discovery failed or the metadata is unusable.
    #[error("discovery: {0}")]
    Discovery(String),
    /// A URL from configuration or discovery failed validation.
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    /// A protocol HTTP call failed before a response could be judged.
    #[error("http: {0}")]
    Http(String),
    /// The JWKS could not be fetched or parsed.
    #[error("jwks: {0}")]
    Jwks(String),
    /// No usable key for the token, or the key failed the key rules.
    #[error("key: {0}")]
    Key(String),
    /// The token's signature or structure is invalid.
    #[error("invalid token: {0}")]
    InvalidToken(String),
    /// The token verified but a claim fails policy.
    #[error("claims: {0}")]
    Claims(String),
    /// The IdP answered the token endpoint with an OAuth error.
    #[error("token endpoint: {0}")]
    TokenEndpoint(String),
    /// The revocation endpoint answered with this non-2xx HTTP status.
    #[error("revocation endpoint returned HTTP {0}")]
    Revocation(u16),
    /// A configured token-endpoint auth method is not one this crate supports.
    #[error("unsupported token endpoint auth method `{0}`")]
    InvalidAuthMethod(String),
}
