//! An independent relying-party layer on top of `openidconnect`, not part of it.
//!
//! `openidconnect` verifies an ID token's signature, issuer, audience, expiry and
//! nonce. This crate adds the rest: discovery kept current on a TTL, a JWKS cache
//! with strict key selection, the remaining OIDC Core ID-token checks,
//! back-channel logout-token validation, Forseti's account-deletion notices, the
//! end-session URL, RFC 7009 revocation, refresh classification and the error
//! codes an authorization response may carry.
//!
//! It holds no sessions or storage and depends on no web framework. It makes only
//! the protocol's HTTP calls. No `openidconnect`, `oauth2` or `jsonwebtoken` type
//! appears in its public API.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod algorithms;
pub mod auth_response;
pub mod authorize;
pub mod discovery;
pub mod end_session;
mod error;
pub mod id_token;
pub mod jwks;
pub mod logout_token;
pub mod revocation;
pub mod security_event;
pub mod token;
pub mod unverified;

#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(docsrs, doc(cfg(feature = "test-support")))]
pub mod test_support;

pub use error::Error;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

/// The crate's result type.
pub type Result<T> = std::result::Result<T, Error>;
