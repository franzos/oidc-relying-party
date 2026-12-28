# Changelog

## [0.6.0] - 2026-12-28

### Added
- `security_event`: `SecurityEventReceiver` verifies the account-deletion notices Forseti sends, with RFC 8935 error codes
- `FakeIdp::serve_forseti`, `FakeIdp::fail_forseti`, `SecurityEventReceiver::reset_cooldown`, `account_purged_claims` and `sign_security_event` in `test-support`

### Fixed
- A caller dropped during a JWKS fetch doesn't cancel it, which left the cooldown armed and the keys stale

## [0.5.0] - 2026-12-08

### Added
- `DEFAULT_ALGORITHMS`, the signing algorithms accepted by default

### Changed
- ES256 and EdDSA are accepted only when listed in `signing_algorithms`
- Discovery names the opt-in when the IdP advertises only those

## [0.4.1] - 2026-12-07

### Added
- `DiscoveryConfig::allow_insecure_http` accepts an `http` issuer and its endpoints on any host

## [0.4.0] - 2026-12-06

### Added
- `DiscoveryConfig::signing_algorithms` to narrow the accepted signing algorithms
- ES384, RS384, RS512, PS384 and PS512
- `JwksCacheConfig::min_rsa_bits` (default 2048) and `JwksCacheConfig::max_stale`
- `rsa_3072_key`, `ec_p384_key` and `FixtureKey::with_algorithm` in `test-support`

### Changed
- `SigningAlgorithm`, `DiscoveryConfig` and `JwksCacheConfig` are `#[non_exhaustive]`
- `ASYMMETRIC_ALGORITHMS` is a slice
- `http` issuers and endpoints are accepted on loopback hosts only
- RSA keys below 2048 bits are refused
- `IdTokenPolicy` redacts `client_secret` in `Debug`

### Fixed
- rustls, rustls-webpki and webpki-roots updated past open RustSec advisories

## [0.3.0] - 2026-10-26

### Added
- `Discovery::idp_hints_supported` and `Discovery::supports_idp_hint`, read from the non-standard `idp_hints_supported` discovery key

### Changed
- `Discovery` has a new public field, so struct literals need `idp_hints_supported`

## [0.2.0] - 2026-10-23

### Added
- `DiscoveryHandle`: provider metadata re-fetched on a TTL, the last good document kept on failure, a differing `issuer` refused, the signing-algorithm set re-derived and the JWKS cache re-pointed when `jwks_uri` moves
- `FakeIdp::fail_discovery` and `FakeIdp::set_jwks` in `test-support`

## [0.1.0] - 2026-10-04

### Added
- Provider discovery with URL validation and token-endpoint auth negotiation
- JWKS cache with strict key selection and a single-flighted refetch on unknown `kid`
- ID-token verification per OIDC Core 3.1.3.7, with optional `max_age` and `iat` age limits
- Authorization request with PKCE S256, `nonce` and `state`
- Code exchange and refresh; a refreshed ID token is verified and must keep the subject
- Bearer-token verification with an explicit audience opt-out and ID-token shape refusal
- Back-channel logout-token validation, end-session URL, RFC 7009 revocation
- RFC 9207 `iss` check for the callback and the authorization error codes as an enum
- `test-support` feature: in-process fake IdP, fixture keys, token builders
