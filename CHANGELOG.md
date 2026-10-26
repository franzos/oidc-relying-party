# Changelog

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
