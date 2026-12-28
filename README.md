# oidc-relying-party

[`openidconnect`](https://crates.io/crates/openidconnect) verifies an ID token's signature, issuer, audience, expiry and nonce. A relying party has to check and call a fair bit more than that: `azp`, `at_hash`, key selection from the JWKS, refresh outcomes, back-channel logout tokens, revocation. This crate handles that part, on top of `openidconnect`.

## What it does

- Discovery: fetches provider metadata and validates every URL (https, or http only on a loopback host - `localhost`, 127.0.0.0/8 or `::1` - for a local test IdP, or on any host with `DiscoveryConfig::allow_insecure_http`; a host, no userinfo, no https-to-http downgrade from the issuer). Exposes `end_session_endpoint`, `revocation_endpoint`, `introspection_endpoint` and `userinfo_endpoint`, and picks the token-endpoint client authentication from what the provider advertises. Reads the non-standard `idp_hints_supported` list (`[{"id", "name"}]`, as Forseti advertises it) into `Discovery::idp_hints_supported`, dropping malformed entries, and `Discovery::supports_idp_hint` checks an `idp_hint` against it. `DiscoveryHandle` re-fetches on a TTL (24 h by default, 60 s floor), swaps the document atomically, keeps the last good one when a fetch fails or the advertised `issuer` differs, re-derives the signing-algorithm set and re-points the JWKS cache when `jwks_uri` moves.
- JWKS cache: TTL with a floor, body cap, fetch timeout, one refetch on an unknown `kid` per cooldown, negative cache for unknown `kid`s, an optional limit on how long a set is trusted while refreshes fail, strict key selection (see below).
- ID-token verification per OIDC Core 3.1.3.7 on top of `openidconnect`: `azp`, `at_hash`, optional `iat` and `auth_time` age limits, `email` only when verified, any other claim from the verified payload.
- Bearer-token (JWT access token) verification with the same cache and key rules.
- Authorization request with PKCE S256, `nonce` and `state`.
- Code exchange and refresh; a refresh result is classified as refreshed, `invalid_grant`, ID token rejected (bad signature or a different `sub`), or transient.
- Back-channel logout-token validation (Back-Channel Logout 1.0 §2.6).
- Verification of the account-deletion notices Forseti sends (RFC 8417 tokens, RISC `account-purged`), with the error codes of RFC 8935.
- RP-initiated logout URL (RP-Initiated Logout 1.0 §2) and RFC 7009 revocation.
- Authorization-response error codes (RFC 6749 §4.1.2.1, OIDC Core 3.1.2.6) as an enum with an `Other` case that drops unknown text, and the RFC 9207 `iss` check (required when the provider advertises it).
- Unverified header and payload decode, for routing and logging only.

## What it doesn't do

Sessions, cookies, routes, storage and framework glue stay in your app. That includes the `jti` replay store, the `sid`-to-session mapping, PKCE verifier storage and the startup retry when the first discovery fails.

The only HTTP calls it makes are discovery, Forseti's configuration document, JWKS, token exchange, refresh and revocation. No `openidconnect`, `oauth2` or `jsonwebtoken` type shows up in the public API, so you can upgrade those without touching your code.

## Usage

```toml
[dependencies]
oidc-relying-party = "0.6"

[dev-dependencies]
oidc-relying-party = { version = "0.6", features = ["test-support"] }
```

### Discovery and the key cache

```rust,no_run
use oidc_relying_party::discovery::{DiscoveryHandle, DiscoveryHandleConfig};

# async fn run() -> oidc_relying_party::Result<()> {
let http = reqwest::Client::new();
let handle = DiscoveryHandle::connect(http, "https://idp.example", DiscoveryHandleConfig::default()).await?;
handle.jwks().prime().await?;

let refresher = handle.clone();
tokio::spawn(async move { refresher.run_refresh().await });

// Per request: the current document and the cache that follows it.
let discovery = handle.current();
let jwks = handle.jwks();
# let _ = (discovery, jwks);
# Ok(()) }
```

`connect` makes one discovery attempt and returns its error; retrying at startup is up to you. `run_refresh` never returns: it re-fetches after `ttl` (24 h by default) and, after a failed fetch, again after `min_ttl` (60 s). The one-shot `discover` and `JwksCache::new` stay available when you don't want a background refresh.

### Algorithms, key sizes and stale keys

```rust,no_run
use std::time::Duration;

use oidc_relying_party::algorithms::SigningAlgorithm;
use oidc_relying_party::discovery::{DiscoveryConfig, DiscoveryHandle, DiscoveryHandleConfig};
use oidc_relying_party::jwks::JwksCacheConfig;

# async fn run() -> oidc_relying_party::Result<()> {
let mut discovery = DiscoveryConfig::default();
discovery.signing_algorithms = Some(vec![
    SigningAlgorithm::Rs256,
    SigningAlgorithm::Ps256,
    SigningAlgorithm::Es384,
]);
let mut jwks = JwksCacheConfig::default();
jwks.min_rsa_bits = 3072;
jwks.max_stale = Some(Duration::from_secs(24 * 60 * 60));

let config = DiscoveryHandleConfig { discovery, jwks, ..DiscoveryHandleConfig::default() };
let handle = DiscoveryHandle::connect(reqwest::Client::new(), "https://idp.example", config).await?;
# let _ = handle;
# Ok(()) }
```

Discovery keeps the supported algorithms the IdP advertises that are also in `signing_algorithms`, never one the IdP doesn't advertise. When nothing is left, discovery fails with `Error::Discovery`. `DiscoveryHandle` applies the list again on every refresh. `None`, the default, uses `DEFAULT_ALGORITHMS`: every supported algorithm except ES256 and EdDSA.

ES256 (P-256) and EdDSA (Ed25519) run on 256-bit curves, which this crate doesn't treat as a safe default. They stay supported; list them to accept them:

```rust
use oidc_relying_party::algorithms::{SigningAlgorithm, DEFAULT_ALGORITHMS};
use oidc_relying_party::discovery::DiscoveryConfig;

let mut algorithms = DEFAULT_ALGORITHMS.to_vec();
algorithms.extend([SigningAlgorithm::Es256, SigningAlgorithm::EdDsa]);
let mut discovery = DiscoveryConfig::default();
discovery.signing_algorithms = Some(algorithms);
```

When the IdP advertises only ES256 or EdDSA and `signing_algorithms` is `None`, discovery fails with an error that points at `DiscoveryConfig::signing_algorithms`.

`min_rsa_bits` (2048 by default, per RFC 7518 §3.3) is the smallest RSA modulus a key may have; smaller keys never get selected. `max_stale` bounds how long the last key set is used while refreshes fail: once it's older than `ttl + max_stale`, verification fails with `Error::Key` until a fetch succeeds. `None`, the default, keeps using it.

`DiscoveryConfig` and `JwksCacheConfig` are `#[non_exhaustive]`, so start from `default()` and set fields.

### Login

```rust,no_run
use oidc_relying_party::authorize::{build_authorization_request, login_scopes};
use oidc_relying_party::id_token::{verify_id_token, IdTokenPolicy};
use oidc_relying_party::token::exchange_code;
use url::Url;

# async fn run(
#     http: &reqwest::Client,
#     discovery: &oidc_relying_party::discovery::Discovery,
#     jwks: &oidc_relying_party::jwks::JwksCache,
# ) -> oidc_relying_party::Result<()> {
let redirect_uri = Url::parse("https://app.example/callback").unwrap();
let scopes = login_scopes(&[]); // openid email profile
let request = build_authorization_request(discovery, "my-client", &redirect_uri, &scopes, &[])?;
// Redirect the browser to request.url; keep request.state, request.nonce and
// request.pkce_verifier for the callback.

// In the callback, after checking the returned state:
let code = "the code from the callback";
let tokens = exchange_code(http, discovery, "my-client", Some("secret"), &redirect_uri, code, &request.pkce_verifier).await?;
let policy = IdTokenPolicy::new("my-client");
let claims = verify_id_token(
    jwks,
    discovery,
    tokens.id_token.as_deref().unwrap(),
    Some(&request.nonce),
    Some(&tokens.access_token),
    &policy,
)
.await?;
let _subject = &claims.subject;
let _email = claims.email.as_deref(); // only when email_verified was true
let _orgs = claims.extra_claim("orgs"); // any claim, from the verified payload
# Ok(()) }
```

### Refresh

```rust,no_run
use oidc_relying_party::token::{exchange_refresh_token, RefreshOutcome};

# async fn run(
#     http: &reqwest::Client,
#     discovery: &oidc_relying_party::discovery::Discovery,
#     jwks: &oidc_relying_party::jwks::JwksCache,
#     policy: &oidc_relying_party::id_token::IdTokenPolicy,
#     stored_refresh_token: &str,
#     expected_subject: &str,
# ) {
match exchange_refresh_token(http, discovery, "my-client", Some("secret"), stored_refresh_token, jwks, policy, expected_subject).await {
    RefreshOutcome::Refreshed(_tokens) => {
        // store access_token, refresh_token (when rotated), expires_in
    }
    RefreshOutcome::InvalidGrant | RefreshOutcome::IdTokenRejected(_) => { /* end the session */ }
    RefreshOutcome::Transient(_) => { /* keep the session, try again later */ }
    _ => { /* as Transient */ }
}
# }
```

### Bearer tokens

The audience is required. Set `refuse_id_token_shape` to your login client, and an ID token sent as a bearer token gets refused: anything with a `nonce` or `at_hash` claim, or an `aud` naming that client.

```rust,no_run
use oidc_relying_party::jwks::TokenPolicy;

# async fn run(
#     discovery: &oidc_relying_party::discovery::Discovery,
#     jwks: &oidc_relying_party::jwks::JwksCache,
#     bearer: &str,
# ) -> oidc_relying_party::Result<()> {
let policy = TokenPolicy {
    refuse_id_token_shape: Some("my-client".into()),
    ..TokenPolicy::new(&discovery.issuer, "https://api.example")
};
let claims: serde_json::Value = jwks.verify(bearer, &policy, &discovery.signing_algorithms).await?;
# Ok(()) }
```

### Back-channel logout

```rust,no_run
use oidc_relying_party::logout_token::{validate_logout_token, LogoutTokenPolicy};

# async fn run(
#     discovery: &oidc_relying_party::discovery::Discovery,
#     jwks: &oidc_relying_party::jwks::JwksCache,
#     body: &str,
# ) -> oidc_relying_party::Result<()> {
let policy = LogoutTokenPolicy::new(&discovery.issuer, "my-client");
let claims = validate_logout_token(jwks, &discovery.signing_algorithms, &policy, body).await?;
// Reject a replayed claims.jti, then end the sessions matching claims.sid
// (or every session of claims.sub when there is no sid).
# Ok(()) }
```

### Account-deletion notices from Forseti

Forseti posts a signed notice to an app when a user deletes their account. Build one receiver at startup and pass it the raw request body:

```rust,no_run
use oidc_relying_party::security_event::{
    SecurityEvent, SecurityEventConfig, SecurityEventError, SecurityEventReceiver,
};

# async fn run(body: &str) -> oidc_relying_party::Result<()> {
let config = SecurityEventConfig::new(
    "https://forseti.example",       // Forseti's own URL, the notice's iss
    "my-client",
    "https://forseti.example/hydra", // the OIDC issuer you sign in against
);
// No redirects: Forseti's keys must come from its own origin.
let http = reqwest::Client::builder()
    .redirect(reqwest::redirect::Policy::none())
    .build()
    .unwrap();
let receiver = SecurityEventReceiver::new(http, config)?;

match receiver.verify(body).await {
    Ok(SecurityEvent::AccountPurged { sub, jti }) => { /* remove the account, answer 202 */ let _ = (sub, jti); }
    Ok(_) => { /* another event type: answer 202 */ }
    Err(SecurityEventError::Rejected(rejection)) => { /* answer 400 */ let _json = serde_json::to_string(&rejection); }
    Err(SecurityEventError::Unavailable(_)) => { /* answer 503 */ }
}
# Ok(()) }
```

- 202 has an empty body. 400 has the `Rejection` as `application/json` (`err` and `description`) and needs `Content-Language: en` (RFC 8935 §2.3).
- `new` makes no request. The first notice fetches `/.well-known/forseti-configuration` and the key set, and only a success is cached, so the app can start while Forseti is down. After a failed attempt, notices get `Unavailable` for 15 seconds without another request.
- Forseti resends the same notice for up to 72 hours, and `verify` accepts it every time. Dedupe on `jti` and answer a duplicate with 202. Record the `jti` in the same transaction as the removal, or after it, so the resend retries a removal that failed.

### Logout at the provider, and revocation

```rust,no_run
use oidc_relying_party::discovery::ClientAuthMethod;
use oidc_relying_party::end_session::{build_end_session_url, EndSessionRequest};
use oidc_relying_party::revocation::revoke_refresh_token;

# async fn run(
#     http: &reqwest::Client,
#     discovery: &oidc_relying_party::discovery::Discovery,
#     id_token: &str,
#     refresh_token: &str,
# ) -> oidc_relying_party::Result<()> {
if let Err(err) = revoke_refresh_token(http, discovery, "my-client", Some("secret"), discovery.token_endpoint_auth_method, refresh_token).await {
    // best effort: log it, never block the logout on it
    let _ = err;
}
let request = EndSessionRequest {
    id_token_hint: Some(id_token),
    client_id: Some("my-client"),
    post_logout_redirect_uri: Some("https://app.example/"),
    state: None,
};
match build_end_session_url(discovery, &request) {
    Some(url) => { /* redirect the browser there */ let _ = url; }
    None => { /* the provider has no end_session_endpoint: log out locally */ }
}
# Ok(()) }
```

### Error codes in the callback

```rust
use oidc_relying_party::auth_response::AuthorizationErrorCode;

let code = AuthorizationErrorCode::parse("access_denied");
assert_eq!(code, AuthorizationErrorCode::AccessDenied);
assert_eq!(AuthorizationErrorCode::parse("<script>"), AuthorizationErrorCode::Other);
```

### Tests

The `test-support` feature enables `oidc_relying_party::test_support`: `FakeIdp` (discovery and JWKS on a local port), RSA (2048 and 3072 bit), EC (P-256 and P-384) and Ed25519 fixture keys, and the `sign_id_token`, `sign_logout_token` and `sign_security_event` builders. `FakeIdp::serve_forseti` adds Forseti's configuration document and notice keys, `account_purged_claims` builds a notice's claims. Tests that use them run without network access.

## Security behaviour

Here's what gets checked, and refused.

Key selection, for every token kind:

- By default only RS256, RS384, RS512, PS256, PS384, PS512 and ES384. ES256 and EdDSA only when listed in `DiscoveryConfig::signing_algorithms`, since 256-bit curves aren't treated as a safe default. Either set is intersected with `id_token_signing_alg_values_supported`; RS256 alone when discovery lists none. HMAC and `none` are refused before any key is looked up. ES512 isn't supported: neither `jsonwebtoken` nor `openidconnect` verifies P-521.
- The verifier is built with exactly one algorithm, the token header's, after the allow-list check.
- A key with `use` other than `sig` never fits. A key with its own `alg` fits only that algorithm. The key type and curve must match the algorithm (P-256 for ES256, P-384 for ES384). An RSA key with a modulus below `min_rsa_bits` never fits.
- An Ed25519 key whose `x` is not 43 base64url characters is refused (`jsonwebtoken` panics on it).
- With a `kid` in the header, the key with that `kid` must fit; there's no fallback to other keys. Without a `kid`, exactly one key in the set may fit.
- An unknown `kid` triggers at most one refetch per cooldown; a `kid` still unknown after that is cached as negative for `negative_kid_ttl`.
- With `max_stale` set, a key set older than `ttl + max_stale` is not used, so verification fails closed while the IdP's JWKS stays unreachable.

ID tokens, on top of `openidconnect`'s checks:

- Extra audiences only when listed in `trusted_audiences`.
- With more than one audience, `azp` is required and must equal the client id.
- `at_hash` is checked when present and the access token is given.
- With `max_age` set, `auth_time` must be present and no older than it. With `max_iat_age` set, `iat` must be no older than it. Either limit also refuses a timestamp more than 60 s in the future.
- `email` is only returned when `email_verified` is `true`.
- `extra_claim` reads the payload of the same string that was verified, decoded only after every check passed.

Access tokens:

- An empty audience is refused unless `skip_audience_check` is set (RFC 9700 §4.10.2).
- With `refuse_id_token_shape` set, a token with `nonce` or `at_hash`, or whose `aud` names the login client, is refused after signature verification.

Logout tokens, on top of the signature:

- `typ`, when present, must be `logout+jwt`, `application/logout+jwt` or `jwt` (case-insensitive).
- `iss` must equal the issuer as one string; `aud` must contain the client id, as a string or an array.
- `iat` within 300 s of now by default. `exp` is checked when present and not required, because Ory Hydra omits it; the `iat` window and the app's `jti` store bound replay.
- `events` must carry the back-channel logout event as a JSON object.
- Any `nonce` member, `null` included, is refused.
- At least one of `sub` and `sid`, with empty strings counting as absent; `jti` required.

Account-deletion notices:

- EdDSA and ES384 only, whatever `DiscoveryConfig::signing_algorithms` says; the key-selection rules above apply otherwise.
- The configuration document's `issuer` must equal Forseti's URL without its trailing slash, and `webhook_jwks_uri` must be on the same origin. Otherwise every notice is `Unavailable`.
- `typ` must be `secevent+jwt` or `application/secevent+jwt` (case-insensitive), `crit` absent (RFC 7515 §4.1.11), `jti` a non-empty string, `events` an object of objects, and `sub_id` in the `iss_sub` format: `invalid_request`.
- An `alg` other than those two, a key that doesn't fit, or a `kid` that a fetch confirmed as absent: `invalid_key`. An unknown `kid` is `Unavailable` while the refetch fails, runs or waits for the cooldown.
- A signature that doesn't verify: `authentication_failed`.
- `iss` must equal Forseti's URL as one string: `invalid_issuer`. `aud` must contain the client id, as a string or an array: `invalid_audience`.
- `sub_id.iss` must equal the configured OIDC issuer byte for byte, trailing slash included: `access_denied`.
- `exp` and `iat` are not checked; the app's `jti` store bounds replay.
- For any other event type the result is `SecurityEvent::Other`, without a subject.

Errors never carry token contents or a provider's response body.

## Post-quantum TLS

The crate's `reqwest` features select rustls with the `ring` provider, which has no X25519MLKEM768. `reqwest` uses the process-default rustls provider when one is installed, so you get hybrid post-quantum key exchange by depending on rustls with `aws-lc-rs` and installing it before you build the client:

```toml
[dependencies]
rustls = { version = "0.23.46", features = ["aws_lc_rs", "prefer-post-quantum"] }
```

```rust,ignore
rustls::crypto::aws_lc_rs::default_provider()
    .install_default()
    .expect("no other rustls provider installed");

let http = reqwest::Client::builder()
    .https_only(true)
    .redirect(reqwest::redirect::Policy::none())
    .build()?;
```

Install the provider once at startup, before the first `reqwest::Client` is built. `https_only(true)` keeps the client off plain http, and `redirect::Policy::none()` stops a discovery, JWKS or token response from sending it somewhere else.

## MSRV

Rust 1.93.

## Licence

MIT OR Apache-2.0, at your option.
