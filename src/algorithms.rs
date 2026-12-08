//! Signing algorithms the crate accepts, intersected with what discovery advertises.

use openidconnect::core::CoreJwsSigningAlgorithm;
use serde::{Deserialize, Serialize};

/// An asymmetric JWS algorithm accepted on IdP-signed tokens.
///
/// HMAC and `none` are not representable (RFC 8725 §3.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SigningAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    #[serde(rename = "RS256")]
    Rs256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    #[serde(rename = "RS384")]
    Rs384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    #[serde(rename = "RS512")]
    Rs512,
    /// RSASSA-PSS with SHA-256.
    #[serde(rename = "PS256")]
    Ps256,
    /// RSASSA-PSS with SHA-384.
    #[serde(rename = "PS384")]
    Ps384,
    /// RSASSA-PSS with SHA-512.
    #[serde(rename = "PS512")]
    Ps512,
    /// ECDSA on P-256 with SHA-256.
    #[serde(rename = "ES256")]
    Es256,
    /// ECDSA on P-384 with SHA-384.
    #[serde(rename = "ES384")]
    Es384,
    /// `EdDSA` (Ed25519).
    #[serde(rename = "EdDSA")]
    EdDsa,
}

/// Every algorithm the crate accepts, in preference order.
pub const ASYMMETRIC_ALGORITHMS: &[SigningAlgorithm] = &[
    SigningAlgorithm::Rs256,
    SigningAlgorithm::Rs384,
    SigningAlgorithm::Rs512,
    SigningAlgorithm::Ps256,
    SigningAlgorithm::Ps384,
    SigningAlgorithm::Ps512,
    SigningAlgorithm::Es256,
    SigningAlgorithm::Es384,
    SigningAlgorithm::EdDsa,
];

/// The algorithms accepted by default: [`ASYMMETRIC_ALGORITHMS`] without ES256 and `EdDSA`.
pub const DEFAULT_ALGORITHMS: &[SigningAlgorithm] = &[
    SigningAlgorithm::Rs256,
    SigningAlgorithm::Rs384,
    SigningAlgorithm::Rs512,
    SigningAlgorithm::Ps256,
    SigningAlgorithm::Ps384,
    SigningAlgorithm::Ps512,
    SigningAlgorithm::Es384,
];

impl SigningAlgorithm {
    /// The JWA name, as it appears in a JOSE header and in discovery.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        ASYMMETRIC_ALGORITHMS
            .iter()
            .copied()
            .find(|a| a.name() == name)
    }

    pub(crate) fn to_jsonwebtoken(self) -> jsonwebtoken::Algorithm {
        match self {
            Self::Rs256 => jsonwebtoken::Algorithm::RS256,
            Self::Rs384 => jsonwebtoken::Algorithm::RS384,
            Self::Rs512 => jsonwebtoken::Algorithm::RS512,
            Self::Ps256 => jsonwebtoken::Algorithm::PS256,
            Self::Ps384 => jsonwebtoken::Algorithm::PS384,
            Self::Ps512 => jsonwebtoken::Algorithm::PS512,
            Self::Es256 => jsonwebtoken::Algorithm::ES256,
            Self::Es384 => jsonwebtoken::Algorithm::ES384,
            Self::EdDsa => jsonwebtoken::Algorithm::EdDSA,
        }
    }

    pub(crate) fn to_core(self) -> CoreJwsSigningAlgorithm {
        match self {
            Self::Rs256 => CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            Self::Rs384 => CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
            Self::Rs512 => CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
            Self::Ps256 => CoreJwsSigningAlgorithm::RsaSsaPssSha256,
            Self::Ps384 => CoreJwsSigningAlgorithm::RsaSsaPssSha384,
            Self::Ps512 => CoreJwsSigningAlgorithm::RsaSsaPssSha512,
            Self::Es256 => CoreJwsSigningAlgorithm::EcdsaP256Sha256,
            Self::Es384 => CoreJwsSigningAlgorithm::EcdsaP384Sha384,
            Self::EdDsa => CoreJwsSigningAlgorithm::EdDsa,
        }
    }

    pub(crate) fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512
        )
    }
}

/// [`ASYMMETRIC_ALGORITHMS`] intersected with the advertised
/// `id_token_signing_alg_values_supported`; RS256 alone when nothing is advertised
/// (OIDC Core 15.1). Discovery narrows this further to the configured or default set.
#[must_use]
pub fn allowed_signing_algorithms(advertised: &[String]) -> Vec<SigningAlgorithm> {
    if advertised.is_empty() {
        return vec![SigningAlgorithm::Rs256];
    }
    ASYMMETRIC_ALGORITHMS
        .iter()
        .copied()
        .filter(|a| {
            advertised
                .iter()
                .any(|s| SigningAlgorithm::from_name(s) == Some(*a))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn allowed_signing_algs_intersect_discovery() {
        assert_eq!(
            allowed_signing_algorithms(&[]),
            vec![SigningAlgorithm::Rs256]
        );
        assert_eq!(
            allowed_signing_algorithms(&strs(&["HS256", "ES256", "none", "RS256"])),
            vec![SigningAlgorithm::Rs256, SigningAlgorithm::Es256]
        );
    }

    #[test]
    fn allowed_signing_algs_never_hmac_or_none() {
        assert!(allowed_signing_algorithms(&strs(&["HS256", "HS512", "none"])).is_empty());
    }

    #[test]
    fn allowed_signing_algs_keep_preference_order() {
        let reversed: Vec<String> = ASYMMETRIC_ALGORITHMS
            .iter()
            .rev()
            .map(|a| a.name().to_owned())
            .collect();
        assert_eq!(
            allowed_signing_algorithms(&reversed),
            ASYMMETRIC_ALGORITHMS.to_vec()
        );
    }

    #[test]
    fn allowed_signing_algs_match_names_exactly() {
        assert!(allowed_signing_algorithms(&strs(&["rs256", "eddsa", "es384"])).is_empty());
    }

    #[test]
    fn es512_and_other_unsupported_algs_are_ignored() {
        assert_eq!(
            allowed_signing_algorithms(&strs(&["ES512", "ES256K", "RSA1_5", "ES384"])),
            vec![SigningAlgorithm::Es384]
        );
    }

    #[test]
    fn default_algorithms_leave_out_only_256_bit_curves() {
        let left_out: Vec<_> = ASYMMETRIC_ALGORITHMS
            .iter()
            .copied()
            .filter(|a| !DEFAULT_ALGORITHMS.contains(a))
            .collect();
        assert_eq!(
            left_out,
            vec![SigningAlgorithm::Es256, SigningAlgorithm::EdDsa]
        );
        assert!(DEFAULT_ALGORITHMS
            .iter()
            .all(|a| ASYMMETRIC_ALGORITHMS.contains(a)));
    }

    #[test]
    fn name_round_trips_through_parser_and_serde() {
        for &alg in ASYMMETRIC_ALGORITHMS {
            assert_eq!(SigningAlgorithm::from_name(alg.name()), Some(alg));
            let json = serde_json::to_string(&alg).unwrap();
            assert_eq!(json, format!("\"{}\"", alg.name()));
            assert_eq!(
                serde_json::from_str::<SigningAlgorithm>(&json).unwrap(),
                alg
            );
        }
    }

    #[test]
    fn conversions_agree_on_the_jwa_name() {
        for &alg in ASYMMETRIC_ALGORITHMS {
            assert_eq!(format!("{:?}", alg.to_jsonwebtoken()), alg.name());
            assert_eq!(
                serde_json::to_value(alg.to_core()).unwrap(),
                serde_json::Value::from(alg.name())
            );
        }
    }
}
