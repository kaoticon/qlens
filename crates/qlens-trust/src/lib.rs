// Breadcrumb: crates/qlens-trust/src/lib.rs — Shared Sigstore keyless bundle verifier and ML-DSA-87 post-quantum co-signature verifier.
//! Shared Sigstore keyless verifier and FIPS 204 ML-DSA-87 / ML-DSA-65 post-quantum
//! co-signature verifier.
//!
//! Keyless Sigstore verification for KB and release payloads routes through [`verify_sigstore_bundle`] and [`verify_artifact`]:
//! - Fulcio X.509 certificate chain verification against the Sigstore trusted root
//! - Certificate validity at the Rekor transparency-log integrated time / verified timestamps
//! - Signed Certificate Timestamp (SCT) verification against CT log keys
//! - Rekor inclusion proof + checkpoint and/or Signed Entry Timestamp (SET) verification
//! - Cryptographic signature verification over the artifact payload
//! - Signer identity enforcement (exact OIDC issuer, exact or trailing-`*` prefix SAN subject)
//! - Post-quantum ML-DSA-87 co-signature verification (`fips204`) with per-artifact context separation
//! - Release-archive acceptance (`verify_release_archive`) over one digest, one Sigstore identity,
//!   and one ML-DSA signature with context `qlens-release-v1` before installation

#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::str::FromStr;
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use data_encoding::HEXLOWER;
use ecdsa::signature::Verifier as _;
#[cfg(feature = "signing")]
use fips204::traits::{KeyGen as _, Signer as _};
use fips204::traits::{SerDes as _, Verifier as _};
use fips204::{ml_dsa_65, ml_dsa_87};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::{DecodePublicKey as _, EncodePublicKey as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use sigstore_trust_root::SIGSTORE_PRODUCTION_TRUSTED_ROOT;
use sigstore_types::Bundle as SigstoreRawBundle;
use sigstore_verify::{VerificationPolicy, Verifier};
use thiserror::Error;

/// Domain-separation context string for KB bundle co-signatures.
pub const CTX_KB_V1: &str = "qlens-kb-v1";
/// Domain-separation context string for release archive co-signatures.
pub const CTX_RELEASE_V1: &str = "qlens-release-v1";
/// Domain-separation context string for shared dependency summary bundle co-signatures.
pub const CTX_SUMMARIES_V1: &str = "qlens-summaries-v1";

/// Embedded default publisher trust anchors loaded from `trust.env`.
const SHIPPED_TRUST_ENV: &str = include_str!("../trust.env");

/// Environment variable overriding the default KB OIDC issuer from `trust.env`.
pub const ENV_KB_TRUST_ISSUER: &str = "QLENS_KB_TRUST_ISSUER";
/// Environment variable overriding the default KB OIDC subject pattern from `trust.env`.
pub const ENV_KB_TRUST_SUBJECT: &str = "QLENS_KB_TRUST_SUBJECT";
/// Environment variable overriding the default release OIDC issuer from `trust.env`.
pub const ENV_RELEASE_TRUST_ISSUER: &str = "QLENS_RELEASE_TRUST_ISSUER";
/// Environment variable overriding the default release OIDC subject pattern from `trust.env`.
pub const ENV_RELEASE_TRUST_SUBJECT: &str = "QLENS_RELEASE_TRUST_SUBJECT";
/// Comma-separated SPKI PEM file paths for post-quantum KB co-signature verification.
pub const ENV_KB_PQ_TRUSTED_KEYS: &str = "QLENS_KB_PQ_TRUSTED_KEYS";
/// Comma-separated SPKI PEM file paths for post-quantum release archive co-signature verification.
pub const ENV_RELEASE_PQ_TRUSTED_KEYS: &str = "QLENS_RELEASE_PQ_TRUSTED_KEYS";
/// Environment variable naming a custom Sigstore `trusted_root.json` file.
pub const ENV_SIGSTORE_TRUSTED_ROOT: &str = "QLENS_SIGSTORE_TRUSTED_ROOT";

/// Returns the default trust anchor for `var` parsed from the shipped `trust.env`.
fn shipped_anchor(var: &'static str) -> &'static str {
    static ANCHORS: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    let map = ANCHORS.get_or_init(|| {
        dotenvy::from_read_iter(Cursor::new(SHIPPED_TRUST_ENV))
            .collect::<Result<Vec<_>, _>>()
            .expect("embedded trust.env parses as dotenv")
            .into_iter()
            .collect()
    });
    map.get(var)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("missing required trust anchor `{var}` in trust.env"))
}

/// Expected byte length of an RFC 5280 SubjectPublicKeyInfo DER for ML-DSA-87.
pub const ML_DSA_87_SPKI_DER_LEN: usize = 2614;
/// Expected byte length of a raw ML-DSA-87 public key (`FIPS 204` Table 2).
pub const ML_DSA_87_RAW_PK_LEN: usize = 2592;
/// Expected byte length of a raw ML-DSA-87 signature (`FIPS 204` Table 2).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// Expected byte length of an RFC 5280 SubjectPublicKeyInfo DER for ML-DSA-65.
pub const ML_DSA_65_SPKI_DER_LEN: usize = 1974;
/// Expected byte length of a raw ML-DSA-65 public key (`FIPS 204` Table 2).
pub const ML_DSA_65_RAW_PK_LEN: usize = 1952;
/// Expected byte length of a raw ML-DSA-65 signature (`FIPS 204` Table 2).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// DER prefix of an ML-DSA-87 SubjectPublicKeyInfo (OID `2.16.840.1.101.3.4.3.19`), followed by the raw key.
const ML_DSA_87_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];
/// DER prefix of an ML-DSA-65 SubjectPublicKeyInfo (OID `2.16.840.1.101.3.4.3.18`), followed by the raw key.
const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
/// Maximum FIPS 204 context string length in bytes.
const FIPS204_MAX_CONTEXT_LEN: usize = 255;

/// Errors returned by Sigstore keyless verification and post-quantum co-signature verification.
#[derive(Debug, Error)]
pub enum TrustError {
    /// Filesystem I/O failure when loading a custom trusted root or signature file.
    #[error("trust I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Trusted root JSON could not be parsed or initialized.
    #[error("invalid Sigstore trusted root: {0}")]
    InvalidTrustedRoot(String),

    /// Sigstore bundle JSON was malformed or missing required verification material.
    #[error("invalid Sigstore bundle: {0}")]
    InvalidBundle(String),

    /// Trusted identities list was empty (verification fails closed when no identity is trusted).
    #[error("no trusted signer identities configured")]
    EmptyTrustedIdentities,

    /// Fulcio certificate chain or SCT verification failed.
    #[error("Sigstore certificate chain verification failed: {0}")]
    CertificateChain(String),

    /// Rekor transparency-log inclusion proof, checkpoint, or SET verification failed.
    #[error("Sigstore Rekor transparency log verification failed: {0}")]
    TransparencyLog(String),

    /// Cryptographic signature over the payload failed verification.
    #[error("Sigstore cryptographic signature verification failed: {0}")]
    SignatureVerification(String),

    /// Verified certificate identity did not match any configured [`SignerIdentity`].
    #[error("signer identity (issuer=`{issuer}`, subject=`{subject}`) does not match any trusted identity")]
    IdentityMismatch {
        /// Observed OIDC issuer from the verified Fulcio certificate.
        issuer: String,
        /// Observed SAN subject from the verified Fulcio certificate.
        subject: String,
    },

    /// Subject pattern contained a `*` wildcard in a non-trailing position.
    #[error("invalid subject pattern `{0}`: `*` wildcard is allowed only as a trailing suffix")]
    InvalidSubjectPattern(String),

    /// Required post-quantum co-signature was absent.
    #[error("missing required ML-DSA-87 post-quantum co-signature (set {ENV_KB_PQ_TRUSTED_KEYS} / {ENV_RELEASE_PQ_TRUSTED_KEYS} or supply a trusted SPKI PEM)")]
    MissingPqSignature,

    /// Invalid or empty trust environment setting.
    #[error("invalid trust environment setting `{var}`: {reason}")]
    InvalidEnvSetting {
        /// Environment variable name.
        var: &'static str,
        /// Rejection reason.
        reason: String,
    },

    /// Required Sigstore bundle was absent. Release installation must not continue.
    #[error("missing required Sigstore bundle")]
    MissingSigstoreBundle,

    /// Archive bytes do not match the digest supplied independently of the archive.
    #[error("archive digest mismatch: expected `{expected}`, computed `{actual}`")]
    DigestMismatch {
        /// Digest the caller expected (`sha256:<64 hex>`).
        expected: String,
        /// Digest computed over the archive bytes (`sha256:<64 hex>`).
        actual: String,
    },

    /// Checksum text was malformed or did not name the archive.
    #[error("invalid archive digest: {0}")]
    InvalidDigest(String),

    /// Classical pinned key was refused by policy (`allow_classical_pinned_keys = false`).
    #[error("classical pinned public key refused by trust policy (`allow_classical_pinned_keys = false`)")]
    ClassicalPinnedKeyRefused,

    /// Post-quantum signature context string did not match the expected artifact context.
    #[error("post-quantum signature context mismatch: expected `{expected}`, got `{actual}`")]
    PqContextMismatch {
        /// Expected artifact context string.
        expected: String,
        /// Observed context string in the signature document.
        actual: String,
    },

    /// Post-quantum context string exceeded the 255-byte FIPS 204 limit.
    #[error("invalid post-quantum context string: {0}")]
    InvalidPqContext(String),

    /// Signer's post-quantum `key_id` is on the revocation list (`revoked_key_ids`).
    #[error("post-quantum signing key `{0}` is revoked")]
    RevokedPqKey(String),

    /// Signer's post-quantum `key_id` is not in the trusted key set.
    #[error("post-quantum signing key `{0}` is not trusted")]
    UntrustedPqKey(String),

    /// Signature algorithm in [`PqSignature`] did not match the trusted key's algorithm.
    #[error("post-quantum algorithm mismatch: trusted key uses `{expected}`, signature declares `{actual}`")]
    PqAlgorithmMismatch {
        /// Expected algorithm on the trusted key.
        expected: PqAlgorithm,
        /// Observed algorithm in the signature document.
        actual: PqAlgorithm,
    },

    /// Malformed post-quantum public key or SPKI DER/PEM.
    #[error("invalid post-quantum public key: {0}")]
    InvalidPqPublicKey(String),

    /// Cryptographic verification of the ML-DSA signature failed.
    #[error("post-quantum ML-DSA signature verification failed: {0}")]
    InvalidPqSignature(String),
}

/// Subject alternative name matcher supporting exact match, trailing-`*` prefix, or plain SemVer 2.0 tag prefix.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubjectPattern {
    /// Exact literal match on the certificate's SAN value.
    Exact(String),
    /// Literal prefix match (constructed from a pattern ending in `*`, storing the prefix without `*`).
    Prefix(String),
    /// Repository release workflow prefix ending at `@refs/tags/`, matching plain SemVer 2.0 tags without a `v` prefix.
    SemverTagPrefix(String),
}

impl SubjectPattern {
    /// Parses and validates a [`SubjectPattern`], rejecting empty strings and any non-trailing `*` wildcard.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidSubjectPattern`] if `pattern` is empty or contains `*` anywhere
    /// other than the final character.
    pub fn parse(pattern: &str) -> Result<Self, TrustError> {
        if pattern.is_empty() {
            return Err(TrustError::InvalidSubjectPattern(pattern.to_owned()));
        }
        if let Some(prefix) = pattern.strip_suffix('*') {
            if prefix.is_empty() || prefix.contains('*') {
                return Err(TrustError::InvalidSubjectPattern(pattern.to_owned()));
            }
            Ok(Self::Prefix(prefix.to_owned()))
        } else if pattern.contains('*') {
            Err(TrustError::InvalidSubjectPattern(pattern.to_owned()))
        } else if pattern.ends_with("@refs/tags/") {
            Ok(Self::SemverTagPrefix(pattern.to_owned()))
        } else {
            Ok(Self::Exact(pattern.to_owned()))
        }
    }

    /// Returns `true` if `candidate` matches this pattern.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        match self {
            Self::Exact(expected) => !expected.is_empty() && candidate == expected,
            Self::Prefix(prefix) => {
                !prefix.is_empty() && !prefix.contains('*') && candidate.starts_with(prefix)
            }
            Self::SemverTagPrefix(prefix) => candidate
                .strip_prefix(prefix)
                .is_some_and(|tag| semver::Version::parse(tag).is_ok()),
        }
    }

    /// Returns the canonical pattern string (including the trailing `*` for [`SubjectPattern::Prefix`]).
    #[must_use]
    pub fn as_pattern_str(&self) -> String {
        match self {
            Self::Exact(s) | Self::SemverTagPrefix(s) => s.clone(),
            Self::Prefix(p) => format!("{p}*"),
        }
    }
}

impl fmt::Display for SubjectPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(s) | Self::SemverTagPrefix(s) => f.write_str(s),
            Self::Prefix(p) => write!(f, "{p}*"),
        }
    }
}

impl TryFrom<&str> for SubjectPattern {
    type Error = TrustError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse(s)
    }
}

impl TryFrom<String> for SubjectPattern {
    type Error = TrustError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl Serialize for SubjectPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_pattern_str())
    }
}

impl<'de> Deserialize<'de> for SubjectPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Expected signer identity for keyless Sigstore verification.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SignerIdentity {
    /// Expected OIDC issuer URL (exact match).
    pub issuer: String,
    /// Expected certificate SAN subject (exact string or trailing-`*` prefix pattern).
    pub subject: SubjectPattern,
}

impl SignerIdentity {
    /// Creates a new [`SignerIdentity`] from an OIDC issuer and a validated [`SubjectPattern`].
    #[must_use]
    pub fn new(issuer: impl Into<String>, subject: SubjectPattern) -> Self {
        Self {
            issuer: issuer.into(),
            subject,
        }
    }

    /// Creates a new [`SignerIdentity`], validating `subject` via [`SubjectPattern::parse`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidSubjectPattern`] if `subject` is empty or contains a
    /// non-trailing `*` wildcard.
    pub fn try_new(issuer: impl Into<String>, subject: &str) -> Result<Self, TrustError> {
        Ok(Self::new(issuer, SubjectPattern::parse(subject)?))
    }

    /// Returns the default trusted identity for official `qlens-kb` bundle releases.
    ///
    /// # Panics
    ///
    /// Panics only if the embedded `trust.env` contains invalid default anchors.
    #[must_use]
    pub fn default_kb_release() -> Self {
        Self::try_new(
            shipped_anchor(ENV_KB_TRUST_ISSUER),
            shipped_anchor(ENV_KB_TRUST_SUBJECT),
        )
        .expect("embedded trust.env KB subject pattern is valid")
    }

    /// Returns the default trusted identity for official `qlens` binary releases.
    ///
    /// # Panics
    ///
    /// Panics only if the embedded `trust.env` contains invalid default anchors.
    #[must_use]
    pub fn default_release() -> Self {
        Self::try_new(
            shipped_anchor(ENV_RELEASE_TRUST_ISSUER),
            shipped_anchor(ENV_RELEASE_TRUST_SUBJECT),
        )
        .expect("embedded trust.env release subject pattern is valid")
    }

    /// Loads the KB release signer identity from `QLENS_KB_TRUST_ISSUER` and
    /// `QLENS_KB_TRUST_SUBJECT`, falling back to [`Self::default_kb_release`] when unset.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidEnvSetting`] if either variable is empty, non-UTF-8, or malformed.
    pub fn kb_from_env() -> Result<Self, TrustError> {
        Self::from_env_vars(
            ENV_KB_TRUST_ISSUER,
            shipped_anchor(ENV_KB_TRUST_ISSUER),
            ENV_KB_TRUST_SUBJECT,
            shipped_anchor(ENV_KB_TRUST_SUBJECT),
        )
    }

    /// Loads the binary release signer identity from `QLENS_RELEASE_TRUST_ISSUER` and
    /// `QLENS_RELEASE_TRUST_SUBJECT`, falling back to [`Self::default_release`] when unset.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidEnvSetting`] if either variable is empty, non-UTF-8, or malformed.
    pub fn release_from_env() -> Result<Self, TrustError> {
        Self::from_env_vars(
            ENV_RELEASE_TRUST_ISSUER,
            shipped_anchor(ENV_RELEASE_TRUST_ISSUER),
            ENV_RELEASE_TRUST_SUBJECT,
            shipped_anchor(ENV_RELEASE_TRUST_SUBJECT),
        )
    }

    /// Reads an issuer/subject pair from two environment variable names with defaults.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidEnvSetting`] when either variable is present and invalid.
    pub fn from_env_vars(
        issuer_var: &'static str,
        default_issuer: &str,
        subject_var: &'static str,
        default_subject: &str,
    ) -> Result<Self, TrustError> {
        Self::from_lookup(
            issuer_var,
            default_issuer,
            subject_var,
            default_subject,
            |k| env::var(k),
        )
    }

    fn from_lookup(
        issuer_var: &'static str,
        default_issuer: &str,
        subject_var: &'static str,
        default_subject: &str,
        mut lookup: impl FnMut(&str) -> Result<String, env::VarError>,
    ) -> Result<Self, TrustError> {
        let issuer =
            read_env_text(issuer_var, &mut lookup)?.unwrap_or_else(|| default_issuer.to_owned());
        if !issuer
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
        {
            return Err(TrustError::InvalidEnvSetting {
                var: issuer_var,
                reason: "issuer must be an `https://` URL".to_owned(),
            });
        }
        let raw_subject =
            read_env_text(subject_var, &mut lookup)?.unwrap_or_else(|| default_subject.to_owned());
        if raw_subject.starts_with("http://") {
            return Err(TrustError::InvalidEnvSetting {
                var: subject_var,
                reason: "subject must not use plaintext `http://`".to_owned(),
            });
        }
        let subject =
            SubjectPattern::parse(&raw_subject).map_err(|e| TrustError::InvalidEnvSetting {
                var: subject_var,
                reason: e.to_string(),
            })?;
        Ok(Self { issuer, subject })
    }

    /// Returns `true` when `(actual_issuer, actual_subject)` satisfies this identity rule.
    #[must_use]
    pub fn matches(&self, actual_issuer: &str, actual_subject: &str) -> bool {
        !self.issuer.is_empty()
            && self.issuer == actual_issuer
            && self.subject.matches(actual_subject)
    }
}

/// An issuer and subject pattern, optionally bound to a specific signing key.
///
/// An absent `public_key_pem` is omitted when serializing; explicit `null`
/// values still deserialize to `None` for backward compatibility.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PublisherIdentity {
    /// Exact expected OIDC issuer.
    pub issuer: String,
    /// Expected subject or trailing-wildcard pattern.
    pub subject: String,
    /// Optional pinned SPKI public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
}

impl PublisherIdentity {
    /// Creates a keyless publisher identity.
    #[must_use]
    pub fn new(issuer: impl Into<String>, subject: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            subject: subject.into(),
            public_key_pem: None,
        }
    }

    /// Requires the specified public key for this identity.
    #[must_use]
    pub fn with_public_key_pem(mut self, pem: impl Into<String>) -> Self {
        self.public_key_pem = Some(pem.into());
        self
    }

    /// Returns the issuer and subject matcher without the optional key.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidSubjectPattern`] if `self.subject` is invalid.
    pub fn signer(&self) -> Result<SignerIdentity, TrustError> {
        SignerIdentity::try_new(self.issuer.clone(), &self.subject)
    }

    /// Checks the claimed identity. A matching claim still requires signature verification.
    #[must_use]
    pub fn matches(&self, issuer: &str, subject: &str) -> bool {
        self.signer().is_ok_and(|id| id.matches(issuer, subject))
    }

    /// Returns the official KB publisher.
    #[must_use]
    pub fn default_kb_release() -> Self {
        Self::new(
            shipped_anchor(ENV_KB_TRUST_ISSUER),
            shipped_anchor(ENV_KB_TRUST_SUBJECT),
        )
    }

    /// Loads the KB publisher identity from `QLENS_KB_TRUST_ISSUER` and `QLENS_KB_TRUST_SUBJECT`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidEnvSetting`] if either variable is invalid.
    pub fn kb_from_env() -> Result<Self, TrustError> {
        let signer = SignerIdentity::kb_from_env()?;
        Ok(Self::new(signer.issuer, signer.subject.as_pattern_str()))
    }
}

fn read_env_text(
    var: &'static str,
    lookup: &mut impl FnMut(&str) -> Result<String, env::VarError>,
) -> Result<Option<String>, TrustError> {
    match lookup(var) {
        Ok(value) => {
            if value.is_empty() || value.chars().any(char::is_whitespace) {
                return Err(TrustError::InvalidEnvSetting {
                    var,
                    reason: "must be non-empty and contain no whitespace".to_owned(),
                });
            }
            Ok(Some(value))
        }
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(TrustError::InvalidEnvSetting {
            var,
            reason: "value is not valid UTF-8".to_owned(),
        }),
    }
}

/// Result of verifying a Sigstore bundle over `payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSignature {
    /// Verified signer identity extracted from the Fulcio leaf certificate.
    pub identity: SignerIdentity,
    /// Rekor transparency-log integrated time (Unix epoch seconds).
    pub integrated_time: i64,
    /// Rekor transparency-log index.
    pub log_index: u64,
}

/// Wrapper around the Sigstore trusted root (`trusted_root.json`) with source and version metadata.
#[derive(Debug, Clone)]
pub struct TrustedRoot {
    inner: sigstore_trust_root::TrustedRoot,
    source: String,
}

impl TrustedRoot {
    /// Loads the embedded Sigstore public-good production trusted root (`SIGSTORE_PRODUCTION_TRUSTED_ROOT`).
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidTrustedRoot`] if the embedded JSON cannot be parsed.
    pub fn embedded() -> Result<Self, TrustError> {
        let inner = sigstore_trust_root::TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
            .map_err(|e| TrustError::InvalidTrustedRoot(e.to_string()))?;
        Ok(Self {
            inner,
            source: "embedded:sigstore-public-good".to_owned(),
        })
    }

    /// Parses a [`TrustedRoot`] from a JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidTrustedRoot`] if `json` is not a valid Sigstore trusted root.
    pub fn from_json(json: &str) -> Result<Self, TrustError> {
        let inner = sigstore_trust_root::TrustedRoot::from_json(json)
            .map_err(|e| TrustError::InvalidTrustedRoot(e.to_string()))?;
        Ok(Self {
            inner,
            source: "custom:json".to_owned(),
        })
    }

    /// Loads a [`TrustedRoot`] from a local `trusted_root.json` file path.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if the file cannot be read or parsed.
    pub fn from_file(path: &Path) -> Result<Self, TrustError> {
        let json = fs::read_to_string(path)?;
        let inner = sigstore_trust_root::TrustedRoot::from_json(&json)
            .map_err(|e| TrustError::InvalidTrustedRoot(format!("{}: {e}", path.display())))?;
        Ok(Self {
            inner,
            source: format!("file:{}", path.display()),
        })
    }

    /// Returns a reference to the underlying [`sigstore_trust_root::TrustedRoot`].
    #[must_use]
    pub const fn inner(&self) -> &sigstore_trust_root::TrustedRoot {
        &self.inner
    }

    /// Returns the trusted root media type version string.
    #[must_use]
    pub fn media_type(&self) -> &str {
        &self.inner.media_type
    }

    /// Returns the human-readable source identifier (`"embedded:sigstore-public-good"` or `"file:<path>"`).
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }
}

/// Loads a [`TrustedRoot`] from `path` when `Some` and non-empty, else from
/// `QLENS_SIGSTORE_TRUSTED_ROOT` when set, or falls back to the embedded Sigstore public-good
/// trusted root.
///
/// # Errors
///
/// Returns [`TrustError`] if the environment variable is empty/non-UTF-8 or reading/parsing the
/// trusted root fails.
pub fn load_trusted_root(path: Option<&Path>) -> Result<TrustedRoot, TrustError> {
    if let Some(p) = path.filter(|p| !p.as_os_str().is_empty()) {
        return TrustedRoot::from_file(p);
    }
    match env::var(ENV_SIGSTORE_TRUSTED_ROOT) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(TrustError::InvalidEnvSetting {
                    var: ENV_SIGSTORE_TRUSTED_ROOT,
                    reason: "must be non-empty when set".to_owned(),
                });
            }
            TrustedRoot::from_file(Path::new(trimmed))
        }
        Err(env::VarError::NotPresent) => TrustedRoot::embedded(),
        Err(env::VarError::NotUnicode(_)) => Err(TrustError::InvalidEnvSetting {
            var: ENV_SIGSTORE_TRUSTED_ROOT,
            reason: "value is not valid UTF-8".to_owned(),
        }),
    }
}

/// Verifies a Sigstore bundle JSON document (`v0.1`, `v0.2`, or `v0.3`) over `payload` against
/// `root` and `identities`.
///
/// Enforces:
/// 1. Fulcio certificate chain to `root` and certificate validity at every verified timestamp.
/// 2. Signed Certificate Timestamp (SCT) against CT log keys in `root`.
/// 3. Rekor transparency-log inclusion proof + checkpoint and/or Signed Entry Timestamp (SET).
/// 4. Cryptographic signature over `payload`.
/// 5. Signer identity match against at least one entry in `identities` (exact issuer, exact or
///    trailing-`*` prefix subject). Fails closed when `identities` is empty or no entry matches.
///
/// # Errors
///
/// Returns [`TrustError`] if the bundle is malformed, lacks a Fulcio certificate, fails chain/SCT/Rekor
/// or signature checks, or does not match any identity in `identities`.
pub fn verify_sigstore_bundle(
    bundle_json: &[u8],
    payload: &[u8],
    identities: &[SignerIdentity],
    root: &TrustedRoot,
) -> Result<VerifiedSignature, TrustError> {
    if identities.is_empty() {
        return Err(TrustError::EmptyTrustedIdentities);
    }
    for id in identities {
        if let SubjectPattern::Exact(s) = &id.subject {
            if s.is_empty() || s.contains('*') {
                return Err(TrustError::InvalidSubjectPattern(s.clone()));
            }
        } else if let SubjectPattern::Prefix(p) = &id.subject {
            if p.is_empty() || p.contains('*') {
                return Err(TrustError::InvalidSubjectPattern(format!("{p}*")));
            }
        }
    }

    let bundle_str = std::str::from_utf8(bundle_json)
        .map_err(|e| TrustError::InvalidBundle(format!("bundle is not valid UTF-8: {e}")))?;
    let bundle = SigstoreRawBundle::from_json(bundle_str)
        .map_err(|e| TrustError::InvalidBundle(e.to_string()))?;

    if bundle.signing_certificate().is_none() {
        return Err(TrustError::InvalidBundle(
            "keyless Sigstore bundle is missing a signing certificate (bare publicKey bundles are rejected without a pinned key)".to_owned(),
        ));
    }

    let verifier =
        Verifier::new(root.inner()).map_err(|e| TrustError::InvalidTrustedRoot(e.to_string()))?;

    // Run full cryptographic verification (Fulcio chain, SCT, Rekor inclusion/SET, validity window, payload signature).
    let policy = VerificationPolicy::any_identity();
    let result = verifier
        .verify(payload, &bundle, &policy)
        .map_err(map_sigstore_verify_error)?;

    if !result.certificate_verified() {
        return Err(TrustError::CertificateChain(
            "signing certificate chain was not verified".to_owned(),
        ));
    }
    if !result.tlog_verified() {
        return Err(TrustError::TransparencyLog(
            "Rekor transparency log entry was not verified".to_owned(),
        ));
    }

    let actual_issuer = result.issuer().unwrap_or("").to_owned();
    let actual_subject = result
        .identity()
        .map(|san| san.as_str().to_owned())
        .unwrap_or_default();

    let matched = identities
        .iter()
        .any(|id| id.matches(&actual_issuer, &actual_subject));
    if !matched {
        return Err(TrustError::IdentityMismatch {
            issuer: actual_issuer,
            subject: actual_subject,
        });
    }

    let integrated_time = result
        .integrated_time()
        .or_else(|| result.verified_timestamps().first().copied())
        .map_or(0, |ts| ts.as_second());
    let log_index = bundle
        .verification_material
        .tlog_entries
        .first()
        .map_or(0, |entry| entry.log_index.get());

    Ok(VerifiedSignature {
        identity: SignerIdentity {
            issuer: actual_issuer,
            subject: SubjectPattern::Exact(actual_subject),
        },
        integrated_time,
        log_index,
    })
}

/// Maps a [`sigstore_verify::Error`] into the appropriate [`TrustError`] variant.
fn map_sigstore_verify_error(err: sigstore_verify::Error) -> TrustError {
    use sigstore_verify::Error as SE;
    match err {
        SE::Certificate(_) | SE::TrustedCertificate(_) => {
            TrustError::CertificateChain(err.to_string())
        }
        SE::TransparencyLog(_) | SE::Timestamp(_) => TrustError::TransparencyLog(err.to_string()),
        SE::IdentityMismatch { actual, .. } => TrustError::IdentityMismatch {
            issuer: String::new(),
            subject: actual.map(|s| s.as_str().to_owned()).unwrap_or_default(),
        },
        SE::IssuerMismatch { actual, .. } => TrustError::IdentityMismatch {
            issuer: actual.unwrap_or_default(),
            subject: String::new(),
        },
        SE::InvalidBundle(msg) => TrustError::InvalidBundle(msg),
        SE::InvalidTrustRoot(msg) => TrustError::InvalidTrustedRoot(msg),
        _ => TrustError::SignatureVerification(err.to_string()),
    }
}

/// Post-quantum signature algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PqAlgorithm {
    /// FIPS 204 ML-DSA-87 (NIST category 5, CNSA 2.0 parameter set).
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
    /// FIPS 204 ML-DSA-65 (NIST category 3, permitted for private mirrors).
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
}

impl PqAlgorithm {
    /// Returns the canonical string name (`"ML-DSA-87"` or `"ML-DSA-65"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }
}

impl fmt::Display for PqAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PqAlgorithm {
    type Err = TrustError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "ML-DSA-87" | "mldsa87" | "ML_DSA_87" => Ok(Self::MlDsa87),
            "ML-DSA-65" | "mldsa65" | "ML_DSA_65" => Ok(Self::MlDsa65),
            other => Err(TrustError::InvalidPqPublicKey(format!(
                "unsupported post-quantum signature algorithm `{other}` (expected `ML-DSA-87` or `ML-DSA-65`)"
            ))),
        }
    }
}

/// Detached post-quantum co-signature document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignature {
    /// Post-quantum signature algorithm (`"ML-DSA-87"` or `"ML-DSA-65"`).
    pub alg: PqAlgorithm,
    /// `"sha256:<64hex>"` digest of the signer's SubjectPublicKeyInfo DER.
    pub key_id: String,
    /// FIPS 204 domain-separation context string (`"qlens-kb-v1"`, `"qlens-release-v1"`, `"qlens-summaries-v1"`).
    pub context: String,
    /// Base64-encoded raw ML-DSA signature bytes.
    pub signature: String,
}

impl PqSignature {
    /// Decodes the base64 `signature` field into raw ML-DSA signature bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidPqSignature`] if `self.signature` is not valid base64.
    pub fn signature_bytes(&self) -> Result<Vec<u8>, TrustError> {
        BASE64_STANDARD
            .decode(self.signature.trim())
            .map_err(|e| TrustError::InvalidPqSignature(format!("invalid base64 signature: {e}")))
    }

    /// Parses a [`PqSignature`] from JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidPqSignature`] if JSON deserialization fails.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, TrustError> {
        serde_json::from_slice(bytes)
            .map_err(|e| TrustError::InvalidPqSignature(format!("invalid PQ signature JSON: {e}")))
    }

    /// Serializes this [`PqSignature`] to canonical RFC 8785 (JCS) JSON bytes with a trailing newline.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidPqSignature`] if JSON serialization fails.
    pub fn to_json_vec(&self) -> Result<Vec<u8>, TrustError> {
        let mut out =
            serde_jcs::to_vec(self).map_err(|e| TrustError::InvalidPqSignature(e.to_string()))?;
        out.push(b'\n');
        Ok(out)
    }
}

/// Computes `"sha256:<64hex>"` over the SubjectPublicKeyInfo DER bytes.
#[must_use]
pub fn compute_pq_key_id(spki_der: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(spki_der).into();
    format!("sha256:{}", HEXLOWER.encode(&digest))
}

/// Private half of a [`PqKeyPair`].
#[cfg(feature = "signing")]
enum PqPrivateKey {
    /// ML-DSA-87 private key.
    MlDsa87(Box<ml_dsa_87::PrivateKey>),
    /// ML-DSA-65 private key.
    MlDsa65(Box<ml_dsa_65::PrivateKey>),
}

/// ML-DSA key pair derived from a 32-byte FIPS 204 seed. Signs pure ML-DSA with a FIPS 204
/// context string.
#[cfg(feature = "signing")]
pub struct PqKeyPair {
    alg: PqAlgorithm,
    spki_der: Vec<u8>,
    private: PqPrivateKey,
}

#[cfg(feature = "signing")]
impl fmt::Debug for PqKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqKeyPair")
            .field("alg", &self.alg)
            .field("key_id", &compute_pq_key_id(&self.spki_der))
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "signing")]
impl PqKeyPair {
    /// Returns the ML-DSA parameter set of this key pair.
    #[must_use]
    pub const fn alg(&self) -> PqAlgorithm {
        self.alg
    }

    /// Returns the public key as RFC 5280 SubjectPublicKeyInfo DER.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Returns the raw FIPS 204 public key bytes (the SPKI BIT STRING contents).
    #[must_use]
    pub fn raw_public_key(&self) -> &[u8] {
        &self.spki_der[ML_DSA_87_SPKI_PREFIX.len()..]
    }

    /// Signs `message` with pure ML-DSA (hedged) under the FIPS 204 `context` string.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidPqContext`] if `context` exceeds 255 bytes, or
    /// [`TrustError::InvalidPqSignature`] if signing fails.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, TrustError> {
        check_pq_context(context)?;
        let sig = match &self.private {
            PqPrivateKey::MlDsa87(sk) => sk.try_sign(message, context).map(|s| s.to_vec()),
            PqPrivateKey::MlDsa65(sk) => sk.try_sign(message, context).map(|s| s.to_vec()),
        };
        sig.map_err(|e| TrustError::InvalidPqSignature(e.to_owned()))
    }
}

/// Encodes raw FIPS 204 public key bytes as an RFC 5280 SubjectPublicKeyInfo DER for `alg`.
///
/// # Errors
///
/// Returns [`TrustError::InvalidPqPublicKey`] if `raw` has the wrong length for `alg`.
pub fn encode_mldsa_spki(alg: PqAlgorithm, raw: &[u8]) -> Result<Vec<u8>, TrustError> {
    let (prefix, len) = match alg {
        PqAlgorithm::MlDsa87 => (&ML_DSA_87_SPKI_PREFIX, ML_DSA_87_RAW_PK_LEN),
        PqAlgorithm::MlDsa65 => (&ML_DSA_65_SPKI_PREFIX, ML_DSA_65_RAW_PK_LEN),
    };
    if raw.len() != len {
        return Err(TrustError::InvalidPqPublicKey(format!(
            "{alg} raw public key has {} bytes, expected {len}",
            raw.len()
        )));
    }
    let mut der = Vec::with_capacity(prefix.len() + len);
    der.extend_from_slice(prefix);
    der.extend_from_slice(raw);
    Ok(der)
}

/// Fails unless `context` is a valid FIPS 204 context string (at most 255 bytes).
fn check_pq_context(context: &[u8]) -> Result<(), TrustError> {
    if context.len() > FIPS204_MAX_CONTEXT_LEN {
        return Err(TrustError::InvalidPqContext(format!(
            "FIPS 204 context length ({}) exceeds maximum of {FIPS204_MAX_CONTEXT_LEN} bytes",
            context.len()
        )));
    }
    Ok(())
}

/// Deterministically derives an ML-DSA-87 or ML-DSA-65 [`PqKeyPair`] from a 32-byte FIPS 204 seed (`ξ`).
///
/// # Errors
///
/// Returns [`TrustError::InvalidPqPublicKey`] if the derived public key cannot be encoded.
#[cfg(feature = "signing")]
pub fn pq_keypair_from_seed(alg: PqAlgorithm, seed: &[u8; 32]) -> Result<PqKeyPair, TrustError> {
    let (raw, private) = match alg {
        PqAlgorithm::MlDsa87 => {
            let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
            (
                pk.into_bytes().to_vec(),
                PqPrivateKey::MlDsa87(Box::new(sk)),
            )
        }
        PqAlgorithm::MlDsa65 => {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
            (
                pk.into_bytes().to_vec(),
                PqPrivateKey::MlDsa65(Box::new(sk)),
            )
        }
    };
    Ok(PqKeyPair {
        alg,
        spki_der: encode_mldsa_spki(alg, &raw)?,
        private,
    })
}

/// Parses an SPKI public key from PEM (`-----BEGIN PUBLIC KEY-----`) or base64/hex DER string.
///
/// # Errors
///
/// Returns [`TrustError::InvalidPqPublicKey`] if the input cannot be decoded.
pub fn parse_spki_pem_or_der(input: &str) -> Result<Vec<u8>, TrustError> {
    let trimmed = input.trim();
    if trimmed.starts_with("-----BEGIN") {
        let (label, der) = pem_rfc7468::decode_vec(trimmed.as_bytes()).map_err(|e| {
            TrustError::InvalidPqPublicKey(format!("failed to decode SPKI PEM: {e}"))
        })?;
        if label != "PUBLIC KEY" {
            return Err(TrustError::InvalidPqPublicKey(format!(
                "expected PEM label `PUBLIC KEY`, got `{label}`"
            )));
        }
        return Ok(der);
    }
    if let Ok(bytes) = BASE64_STANDARD.decode(trimmed) {
        if !bytes.is_empty() {
            return Ok(bytes);
        }
    }
    if let Ok(bytes) = HEXLOWER.decode(trimmed.to_ascii_lowercase().as_bytes()) {
        if !bytes.is_empty() {
            return Ok(bytes);
        }
    }
    Err(TrustError::InvalidPqPublicKey(
        "public key is neither valid SPKI PEM, base64 DER, nor hex".to_owned(),
    ))
}

/// Encodes SubjectPublicKeyInfo DER bytes as an RFC 7468 `PUBLIC KEY` PEM string.
///
/// # Errors
///
/// Returns [`TrustError::InvalidPqPublicKey`] if PEM encoding fails.
pub fn encode_spki_pem(spki_der: &[u8]) -> Result<String, TrustError> {
    pem_rfc7468::encode_string("PUBLIC KEY", pem_rfc7468::LineEnding::LF, spki_der)
        .map_err(|e| TrustError::InvalidPqPublicKey(format!("failed to encode SPKI PEM: {e}")))
}

/// Extracts the raw ML-DSA public key bytes (`2592` bytes for ML-DSA-87, `1952` bytes for ML-DSA-65)
/// from either an RFC 5280 SubjectPublicKeyInfo DER buffer or a raw public key slice.
///
/// # Errors
///
/// Returns [`TrustError::InvalidPqPublicKey`] if the length or ASN.1 BIT STRING padding byte is invalid.
pub fn extract_raw_mldsa_public_key(spki_or_raw: &[u8]) -> Result<&[u8], TrustError> {
    match spki_or_raw.len() {
        ML_DSA_87_RAW_PK_LEN | ML_DSA_65_RAW_PK_LEN => Ok(spki_or_raw),
        ML_DSA_87_SPKI_DER_LEN => {
            if spki_or_raw[ML_DSA_87_SPKI_DER_LEN - ML_DSA_87_RAW_PK_LEN - 1] != 0x00 {
                return Err(TrustError::InvalidPqPublicKey(
                    "unexpected ML-DSA-87 SPKI BIT STRING unused-bits byte".to_owned(),
                ));
            }
            Ok(&spki_or_raw[ML_DSA_87_SPKI_DER_LEN - ML_DSA_87_RAW_PK_LEN..])
        }
        ML_DSA_65_SPKI_DER_LEN => {
            if spki_or_raw[ML_DSA_65_SPKI_DER_LEN - ML_DSA_65_RAW_PK_LEN - 1] != 0x00 {
                return Err(TrustError::InvalidPqPublicKey(
                    "unexpected ML-DSA-65 SPKI BIT STRING unused-bits byte".to_owned(),
                ));
            }
            Ok(&spki_or_raw[ML_DSA_65_SPKI_DER_LEN - ML_DSA_65_RAW_PK_LEN..])
        }
        other => Err(TrustError::InvalidPqPublicKey(format!(
            "unexpected ML-DSA public key length {other} bytes (expected {ML_DSA_87_SPKI_DER_LEN}/{ML_DSA_87_RAW_PK_LEN} for ML-DSA-87 or {ML_DSA_65_SPKI_DER_LEN}/{ML_DSA_65_RAW_PK_LEN} for ML-DSA-65)"
        ))),
    }
}

/// Computes the 64-byte FIPS 204 external-µ message representative:
///
/// `tr = SHAKE256(pk_raw, 64)`
/// `µ  = SHAKE256(tr || 0x00 || len(context) || context || message, 64)`
///
/// # Errors
///
/// Returns [`TrustError::InvalidPqContext`] if `context.len() > 255` or
/// [`TrustError::InvalidPqPublicKey`] if `spki_der` is not a valid ML-DSA-87 / ML-DSA-65 public key.
pub fn compute_external_mu(
    spki_der: &[u8],
    context: &[u8],
    message: &[u8],
) -> Result<[u8; 64], TrustError> {
    let ctx_len = u8::try_from(context.len()).map_err(|_| {
        TrustError::InvalidPqContext(format!(
            "FIPS 204 context length ({}) exceeds maximum of 255 bytes",
            context.len()
        ))
    })?;
    let pk_raw = extract_raw_mldsa_public_key(spki_der)?;
    let tr = shake256::<64>(&[pk_raw]);
    Ok(shake256::<64>(&[&tr, &[0x00, ctx_len], context, message]))
}

/// Signs `payload` with `keypair` under the FIPS 204 `context` string, producing a detached
/// [`PqSignature`].
///
/// # Errors
///
/// Returns [`TrustError`] if `context` is invalid or signing fails.
#[cfg(feature = "signing")]
pub fn sign_pq_payload(
    keypair: &PqKeyPair,
    context: &str,
    payload: &[u8],
) -> Result<PqSignature, TrustError> {
    let sig = keypair.sign(payload, context.as_bytes())?;
    Ok(PqSignature {
        alg: keypair.alg(),
        key_id: compute_pq_key_id(keypair.spki_der()),
        context: context.to_owned(),
        signature: BASE64_STANDARD.encode(&sig),
    })
}

/// Trusted post-quantum public key entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqTrustedKey {
    /// Post-quantum algorithm (`ML-DSA-87` or `ML-DSA-65`).
    pub alg: PqAlgorithm,
    /// `"sha256:<64hex>"` fingerprint of `spki_der`.
    pub key_id: String,
    /// SubjectPublicKeyInfo DER (or raw public key bytes).
    pub spki_der: Vec<u8>,
}

impl PqTrustedKey {
    /// Creates a [`PqTrustedKey`] from an algorithm and SPKI DER bytes, computing `key_id` automatically.
    #[must_use]
    pub fn from_spki_der(alg: PqAlgorithm, spki_der: Vec<u8>) -> Self {
        let key_id = compute_pq_key_id(&spki_der);
        Self {
            alg,
            key_id,
            spki_der,
        }
    }

    /// Parses a [`PqTrustedKey`] from an SPKI PEM (or base64/hex DER) string for `alg`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidPqPublicKey`] if the key cannot be decoded or its raw key size
    /// does not match `alg`.
    pub fn from_spki_pem(alg: PqAlgorithm, spki_pem: &str) -> Result<Self, TrustError> {
        let der = parse_spki_pem_or_der(spki_pem)?;
        let raw_len = extract_raw_mldsa_public_key(&der)?.len();
        let expected_len = match alg {
            PqAlgorithm::MlDsa87 => ML_DSA_87_RAW_PK_LEN,
            PqAlgorithm::MlDsa65 => ML_DSA_65_RAW_PK_LEN,
        };
        if raw_len != expected_len {
            return Err(TrustError::InvalidPqPublicKey(format!(
                "key length {raw_len} bytes does not match {alg} ({expected_len} bytes)"
            )));
        }
        Ok(Self::from_spki_der(alg, der))
    }

    /// Parses a [`PqTrustedKey`] from SPKI PEM/DER text, inferring `ML-DSA-87` vs `ML-DSA-65` from key size.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidPqPublicKey`] if the key cannot be decoded or has an unknown length.
    pub fn from_spki_pem_auto(spki_pem: &str) -> Result<Self, TrustError> {
        let der = parse_spki_pem_or_der(spki_pem)?;
        let alg = match extract_raw_mldsa_public_key(&der)?.len() {
            ML_DSA_87_RAW_PK_LEN => PqAlgorithm::MlDsa87,
            ML_DSA_65_RAW_PK_LEN => PqAlgorithm::MlDsa65,
            other => {
                return Err(TrustError::InvalidPqPublicKey(format!(
                    "unexpected ML-DSA raw public key length {other} bytes"
                )))
            }
        };
        Ok(Self::from_spki_der(alg, der))
    }
}

/// Post-quantum trust configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqTrust {
    /// Whether an ML-DSA co-signature is required (`true` in [`Self::strict_default`], set dynamically from configured keys in [`Self::from_env`]).
    pub require_pq_signature: bool,
    /// Whether classical pinned keys (ECDSA P-256, Ed25519) are accepted (`false` by default).
    pub allow_classical_pinned_keys: bool,
    /// Trusted post-quantum public keys (empty until configured or embedded after a production key ceremony).
    pub trusted_keys: Vec<PqTrustedKey>,
    /// Revoked `"sha256:<64hex>"` key identifiers.
    pub revoked_key_ids: Vec<String>,
}

impl PqTrust {
    /// Returns an empty strict post-quantum trust policy (`require_pq_signature = true`,
    /// `allow_classical_pinned_keys = false`, no embedded keys).
    #[must_use]
    pub const fn strict_default() -> Self {
        Self {
            require_pq_signature: true,
            allow_classical_pinned_keys: false,
            trusted_keys: Vec::new(),
            revoked_key_ids: Vec::new(),
        }
    }

    /// Loads KB post-quantum verification keys from `QLENS_KB_PQ_TRUSTED_KEYS` (comma-separated
    /// SPKI PEM paths).
    ///
    /// Sets `require_pq_signature` to `true` when at least one key is configured and `false` otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidEnvSetting`] if the variable is non-UTF-8, contains empty entries
    /// on a non-empty list, or references an unreadable or invalid key file.
    pub fn kb_from_env() -> Result<Self, TrustError> {
        Self::from_lookup(ENV_KB_PQ_TRUSTED_KEYS, |k| env::var(k))
    }

    /// Loads release archive post-quantum verification keys from `QLENS_RELEASE_PQ_TRUSTED_KEYS`
    /// (comma-separated SPKI PEM paths).
    ///
    /// Sets `require_pq_signature` to `true` when at least one key is configured and `false` otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidEnvSetting`] if the variable is non-UTF-8, contains empty entries
    /// on a non-empty list, or references an unreadable or invalid key file.
    pub fn release_from_env() -> Result<Self, TrustError> {
        Self::from_lookup(ENV_RELEASE_PQ_TRUSTED_KEYS, |k| env::var(k))
    }

    /// Loads KB post-quantum verification keys from `QLENS_KB_PQ_TRUSTED_KEYS`.
    ///
    /// Alias for [`Self::kb_from_env`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidEnvSetting`] if the variable is non-UTF-8, contains empty entries
    /// on a non-empty list, or references an unreadable or invalid key file.
    pub fn from_env() -> Result<Self, TrustError> {
        Self::kb_from_env()
    }

    fn from_lookup(
        var: &'static str,
        mut lookup: impl FnMut(&str) -> Result<String, env::VarError>,
    ) -> Result<Self, TrustError> {
        let mut trusted_keys = Vec::new();
        match lookup(var) {
            Ok(raw) => {
                if !raw.trim().is_empty() {
                    for part in raw.split(',') {
                        let trimmed = part.trim();
                        if trimmed.is_empty() {
                            return Err(TrustError::InvalidEnvSetting {
                                var,
                                reason: "key path list contains an empty entry".to_owned(),
                            });
                        }
                        let pem = fs::read_to_string(trimmed).map_err(|err| {
                            TrustError::InvalidEnvSetting {
                                var,
                                reason: format!("cannot read key file `{trimmed}`: {err}"),
                            }
                        })?;
                        let key = PqTrustedKey::from_spki_pem_auto(&pem).map_err(|err| {
                            TrustError::InvalidEnvSetting {
                                var,
                                reason: format!("invalid SPKI key `{trimmed}`: {err}"),
                            }
                        })?;
                        if !trusted_keys
                            .iter()
                            .any(|existing: &PqTrustedKey| existing.key_id == key.key_id)
                        {
                            trusted_keys.push(key);
                        }
                    }
                }
            }
            Err(env::VarError::NotPresent) => {}
            Err(env::VarError::NotUnicode(_)) => {
                return Err(TrustError::InvalidEnvSetting {
                    var,
                    reason: "value is not valid UTF-8".to_owned(),
                });
            }
        }
        Ok(Self {
            require_pq_signature: !trusted_keys.is_empty(),
            allow_classical_pinned_keys: false,
            trusted_keys,
            revoked_key_ids: Vec::new(),
        })
    }

    /// Returns a relaxed [`PqTrust`] where post-quantum co-signatures are optional and classical
    /// pinned keys are permitted (still verifies any post-quantum signature that is present).
    #[must_use]
    pub const fn optional() -> Self {
        Self {
            require_pq_signature: false,
            allow_classical_pinned_keys: true,
            trusted_keys: Vec::new(),
            revoked_key_ids: Vec::new(),
        }
    }
}

impl Default for PqTrust {
    fn default() -> Self {
        Self::strict_default()
    }
}

/// Verifies a detached [`PqSignature`] over `payload` against `expected_context` and `trust`.
///
/// # Errors
///
/// Returns [`TrustError`] if:
/// - `sig.context != expected_context` ([`TrustError::PqContextMismatch`]),
/// - `sig.key_id` is in `trust.revoked_key_ids` ([`TrustError::RevokedPqKey`]),
/// - `sig.key_id` is not found in `trust.trusted_keys` ([`TrustError::UntrustedPqKey`]),
/// - `sig.alg` does not match the trusted key's algorithm ([`TrustError::PqAlgorithmMismatch`]), or
/// - `fips204` ML-DSA verification rejects the signature ([`TrustError::InvalidPqSignature`]).
pub fn verify_pq_signature(
    sig: &PqSignature,
    payload: &[u8],
    expected_context: &str,
    trust: &PqTrust,
) -> Result<(), TrustError> {
    if sig.context != expected_context {
        return Err(TrustError::PqContextMismatch {
            expected: expected_context.to_owned(),
            actual: sig.context.clone(),
        });
    }
    if trust.revoked_key_ids.iter().any(|rev| rev == &sig.key_id) {
        return Err(TrustError::RevokedPqKey(sig.key_id.clone()));
    }
    let trusted_key = trust
        .trusted_keys
        .iter()
        .find(|k| k.key_id == sig.key_id)
        .ok_or_else(|| TrustError::UntrustedPqKey(sig.key_id.clone()))?;
    if trusted_key.alg != sig.alg {
        return Err(TrustError::PqAlgorithmMismatch {
            expected: trusted_key.alg,
            actual: sig.alg,
        });
    }

    let sig_bytes = sig.signature_bytes()?;
    verify_mldsa(
        sig.alg,
        &trusted_key.spki_der,
        payload,
        &sig_bytes,
        expected_context.as_bytes(),
    )
}

/// Verifies a pure ML-DSA (`ML-DSA-87` or `ML-DSA-65`) signature over `message` under the FIPS 204
/// `context` string.
///
/// Accepts either RFC 5280 SubjectPublicKeyInfo DER or raw FIPS 204 public key bytes. A signature made
/// through a KMS in external-µ mode over the same context and message verifies here.
///
/// # Errors
///
/// Returns [`TrustError::InvalidPqPublicKey`] if the key does not match `alg`,
/// [`TrustError::InvalidPqContext`] if `context` exceeds 255 bytes, or
/// [`TrustError::InvalidPqSignature`] if the signature has the wrong length or does not verify.
pub fn verify_mldsa(
    alg: PqAlgorithm,
    public_key_spki_or_raw: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), TrustError> {
    check_pq_context(context)?;
    let raw = extract_raw_mldsa_public_key(public_key_spki_or_raw)?;
    let wrong_len = |what: &str, got: usize| {
        TrustError::InvalidPqSignature(format!("{alg} {what} has unexpected length {got} bytes"))
    };
    let valid = match alg {
        PqAlgorithm::MlDsa87 => {
            let pk_bytes: [u8; ML_DSA_87_RAW_PK_LEN] = raw
                .try_into()
                .map_err(|_| TrustError::InvalidPqPublicKey(format!("not an {alg} public key")))?;
            let sig: [u8; ML_DSA_87_SIGNATURE_LEN] = signature
                .try_into()
                .map_err(|_| wrong_len("signature", signature.len()))?;
            let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_bytes)
                .map_err(|e| TrustError::InvalidPqPublicKey(e.to_owned()))?;
            pk.verify(message, &sig, context)
        }
        PqAlgorithm::MlDsa65 => {
            let pk_bytes: [u8; ML_DSA_65_RAW_PK_LEN] = raw
                .try_into()
                .map_err(|_| TrustError::InvalidPqPublicKey(format!("not an {alg} public key")))?;
            let sig: [u8; ML_DSA_65_SIGNATURE_LEN] = signature
                .try_into()
                .map_err(|_| wrong_len("signature", signature.len()))?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
                .map_err(|e| TrustError::InvalidPqPublicKey(e.to_owned()))?;
            pk.verify(message, &sig, context)
        }
    };
    if valid {
        Ok(())
    } else {
        Err(TrustError::InvalidPqSignature(format!(
            "{alg} signature verification failed"
        )))
    }
}

enum PinnedVerifyingKey {
    P256(P256VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    MlDsa87(Vec<u8>),
    MlDsa65(Vec<u8>),
}

fn resolve_pinned_verifying_key(
    public_key_pem: &str,
    embedded_spki_der: Option<&[u8]>,
    pq_trust: &PqTrust,
) -> Result<PinnedVerifyingKey, TrustError> {
    if let Ok(der) = parse_spki_pem_or_der(public_key_pem) {
        if extract_raw_mldsa_public_key(&der).is_ok() {
            if let Some(emb) = embedded_spki_der {
                if emb != der.as_slice() {
                    return Err(TrustError::SignatureVerification(
                        "bundle public key does not match pinned post-quantum trust-policy key"
                            .to_owned(),
                    ));
                }
            }
            if der.len() == ML_DSA_87_SPKI_DER_LEN || der.len() == ML_DSA_87_RAW_PK_LEN {
                return Ok(PinnedVerifyingKey::MlDsa87(der));
            }
            if der.len() == ML_DSA_65_SPKI_DER_LEN || der.len() == ML_DSA_65_RAW_PK_LEN {
                return Ok(PinnedVerifyingKey::MlDsa65(der));
            }
        }
    }

    if !pq_trust.allow_classical_pinned_keys {
        return Err(TrustError::ClassicalPinnedKeyRefused);
    }

    if let Ok(vk) = P256VerifyingKey::from_public_key_pem(public_key_pem) {
        if let Some(emb) = embedded_spki_der {
            let pinned = vk
                .to_public_key_der()
                .map_err(|e| TrustError::SignatureVerification(e.to_string()))?;
            if pinned.as_bytes() != emb {
                return Err(TrustError::SignatureVerification(
                    "bundle public key does not match pinned trust-policy key".to_owned(),
                ));
            }
        }
        return Ok(PinnedVerifyingKey::P256(vk));
    }

    let ed_vk: ed25519_dalek::VerifyingKey =
        ed25519_dalek::pkcs8::DecodePublicKey::from_public_key_pem(public_key_pem).map_err(
            |e| TrustError::SignatureVerification(format!("invalid pinned PEM key: {e}")),
        )?;
    if let Some(emb) = embedded_spki_der {
        let pinned = ed_vk
            .to_public_key_der()
            .map_err(|e| TrustError::SignatureVerification(e.to_string()))?;
        if pinned.as_bytes() != emb {
            return Err(TrustError::SignatureVerification(
                "bundle public key does not match pinned trust-policy key".to_owned(),
            ));
        }
    }
    Ok(PinnedVerifyingKey::Ed25519(ed_vk))
}

fn verify_signature_over_bytes(
    key: &PinnedVerifyingKey,
    message: &[u8],
    sig_raw: &[u8],
) -> Result<(), TrustError> {
    match key {
        PinnedVerifyingKey::P256(vk) => {
            let sig = P256Signature::from_der(sig_raw)
                .or_else(|_| P256Signature::from_slice(sig_raw))
                .map_err(|e| {
                    TrustError::SignatureVerification(format!("invalid ECDSA P-256 signature: {e}"))
                })?;
            vk.verify(message, &sig).map_err(|e| {
                TrustError::SignatureVerification(format!("ECDSA P-256 signature rejected: {e}"))
            })
        }
        PinnedVerifyingKey::Ed25519(vk) => {
            let sig = ed25519_dalek::Signature::from_slice(sig_raw).map_err(|e| {
                TrustError::SignatureVerification(format!("invalid Ed25519 signature: {e}"))
            })?;
            vk.verify(message, &sig).map_err(|e| {
                TrustError::SignatureVerification(format!("Ed25519 signature rejected: {e}"))
            })
        }
        PinnedVerifyingKey::MlDsa87(der) => {
            verify_mldsa_raw(PqAlgorithm::MlDsa87, der, message, sig_raw)
        }
        PinnedVerifyingKey::MlDsa65(der) => {
            verify_mldsa_raw(PqAlgorithm::MlDsa65, der, message, sig_raw)
        }
    }
}

/// Verifies a raw signature over `message` against a pinned SPKI PEM public key (ML-DSA-87,
/// ML-DSA-65, ECDSA P-256, or Ed25519), rejecting classical keys unless
/// `pq_trust.allow_classical_pinned_keys` is `true` and checking equality against
/// `embedded_spki_der` when supplied.
///
/// # Errors
///
/// Returns [`TrustError`] if the pinned key is invalid, mismatched, disallowed by policy, or the
/// signature fails verification.
pub fn verify_pinned_key_signature(
    public_key_pem: &str,
    embedded_spki_der: Option<&[u8]>,
    message: &[u8],
    sig_raw: &[u8],
    pq_trust: &PqTrust,
) -> Result<(), TrustError> {
    let key = resolve_pinned_verifying_key(public_key_pem, embedded_spki_der, pq_trust)?;
    verify_signature_over_bytes(&key, message, sig_raw)
}

/// Verifies a pure ML-DSA signature over `message` with an empty FIPS 204 context string.
/// Equivalent to [`verify_mldsa`] with `context = b""`.
///
/// # Errors
///
/// Returns [`TrustError`] as [`verify_mldsa`] does.
pub fn verify_mldsa_raw(
    alg: PqAlgorithm,
    public_key_spki_or_raw: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), TrustError> {
    verify_mldsa(alg, public_key_spki_or_raw, message, signature, b"")
}

/// Combined Sigstore + post-quantum trust policy for verifying artifacts.
#[derive(Debug, Clone)]
pub struct ArtifactTrust {
    /// Accepted keyless Sigstore signer identities.
    pub identities: Vec<SignerIdentity>,
    /// Sigstore trusted root.
    pub trusted_root: TrustedRoot,
    /// Post-quantum co-signature policy.
    pub pq_trust: PqTrust,
    /// Expected FIPS 204 context string (`CTX_KB_V1`, `CTX_RELEASE_V1`, or `CTX_SUMMARIES_V1`).
    pub expected_context: String,
}

impl ArtifactTrust {
    /// Constructs a new [`ArtifactTrust`] policy.
    #[must_use]
    pub fn new(
        identities: Vec<SignerIdentity>,
        trusted_root: TrustedRoot,
        pq_trust: PqTrust,
        expected_context: impl Into<String>,
    ) -> Self {
        Self {
            identities,
            trusted_root,
            pq_trust,
            expected_context: expected_context.into(),
        }
    }
}

/// Verification result returned by [`verify_artifact`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedArtifact {
    /// Verified Sigstore signature metadata.
    pub sigstore: VerifiedSignature,
    /// Verified post-quantum key ID, when a post-quantum co-signature was verified.
    pub pq_key_id: Option<String>,
}

/// Verifies both the Sigstore bundle and the post-quantum ML-DSA co-signature over `payload`.
///
/// Both signatures are required unless `policy.pq_trust.require_pq_signature` is explicitly `false`.
/// Even when `require_pq_signature` is `false`, a present `pq` signature is always verified and
/// rejected if invalid.
///
/// # Errors
///
/// Returns [`TrustError`] if Sigstore verification fails, if `pq` is `None` when required, or if
/// `pq` fails ML-DSA verification.
pub fn verify_artifact(
    payload: &[u8],
    sigstore_bundle: &[u8],
    pq: Option<&PqSignature>,
    policy: &ArtifactTrust,
) -> Result<VerifiedArtifact, TrustError> {
    let sigstore = verify_sigstore_bundle(
        sigstore_bundle,
        payload,
        &policy.identities,
        &policy.trusted_root,
    )?;

    let pq_key_id = match pq {
        Some(pq_sig) => {
            verify_pq_signature(pq_sig, payload, &policy.expected_context, &policy.pq_trust)?;
            Some(pq_sig.key_id.clone())
        }
        None => {
            if policy.pq_trust.require_pq_signature {
                return Err(TrustError::MissingPqSignature);
            }
            None
        }
    };

    Ok(VerifiedArtifact {
        sigstore,
        pq_key_id,
    })
}

/// Detached signature material for one release archive.
///
/// The expected digest comes from the caller (a checksum file obtained beside the
/// archive, not from inside it). Both signature bodies are required. An empty
/// body is treated as missing so installation cannot continue.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseSignatureMaterial<'a> {
    /// Expected SHA-256 of the archive: 64 hex characters, optionally prefixed with `sha256:`.
    pub expected_sha256: &'a str,
    /// Sigstore bundle JSON over the archive bytes. `None` or empty fails closed.
    pub sigstore_bundle: Option<&'a [u8]>,
    /// ML-DSA JSON over the same archive bytes. `None` or empty fails closed.
    pub pq_signature: Option<&'a [u8]>,
}

/// Reads the SHA-256 hex digest named `archive_name` from a `sha256sum` listing.
///
/// Lines are `<hex><whitespace><name>`, with an optional leading `*` on the name
/// (GNU binary mode). The archive name must be a single path segment. Duplicate
/// identical lines are accepted. A missing name, a malformed line, or two different
/// digests for the same name fails closed.
///
/// # Errors
///
/// Returns [`TrustError::InvalidDigest`] when the listing does not yield one digest.
pub fn sha256_from_checksums(checksums: &str, archive_name: &str) -> Result<String, TrustError> {
    if archive_name.is_empty()
        || archive_name.contains('/')
        || archive_name.contains('\\')
        || archive_name.contains('\0')
    {
        return Err(TrustError::InvalidDigest(format!(
            "archive name `{archive_name}` is not a single path segment"
        )));
    }
    let mut found: Option<String> = None;
    for raw in checksums.split('\n') {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(digest) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else {
            return Err(TrustError::InvalidDigest(format!(
                "checksum line is missing a file name: {line}"
            )));
        };
        if parts.next().is_some() {
            return Err(TrustError::InvalidDigest(format!(
                "checksum line has extra fields: {line}"
            )));
        }
        let name = name.strip_prefix('*').unwrap_or(name);
        if name != archive_name {
            continue;
        }
        let hex = normalize_sha256_hex(digest)?;
        if found.as_ref().is_some_and(|prev| prev != &hex) {
            return Err(TrustError::InvalidDigest(format!(
                "checksum file lists conflicting digests for `{archive_name}`"
            )));
        }
        found = Some(hex);
    }
    found.ok_or_else(|| {
        TrustError::InvalidDigest(format!("checksum file has no digest for `{archive_name}`"))
    })
}

/// Verifies a release archive before it is installed.
///
/// Fails closed, without producing a successful result, when:
/// - the Sigstore bundle is missing or empty,
/// - `expected_sha256` is not the SHA-256 of `archive`,
/// - the Sigstore identity is not in `policy`,
/// - `policy.pq_trust.require_pq_signature` is `true` and the ML-DSA signature is missing or empty, or
/// - an ML-DSA signature is present and the key is revoked, untrusted, or verification fails.
///
/// This function does not extract or execute `archive`.
///
/// # Errors
///
/// Returns [`TrustError`] for missing required material, a digest mismatch, an untrusted or
/// revoked key, an identity mismatch, or a cryptographic verification failure.
pub fn verify_release_archive(
    archive: &[u8],
    material: &ReleaseSignatureMaterial<'_>,
    policy: &ArtifactTrust,
) -> Result<VerifiedArtifact, TrustError> {
    if policy.expected_context != CTX_RELEASE_V1 {
        return Err(TrustError::PqContextMismatch {
            expected: CTX_RELEASE_V1.to_owned(),
            actual: policy.expected_context.clone(),
        });
    }
    let Some(bundle) = material.sigstore_bundle.filter(|bytes| !bytes.is_empty()) else {
        return Err(TrustError::MissingSigstoreBundle);
    };

    let expected = normalize_sha256_hex(material.expected_sha256)?;
    let actual = HEXLOWER.encode(&Sha256::digest(archive));
    if expected != actual {
        return Err(TrustError::DigestMismatch {
            expected: format!("sha256:{expected}"),
            actual: format!("sha256:{actual}"),
        });
    }

    let sigstore =
        verify_sigstore_bundle(bundle, archive, &policy.identities, &policy.trusted_root)?;
    let pq_key_id = match material.pq_signature.filter(|bytes| !bytes.is_empty()) {
        Some(pq_bytes) => {
            let pq = PqSignature::from_json_slice(pq_bytes)?;
            verify_pq_signature(&pq, archive, CTX_RELEASE_V1, &policy.pq_trust)?;
            Some(pq.key_id)
        }
        None => {
            if policy.pq_trust.require_pq_signature {
                return Err(TrustError::MissingPqSignature);
            }
            None
        }
    };
    Ok(VerifiedArtifact {
        sigstore,
        pq_key_id,
    })
}

/// Accepts `sha256:<64 hex>` or `<64 hex>` and returns lowercase hex.
fn normalize_sha256_hex(value: &str) -> Result<String, TrustError> {
    let trimmed = value.trim();
    let hex = trimmed.strip_prefix("sha256:").unwrap_or(trimmed).trim();
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(TrustError::InvalidDigest(format!(
            "expected a sha256 hex digest, got `{value}`"
        )));
    }
    Ok(hex.to_ascii_lowercase())
}

// ============================================================================
// FIPS 202 SHAKE256 helper backed by `sha3`
// ============================================================================

/// Computes `N` bytes of FIPS 202 SHAKE256 output over `parts`.
#[must_use]
pub fn shake256<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};
    let mut hasher = sha3::Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; N];
    hasher.finalize_xof().read(&mut out);
    out
}

#[cfg(test)]
mod trust_unit_tests {
    use super::{PublisherIdentity, SignerIdentity, SubjectPattern, TrustError};
    use serde_json::json;
    use std::env;

    #[test]
    fn publisher_identity_omits_absent_pin_and_accepts_legacy_null() {
        let keyless = PublisherIdentity::new("issuer", "release/*");
        assert_eq!(
            serde_json::to_value(&keyless).unwrap(),
            json!({"issuer": "issuer", "subject": "release/*"})
        );
        let from_omitted: PublisherIdentity =
            serde_json::from_value(json!({"issuer": "issuer", "subject": "release/*"})).unwrap();
        let from_null: PublisherIdentity = serde_json::from_value(json!({
            "issuer": "issuer",
            "subject": "release/*",
            "public_key_pem": null
        }))
        .unwrap();
        assert_eq!(from_omitted, keyless);
        assert_eq!(from_null, keyless);

        let pinned = keyless.with_public_key_pem("key");
        let pinned_json = serde_json::to_value(&pinned).unwrap();
        assert_eq!(
            pinned_json,
            json!({"issuer": "issuer", "subject": "release/*", "public_key_pem": "key"})
        );
        let from_pinned: PublisherIdentity = serde_json::from_value(pinned_json).unwrap();
        assert_eq!(from_pinned, pinned);
    }

    #[test]
    fn publisher_requires_the_exact_issuer_and_an_explicit_subject_or_prefix() {
        let publisher = PublisherIdentity::new("issuer", "release/*");
        assert!(publisher.matches("issuer", "release/v1"));
        assert!(!publisher.matches("issuer-other", "release/v1"));
        assert!(!publisher.matches("issuer", "release-other/v1"));
        assert!(!PublisherIdentity::new("issuer", "*").matches("issuer", "release/v1"));
        assert!(!PublisherIdentity::new("", "release/v1").matches("", "release/v1"));
    }

    #[test]
    fn semver_tag_subject_accepts_plain_semver_and_rejects_non_semver_or_branches() {
        let pat = SubjectPattern::parse(
            "https://github.com/kaoticon/qlens/.github/workflows/ship.yml@refs/tags/",
        )
        .unwrap();
        assert!(matches!(pat, SubjectPattern::SemverTagPrefix(_)));
        for valid in ["1.4.2", "2.0.0-rc.1"] {
            let candidate = format!(
                "https://github.com/kaoticon/qlens/.github/workflows/ship.yml@refs/tags/{valid}"
            );
            assert!(pat.matches(&candidate), "expected match for {valid}");
        }
        for invalid in [
            "refs/tags/v1.4.2",
            "refs/tags/1.4",
            "refs/tags/latest",
            "refs/heads/main",
        ] {
            let candidate =
                format!("https://github.com/kaoticon/qlens/.github/workflows/ship.yml@{invalid}");
            assert!(!pat.matches(&candidate), "expected rejection for {invalid}");
        }
    }

    #[test]
    fn signer_identity_env_lookup_accepts_defaults_overrides_and_rejects_malformed() {
        let id = SignerIdentity::from_lookup(
            "QLENS_KB_TRUST_ISSUER",
            super::shipped_anchor(super::ENV_KB_TRUST_ISSUER),
            "QLENS_KB_TRUST_SUBJECT",
            super::shipped_anchor(super::ENV_KB_TRUST_SUBJECT),
            |_| Err(env::VarError::NotPresent),
        )
        .unwrap();
        assert_eq!(id, SignerIdentity::default_kb_release());

        let err = SignerIdentity::from_lookup(
            "QLENS_KB_TRUST_ISSUER",
            super::shipped_anchor(super::ENV_KB_TRUST_ISSUER),
            "QLENS_KB_TRUST_SUBJECT",
            super::shipped_anchor(super::ENV_KB_TRUST_SUBJECT),
            |k| match k {
                "QLENS_KB_TRUST_ISSUER" => Ok(String::new()),
                _ => Err(env::VarError::NotPresent),
            },
        )
        .unwrap_err();
        assert!(matches!(err, TrustError::InvalidEnvSetting { .. }));

        let bad_iss = SignerIdentity::from_lookup(
            "QLENS_RELEASE_TRUST_ISSUER",
            super::shipped_anchor(super::ENV_RELEASE_TRUST_ISSUER),
            "QLENS_RELEASE_TRUST_SUBJECT",
            super::shipped_anchor(super::ENV_RELEASE_TRUST_SUBJECT),
            |k| match k {
                "QLENS_RELEASE_TRUST_ISSUER" => Ok("http://insecure.invalid".to_owned()),
                _ => Err(env::VarError::NotPresent),
            },
        )
        .unwrap_err();
        assert!(matches!(bad_iss, TrustError::InvalidEnvSetting { .. }));
    }
}
