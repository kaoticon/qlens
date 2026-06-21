// Breadcrumb: crates/qlens-core/src/facts.rs — Shared fact metadata enums, observations, API call, and configuration records.
//! Shared fact metadata enums, observations, API call records, and configuration records.
//!

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::assets::{PqAssumption, QuantumStatus};
use crate::calg::{Calg, ParamValue};
use crate::confidence::Confidence;
use crate::ids::{ComponentId, ConfigId, Digest, EvidenceId, FlowId, LibId, SiteId, UsageId};
use crate::value::{UnresolvedReason, Value};

/// Cryptographic operation performed at a usage site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Symmetric or asymmetric encryption.
    Encrypt,
    /// Symmetric or asymmetric decryption.
    Decrypt,
    /// Digital signature generation.
    Sign,
    /// Digital signature verification.
    Verify,
    /// KEM encapsulation.
    Encapsulate,
    /// KEM decapsulation.
    Decapsulate,
    /// Key agreement (for example ECDH, X25519).
    KeyAgreement,
    /// Asymmetric key transport.
    KeyTransport,
    /// Key wrapping.
    KeyWrap,
    /// Key unwrapping.
    KeyUnwrap,
    /// Key or key-pair generation.
    KeyGeneration,
    /// Key derivation (HKDF, KBKDF, PBKDF2).
    KeyDerivation,
    /// Password hashing.
    PasswordHash,
    /// Cryptographic or non-cryptographic digest computation.
    Hash,
    /// Message authentication code generation.
    Mac,
    /// Message authentication code verification.
    MacVerify,
    /// Random number or entropy generation.
    Random,
    /// Protocol-level cipher/group/version configuration.
    ProtocolConfig,
    /// Certificate or chain validation.
    CertificateValidation,
    /// Loading key material into memory.
    KeyLoad,
    /// Missing imported operation context or unproven direction of an observed mode-selected terminal.
    Unknown,
}

impl Operation {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Encrypt,
        Self::Decrypt,
        Self::Sign,
        Self::Verify,
        Self::Encapsulate,
        Self::Decapsulate,
        Self::KeyAgreement,
        Self::KeyTransport,
        Self::KeyWrap,
        Self::KeyUnwrap,
        Self::KeyGeneration,
        Self::KeyDerivation,
        Self::PasswordHash,
        Self::Hash,
        Self::Mac,
        Self::MacVerify,
        Self::Random,
        Self::ProtocolConfig,
        Self::CertificateValidation,
        Self::KeyLoad,
        Self::Unknown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Encapsulate => "encapsulate",
            Self::Decapsulate => "decapsulate",
            Self::KeyAgreement => "key_agreement",
            Self::KeyTransport => "key_transport",
            Self::KeyWrap => "key_wrap",
            Self::KeyUnwrap => "key_unwrap",
            Self::KeyGeneration => "key_generation",
            Self::KeyDerivation => "key_derivation",
            Self::PasswordHash => "password_hash",
            Self::Hash => "hash",
            Self::Mac => "mac",
            Self::MacVerify => "mac_verify",
            Self::Random => "random",
            Self::ProtocolConfig => "protocol_config",
            Self::CertificateValidation => "certificate_validation",
            Self::KeyLoad => "key_load",
            Self::Unknown => "unknown",
        }
    }

    /// Returns `true` when this operation is a concrete cryptographic operation (not [`Operation::Unknown`]).
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

impl fmt::Display for Operation {
    /// Formats the cryptographic operation using its canonical wire string.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Operation {
    type Err = FactError;

    /// Parses a canonical wire string into an [`Operation`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|op| op.as_str() == s)
            .ok_or_else(|| FactError::InvalidOperation(s.to_owned()))
    }
}

/// Error returned when validating a [`ParamRole`], [`Tier`], [`ObservationId`], or [`Operation`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FactError {
    /// Operation string did not match any known [`Operation`] variant.
    #[error("invalid operation `{0}`")]
    InvalidOperation(String),

    /// Parameter role name did not match `[a-z][a-z0-9_]*`.
    #[error("invalid parameter role `{0}`")]
    InvalidParamRole(String),

    /// Observation identifier did not match `^[a-z_]+$`.
    #[error("invalid observation ID `{0}`")]
    InvalidObservationId(String),

    /// Type resolution tier was outside `0..=2`.
    #[error("invalid resolution tier `{0}`: must be 0, 1, or 2")]
    InvalidTier(u8),

    /// API call role string did not match any known [`ApiCallRole`] variant.
    #[error("invalid API call role `{0}`")]
    InvalidApiCallRole(String),

    /// Callee resolution string did not match any known [`CalleeResolution`] variant.
    #[error("invalid callee resolution status `{0}`")]
    InvalidCalleeResolution(String),

    /// Configuration disposition string did not match any known [`ConfigurationDisposition`] variant.
    #[error("invalid configuration disposition `{0}`")]
    InvalidConfigurationDisposition(String),

    /// Configuration anchor kind string did not match any known [`ConfigurationAnchorKind`] variant.
    #[error("invalid configuration anchor kind `{0}`")]
    InvalidConfigurationAnchorKind(String),

    /// API call coverage status string did not match any known [`ApiCallCoverageStatus`] variant.
    #[error("invalid API call coverage status `{0}`")]
    InvalidApiCallCoverageStatus(String),
}

/// Canonical parameter role name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParamRole(String);

impl ParamRole {
    /// Parameter role for a combined transformation string (e.g., `"AES/GCM/NoPadding"`).
    pub const TRANSFORMATION: &'static str = "transformation";
    /// Parameter role for algorithm name.
    pub const ALGORITHM: &'static str = "algorithm";
    /// Parameter role for key length in bits.
    pub const KEY_SIZE: &'static str = "key_size";
    /// Parameter role for component key length in bits in multi-key constructions.
    pub const COMPONENT_KEY_SIZE: &'static str = "component_key_size";
    /// Parameter role for effective classical security strength in bits.
    pub const SECURITY_STRENGTH: &'static str = "security_strength";
    /// Parameter role for elliptic curve name.
    pub const CURVE: &'static str = "curve";
    /// Parameter role for block cipher mode.
    pub const MODE: &'static str = "mode";
    /// Parameter role for padding scheme.
    pub const PADDING: &'static str = "padding";
    /// Parameter role for hash algorithm.
    pub const HASH: &'static str = "hash";
    /// Parameter role for MGF1 hash algorithm.
    pub const MGF_HASH: &'static str = "mgf_hash";
    /// Parameter role for initialization vector.
    pub const IV: &'static str = "iv";
    /// Parameter role for nonce.
    pub const NONCE: &'static str = "nonce";
    /// Parameter role for KDF salt.
    pub const SALT: &'static str = "salt";
    /// Parameter role for KDF iteration count.
    pub const ITERATIONS: &'static str = "iterations";
    /// Parameter role for memory-hard KDF cost.
    pub const MEMORY_COST: &'static str = "memory_cost";
    /// Parameter role for KDF parallelism.
    pub const PARALLELISM: &'static str = "parallelism";
    /// Parameter role for AEAD authentication tag length in bits.
    pub const TAG_LENGTH: &'static str = "tag_length";
    /// Parameter role for symmetric or generic key argument.
    pub const KEY: &'static str = "key";
    /// Parameter role for public key argument.
    pub const PUBLIC_KEY: &'static str = "public_key";
    /// Parameter role for private key argument.
    pub const PRIVATE_KEY: &'static str = "private_key";
    /// Parameter role for password or passphrase input.
    pub const PASSWORD: &'static str = "password";
    /// Parameter role for data input.
    pub const DATA_IN: &'static str = "data_in";
    /// Parameter role for data output.
    pub const DATA_OUT: &'static str = "data_out";
    /// Parameter role for signature input/output.
    pub const SIGNATURE: &'static str = "signature";
    /// Parameter role for crypto provider name.
    pub const PROVIDER: &'static str = "provider";
    /// Parameter role for cipher operation mode.
    pub const OPMODE: &'static str = "opmode";
    /// Parameter role for protocol version(s).
    pub const PROTOCOL_VERSION: &'static str = "protocol_version";
    /// Parameter role for cipher suites.
    pub const CIPHER_SUITES: &'static str = "cipher_suites";
    /// Parameter role for key-exchange groups.
    pub const GROUPS: &'static str = "groups";
    /// Parameter role for signature algorithms.
    pub const SIGNATURE_ALGORITHMS: &'static str = "signature_algorithms";
    /// Parameter role for peer verification toggle.
    pub const VERIFY_PEER: &'static str = "verify_peer";
    /// Parameter role for hostname verification toggle.
    pub const VERIFY_HOSTNAME: &'static str = "verify_hostname";
    /// Parameter role for algorithm parameter specification object.
    pub const ALGORITHM_PARAMS: &'static str = "algorithm_params";
    /// Parameter role for an explicit context/handle receiver parameter.
    pub const RECEIVER: &'static str = "receiver";

    /// Validates and wraps a lowercase snake_case parameter role name.
    ///
    /// # Errors
    ///
    /// Returns [`FactError::InvalidParamRole`] if `raw` does not match `[a-z][a-z0-9_]*`.
    pub fn new(raw: impl Into<String>) -> Result<Self, FactError> {
        let s = raw.into();
        let mut bytes = s.bytes();
        let valid = matches!(bytes.next(), Some(b'a'..=b'z'))
            && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));
        if !valid {
            return Err(FactError::InvalidParamRole(s));
        }
        Ok(Self(s))
    }

    /// Returns the role name slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ParamRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ParamRole {
    type Err = FactError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for ParamRole {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ParamRole {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ParamRole {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ParamRole")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[a-z][a-z0-9_]*$",
        })
    }
}

/// Origin of the cryptographic key bound to a usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum KeyOrigin {
    /// Generated dynamically in code (`KeyPairGenerator`, etc.).
    Generated,
    /// Hardcoded literal bytes or string in source.
    Literal,
    /// Loaded from a certificate, key file, or keystore artifact.
    Artifact,
    /// Loaded from a configuration file.
    Config,
    /// Loaded from an environment variable.
    Env,
    /// Derived from a KDF (`PBKDF2`, `HKDF`, `Argon2`, `scrypt`).
    Derived,
    /// Managed by a cloud KMS.
    Kms,
    /// Stored in an HSM / PKCS#11 token.
    Hsm,
    /// Negotiated dynamically by a transport protocol (e.g., TLS).
    Negotiated,
    /// Passed in from outside analyzed scope.
    External,
}

impl KeyOrigin {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Generated,
        Self::Literal,
        Self::Artifact,
        Self::Config,
        Self::Env,
        Self::Derived,
        Self::Kms,
        Self::Hsm,
        Self::Negotiated,
        Self::External,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generated => "generated",
            Self::Literal => "literal",
            Self::Artifact => "artifact",
            Self::Config => "config",
            Self::Env => "env",
            Self::Derived => "derived",
            Self::Kms => "kms",
            Self::Hsm => "hsm",
            Self::Negotiated => "negotiated",
            Self::External => "external",
        }
    }
}

/// Key binding attached to a cryptographic usage or configuration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KeyBinding {
    /// How the key was obtained.
    pub origin: KeyOrigin,
    /// Linked key asset when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<crate::ids::KeyId>,
    /// Data-flow path explaining the key origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<FlowId>,
}

/// Purpose classification assigned to a usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// Protecting stored data at rest.
    ConfidentialityAtRest,
    /// Protecting data in transit.
    ConfidentialityInTransit,
    /// Verifying or ensuring data integrity.
    Integrity,
    /// Authenticating entities or messages.
    Authentication,
    /// Establishing shared secrets or wrapping data keys.
    KeyEstablishment,
    /// Storing or verifying user passwords.
    PasswordStorage,
    /// Deriving subkeys from master key material.
    KeyDerivation,
    /// Signing software, firmware, or packages.
    CodeSigning,
    /// Generating random keys, IVs, nonces, salts, or tokens.
    Randomness,
    /// Non-security use (for example ETag, cache key, deduplication).
    NonSecurity,
    /// Insufficient evidence to classify purpose.
    Unknown,
}

impl Purpose {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::ConfidentialityAtRest,
        Self::ConfidentialityInTransit,
        Self::Integrity,
        Self::Authentication,
        Self::KeyEstablishment,
        Self::PasswordStorage,
        Self::KeyDerivation,
        Self::CodeSigning,
        Self::Randomness,
        Self::NonSecurity,
        Self::Unknown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfidentialityAtRest => "confidentiality_at_rest",
            Self::ConfidentialityInTransit => "confidentiality_in_transit",
            Self::Integrity => "integrity",
            Self::Authentication => "authentication",
            Self::KeyEstablishment => "key_establishment",
            Self::PasswordStorage => "password_storage",
            Self::KeyDerivation => "key_derivation",
            Self::CodeSigning => "code_signing",
            Self::Randomness => "randomness",
            Self::NonSecurity => "non_security",
            Self::Unknown => "unknown",
        }
    }
}

/// What generated randomness is used for (`purpose.for`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RandomnessTarget {
    /// Cryptographic key generation.
    Key,
    /// Initialization vector.
    Iv,
    /// Nonce.
    Nonce,
    /// KDF salt.
    Salt,
    /// Security token / session identifier.
    Token,
}

impl RandomnessTarget {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Key, Self::Iv, Self::Nonce, Self::Salt, Self::Token];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Iv => "iv",
            Self::Nonce => "nonce",
            Self::Salt => "salt",
            Self::Token => "token",
        }
    }
}

/// Alternative candidate inside [`Classified`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClassificationAlternative<T> {
    /// Alternative value.
    pub value: T,
    /// Confidence allocated to this alternative.
    pub confidence: Confidence,
}

/// Confidence-scored classification with optional runner-up candidates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
pub struct Classified<T> {
    /// Highest-scoring classification.
    pub value: T,
    /// Confidence in `value`.
    pub confidence: Confidence,
    /// Target sub-role when `value` is `Purpose::Randomness`.
    #[serde(rename = "for", default, skip_serializing_if = "Option::is_none")]
    pub target: Option<RandomnessTarget>,
    /// Remaining candidate classifications.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<ClassificationAlternative<T>>,
}

/// Quantum threat exposure category for a usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// Vulnerable to harvest-now-decrypt-later attacks.
    Hndl,
    /// Vulnerable to future forgery once a CRQC exists.
    ForgeryFuture,
    /// Not quantum-vulnerable or non-security usage.
    #[serde(rename = "not_exposed")]
    NotExposed,
    /// Exposure cannot be decided because algorithm or purpose is unresolved.
    Unknown,
}

impl Exposure {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Hndl,
        Self::ForgeryFuture,
        Self::NotExposed,
        Self::Unknown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hndl => "hndl",
            Self::ForgeryFuture => "forgery_future",
            Self::NotExposed => "not_exposed",
            Self::Unknown => "unknown",
        }
    }
}

/// How an algorithm choice is bound at a usage site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AgilityBinding {
    /// Hardcoded inline literal at the crypto call or config site.
    Literal,
    /// Named constant in source code.
    Constant,
    /// Bound via application or environment configuration.
    Config,
    /// Negotiated dynamically (for example TLS handshake).
    Negotiated,
    /// Chosen implicitly by the crypto provider default.
    ProviderDefault,
    /// Chosen implicitly by the library API default.
    LibraryDefault,
    /// Binding could not be determined statically.
    Unknown,
}

impl AgilityBinding {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Literal,
        Self::Constant,
        Self::Config,
        Self::Negotiated,
        Self::ProviderDefault,
        Self::LibraryDefault,
        Self::Unknown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Constant => "constant",
            Self::Config => "config",
            Self::Negotiated => "negotiated",
            Self::ProviderDefault => "provider_default",
            Self::LibraryDefault => "library_default",
            Self::Unknown => "unknown",
        }
    }
}

/// Agility attributes measuring how easily a usage's algorithm can be changed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Agility {
    /// Binding mechanism.
    pub binding: AgilityBinding,
    /// Number of call sites sharing the same binding (`>= 1`).
    pub blast_radius: NonZeroU32,
    /// Single site where changing the value fixes all affected usages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_point: Option<SiteId>,
}

/// Observed post-quantum transition posture for a usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TransitionPosture {
    /// Every offered algorithm passes policy and at least one is post-quantum.
    NewOnly,
    /// Both a post-quantum algorithm and a classical algorithm are offered for the same operation.
    Hybrid,
    /// A policy-passing algorithm is offered alongside an accepted deprecated or disallowed algorithm.
    ClassicalFallback,
    /// Every offered algorithm is deprecated or disallowed under the selected policy.
    OldOnly,
}

impl TransitionPosture {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::NewOnly,
        Self::Hybrid,
        Self::ClassicalFallback,
        Self::OldOnly,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NewOnly => "new_only",
            Self::Hybrid => "hybrid",
            Self::ClassicalFallback => "classical_fallback",
            Self::OldOnly => "old_only",
        }
    }
}

impl fmt::Display for TransitionPosture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy compliance of the weakest offered cipher suite, group, or signature algorithm on a
/// negotiated usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NegotiationFloor {
    /// Every offered algorithm meets the selected policy floor.
    Floor,
    /// At least one deprecated or disallowed algorithm remains in the offered list.
    DeprecatedOffered,
    /// The offered algorithm list was empty or not statically visible.
    Unknown,
}

impl NegotiationFloor {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Floor, Self::DeprecatedOffered, Self::Unknown];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Floor => "floor",
            Self::DeprecatedOffered => "deprecated_offered",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for NegotiationFloor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a persisted cryptographic blob carries an algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StoredFormat {
    /// Serialized output names the algorithm or includes a version prefix selecting it.
    Identified,
    /// Serialized output is a raw ciphertext, signature, or key blob with no algorithm header.
    Implicit,
    /// Serialized blob format was not statically visible.
    Unknown,
}

impl StoredFormat {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Identified, Self::Implicit, Self::Unknown];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identified => "identified",
            Self::Implicit => "implicit",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for StoredFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static reachability from application entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Reachability {
    /// Call-graph path exists from an application entry point.
    Reachable,
    /// Reachable only under inactive preprocessor/feature-flag branches.
    Conditional,
    /// Proven unreachable over complete call-graph paths.
    Unreachable,
    /// Cannot be determined due to reflection, dynamic loading, or missing source.
    Unknown,
}

impl Reachability {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Reachable,
        Self::Conditional,
        Self::Unreachable,
        Self::Unknown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::Conditional => "conditional",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
        }
    }
}

/// Provenance origin of a site or usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// First-party application source code.
    FirstParty,
    /// Third-party dependency code.
    Dependency,
    /// Machine-generated source code.
    Generated,
    /// Vendored third-party code inside the repository.
    Vendored,
    /// Test suite code.
    Test,
    /// Binary/certificate/key artifact file.
    Artifact,
    /// Configuration file.
    Config,
}

impl Origin {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::FirstParty,
        Self::Dependency,
        Self::Generated,
        Self::Vendored,
        Self::Test,
        Self::Artifact,
        Self::Config,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirstParty => "first_party",
            Self::Dependency => "dependency",
            Self::Generated => "generated",
            Self::Vendored => "vendored",
            Self::Test => "test",
            Self::Artifact => "artifact",
            Self::Config => "config",
        }
    }
}

/// How the cryptographic operation is implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Implementation {
    /// Provided by a modeled third-party or standard library.
    Library,
    /// Custom or in-house primitive implementation (matched via constants).
    Custom,
    /// Provided by OS, KMS, or HSM platform.
    Platform,
}

impl Implementation {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Library, Self::Custom, Self::Platform];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Library => "library",
            Self::Custom => "custom",
            Self::Platform => "platform",
        }
    }
}

/// Reference to the component or in-house wrapper providing a usage's implementation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum LibraryRef {
    /// Software component (`c:<b32>`).
    Component(ComponentId),
    /// In-house wrapper library asset (`lib:<b32>`).
    Library(LibId),
}

/// Validated observation identifier matching `^[a-z_]+$`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservationId(String);

impl ObservationId {
    /// Validates and wraps a snake_case observation identifier (`^[a-z_]+$`).
    ///
    /// # Errors
    ///
    /// Returns [`FactError::InvalidObservationId`] if `raw` is empty or contains invalid bytes.
    pub fn new(raw: impl Into<String>) -> Result<Self, FactError> {
        let s = raw.into();
        if s.is_empty() || !s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'_')) {
            return Err(FactError::InvalidObservationId(s));
        }
        Ok(Self(s))
    }

    /// Returns the observation ID slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObservationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ObservationId {
    type Err = FactError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for ObservationId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ObservationId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ObservationId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ObservationId")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[a-z_]+$",
        })
    }
}

/// Neutral classical-hygiene observation emitted on a usage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Observation {
    /// Canonical observation identifier (e.g., `static_iv`, `nonce_reuse`).
    pub id: ObservationId,
    /// Calibrated confidence in this observation.
    pub confidence: Confidence,
    /// Evidence items supporting this observation.
    pub evidence: Vec<EvidenceId>,
}

/// Baseline comparison state relative to an earlier QLG scan (`--baseline`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BaselineState {
    /// Newly introduced since the baseline scan.
    New,
    /// Identical to the baseline scan.
    Unchanged,
    /// Same stable usage ID with changed attributes.
    Changed,
}

impl BaselineState {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::New, Self::Unchanged, Self::Changed];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Unchanged => "unchanged",
            Self::Changed => "changed",
        }
    }
}

/// Type-resolution tier that produced a fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Tier 0: error-recovered parse region or imported foreign data without symbol proof.
    Tier0,
    /// Tier 1: tree-sitter AST + import/alias resolution + local inference.
    Tier1,
    /// Tier 2: compiler-accurate symbol resolution via SCIP index.
    Tier2,
}

impl Tier {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Tier0, Self::Tier1, Self::Tier2];

    /// Numeric tier `0..=2`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Tier0 => 0,
            Self::Tier1 => 1,
            Self::Tier2 => 2,
        }
    }

    /// Converts an integer in `0..=2` to [`Tier`].
    ///
    /// # Errors
    ///
    /// Returns [`FactError::InvalidTier`] for values outside `0..=2`.
    pub const fn from_u8(v: u8) -> Result<Self, FactError> {
        match v {
            0 => Ok(Self::Tier0),
            1 => Ok(Self::Tier1),
            2 => Ok(Self::Tier2),
            other => Err(FactError::InvalidTier(other)),
        }
    }
}

impl Serialize for Tier {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for Tier {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = u8::deserialize(deserializer)?;
        Self::from_u8(v).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Tier {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Tier")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "enum": [0, 1, 2],
        })
    }
}

/// Contingent post-quantum exposure for a usage protected by post-quantum assumptions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct Contingent {
    /// Exposure the usage would have if its post-quantum protection failed (`hndl`, `forgery_future`, or `unknown`).
    pub exposure: Exposure,
    /// Post-quantum hardness assumption legs protecting the usage.
    pub pq_assumptions: Vec<Vec<PqAssumption>>,
    /// Whether a classical hybrid component would still protect the usage against a classical attacker.
    pub classical_fallback: bool,
    /// Upstream post-quantum usage IDs whose protection this usage depends on (empty for direct post-quantum usages).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub basis: Vec<UsageId>,
}

/// Cryptographic lifecycle role of an API call expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ApiCallRole {
    /// Instantiates or looks up a stateful cryptographic context or primitive (`Cipher.getInstance`, `KeyGenerator.getInstance`).
    Factory,
    /// Constructs a parameter descriptor object (`IvParameterSpec`, `GCMParameterSpec`, `RSAKeyGenParameterSpec`).
    ParameterDescriptor,
    /// Initializes or configures a stateful cryptographic context (`Cipher.init`, `EVP_EncryptInit_ex`).
    Configure,
    /// Feeds streaming input chunks into an initialized context (`Cipher.update`, `decryptor.update`).
    Update,
    /// Completes a stateful cryptographic operation (`Cipher.doFinal`, `Signature.sign`, `decryptor.finalize`).
    Terminal,
    /// Performs a self-contained single-call cryptographic operation (`MessageDigest.digest(data)`, `ed25519.Sign`).
    OneShot,
    /// Generates a symmetric key or asymmetric key pair (`KeyGenerator.generateKey`, `KeyPairGenerator.generateKeyPair`).
    KeyGeneration,
    /// Loads, wraps, or parses cryptographic key material (`SecretKeySpec`, `KeyFactory.generatePrivate`).
    KeyLoad,
    /// Bound to a recognized cryptographic API surface whose lifecycle role is unresolved statically.
    Unknown,
}

impl ApiCallRole {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Factory,
        Self::ParameterDescriptor,
        Self::Configure,
        Self::Update,
        Self::Terminal,
        Self::OneShot,
        Self::KeyGeneration,
        Self::KeyLoad,
        Self::Unknown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Factory => "factory",
            Self::ParameterDescriptor => "parameter_descriptor",
            Self::Configure => "configure",
            Self::Update => "update",
            Self::Terminal => "terminal",
            Self::OneShot => "one_shot",
            Self::KeyGeneration => "key_generation",
            Self::KeyLoad => "key_load",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ApiCallRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiCallRole {
    type Err = FactError;

    /// Parses a canonical wire string into an [`ApiCallRole`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|r| r.as_str() == s)
            .ok_or_else(|| FactError::InvalidApiCallRole(s.to_owned()))
    }
}

/// Callee symbol resolution outcome for an [`ApiCallRecord`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CalleeResolution {
    /// Unambiguously bound to a single canonical callee symbol.
    Resolved {
        /// Resolved canonical callee symbol (library/type/method identity; never raw source excerpts or secret literals).
        callee: String,
    },
    /// Narrowed to a finite set of candidate callee symbols (for example overload or interface dispatch).
    CandidateSet {
        /// Candidate canonical callee symbols.
        candidates: Vec<String>,
    },
    /// Syntactic invocation where the exact target callee symbol could not be resolved statically.
    Unresolved {
        /// Reason callee resolution stopped.
        reason: UnresolvedReason,
    },
}

impl CalleeResolution {
    /// Canonical resolution state tag (`resolved`, `candidate_set`, or `unresolved`).
    #[must_use]
    pub const fn state_str(&self) -> &'static str {
        match self {
            Self::Resolved { .. } => "resolved",
            Self::CandidateSet { .. } => "candidate_set",
            Self::Unresolved { .. } => "unresolved",
        }
    }

    /// Returns the single resolved callee symbol, if [`Self::Resolved`].
    #[must_use]
    pub fn callee(&self) -> Option<&str> {
        match self {
            Self::Resolved { callee } => Some(callee.as_str()),
            Self::CandidateSet { .. } | Self::Unresolved { .. } => None,
        }
    }

    /// Returns candidate callee symbols if [`Self::CandidateSet`], or an empty slice otherwise.
    #[must_use]
    pub fn candidates(&self) -> &[String] {
        match self {
            Self::CandidateSet { candidates } => candidates.as_slice(),
            Self::Resolved { .. } | Self::Unresolved { .. } => &[],
        }
    }

    /// Returns the unresolved reason if [`Self::Unresolved`].
    #[must_use]
    pub const fn unresolved_reason(&self) -> Option<UnresolvedReason> {
        match self {
            Self::Unresolved { reason } => Some(*reason),
            Self::Resolved { .. } | Self::CandidateSet { .. } => None,
        }
    }

    /// Returns `true` when this resolution is [`Self::Resolved`].
    #[must_use]
    pub const fn is_resolved(&self) -> bool {
        matches!(self, Self::Resolved { .. })
    }

    /// Returns `true` when this resolution is [`Self::CandidateSet`].
    #[must_use]
    pub const fn is_candidate_set(&self) -> bool {
        matches!(self, Self::CandidateSet { .. })
    }

    /// Returns `true` when this resolution is [`Self::Unresolved`].
    #[must_use]
    pub const fn is_unresolved(&self) -> bool {
        matches!(self, Self::Unresolved { .. })
    }
}

impl fmt::Display for CalleeResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.state_str())
    }
}

/// Structured cryptographic API call record attached to an exact call site (`site.api_call`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApiCallRecord {
    /// Cryptographic lifecycle role of this API call expression.
    pub role: ApiCallRole,
    /// Callee symbol resolution outcome (`resolved`, `candidate_set`, or `unresolved`).
    pub resolution: CalleeResolution,
    /// Matched KB API model reference, when bound to a model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelRef>,
    /// Providing software component or in-house library asset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<LibraryRef>,
    /// Type-resolution tier (`0`, `1`, or `2`) for this call site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
    /// Calibrated confidence in this call binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Static reachability of the call site from application entry points.
    pub reachability: Reachability,
    /// Optional 0-based deterministic source ordinal disambiguating same-line or nested call expressions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    /// Normalized, non-sensitive argument parameter observations extracted directly at this call site.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub arguments: BTreeMap<ParamRole, Value<ParamValue>>,
    /// Neutral classical-hygiene observations directly evidenced at this call site.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<Observation>,
    /// Optional control-flow branch or path condition qualifying this call expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    /// Supporting evidence IDs (`e:<b32>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceId>,
}

impl ApiCallRecord {
    /// Constructs a resolved [`ApiCallRecord`] for a single canonical `callee` symbol.
    #[must_use]
    pub fn resolved(
        role: ApiCallRole,
        callee: impl Into<String>,
        reachability: Reachability,
    ) -> Self {
        Self {
            role,
            resolution: CalleeResolution::Resolved {
                callee: callee.into(),
            },
            model: None,
            library: None,
            tier: None,
            confidence: None,
            reachability,
            ordinal: None,
            arguments: BTreeMap::new(),
            observations: Vec::new(),
            condition: None,
            evidence: Vec::new(),
        }
    }

    /// Constructs a candidate-set [`ApiCallRecord`] for multiple candidate callee symbols.
    #[must_use]
    pub fn candidate_set(
        role: ApiCallRole,
        candidates: Vec<String>,
        reachability: Reachability,
    ) -> Self {
        Self {
            role,
            resolution: CalleeResolution::CandidateSet { candidates },
            model: None,
            library: None,
            tier: None,
            confidence: None,
            reachability,
            ordinal: None,
            arguments: BTreeMap::new(),
            observations: Vec::new(),
            condition: None,
            evidence: Vec::new(),
        }
    }

    /// Constructs an unresolved-callee [`ApiCallRecord`] with an explicit [`UnresolvedReason`].
    #[must_use]
    pub fn unresolved(
        role: ApiCallRole,
        reason: UnresolvedReason,
        reachability: Reachability,
    ) -> Self {
        Self {
            role,
            resolution: CalleeResolution::Unresolved { reason },
            model: None,
            library: None,
            tier: None,
            confidence: None,
            reachability,
            ordinal: None,
            arguments: BTreeMap::new(),
            observations: Vec::new(),
            condition: None,
            evidence: Vec::new(),
        }
    }
}

/// Disposition explaining why a cryptographic setup sequence has no evidenced terminal operation in scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConfigurationDisposition {
    /// Initialized or created cryptographic context is returned to callers and no caller terminal in scope absorbs it.
    ReturnedContext,
    /// Context escapes into a heap field, collection, or unmodeled external consumer.
    EscapedContext,
    /// Source-proven invalid parameter or lifecycle setup (for example a 5-byte static IV for AES-CBC).
    KnownInvalidAttempt,
    /// Context reaches the end of scope or an unresolved consumer with no terminal invocation.
    UnresolvedConsumer,
    /// Setup on a receiver was overwritten by a subsequent initialization before any terminal call.
    SupersededByReinit,
    /// Setup context stays local to its scope and is never consumed, returned, escaped, or reinitialized.
    #[serde(rename = "unused")]
    Unused,
}

impl ConfigurationDisposition {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::ReturnedContext,
        Self::EscapedContext,
        Self::KnownInvalidAttempt,
        Self::UnresolvedConsumer,
        Self::SupersededByReinit,
        Self::Unused,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReturnedContext => "returned_context",
            Self::EscapedContext => "escaped_context",
            Self::KnownInvalidAttempt => "known_invalid_attempt",
            Self::UnresolvedConsumer => "unresolved_consumer",
            Self::SupersededByReinit => "superseded_by_reinit",
            Self::Unused => "unused",
        }
    }
}

impl fmt::Display for ConfigurationDisposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ConfigurationDisposition {
    type Err = FactError;

    /// Parses a canonical wire string into a [`ConfigurationDisposition`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|d| d.as_str() == s)
            .ok_or_else(|| FactError::InvalidConfigurationDisposition(s.to_owned()))
    }
}

/// Anchoring mechanism for an incomplete configuration record.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConfigurationAnchorKind {
    /// Anchored at the last reaching cryptographic setup API call (`member_sites` non-empty and includes the anchor call).
    #[default]
    Call,
    /// Anchored at a non-call composite literal expression (`member_sites` contains only inner calls, possibly empty).
    CompositeLiteral,
}

impl ConfigurationAnchorKind {
    /// Exhaustive list of configuration anchor kinds in schema declaration order.
    pub const ALL: [Self; 2] = [Self::Call, Self::CompositeLiteral];

    /// Canonical `snake_case` wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::CompositeLiteral => "composite_literal",
        }
    }
}

impl fmt::Display for ConfigurationAnchorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ConfigurationAnchorKind {
    type Err = FactError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "call" => Ok(Self::Call),
            "composite_literal" => Ok(Self::CompositeLiteral),
            other => Err(FactError::InvalidConfigurationAnchorKind(other.to_owned())),
        }
    }
}

/// Incomplete cryptographic configuration record attached to its anchor site (`site.configurations[]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConfigurationRecord {
    /// Deterministic configuration record identifier (`cfg:<26 lowercase base32>`).
    pub id: ConfigId,
    /// Anchoring mechanism for this incomplete configuration (defaults to [`ConfigurationAnchorKind::Call`]).
    #[serde(default)]
    pub anchor_kind: ConfigurationAnchorKind,
    /// Reason the setup sequence did not complete a terminal operation in scope.
    pub disposition: ConfigurationDisposition,
    /// Configured operation direction or kind when established by setup (for example `encrypt` from `Cipher.ENCRYPT_MODE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<Operation>,
    /// Configured algorithm family (for example `"AES"`, `"RSA"`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Configured cryptographic primitive class (for example `"block-cipher"`, `"ae"`, `"pke"`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primitive: Option<String>,
    /// Canonical algorithm (`Value<Calg>`), when resolved, defaulted, or unresolved with candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<Value<Calg>>,
    /// Extracted cryptographic parameters keyed by canonical parameter role.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<ParamRole, Value<ParamValue>>,
    /// Key binding if a key was supplied during setup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyBinding>,
    /// Quantum security status of the configured algorithm, when evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantum: Option<QuantumStatus>,
    /// Classical security strength in bits, when resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_bits: Option<u16>,
    /// Neutral classical-hygiene observations on the setup (for example `static_iv`, `mode_defaulted`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<Observation>,
    /// Ordered, deduplicated contributing setup and descriptor call site IDs (`s:<b32>`), including the anchor site.
    pub member_sites: Vec<SiteId>,
    /// Optional path or branch condition qualifying this configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    /// Static reachability of the configuration anchor site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<Reachability>,
    /// Highest type-resolution tier contributing to this configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
    /// Calibrated confidence score for this configuration record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Associated data-flow paths (for example IV or key provenance).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<FlowId>,
    /// Supporting evidence IDs (`e:<b32>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceId>,
}

impl ConfigurationRecord {
    /// Constructs a [`ConfigurationRecord`] with a deterministically derived [`ConfigId`].
    #[must_use]
    pub fn new(
        anchor_site: &SiteId,
        ordinal: u32,
        disposition: ConfigurationDisposition,
        member_sites: Vec<SiteId>,
    ) -> Self {
        Self {
            id: ConfigId::derive_from_parts(anchor_site, ordinal, None),
            anchor_kind: ConfigurationAnchorKind::Call,
            disposition,
            operation: None,
            family: None,
            primitive: None,
            algorithm: None,
            params: BTreeMap::new(),
            key: None,
            quantum: None,
            classical_bits: None,
            observations: Vec::new(),
            member_sites,
            condition: None,
            reachability: None,
            tier: None,
            confidence: None,
            flows: Vec::new(),
            evidence: Vec::new(),
        }
    }
}

/// Coverage status for API-call inventory collection (`scope.api_call_inventory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ApiCallCoverageStatus {
    /// All analyzed inputs in scope were scanned with API-call inventory collection enabled.
    Complete,
    /// Some inputs or languages collected API calls while others were partial, budget-limited, or non-source.
    Partial,
    /// Analyzed inputs do not contain source API calls (for example artifact-only, binary-only, or CBOM-import scans).
    NotApplicable,
    /// Producer did not collect API-call inventory records.
    NotCollected,
}

impl ApiCallCoverageStatus {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Complete,
        Self::Partial,
        Self::NotApplicable,
        Self::NotCollected,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::NotApplicable => "not_applicable",
            Self::NotCollected => "not_collected",
        }
    }
}

impl fmt::Display for ApiCallCoverageStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiCallCoverageStatus {
    type Err = FactError;

    /// Parses a canonical wire string into an [`ApiCallCoverageStatus`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|st| st.as_str() == s)
            .ok_or_else(|| FactError::InvalidApiCallCoverageStatus(s.to_owned()))
    }
}

/// Per-component, per-language, or per-input coverage entry inside [`ApiCallInventory`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApiCallCoverageEntry {
    /// Optional component ID (`c:<b32>`) covered by this slice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<ComponentId>,
    /// Optional language or analyzer domain (for example `"java"`, `"python"`, `"go"`, `"binary"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Optional constituent subject name, path, or root digest (used in merged composite scans).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Coverage status for this slice (`complete`, `partial`, `not_applicable`, or `not_collected`).
    pub status: ApiCallCoverageStatus,
    /// Optional number of files analyzed in this slice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_analyzed: Option<u64>,
    /// Optional number of API call sites captured in this slice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_sites: Option<u64>,
    /// Optional number of completed operations assembled in this slice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<u64>,
    /// Optional number of configuration-only records extracted in this slice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configurations: Option<u64>,
    /// Explicit explanation when `status` is `partial`, `not_applicable`, or `not_collected`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Semantic protocol implemented by operation and API-call inventory producers.
pub const API_CALL_INVENTORY_PROTOCOL_VERSION: &str = "dual-inventory-2";

/// Returns `true` when `value` is zero (used by `serde(skip_serializing_if)`).
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes field values by reference"
)]
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Producer coverage metadata for API-call inventory collection (`scope.api_call_inventory`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApiCallInventory {
    /// Protocol used to assemble and count facts. Absent in historical scans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// Whether API-call inventory collection was active during scanning.
    pub collected: bool,
    /// Aggregate call-collection coverage status across the scanned scope.
    pub status: ApiCallCoverageStatus,
    /// Total count of sites carrying `site.api_call` in the document.
    pub call_sites: u64,
    /// Total count of assembled operation `usages` in the document.
    pub operations: u64,
    /// Total count of incomplete configuration-only records (`site.configurations[]`) in the document.
    pub configurations: u64,
    /// Total count of discovered files outside supported analyzer scope.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub out_of_scope: u64,
    /// Per-component, per-language, or per-constituent coverage breakdown entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ApiCallCoverageEntry>,
    /// Explicit reasons for any partial, not-applicable, or uncollected inputs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

impl ApiCallInventory {
    /// Constructs a complete [`ApiCallInventory`] with the given counts.
    #[must_use]
    pub fn complete(call_sites: u64, operations: u64, configurations: u64) -> Self {
        Self {
            protocol_version: Some(API_CALL_INVENTORY_PROTOCOL_VERSION.to_owned()),
            collected: true,
            status: ApiCallCoverageStatus::Complete,
            call_sites,
            operations,
            configurations,
            out_of_scope: 0,
            entries: Vec::new(),
            reasons: Vec::new(),
        }
    }

    /// Constructs an uncollected [`ApiCallInventory`] placeholder for historical scans.
    #[must_use]
    pub const fn not_collected(operations: u64, configurations: u64) -> Self {
        Self {
            protocol_version: None,
            collected: false,
            status: ApiCallCoverageStatus::NotCollected,
            call_sites: 0,
            operations,
            configurations,
            out_of_scope: 0,
            entries: Vec::new(),
            reasons: Vec::new(),
        }
    }
}

/// Role of a data-flow path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FlowRole {
    /// Traces where key material comes from.
    KeyOrigin,
    /// Traces where algorithm/mode/parameter values come from.
    ParamOrigin,
    /// Traces plaintext or message inputs into a crypto operation.
    DataIn,
    /// Traces ciphertext, digest, or signature outputs to sinks.
    DataOut,
    /// Cross-domain link between config/artifact and code.
    Link,
    /// Key-wrapping relationship between data key and wrapping key.
    WrapChain,
}

impl FlowRole {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::KeyOrigin,
        Self::ParamOrigin,
        Self::DataIn,
        Self::DataOut,
        Self::Link,
        Self::WrapChain,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyOrigin => "key_origin",
            Self::ParamOrigin => "param_origin",
            Self::DataIn => "data_in",
            Self::DataOut => "data_out",
            Self::Link => "link",
            Self::WrapChain => "wrap_chain",
        }
    }
}

/// Kind of step inside a flow path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FlowStepKind {
    /// Literal value definition.
    Literal,
    /// Variable assignment.
    Assign,
    /// Function or method call.
    Call,
    /// Return value propagation.
    Return,
    /// Parameter passing.
    Param,
    /// Object field store/load.
    Field,
    /// Configuration file entry read.
    Config,
    /// Environment variable read.
    Env,
    /// File system / artifact read.
    File,
    /// Cross-domain link resolution.
    Link,
    /// Key derivation step.
    Kdf,
    /// Protocol cipher-string or suite expansion step (additive QLG 1.0 variant).
    Expansion,
    /// External sink (network socket, disk, object store, comparison).
    Sink,
}

impl FlowStepKind {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Literal,
        Self::Assign,
        Self::Call,
        Self::Return,
        Self::Param,
        Self::Field,
        Self::Config,
        Self::Env,
        Self::File,
        Self::Link,
        Self::Kdf,
        Self::Expansion,
        Self::Sink,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Assign => "assign",
            Self::Call => "call",
            Self::Return => "return",
            Self::Param => "param",
            Self::Field => "field",
            Self::Config => "config",
            Self::Env => "env",
            Self::File => "file",
            Self::Link => "link",
            Self::Kdf => "kdf",
            Self::Expansion => "expansion",
            Self::Sink => "sink",
        }
    }
}

/// Single step in a flow path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowStep {
    /// Site where this step takes place.
    pub site: SiteId,
    /// Step kind.
    pub kind: FlowStepKind,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Category of supporting evidence item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Matched a KB library API model entry.
    ApiMatch,
    /// Matched a KB algorithm alias entry.
    AliasMatch,
    /// Matched a cryptographic constant signature.
    ConstantMatch,
    /// Parsed a configuration entry.
    ConfigEntry,
    /// Parsed a key, certificate, or keystore artifact.
    ArtifactParse,
    /// Resolved symbol via a Tier 2 SCIP index.
    ScipSymbol,
    /// Cross-domain link evidence.
    Link,
    /// Function or dependency summary match.
    Summary,
    /// Typestate transition evidence.
    Typestate,
    /// Imported, exported, or local symbol table entry in a native binary (`detail: { symbol, binding, library? }`).
    BinarySymbol,
    /// Matched a library version string pattern in a binary (`detail: { library, version }`).
    VersionString,
    /// Extracted embedded build metadata (`detail: { format: go_buildinfo|cargo_auditable, module?, vcs_revision? }`).
    BuildInfo,
    /// Extracted OS package database or SBOM inventory entry (`detail: { source: dpkg|apk|rpm|sbom, package, version, tool? }`).
    PackageDb,
}

impl EvidenceKind {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::ApiMatch,
        Self::AliasMatch,
        Self::ConstantMatch,
        Self::ConfigEntry,
        Self::ArtifactParse,
        Self::ScipSymbol,
        Self::Link,
        Self::Summary,
        Self::Typestate,
        Self::BinarySymbol,
        Self::VersionString,
        Self::BuildInfo,
        Self::PackageDb,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiMatch => "api_match",
            Self::AliasMatch => "alias_match",
            Self::ConstantMatch => "constant_match",
            Self::ConfigEntry => "config_entry",
            Self::ArtifactParse => "artifact_parse",
            Self::ScipSymbol => "scip_symbol",
            Self::Link => "link",
            Self::Summary => "summary",
            Self::Typestate => "typestate",
            Self::BinarySymbol => "binary_symbol",
            Self::VersionString => "version_string",
            Self::BuildInfo => "build_info",
            Self::PackageDb => "package_db",
        }
    }
}

/// Reference to a KB API model ID and version.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ModelRef {
    /// Model identifier (for example `java.jca.cipher`).
    pub id: String,
    /// Model version string.
    pub version: String,
}

/// Scanned subject kind (`subject.kind` in QLG 1.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// Version-controlled source repository.
    Repository,
    /// Local filesystem directory.
    Directory,
    /// Source archive.
    Archive,
    /// OCI or Docker container image.
    Image,
    /// Composite merged subject combining multiple source/image subjects.
    Composite,
}

impl SubjectKind {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Repository,
        Self::Directory,
        Self::Archive,
        Self::Image,
        Self::Composite,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Directory => "directory",
            Self::Archive => "archive",
            Self::Image => "image",
            Self::Composite => "composite",
        }
    }
}

/// Container image metadata attached to an `image` subject (`subject.image` in QLG 1.0).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct ImageSubject {
    /// Image manifest digest (`sha256:<hex>`).
    pub digest: Digest,
    /// Optional image reference or tag (`<registry>/<repo>:<tag>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Resolved OCI platform string (`<os>/<arch>[/<variant>]`, e.g. `"linux/amd64"`).
    pub platform: String,
}

/// Computes the canonical `root_digest` for a `composite` subject:
/// sorts the part root digests and hashes the RFC 8785 (JCS) JSON array of digest strings with SHA-256.
///
/// # Panics
///
/// Panics only if RFC 8785 JCS serialization of canonical digest strings fails.
#[must_use]
pub fn compute_composite_root_digest(part_root_digests: &[Digest]) -> Digest {
    use sha2::{Digest as Sha2Digest, Sha256};

    let mut sorted: Vec<String> = part_root_digests
        .iter()
        .map(Digest::to_canonical_string)
        .collect();
    sorted.sort();
    let jcs = serde_jcs::to_vec(&sorted).expect("canonical digest strings serialize to JCS");
    let sum = Sha256::digest(&jcs);
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&sum);
    Digest::from_sha256(raw)
}

/// Version-control system type (`subject.vcs.type` in QLG).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum VcsType {
    /// Git.
    Git,
    /// Mercurial.
    Hg,
    /// Subversion.
    Svn,
}

impl VcsType {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Git, Self::Hg, Self::Svn];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Hg => "hg",
            Self::Svn => "svn",
        }
    }
}

/// Severity level for scan diagnostics (`diagnostics[].level`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLevel {
    /// Informational diagnostic.
    Info,
    /// Warning (for example partial parse recovery or budget hit).
    Warning,
    /// Error affecting a single file or analyzer.
    Error,
}

impl DiagnosticLevel {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Info, Self::Warning, Self::Error];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}
