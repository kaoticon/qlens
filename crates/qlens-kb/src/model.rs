// Breadcrumb: crates/qlens-kb/src/model.rs — Strongly-typed domain models for Knowledge Base entries and query answers.
//! Strongly-typed domain models for Knowledge Base entries and query answers.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

use qlens_core::{
    ApiCallRole, Calg, DefaultSource, KeyOrigin, NistQuantumLevel, Oid, Operation, ParamRole,
    ParamValue, PqAssumption, Purpose, QuantumStatusKind,
};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Maturity level assigned to Knowledge Base entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Maturity {
    /// Early model or algorithm mapping.
    Experimental,
    /// Reviewed and tested but still stabilizing.
    Beta,
    /// Production-ready KB entry.
    Stable,
}

impl Maturity {
    /// Canonical name for policy metadata and coverage reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Experimental => "experimental",
            Self::Beta => "beta",
            Self::Stable => "stable",
        }
    }
}

/// Cryptographic hygiene status of an algorithm or elliptic curve per current standards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SecurityStatus {
    /// Approved for general security use under current standards.
    Acceptable,
    /// Retained only for backward compatibility or transition; avoid for new deployments.
    Legacy,
    /// Deprecated by authoritative standards and disallowed for new security use.
    Deprecated,
    /// Cryptographically broken or prohibited for security use.
    Broken,
}

impl SecurityStatus {
    /// All valid security status variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Acceptable,
        Self::Legacy,
        Self::Deprecated,
        Self::Broken,
    ];

    /// Canonical snake_case wire string for this security status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acceptable => "acceptable",
            Self::Legacy => "legacy",
            Self::Deprecated => "deprecated",
            Self::Broken => "broken",
        }
    }
}

impl fmt::Display for SecurityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SecurityStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown security status `{s}`"))
    }
}

/// Consolidation classification describing how a modeled type or call participates in usage grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConsolidateKind {
    /// Primary site representing a consolidated operation group.
    Primary,
    /// Subordinate site absorbed into a primary consolidated operation.
    Subordinate,
    /// Modeled declaration that does not emit a standalone usage site.
    NonSite,
    /// Excluded from consolidation grouping.
    Exclude,
    /// Overrides the representative site selected for a consolidated group.
    RepresentativeOverride,
}

impl ConsolidateKind {
    /// All valid consolidation kind variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Primary,
        Self::Subordinate,
        Self::NonSite,
        Self::Exclude,
        Self::RepresentativeOverride,
    ];

    /// Canonical snake_case wire string for this consolidation kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Subordinate => "subordinate",
            Self::NonSite => "non_site",
            Self::Exclude => "exclude",
            Self::RepresentativeOverride => "representative_override",
        }
    }
}

impl fmt::Display for ConsolidateKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ConsolidateKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown consolidate kind `{s}`"))
    }
}

/// Phase performed by a cryptographic combiner or streaming accumulator method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CombinerPhase {
    /// Absorbs input bytes into an accumulator or combiner state without finalizing.
    Absorb,
    /// Finalizes accumulated input into a digest, tag, or derived output.
    Finalize,
    /// Finalizes accumulated input and resets receiver state for reuse.
    FinalReset,
    /// Performs a self-contained single-call hash, MAC, or KDF combination.
    SingleShot,
    /// Fills a destination buffer with cryptographically secure random bytes.
    CsprngFill,
    /// Extracts derived key material from an initialized KDF or derivation object.
    ExtractBytes,
}

impl CombinerPhase {
    /// All valid combiner phase variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Absorb,
        Self::Finalize,
        Self::FinalReset,
        Self::SingleShot,
        Self::CsprngFill,
        Self::ExtractBytes,
    ];

    /// Canonical snake_case wire string for this combiner phase.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absorb => "absorb",
            Self::Finalize => "finalize",
            Self::FinalReset => "final_reset",
            Self::SingleShot => "single_shot",
            Self::CsprngFill => "csprng_fill",
            Self::ExtractBytes => "extract_bytes",
        }
    }
}

impl fmt::Display for CombinerPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CombinerPhase {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown combiner phase `{s}`"))
    }
}

/// Positional input argument paired with an optional closed semantic meaning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CombinerInputSpec {
    /// Zero-based positional argument index.
    pub arg: usize,
    /// Optional closed semantic meaning of the input argument.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meaning: Option<ParamMeaning>,
}

/// Input argument descriptor for a cryptographic combiner or streaming accumulator method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum CombinerInput {
    /// Zero-based positional argument index supplying absorbed or combined input bytes.
    Index(usize),
    /// Positional argument index paired with an optional closed semantic meaning.
    Detailed(CombinerInputSpec),
}

pub use crate::ext::Ecosystem;

/// Programming-language ecosystem named inside `api-model` library selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ModelLanguage {
    /// Java / JVM ecosystem.
    Java,
    /// Kotlin / JVM ecosystem.
    Kotlin,
    /// Python ecosystem.
    Python,
    /// Go ecosystem.
    Go,
    /// C / C++ ecosystem.
    C,
    /// JavaScript / TypeScript ecosystem.
    Js,
    /// .NET ecosystem.
    Dotnet,
    /// C# / .NET ecosystem.
    #[serde(rename = "csharp")]
    CSharp,
    /// Rust ecosystem.
    Rust,
}

/// Lifecycle classification of a modeled API call in KB definitions.
///
/// Converts into [`ApiCallRole`] for QLG output without changing wire fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CallLifecycle {
    /// Instantiates or looks up a stateful cryptographic context or primitive.
    Factory,
    /// Constructs a parameter descriptor object.
    ParameterDescriptor,
    /// Initializes or configures a stateful cryptographic context.
    Configure,
    /// Feeds streaming input chunks into an initialized context.
    Update,
    /// Completes a stateful cryptographic operation.
    Terminal,
    /// Performs a self-contained single-call cryptographic operation.
    OneShot,
    /// Generates a symmetric key or asymmetric key pair.
    KeyGeneration,
    /// Loads, wraps, or parses cryptographic key material.
    KeyLoad,
    /// Lifecycle is unresolved statically; in conditional rules this clears the inherited operation.
    Unknown,
}

impl CallLifecycle {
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

    /// Canonical snake_case wire string.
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

impl fmt::Display for CallLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CallLifecycle {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown call lifecycle `{s}`"))
    }
}

impl From<CallLifecycle> for ApiCallRole {
    fn from(value: CallLifecycle) -> Self {
        match value {
            CallLifecycle::Factory => Self::Factory,
            CallLifecycle::ParameterDescriptor => Self::ParameterDescriptor,
            CallLifecycle::Configure => Self::Configure,
            CallLifecycle::Update => Self::Update,
            CallLifecycle::Terminal => Self::Terminal,
            CallLifecycle::OneShot => Self::OneShot,
            CallLifecycle::KeyGeneration => Self::KeyGeneration,
            CallLifecycle::KeyLoad => Self::KeyLoad,
            CallLifecycle::Unknown => Self::Unknown,
        }
    }
}

impl From<ApiCallRole> for CallLifecycle {
    fn from(value: ApiCallRole) -> Self {
        match value {
            ApiCallRole::Factory => Self::Factory,
            ApiCallRole::ParameterDescriptor => Self::ParameterDescriptor,
            ApiCallRole::Configure => Self::Configure,
            ApiCallRole::Update => Self::Update,
            ApiCallRole::Terminal => Self::Terminal,
            ApiCallRole::OneShot => Self::OneShot,
            ApiCallRole::KeyGeneration => Self::KeyGeneration,
            ApiCallRole::KeyLoad => Self::KeyLoad,
            ApiCallRole::Unknown => Self::Unknown,
        }
    }
}

/// Closed KB vocabulary describing the meaning of a call parameter, type parameter, or struct field.
///
/// Converts into [`ParamRole`] for `usage.params` keys. Scanner-computed keys that KB models do
/// not declare stay outside this enum and continue using [`ParamRole`] directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ParamMeaning {
    /// Network endpoint address string (host, host:port, or path).
    Address,
    /// Algorithm name or algorithm descriptor argument.
    Algorithm,
    /// Allowlist of permitted algorithm names or identifiers.
    AlgorithmAllowlist,
    /// Structured algorithm parameter specification object.
    AlgorithmParams,
    /// Advertised ALPN protocol names.
    AlpnProtocols,
    /// Additional authenticated data (AAD) for AEAD operations.
    AssociatedData,
    /// Authentication tag or MAC tag supplied for verification or returned from sealing.
    AuthenticationTag,
    /// Adaptive cost factor for bcrypt password hashing.
    BcryptCost,
    /// Cipher block size in bytes.
    BlockSize,
    /// Certificate authority (CA) certificate or bundle.
    CaCertificate,
    /// Peer, leaf, or trust certificate (or list of certificates).
    Certificate,
    /// Low-level block cipher instance (distinct from an algorithm name).
    CipherBlock,
    /// Enabled TLS or protocol cipher suites.
    CipherSuites,
    /// Ciphertext byte buffer input or output.
    Ciphertext,
    /// Client certificate authentication requirement mode.
    ClientAuth,
    /// Trusted CA pool for authenticating client certificates.
    ClientCas,
    /// Elliptic curve name or descriptor.
    Curve,
    /// Input data buffer processed by a cryptographic call.
    DataIn,
    /// Destination buffer receiving cryptographic output.
    DataOut,
    /// Key used specifically to decrypt data.
    DecryptionKey,
    /// Key or algorithm descriptor object.
    Descriptor,
    /// KEM encapsulated key / ciphertext artifact.
    EncapsulatedKey,
    /// Key used specifically to encrypt data.
    EncryptionKey,
    /// Whether generated or imported key material may be exported.
    Extractable,
    /// Serialization or encoding format selector.
    Format,
    /// Hash algorithm name or descriptor.
    Hash,
    /// Encoding format of input data.
    InputEncoding,
    /// Length of input data in bytes.
    InputLength,
    /// KDF or password-hash iteration count.
    Iterations,
    /// Initialization vector (IV).
    Iv,
    /// Symmetric or generic cryptographic key material.
    Key,
    /// Key exchange algorithm or group configuration.
    KeyExchange,
    /// Encoding format of key material (PEM, DER, JWK, raw).
    KeyFormat,
    /// Output buffer receiving derived or generated key material.
    KeyOut,
    /// Key length in bits.
    KeySize,
    /// Permitted key-usage flags.
    KeyUsages,
    /// Keystore container or handle.
    Keystore,
    /// Maximum allowed protocol version.
    MaxProtocolVersion,
    /// Memory cost parameter for memory-hard KDFs.
    MemoryCost,
    /// Mask generation function (MGF) hash algorithm.
    MgfHash,
    /// Minimum allowed protocol version.
    MinProtocolVersion,
    /// Cipher mode of operation (CBC, GCM, CTR, etc.).
    Mode,
    /// Network family string (tcp, udp, etc.).
    Network,
    /// Unique nonce value for AEAD or stream encryption.
    Nonce,
    /// Byte offset into an input or output buffer.
    Offset,
    /// Caller-supplied operation context object.
    OperationContext,
    /// Numeric or enum operation mode selector (encrypt vs decrypt).
    Opmode,
    /// Options object carrying call-specific configuration fields.
    Options,
    /// Encoding format of output data.
    OutputEncoding,
    /// Requested output length in bytes.
    OutputLength,
    /// Padding scheme name or descriptor.
    Padding,
    /// Parallelism factor for memory-hard KDFs.
    Parallelism,
    /// Named algorithm parameter set identifier.
    ParameterSet,
    /// Password or passphrase secret input.
    Password,
    /// Encoded password hash string supplied for verification.
    PasswordHash,
    /// Plaintext byte buffer input or output.
    Plaintext,
    /// Asymmetric private key material.
    PrivateKey,
    /// Protocol configuration object or builder.
    ProtocolConfig,
    /// Single protocol version identifier.
    ProtocolVersion,
    /// Cryptographic provider name or instance.
    Provider,
    /// RSA public exponent value.
    PublicExponent,
    /// Asymmetric public key material.
    PublicKey,
    /// Explicit receiver/context handle passed as a function argument.
    Receiver,
    /// Callback controlling remote peer certificate validation.
    RemoteCertValidation,
    /// Random number generator source or instance.
    Rng,
    /// Root CA certificate pool for verifying peer chains.
    RootCas,
    /// Salt value for key derivation or password hashing.
    Salt,
    /// CPU/memory cost parameter N for scrypt.
    ScryptN,
    /// Block size parameter r for scrypt.
    ScryptR,
    /// Seed bytes for deterministic generation.
    Seed,
    /// Expected peer DNS name (SNI / hostname verification).
    ServerName,
    /// Shared secret produced by key agreement or decapsulation.
    SharedSecret,
    /// Digital signature bytes input or output.
    Signature,
    /// Encoding format of a signature value.
    SignatureEncoding,
    /// Authentication tag length in bits.
    TagLength,
    /// Output tag length argument (pending measurement).
    TagLengthOut,
    /// Flag disabling TLS certificate verification.
    TlsInsecureSkipVerify,
    /// Transformation string argument (pending measurement).
    Transform,
    /// Combined transformation specification string (algorithm/mode/padding).
    Transformation,
    /// Trust store containing trusted certificates or anchors.
    TrustStore,
    /// Flag indicating whether a hash/primitive serves a security purpose.
    UsedForSecurity,
    /// Generic scalar or buffer value parameter.
    Value,
    /// Certificate or signature verification mode selector.
    VerifyMode,
    /// Protocol or format version number.
    Version,
}

impl ParamMeaning {
    /// All valid KB parameter/field meanings in alphabetical schema order.
    pub const ALL: &'static [Self] = &[
        Self::Address,
        Self::Algorithm,
        Self::AlgorithmAllowlist,
        Self::AlgorithmParams,
        Self::AlpnProtocols,
        Self::AssociatedData,
        Self::AuthenticationTag,
        Self::BcryptCost,
        Self::BlockSize,
        Self::CaCertificate,
        Self::Certificate,
        Self::CipherBlock,
        Self::CipherSuites,
        Self::Ciphertext,
        Self::ClientAuth,
        Self::ClientCas,
        Self::Curve,
        Self::DataIn,
        Self::DataOut,
        Self::DecryptionKey,
        Self::Descriptor,
        Self::EncapsulatedKey,
        Self::EncryptionKey,
        Self::Extractable,
        Self::Format,
        Self::Hash,
        Self::InputEncoding,
        Self::InputLength,
        Self::Iterations,
        Self::Iv,
        Self::Key,
        Self::KeyExchange,
        Self::KeyFormat,
        Self::KeyOut,
        Self::KeySize,
        Self::KeyUsages,
        Self::Keystore,
        Self::MaxProtocolVersion,
        Self::MemoryCost,
        Self::MgfHash,
        Self::MinProtocolVersion,
        Self::Mode,
        Self::Network,
        Self::Nonce,
        Self::Offset,
        Self::OperationContext,
        Self::Opmode,
        Self::Options,
        Self::OutputEncoding,
        Self::OutputLength,
        Self::Padding,
        Self::Parallelism,
        Self::ParameterSet,
        Self::Password,
        Self::PasswordHash,
        Self::Plaintext,
        Self::PrivateKey,
        Self::ProtocolConfig,
        Self::ProtocolVersion,
        Self::Provider,
        Self::PublicExponent,
        Self::PublicKey,
        Self::Receiver,
        Self::RemoteCertValidation,
        Self::Rng,
        Self::RootCas,
        Self::Salt,
        Self::ScryptN,
        Self::ScryptR,
        Self::Seed,
        Self::ServerName,
        Self::SharedSecret,
        Self::Signature,
        Self::SignatureEncoding,
        Self::TagLength,
        Self::TagLengthOut,
        Self::TlsInsecureSkipVerify,
        Self::Transform,
        Self::Transformation,
        Self::TrustStore,
        Self::UsedForSecurity,
        Self::Value,
        Self::VerifyMode,
        Self::Version,
    ];

    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Algorithm => "algorithm",
            Self::AlgorithmAllowlist => "algorithm_allowlist",
            Self::AlgorithmParams => "algorithm_params",
            Self::AlpnProtocols => "alpn_protocols",
            Self::AssociatedData => "associated_data",
            Self::AuthenticationTag => "authentication_tag",
            Self::BcryptCost => "bcrypt_cost",
            Self::BlockSize => "block_size",
            Self::CaCertificate => "ca_certificate",
            Self::Certificate => "certificate",
            Self::CipherBlock => "cipher_block",
            Self::CipherSuites => "cipher_suites",
            Self::Ciphertext => "ciphertext",
            Self::ClientAuth => "client_auth",
            Self::ClientCas => "client_cas",
            Self::Curve => "curve",
            Self::DataIn => "data_in",
            Self::DataOut => "data_out",
            Self::DecryptionKey => "decryption_key",
            Self::Descriptor => "descriptor",
            Self::EncapsulatedKey => "encapsulated_key",
            Self::EncryptionKey => "encryption_key",
            Self::Extractable => "extractable",
            Self::Format => "format",
            Self::Hash => "hash",
            Self::InputEncoding => "input_encoding",
            Self::InputLength => "input_length",
            Self::Iterations => "iterations",
            Self::Iv => "iv",
            Self::Key => "key",
            Self::KeyExchange => "key_exchange",
            Self::KeyFormat => "key_format",
            Self::KeyOut => "key_out",
            Self::KeySize => "key_size",
            Self::KeyUsages => "key_usages",
            Self::Keystore => "keystore",
            Self::MaxProtocolVersion => "max_protocol_version",
            Self::MemoryCost => "memory_cost",
            Self::MgfHash => "mgf_hash",
            Self::MinProtocolVersion => "min_protocol_version",
            Self::Mode => "mode",
            Self::Network => "network",
            Self::Nonce => "nonce",
            Self::Offset => "offset",
            Self::OperationContext => "operation_context",
            Self::Opmode => "opmode",
            Self::Options => "options",
            Self::OutputEncoding => "output_encoding",
            Self::OutputLength => "output_length",
            Self::Padding => "padding",
            Self::Parallelism => "parallelism",
            Self::ParameterSet => "parameter_set",
            Self::Password => "password",
            Self::PasswordHash => "password_hash",
            Self::Plaintext => "plaintext",
            Self::PrivateKey => "private_key",
            Self::ProtocolConfig => "protocol_config",
            Self::ProtocolVersion => "protocol_version",
            Self::Provider => "provider",
            Self::PublicExponent => "public_exponent",
            Self::PublicKey => "public_key",
            Self::Receiver => "receiver",
            Self::RemoteCertValidation => "remote_cert_validation",
            Self::Rng => "rng",
            Self::RootCas => "root_cas",
            Self::Salt => "salt",
            Self::ScryptN => "scrypt_n",
            Self::ScryptR => "scrypt_r",
            Self::Seed => "seed",
            Self::ServerName => "server_name",
            Self::SharedSecret => "shared_secret",
            Self::Signature => "signature",
            Self::SignatureEncoding => "signature_encoding",
            Self::TagLength => "tag_length",
            Self::TagLengthOut => "tag_length_out",
            Self::TlsInsecureSkipVerify => "tls_insecure_skip_verify",
            Self::Transform => "transform",
            Self::Transformation => "transformation",
            Self::TrustStore => "trust_store",
            Self::UsedForSecurity => "used_for_security",
            Self::Value => "value",
            Self::VerifyMode => "verify_mode",
            Self::Version => "version",
        }
    }
}

impl fmt::Display for ParamMeaning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ParamMeaning {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown parameter meaning `{s}`"))
    }
}

impl From<ParamMeaning> for ParamRole {
    fn from(value: ParamMeaning) -> Self {
        Self::new(value.as_str()).expect("all ParamMeaning variants are valid ParamRole keys")
    }
}

/// Closed primitive classification used in the KB algorithm registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Primitive {
    /// Authenticated encryption (AE / AEAD).
    Ae,
    /// Block cipher primitive.
    BlockCipher,
    /// Cryptographic random number generator.
    Crng,
    /// Deterministic random bit generator.
    Drbg,
    /// Cryptographic or non-cryptographic hash function.
    Hash,
    /// Key derivation function.
    Kdf,
    /// Key encapsulation mechanism.
    Kem,
    /// Key agreement scheme.
    KeyAgree,
    /// Message authentication code.
    Mac,
    /// Non-cryptographic checksum, PRNG, or miscellaneous primitive.
    Other,
    /// Public-key encryption scheme.
    Pke,
    /// Security protocol suite (TLS, DTLS, SSH).
    Protocol,
    /// Digital signature scheme.
    Signature,
    /// Stream cipher primitive.
    StreamCipher,
    /// Extendable-output function (XOF).
    Xof,
}

impl Primitive {
    /// All valid algorithm registry primitive classifications in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Ae,
        Self::BlockCipher,
        Self::Crng,
        Self::Drbg,
        Self::Hash,
        Self::Kdf,
        Self::Kem,
        Self::KeyAgree,
        Self::Mac,
        Self::Other,
        Self::Pke,
        Self::Protocol,
        Self::Signature,
        Self::StreamCipher,
        Self::Xof,
    ];

    /// Canonical kebab-case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ae => "ae",
            Self::BlockCipher => "block-cipher",
            Self::Crng => "crng",
            Self::Drbg => "drbg",
            Self::Hash => "hash",
            Self::Kdf => "kdf",
            Self::Kem => "kem",
            Self::KeyAgree => "key-agree",
            Self::Mac => "mac",
            Self::Other => "other",
            Self::Pke => "pke",
            Self::Protocol => "protocol",
            Self::Signature => "signature",
            Self::StreamCipher => "stream-cipher",
            Self::Xof => "xof",
        }
    }
}

impl fmt::Display for Primitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Primitive {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown algorithm primitive `{s}`"))
    }
}

/// Inherited fields that a conditional `when_arg.then.clear` list may explicitly clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ClearField {
    /// Clears an inherited operation on the enclosing call or type.
    Operation,
    /// Clears inherited `implies` / `implies_any` claims on the enclosing call or type.
    Implies,
}

impl ClearField {
    /// All valid clearable fields in schema order.
    pub const ALL: &'static [Self] = &[Self::Operation, Self::Implies];

    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operation => "operation",
            Self::Implies => "implies",
        }
    }
}

impl fmt::Display for ClearField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ClearField {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown clearable field `{s}`"))
    }
}

/// Canonical KB `implies` value formatted without the `calg:` URI prefix.
///
/// Follows `<registry-id>[@<parameter-set>][?<param>=<value>(&<param>=<value>)*]` with strictly
/// sorted query parameter keys. Parameters are parsed into a separate map so [`Calg`] remains a
/// pure algorithm identity.
#[derive(Debug, Clone)]
pub struct Implies {
    calg: Calg,
    params: BTreeMap<String, ParamValue>,
    raw: String,
}

impl Implies {
    /// Parses a bare `implies` string (rejecting any `calg:` prefix) with file/pointer context.
    ///
    /// # Errors
    ///
    /// Returns [`crate::KbError::InvalidImplies`] if `value` carries a `calg:` prefix, is empty,
    /// or fails canonical grammar validation (including strictly sorted query keys).
    pub fn parse(value: &str, file: &str, pointer: &str) -> Result<Self, crate::KbError> {
        let invalid = || crate::KbError::InvalidImplies {
            file: file.to_owned(),
            pointer: pointer.to_owned(),
            value: value.to_owned(),
        };
        if value.is_empty() || value == "none" || Calg::has_scheme(value) {
            return Err(invalid());
        }
        let (head, query) = match value.split_once('?') {
            Some((h, q)) => (h, Some(q)),
            None => (value, None),
        };
        let prefixed = format!("{}{head}", Calg::SCHEME);
        let calg = Calg::parse(&prefixed).map_err(|_| invalid())?;
        let mut params = BTreeMap::new();
        if let Some(q) = query {
            if q.is_empty() {
                return Err(invalid());
            }
            let mut prev_key: Option<&str> = None;
            for pair in q.split('&') {
                let (k, v) = pair.split_once('=').ok_or_else(invalid)?;
                if k.is_empty() || !k.bytes().all(|b| matches!(b, b'a'..=b'z' | b'_')) {
                    return Err(invalid());
                }
                if v.is_empty()
                    || !v
                        .bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
                {
                    return Err(invalid());
                }
                if prev_key.is_some_and(|prev| k <= prev) {
                    return Err(invalid());
                }
                prev_key = Some(k);
                let parsed_val =
                    if v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0')) {
                        v.parse::<i64>()
                            .map_or_else(|_| ParamValue::String(v.to_owned()), ParamValue::Int)
                    } else {
                        ParamValue::String(v.to_owned())
                    };
                params.insert(k.to_owned(), parsed_val);
            }
        }
        let mut canonical = calg
            .to_canonical()
            .strip_prefix(Calg::SCHEME)
            .unwrap_or("")
            .to_owned();
        for (idx, (k, v)) in params.iter().enumerate() {
            canonical.push(if idx == 0 { '?' } else { '&' });
            canonical.push_str(k);
            canonical.push('=');
            canonical.push_str(&v.to_string());
        }
        if canonical != value {
            return Err(invalid());
        }
        Ok(Self {
            calg,
            params,
            raw: canonical,
        })
    }

    /// Returns the bare canonical string without a `calg:` prefix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the parsed pure [`Calg`] identity.
    #[must_use]
    pub const fn calg(&self) -> &Calg {
        &self.calg
    }

    /// Returns the separate parameter map parsed from any query suffix.
    #[must_use]
    pub const fn params(&self) -> &BTreeMap<String, ParamValue> {
        &self.params
    }

    /// Returns the canonical lowercase algorithm registry identifier.
    #[must_use]
    pub fn registry_id(&self) -> &str {
        self.calg.registry_id()
    }

    /// Validates that the registry ID, optional parameter set, and every parameter binding exist
    /// in `registry`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::KbError::InvalidImplies`] if the registry ID, parameter set, or any
    /// parameter key is absent from `registry`.
    pub fn validate_against_registry(
        &self,
        registry: &BTreeMap<String, &AlgorithmDef>,
        file: &str,
        pointer: &str,
    ) -> Result<(), crate::KbError> {
        let id = self.registry_id().to_ascii_lowercase();
        let Some(alg) = registry.get(&id) else {
            return Err(crate::KbError::InvalidImplies {
                file: file.to_owned(),
                pointer: pointer.to_owned(),
                value: self.raw.clone(),
            });
        };
        if let Some(ps) = self.calg.parameter_set() {
            if !alg.parameter_sets.contains_key(ps) {
                return Err(crate::KbError::InvalidImplies {
                    file: file.to_owned(),
                    pointer: pointer.to_owned(),
                    value: self.raw.clone(),
                });
            }
        }
        for key in self.params.keys() {
            if !alg.params.contains_key(key) {
                return Err(crate::KbError::InvalidImplies {
                    file: file.to_owned(),
                    pointer: pointer.to_owned(),
                    value: self.raw.clone(),
                });
            }
        }
        Ok(())
    }
}

impl PartialEq for Implies {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for Implies {}

impl PartialOrd for Implies {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Implies {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl std::hash::Hash for Implies {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl fmt::Display for Implies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FromStr for Implies {
    type Err = crate::KbError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s, "<string>", "")
    }
}

impl Serialize for Implies {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for Implies {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw, "<deserialize>", "").map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Implies {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("implies")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        crate::schema_gen::implies_schema()
    }
}

/// Scalar configuration or default parameter value inside YAML KB entries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum YamlScalar {
    /// Boolean scalar.
    Bool(bool),
    /// Signed integer scalar.
    Int(i64),
    /// String scalar.
    String(String),
}

impl YamlScalar {
    /// Converts this KB scalar into a [`ParamValue`].
    #[must_use]
    pub fn to_param_value(&self) -> ParamValue {
        match self {
            Self::Bool(b) => ParamValue::Bool(*b),
            Self::Int(i) => ParamValue::Int(*i),
            Self::String(s) => ParamValue::String(s.clone()),
        }
    }
}

/// Closed domain type for algorithm registry parameter schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    /// Signed integer value.
    Int,
    /// String value.
    String,
    /// Boolean flag value.
    Bool,
    /// Canonical algorithm registry identifier.
    AlgorithmRef,
    /// Cipher mode identifier from the closed mode vocabulary.
    ModeRef,
    /// Canonical elliptic curve identifier or alias.
    CurveRef,
    /// Canonical hash algorithm registry identifier.
    HashRef,
}

/// Algorithm registry parameter definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParamSchemaSpec {
    /// Expected parameter domain (`int`, `string`, `bool`, `algorithm_ref`, ...).
    #[serde(rename = "type")]
    pub param_type: ParamType,
    /// Whether this parameter is required for classical/quantum resolution.
    #[serde(default)]
    pub required: bool,
    /// Optional default scalar value.
    #[serde(default)]
    pub default: Option<YamlScalar>,
    /// Allowed enumerated values if restricted.
    #[serde(default, rename = "enum")]
    pub allowed: Vec<YamlScalar>,
}

/// Parameter-set metadata for NIST PQC and parametrized primitives (`ML-KEM-768`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParameterSetDef {
    /// Classical security strength in bits.
    #[serde(default)]
    pub classical_bits: Option<u16>,
    /// Post-quantum effective security strength in bits.
    #[serde(default)]
    pub effective_bits: Option<u16>,
    /// NIST security level (`0..=5`).
    #[serde(default)]
    pub nist_level: Option<NistQuantumLevel>,
    /// Associated X.509/PKIX OID, if assigned.
    #[serde(default)]
    pub oid: Option<Oid>,
    /// Implicit parameter bindings implied by this parameter set.
    #[serde(default)]
    pub params: BTreeMap<String, YamlScalar>,
    /// Optional CycloneDX 1.7 metadata overrides.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::parameter_set_cyclonedx_ref_schema")
    )]
    pub cyclonedx: Option<BTreeMap<String, String>>,
}

/// Classical security strength lookup rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ClassicalSecuritySpec {
    /// Fixed classical security in bits when unparametrized.
    #[serde(default)]
    pub fixed: Option<u16>,
    /// Mapping from key size in bits (decimal string) to classical bits.
    #[serde(default)]
    pub by_key_size: BTreeMap<String, u16>,
    /// Mapping from curve ID to classical security bits.
    #[serde(default)]
    pub by_curve: BTreeMap<String, u16>,
}

/// Post-quantum effective bit-strength lookup specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged, deny_unknown_fields)]
pub enum EffectiveBitsSpec {
    /// Constant post-quantum effective bits.
    Fixed(u16),
    /// Lookup table parameterized by key size or fallback fixed value.
    Parameterized {
        /// Default effective bits when no key size matches.
        #[serde(default)]
        fixed: Option<u16>,
        /// Mapping from key size in bits (decimal string) to effective bits.
        #[serde(default)]
        by_key_size: BTreeMap<String, u16>,
    },
}

/// Quantum status entry inside an [`AlgorithmDef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct QuantumSpec {
    /// Post-quantum vulnerability class.
    pub status: QuantumStatusKind,
    /// Post-Grover / post-quantum effective strength.
    #[serde(default)]
    pub effective_bits: Option<EffectiveBitsSpec>,
    /// Optional standards note explaining post-quantum security bounds.
    #[serde(default)]
    pub note: Option<String>,
}

/// Protocol and standard registry codepoints for an algorithm or curve.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Codepoints {
    /// IANA TLS NamedGroup codepoint.
    #[serde(default)]
    pub tls_group: Option<u32>,
    /// IANA TLS SignatureScheme codepoint.
    #[serde(default)]
    pub tls_sigalg: Option<u32>,
    /// IANA TLS CipherSuite numeric identifier.
    #[serde(default)]
    pub tls_ciphersuite: Option<u32>,
    /// IANA COSE algorithm identifier.
    #[serde(default)]
    pub cose_alg: Option<YamlScalar>,
    /// IANA JOSE algorithm identifier.
    #[serde(default)]
    pub jose_alg: Option<String>,
    /// IANA JOSE curve name.
    #[serde(default)]
    pub jose_crv: Option<String>,
    /// IANA COSE curve identifier.
    #[serde(default)]
    pub cose_crv: Option<i32>,
    /// IANA OpenPGP public-key algorithm identifiers (RFC 9580 / RFC 4880).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pgp_pubkey_alg: Vec<u8>,
}

/// SubjectPublicKeyInfo encoding convention declared for an algorithm family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SpkiEncoding {
    /// DER-encoded PKCS#1 `RSAPublicKey` inside the SPKI BIT STRING.
    Rsa,
    /// Fixed-length raw public key bytes inside the SPKI BIT STRING (for example RFC 8410).
    RawFixed,
}

/// Optional X.509 `SubjectPublicKeyInfo` parsing and validation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SpkiSpec {
    /// SubjectPublicKeyInfo encoding convention for this family.
    pub encoding: SpkiEncoding,
    /// Expected exact raw public key length in bytes for [`SpkiEncoding::RawFixed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_key_bytes: Option<u16>,
    /// Whether `AlgorithmIdentifier.parameters` must be absent for this encoding.
    #[serde(default)]
    pub params_absent: bool,
}

/// Parameter-conditional PKIX / ASN.1 OID selection rule on an [`AlgorithmDef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OidByParamsRule {
    /// Exact parameter key-value bindings required for this rule to match.
    pub when: BTreeMap<String, YamlScalar>,
    /// PKIX / ASN.1 dotted object identifier selected when all `when` bindings match.
    pub oid: Oid,
}

/// Canonical entry in the KB algorithm registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AlgorithmDef {
    /// Canonical lowercase registry ID (`aes`, `ml-kem`, `rsa-oaep`, ...).
    pub id: String,
    /// Algorithm family name (`AES`, `ML-KEM`, `RSA`, ...).
    pub family: String,
    /// CycloneDX 1.7 primitive classification.
    pub primitive: Primitive,
    /// Entry maturity.
    pub maturity: Maturity,
    /// Optional cryptographic hygiene status grounded in authoritative standards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_status: Option<SecurityStatus>,
    /// Operations this algorithm can perform.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::algorithm_operations_schema")
    )]
    pub operations: Vec<Operation>,
    /// Supported parameter definitions.
    #[serde(default)]
    pub params: BTreeMap<String, ParamSchemaSpec>,
    /// Named parameter sets (`ML-KEM-768`, `ML-DSA-65`, ...).
    #[serde(default)]
    pub parameter_sets: BTreeMap<String, ParameterSetDef>,
    /// Component algorithm references for hybrid/composite constructions.
    #[serde(default)]
    pub components: Vec<String>,
    /// Post-quantum hardness assumptions this algorithm relies on.
    #[serde(default)]
    pub assumptions: Vec<PqAssumption>,
    /// Classical bit-strength rules.
    #[serde(default)]
    pub classical_security: Option<ClassicalSecuritySpec>,
    /// Default NIST security level.
    #[serde(default)]
    pub nist_level: Option<NistQuantumLevel>,
    /// Quantum security status and effective bit rules.
    pub quantum: QuantumSpec,
    /// Associated PKIX / ASN.1 OIDs.
    #[serde(default)]
    pub oids: Vec<Oid>,
    /// Canonical primary PKIX / ASN.1 OID when multiple OIDs belong to this family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_oid: Option<Oid>,
    /// Ordered parameter-conditional PKIX / ASN.1 OID selection rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oid_by_params: Vec<OidByParamsRule>,
    /// Optional X.509 `SubjectPublicKeyInfo` parsing and validation metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki: Option<SpkiSpec>,
    /// Associated protocol codepoints.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::algorithm_codepoints_schema")
    )]
    pub codepoints: Option<Codepoints>,
    /// CycloneDX 1.7 metadata mapping.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::cyclonedx_ref_schema")
    )]
    pub cyclonedx: Option<BTreeMap<String, String>>,
    /// Authoritative FIPS / SP / RFC citations.
    pub refs: Vec<String>,
    /// Explanatory notes.
    #[serde(default)]
    pub notes: Option<String>,
    /// Legacy or secondary algorithm IDs aliased by this canonical entry.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Fixed cipher block size in bits (equals required IV length for CBC, CFB, OFB, and CTR modes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_bits: Option<u16>,
    /// Standard fixed or recommended IV or nonce length in bits for single-mode AEAD or stream ciphers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iv_bits: Option<u16>,
    /// Whether this algorithm accepts a nominal integer bit-width initialization argument
    /// (distinct from named-group algorithms whose width is fixed by the selected group or curve).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepts_bit_width: Option<bool>,
    /// Default canonical curve or named-group ID selected by named cryptographic providers when
    /// no curve or width parameter is supplied explicitly.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_default_curves: BTreeMap<String, String>,
    /// Block-cipher mode behavioral properties declared on this family, keyed by canonical lowercase mode identifier.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mode_properties: BTreeMap<String, ModeProperties>,
}

/// Named elliptic curve definition (`kb/algorithms/curves.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CurveDef {
    /// Canonical lowercase curve ID (`secp256r1`, `x25519`, ...).
    pub id: String,
    /// Curve family (`NIST-P`, `SECG-K`, `Brainpool`, `Montgomery`, `Edwards`, ...).
    pub family: String,
    /// Canonical algorithm registry ID bound to OIDs referencing this curve.
    pub algorithm: String,
    /// Underlying field size in bits.
    pub field_bits: u16,
    /// Encoded key width in bits when distinct from `field_bits` (for example `256` on `x25519` and `ed25519`).
    #[serde(default)]
    pub key_bits: Option<u16>,
    /// Whether this curve is a named group with its own fixed key encoding rather than a bit-width-parameterized curve (for example Montgomery and Edwards curves).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named_group: Option<bool>,
    /// Classical security strength in bits.
    pub classical_bits: u16,
    /// NIST security level.
    #[serde(default)]
    pub nist_level: Option<NistQuantumLevel>,
    /// Quantum vulnerability specification.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::curve_quantum_schema")
    )]
    pub quantum: QuantumSpec,
    /// Associated ASN.1 curve OIDs.
    #[serde(default)]
    pub oids: Vec<Oid>,
    /// Protocol codepoints.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::curve_codepoints_schema")
    )]
    pub codepoints: Option<Codepoints>,
    /// Ecosystem spelling aliases (`P-256`, `prime256v1`, ...).
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Entry maturity.
    pub maturity: Maturity,
    /// Optional cryptographic hygiene status grounded in authoritative standards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_status: Option<SecurityStatus>,
    /// Authoritative citations.
    pub refs: Vec<String>,
}

/// Matcher pattern for an alias entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AliasMatch {
    /// Exact literal ecosystem spelling.
    Literal(String),
    /// Regular expression pattern matched against ecosystem spelling.
    Regex(String),
    /// Dotted ASN.1 OID.
    Oid(Oid),
    /// Glob/wildcard widened string-set pattern (e.g., `AES/*/NoPadding`).
    Pattern(String),
}

/// Parameter value bound by an alias rule (explicit or defaulted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged, deny_unknown_fields)]
pub enum AliasParamValue {
    /// Parameter value filled from a provider/library default.
    Defaulted {
        /// Implicitly selected scalar value.
        defaulted: YamlScalar,
    },
    /// Parameter value explicitly encoded in the spelling.
    Explicit(YamlScalar),
}

/// Target canonical algorithm and parameter bindings for an alias entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AliasTarget {
    /// Canonical registry algorithm ID.
    pub algorithm: String,
    /// Optional parameter set name.
    #[serde(default)]
    pub parameter_set: Option<String>,
    /// Resolved or defaulted parameter values.
    #[serde(default)]
    pub params: BTreeMap<String, AliasParamValue>,
    /// Explicit candidate bare canonical algorithm implications for widened pattern matches.
    #[serde(default)]
    pub candidates: Vec<Implies>,
    /// Marks partial/pattern aliases that resolve to [`AliasResolution::Pattern`].
    #[serde(default)]
    pub partial: bool,
}

/// Single alias mapping entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AliasEntry {
    /// Input matcher (`literal`, `regex`, `oid`, or `pattern`).
    #[serde(rename = "match")]
    pub matcher: AliasMatch,
    /// Canonical target algorithm and parameter bindings.
    pub to: AliasTarget,
    /// Attribution source when `defaulted` parameters are attached.
    #[serde(default)]
    pub default_source: Option<DefaultSource>,
    /// JCA services for which this spelling is established.
    #[serde(default)]
    pub services: Vec<String>,
    /// Algorithm-family overrides when the same name belongs to different services.
    #[serde(default)]
    pub service_algorithms: BTreeMap<String, String>,
    /// Provider whose omitted parameters this alias describes.
    #[serde(default)]
    pub default_provider: Option<String>,
    /// Service to which the provider defaults apply.
    #[serde(default)]
    pub default_service: Option<String>,
    /// Algorithm family before provider-dependent specialization.
    #[serde(default)]
    pub generic_algorithm: Option<String>,
    /// Optional per-entry maturity override.
    #[serde(default)]
    pub maturity: Option<Maturity>,
    /// Explanatory note.
    #[serde(default)]
    pub note: Option<String>,
    /// Authoritative citations.
    #[serde(default)]
    pub refs: Vec<String>,
}

/// Ecosystem alias table (`kb/algorithms/aliases/<ecosystem>.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AliasTable {
    /// Target ecosystem namespace.
    pub ecosystem: Ecosystem,
    /// Table maturity.
    pub maturity: Maturity,
    /// Alias entries evaluated in precedence order.
    pub entries: Vec<AliasEntry>,
}

/// Block-cipher mode behavioral properties declared in `algorithms/families.yaml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModeProperties {
    /// Whether this mode requires an initialization vector matching the single cipher block size.
    #[serde(default)]
    pub requires_block_iv: bool,
    /// Whether this mode provides integrated authenticated encryption (AEAD).
    #[serde(default)]
    pub authenticated: bool,
    /// Whether this mode processes padded full blocks.
    #[serde(default)]
    pub padded_block: bool,
}

/// Declarative ecosystem registry, alias fallback, language ordering, and PQ assumption metadata
/// (`algorithms/ecosystems.yaml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EcosystemsDef {
    /// Canonical ecosystem identifiers declared for alias resolution and validation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ecosystems: Vec<Ecosystem>,
    /// Ordered fallback alias ecosystems consulted when a direct lookup misses the primary ecosystem.
    #[serde(default)]
    pub fallbacks: BTreeMap<Ecosystem, Vec<Ecosystem>>,
    /// Canonical ordered alias ecosystems consulted per source language.
    #[serde(default)]
    pub languages: BTreeMap<String, Vec<Ecosystem>>,
    /// Mapping from canonical ecosystem or protocol identifier to sub-protocol aliases.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub protocol_aliases: BTreeMap<String, Vec<String>>,
    /// Post-quantum hardness assumption identifiers mapped to their ancestor prefix hierarchy.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pq_assumptions: BTreeMap<PqAssumption, Vec<String>>,
}

/// Result of resolving an ecosystem spelling via [`crate::Kb::resolve_alias`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AliasResolution {
    /// Spelling resolved deterministically to a canonical `calg`, parameter map, and optional
    /// defaulted parameter bindings.
    Resolved {
        /// Canonical pure `calg` identity.
        calg: Calg,
        /// All resolved parameters (explicit and defaulted) kept separate from [`Calg`].
        params: BTreeMap<String, ParamValue>,
        /// Parameters populated via provider/library defaults.
        defaulted: BTreeMap<ParamRole, ParamValue>,
    },
    /// Partial pattern spelling resolved to finite canonical candidate `calg`s.
    Pattern {
        /// Candidate canonical `calg` identifiers.
        candidates: Vec<Calg>,
    },
    /// Unrecognized spelling in this ecosystem.
    Unknown,
}

/// Detailed resolution of an X.509/PKIX ASN.1 [`Oid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidResolution {
    /// Canonical pure `calg` identity representing the OID semantics.
    pub calg: Calg,
    /// Canonical registry algorithm ID.
    pub algorithm: String,
    /// Optional resolved parameter set.
    pub parameter_set: Option<String>,
    /// Optional resolved curve ID (when the OID identifies an EC curve).
    pub curve: Option<String>,
    /// Parameter bindings implied by the OID (such as `curve` or parameter-set params).
    pub params: BTreeMap<String, ParamValue>,
}

/// Unique identifier for an API model (e.g. `java.jca.cipher`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModelId(pub String);

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ModelId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ModelId")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        crate::schema_gen::model_id_schema()
    }
}

impl ModelId {
    /// Wraps a model identifier string.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the identifier slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for ModelId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl FromStr for ModelId {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.to_owned()))
    }
}

impl fmt::Display for ModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Library metadata selector inside an [`ApiModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LibrarySelector {
    /// Language ecosystem (`java`, `python`, `go`, ...).
    pub ecosystem: ModelLanguage,
    /// Package URL prefix identifying the library (`pkg:generic/jdk`).
    pub purl: String,
    /// Optional semver requirement string (`>=8`, `>=21`, ...).
    #[serde(default)]
    pub versions: Option<String>,
    /// Package prefixes treated as internal implementation packages for this library.
    #[serde(default)]
    pub internal_packages: Vec<String>,
}

impl LibrarySelector {
    /// Returns `true` when `pkg` matches or lies beneath any prefix in `internal_packages`.
    ///
    /// Supports `.`, `::`, and `/` hierarchical boundaries.
    #[must_use]
    pub fn contains_package(&self, pkg: &str) -> bool {
        let pkg_norm = pkg.trim().replace('\\', "/");
        let pkg = pkg_norm.as_str();
        if pkg.is_empty() {
            return false;
        }
        self.internal_packages.iter().any(|raw_prefix| {
            let prefix_norm = raw_prefix.trim().replace('\\', "/");
            let prefix = prefix_norm
                .trim_end_matches('.')
                .trim_end_matches('/')
                .trim_end_matches("::");
            if prefix.is_empty() {
                return false;
            }
            if pkg == prefix {
                return true;
            }
            if pkg.strip_prefix(prefix).is_some_and(|rest| {
                rest.starts_with('.') || rest.starts_with('/') || rest.starts_with("::")
            }) {
                return true;
            }
            // Match C/filesystem paths where an internal tree root appears after a parent directory
            // segment (for example `"libsodium"` or `"src/libsodium"` in `"repo/src/libsodium/..."`).
            if !prefix.contains('.') && !prefix.contains("::") && pkg.contains('/') {
                let pkg_segs: Vec<&str> = pkg.split('/').filter(|s| !s.is_empty()).collect();
                let pfx_segs: Vec<&str> = prefix.split('/').filter(|s| !s.is_empty()).collect();
                if !pfx_segs.is_empty()
                    && pkg_segs
                        .windows(pfx_segs.len())
                        .any(|w| w == pfx_segs.as_slice())
                {
                    return true;
                }
            }
            false
        })
    }
}

/// Value representation declared for a symbolic macro or constant mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacroValueKind {
    /// Numeric integer value parsed from the constant's value string.
    Integer,
    /// Qualified symbol identifier retained after package resolution.
    Symbol,
    /// Raw source spelling retained verbatim.
    Text,
}

impl MacroValueKind {
    /// Parses a canonical wire identifier (`integer`, `symbol`, or `text`) via the enum's serde contract.
    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        serde_json::from_value(JsonValue::String(raw.trim().to_owned())).ok()
    }
}

/// Option-object property path bound to a closed semantic meaning on a call parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParamFieldBinding {
    /// Dotted property path inside the option object (for example `name` or `hash.name`).
    pub path: String,
    /// Closed semantic meaning extracted from the property at [`Self::path`].
    pub meaning: ParamMeaning,
}

/// Algorithm-selection source declared on a factory function, method, or type factory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SelectorSpec {
    /// Zero-based argument index supplying the algorithm selector for a dynamic factory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument: Option<usize>,
    /// Whether the called member name itself selects the algorithm.
    #[serde(default, skip_serializing_if = "is_false")]
    pub member_name: bool,
}

impl SelectorSpec {
    /// Returns `true` when at least one selection source (`argument` or `member_name`) is enabled.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.argument.is_some() || self.member_name
    }
}

/// Closed semantic value-kind classification for a modeled parameter or field.
///
/// Concrete language type names belong on `type` (`param_type` / `type_name`), not `kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// Descriptor/parameter-specification object whose properties configure an algorithm.
    DescriptorObject,
    /// Precomputed digest or hash output byte buffer.
    Digest,
    /// Constructor/factory callable returning a hash object.
    HashConstructor,
    /// Instantiated hash object passed to a consumer API.
    HashInstance,
    /// Cryptographic key material value.
    Key,
    /// Message authentication tag buffer or value.
    MacTag,
    /// Asymmetric private key value.
    PrivateKey,
    /// Cryptographic provider object or instance.
    ProviderObject,
    /// Subject public key info or public key value.
    SubjectPublicKey,
}

impl ValueKind {
    /// All valid semantic value-kind variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::DescriptorObject,
        Self::Digest,
        Self::HashConstructor,
        Self::HashInstance,
        Self::Key,
        Self::MacTag,
        Self::PrivateKey,
        Self::ProviderObject,
        Self::SubjectPublicKey,
    ];

    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DescriptorObject => "descriptor_object",
            Self::Digest => "digest",
            Self::HashConstructor => "hash_constructor",
            Self::HashInstance => "hash_instance",
            Self::Key => "key",
            Self::MacTag => "mac_tag",
            Self::PrivateKey => "private_key",
            Self::ProviderObject => "provider_object",
            Self::SubjectPublicKey => "subject_public_key",
        }
    }
}

impl fmt::Display for ValueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ValueKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown parameter/field value kind `{s}`"))
    }
}

/// Parameter meaning binding on a modeled API call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModelParamSpec {
    /// Zero-based positional argument index.
    #[serde(default)]
    pub index: Option<usize>,
    /// Keyword argument name.
    #[serde(default)]
    pub keyword: Option<String>,
    /// Closed semantic parameter meaning.
    pub meaning: ParamMeaning,
    /// Optional parser identifier (e.g. `jca_transformation`).
    #[serde(default)]
    pub parse: Option<String>,
    /// Optional semantic value kind hint (distinct from concrete language `type`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ValueKind>,
    /// Whether the parameter is optional in overloads.
    #[serde(default)]
    pub optional: bool,
    /// Enumeration mapping from integer/constant codes to operation/param strings.
    #[serde(default)]
    pub enum_map: BTreeMap<String, String>,
    /// Whether `enum_map` enumerates the complete set of valid selector literals for this parameter
    /// (`KnownInvalidAttempt` when a known constant literal falls outside `enum_map`).
    #[serde(default)]
    pub closed_enum: bool,
    /// Constant symbol bindings to integer/scalar values.
    #[serde(default)]
    pub constants: BTreeMap<String, YamlScalar>,
    /// Property-path bindings inside an option-object argument.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<ParamFieldBinding>,
    /// Optional declared concrete parameter type signature for target-typed lowering.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub param_type: Option<String>,
}

impl ModelParamSpec {
    /// Validates that at least one of `index` or `keyword` is provided.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.index.is_some() || self.keyword.is_some()
    }
}

/// Dynamic return contract resolved from a positional call argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DynamicReturnSpec {
    /// Zero-based positional argument index inspected for mapping.
    pub from_arg: usize,
    /// Mapping from resolved argument scalar/symbol values to return type or role names.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub map: BTreeMap<String, String>,
    /// Fallback return type or role when the argument is unresolved or absent from `map`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

/// Value-preserving return contract that copies a single positional argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CopyReturnSpec {
    /// Zero-based positional argument index copied to the return value.
    pub copy_of: usize,
}

/// Value-preserving return contract that merges positional object arguments left-to-right.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MergeReturnSpec {
    /// Ordered zero-based positional argument indices merged into the return value.
    pub merge_of: Vec<usize>,
}

/// Abstract return-value binding token (distinct from concrete language type names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReturnBinding {
    /// Output buffer carrying transformed data.
    DataOut,
    /// Output MAC or authentication tag value.
    MacTag,
    /// Fluent receiver instance (`this` / `self`).
    This,
    /// Cryptographic key object or material.
    Key,
    /// Digital signature output.
    Signature,
    /// Message authentication code value.
    Mac,
    /// Asymmetric private key object or bytes.
    PrivateKey,
    /// Asymmetric public key object or bytes.
    PublicKey,
    /// Shared secret produced by key agreement or decapsulation.
    SharedSecret,
    /// Encoded password hash output.
    PasswordHash,
    /// Stream reader handle.
    Reader,
    /// No return value (`void`).
    Void,
    /// Boolean status return value.
    Bool,
    /// Integer status or byte-count return value.
    Int,
}

impl ReturnBinding {
    /// All valid abstract return-binding tokens in schema order.
    pub const ALL: &'static [Self] = &[
        Self::DataOut,
        Self::MacTag,
        Self::This,
        Self::Key,
        Self::Signature,
        Self::Mac,
        Self::PrivateKey,
        Self::PublicKey,
        Self::SharedSecret,
        Self::PasswordHash,
        Self::Reader,
        Self::Void,
        Self::Bool,
        Self::Int,
    ];

    /// Canonical snake_case wire string for this return binding.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DataOut => "data_out",
            Self::MacTag => "mac_tag",
            Self::This => "this",
            Self::Key => "key",
            Self::Signature => "signature",
            Self::Mac => "mac",
            Self::PrivateKey => "private_key",
            Self::PublicKey => "public_key",
            Self::SharedSecret => "shared_secret",
            Self::PasswordHash => "password_hash",
            Self::Reader => "reader",
            Self::Void => "void",
            Self::Bool => "bool",
            Self::Int => "int",
        }
    }
}

impl fmt::Display for ReturnBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReturnBinding {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown return binding `{s}`"))
    }
}

/// Structured concrete return type descriptor (`{ type: "..." }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TypeReturnSpec {
    /// Concrete language type identifier returned by the call.
    #[serde(rename = "type")]
    pub type_name: String,
}

/// Structured abstract return binding descriptor (`{ binds: ... }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BindingReturnSpec {
    /// Abstract return binding token.
    pub binds: ReturnBinding,
}

/// Tagged/structured concrete type, abstract binding, argument-dependent, or value-preserving
/// return specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum ReturnSpec {
    /// Concrete language return type (`{ type: "hash.Hash" }`).
    Type(TypeReturnSpec),
    /// Abstract return binding (`{ binds: data_out }`).
    Binds(BindingReturnSpec),
    /// Argument-dependent dynamic return contract.
    Dynamic(DynamicReturnSpec),
    /// Return value copies a single positional argument.
    CopyOf(CopyReturnSpec),
    /// Return value merges multiple positional object arguments left-to-right.
    MergeOf(MergeReturnSpec),
}

impl ReturnSpec {
    /// Constructs a [`ReturnSpec::Type`] descriptor for a concrete type identifier.
    #[must_use]
    pub fn concrete_type(type_name: impl Into<String>) -> Self {
        Self::Type(TypeReturnSpec {
            type_name: type_name.into(),
        })
    }

    /// Constructs a [`ReturnSpec::Binds`] descriptor for an abstract return binding.
    #[must_use]
    pub const fn binding(binds: ReturnBinding) -> Self {
        Self::Binds(BindingReturnSpec { binds })
    }

    /// Returns the fixed return type or binding string if this specification is constant.
    #[must_use]
    pub fn as_fixed(&self) -> Option<&str> {
        match self {
            Self::Type(spec) => Some(spec.type_name.as_str()),
            Self::Binds(spec) => Some(spec.binds.as_str()),
            Self::Dynamic(_) | Self::CopyOf(_) | Self::MergeOf(_) => None,
        }
    }

    /// Returns the concrete return type name when declared as `{ type: "..." }`.
    #[must_use]
    pub fn as_type(&self) -> Option<&str> {
        match self {
            Self::Type(spec) => Some(spec.type_name.as_str()),
            Self::Binds(_) | Self::Dynamic(_) | Self::CopyOf(_) | Self::MergeOf(_) => None,
        }
    }

    /// Returns the abstract [`ReturnBinding`] when declared as `{ binds: ... }`.
    #[must_use]
    pub const fn as_binding(&self) -> Option<ReturnBinding> {
        match self {
            Self::Binds(spec) => Some(spec.binds),
            Self::Type(_) | Self::Dynamic(_) | Self::CopyOf(_) | Self::MergeOf(_) => None,
        }
    }

    /// Returns the copied argument index when this return specification declares `copy_of`.
    #[must_use]
    pub const fn copy_of(&self) -> Option<usize> {
        match self {
            Self::CopyOf(spec) => Some(spec.copy_of),
            Self::Type(_) | Self::Binds(_) | Self::Dynamic(_) | Self::MergeOf(_) => None,
        }
    }

    /// Returns the merged argument indices when this return specification declares `merge_of`.
    #[must_use]
    pub fn merge_of(&self) -> Option<&[usize]> {
        match self {
            Self::MergeOf(spec) => Some(spec.merge_of.as_slice()),
            Self::Type(_) | Self::Binds(_) | Self::Dynamic(_) | Self::CopyOf(_) => None,
        }
    }

    /// Resolves the return type/binding given an optional resolved argument value at `from_arg`.
    #[must_use]
    pub fn resolve(&self, arg_value: Option<&str>) -> Option<&str> {
        match self {
            Self::Type(spec) => Some(spec.type_name.as_str()),
            Self::Binds(spec) => Some(spec.binds.as_str()),
            Self::Dynamic(spec) => {
                if let Some(raw) = arg_value.map(str::trim).filter(|s| !s.is_empty()) {
                    if let Some(mapped) = spec.map.get(raw) {
                        return Some(mapped.as_str());
                    }
                    if let Some((_, mapped)) =
                        spec.map.iter().find(|(k, _)| k.eq_ignore_ascii_case(raw))
                    {
                        return Some(mapped.as_str());
                    }
                }
                spec.fallback.as_deref()
            }
            Self::CopyOf(_) | Self::MergeOf(_) => None,
        }
    }
}

/// Scalar or `null` literal matched by `when_arg` predicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum WhenArgValue {
    /// Explicit JSON/YAML `null` literal.
    Null,
    /// Boolean scalar.
    Bool(bool),
    /// Signed integer scalar.
    Int(i64),
    /// String scalar.
    String(String),
}

impl<'de> Deserialize<'de> for WhenArgValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = JsonValue::deserialize(deserializer)?;
        match value {
            JsonValue::Null => Ok(Self::Null),
            JsonValue::Bool(b) => Ok(Self::Bool(b)),
            JsonValue::Number(num) => {
                if let Some(i) = num.as_i64() {
                    Ok(Self::Int(i))
                } else if let Some(u) = num.as_u64().and_then(|v| i64::try_from(v).ok()) {
                    Ok(Self::Int(u))
                } else {
                    Ok(Self::String(num.to_string()))
                }
            }
            JsonValue::String(s) => Ok(Self::String(s)),
            other => Err(serde::de::Error::custom(format!(
                "when_arg predicate expected scalar or null, got {other}"
            ))),
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for WhenArgValue {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("whenArgScalar")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        crate::schema_gen::when_arg_scalar_schema()
    }
}

fn deserialize_present_when_arg_value<'de, D>(
    deserializer: D,
) -> Result<Option<WhenArgValue>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    WhenArgValue::deserialize(deserializer).map(Some)
}

/// Predicate matching a named field on an options-object argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WhenArgFieldEquals {
    /// Property name on the options object bound by `fieldSpec`.
    pub field: String,
    /// Expected scalar or `null` literal.
    pub value: WhenArgValue,
    /// When `true`, allows matching a bare scalar argument directly if no stored field exists.
    #[serde(default, skip_serializing_if = "is_false")]
    pub match_scalar: bool,
}

/// Overrides applied when a `when_arg` rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WhenArgThen {
    /// Override fixed operation kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<Operation>,
    /// Override canonical API call lifecycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<CallLifecycle>,
    /// Override implied bare canonical algorithm value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implies: Option<Implies>,
    /// Override candidate bare canonical algorithm values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implies_any: Vec<Implies>,
    /// Inherited fields explicitly cleared when this rule matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clear: Vec<ClearField>,
    /// Override return specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<ReturnSpec>,
    /// Override parameter specifications when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Vec<ModelParamSpec>>,
}

/// Ordered argument-condition override rule on a method, function, or factory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WhenArgRule {
    /// Zero-based positional argument index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// Keyword argument name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyword: Option<String>,
    /// Scalar equality predicate (including explicit `null`).
    #[serde(
        default,
        deserialize_with = "deserialize_present_when_arg_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub equals: Option<WhenArgValue>,
    /// Scalar set membership predicate.
    #[serde(default, rename = "in", skip_serializing_if = "Option::is_none")]
    pub in_values: Option<Vec<WhenArgValue>>,
    /// Case-insensitive substring membership predicate over resolved string/symbol arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains_any: Option<Vec<String>>,
    /// Case-insensitive prefix membership predicate over resolved string/symbol arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_with_any: Option<Vec<String>>,
    /// Argument type or KB producer `returns`/`role` tag membership predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg_type_in: Option<Vec<String>>,
    /// Argument omission predicate (`true` when absent/unpassed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted: Option<bool>,
    /// Options-object field equality predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_equals: Option<WhenArgFieldEquals>,
    /// Overrides applied when all predicates on this rule hold.
    pub then: WhenArgThen,
}

impl WhenArgRule {
    /// Returns `true` when at least one selector and at least one predicate are configured.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        (self.index.is_some() || self.keyword.is_some())
            && (self.equals.is_some()
                || self.in_values.is_some()
                || self
                    .contains_any
                    .as_ref()
                    .is_some_and(|v| !v.is_empty() && v.iter().all(|s| !s.is_empty()))
                || self
                    .starts_with_any
                    .as_ref()
                    .is_some_and(|v| !v.is_empty() && v.iter().all(|s| !s.is_empty()))
                || self.arg_type_in.is_some()
                || self.omitted.is_some()
                || self.field_equals.is_some())
    }
}

/// Factory call specification on an API type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FactoryEntry {
    /// Fully-qualified method signature or wildcard stem.
    pub symbol: String,
    /// Positional parameter bindings.
    #[serde(default)]
    pub params: Vec<ModelParamSpec>,
    /// Optional return binding (`this`, type FQN, or dynamic `{ from_arg, map, fallback }`).
    #[serde(default)]
    pub returns: Option<ReturnSpec>,
    /// Optional algorithm-selection source declared for this factory call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<SelectorSpec>,
    /// Optional explicit API call lifecycle.
    #[serde(default)]
    pub lifecycle: Option<CallLifecycle>,
    /// Optional key origin implied by this factory (`kms`, `hsm`, `negotiated`).
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::key_origin_schema")
    )]
    pub key_origin: Option<KeyOrigin>,
    /// Argument-conditioned overrides evaluated first-match-wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when_arg: Vec<WhenArgRule>,
    /// Generic type parameter bindings on this method or free function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_params: Vec<TypeParamSpec>,
    /// Secondary cryptographic operations emitted alongside the primary operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub companion_operations: Vec<CompanionOperationSpec>,
    /// Whether this method inherits an operation selected by its enclosing factory/constructor
    /// (for example via factory `when_arg` overrides) instead of using its static fallback.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inherit_factory_operation: bool,
    /// Anchoring mechanism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_kind: Option<qlens_core::ConfigurationAnchorKind>,
    /// Optional fixed operation kind implied by invoking this factory directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<Operation>,
    /// Optional implied bare canonical algorithm value on this factory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implies: Option<Implies>,
    /// Optional serialized format classification overriding the enclosing type or model default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_format: Option<qlens_core::StoredFormat>,
}

/// A public API that performs an operation when it consumes this function's return value.
/// With no argument index, the return value must be the method receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ReturnConsumer {
    /// Fixed terminal operation at the consuming call.
    pub operation: Operation,
    /// Optional explicit call lifecycle override (e.g., `update` for streaming writes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<CallLifecycle>,
    /// Index of the consumed argument for free functions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument: Option<usize>,
    /// Output buffer whose known zero length prevents a read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_buffer: Option<usize>,
    /// Requested minimum read length, when supplied by the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<usize>,
}

/// Cumulative configuration calls required on the same receiver before an operation can emit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EmissionPrerequisites {
    /// Every listed configuration call must have occurred on the receiver.
    pub all_calls: Vec<String>,
    /// No listed configuration call may have occurred on the receiver.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_calls: Vec<String>,
}

/// Serde `skip_serializing_if` predicate returning `true` when `value` is `false`.
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Serde default helper returning `true`.
const fn default_true() -> bool {
    true
}

/// Serde `skip_serializing_if` predicate returning `true` when `value` is `true`.
const fn is_true(value: &bool) -> bool {
    *value
}

/// Secondary cryptographic operation declared alongside a method or function's primary
/// operation (for example `encapsulate` alongside `encrypt` on single-shot HPKE sealing).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CompanionOperationSpec {
    /// Fixed operation kind implied by this companion operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<Operation>,
    /// Optional explicit API call lifecycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<CallLifecycle>,
    /// Optional implied bare canonical algorithm value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implies: Option<Implies>,
    /// Candidate bare canonical algorithm values implied when multiple algorithms are possible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implies_any: Vec<Implies>,
    /// Generic type parameter bindings specific to this companion operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_params: Vec<TypeParamSpec>,
    /// Argument-conditioned overrides evaluated first-match-wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when_arg: Vec<WhenArgRule>,
}

/// Grouped streaming-combiner or accumulator hints consumed by analyzer passes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CombinerHints {
    /// Optional combiner or streaming accumulator phase performed by this call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<CombinerPhase>,
    /// Optional positional input descriptors absorbed or combined by a combiner method.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<CombinerInput>,
    /// Optional zero-based destination buffer argument index written by a combiner method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_arg: Option<usize>,
    /// Optional pair of zero-based `(offset, len)` argument indices for combiner input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset_len_args: Option<[usize; 2]>,
    /// Whether the combiner method clears or overwrites the destination buffer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub clears_dest: bool,
    /// Optional receiver key field name consulted by a keyed combiner method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_field: Option<String>,
    /// Whether the combiner method reads key material stored on the receiver instance.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reads_receiver_key: bool,
}

impl CombinerHints {
    /// Returns `true` when all combiner hint fields are at their empty/default values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.phase.is_none()
            && self.inputs.is_empty()
            && self.dest_arg.is_none()
            && self.offset_len_args.is_none()
            && !self.clears_dest
            && self.key_field.is_none()
            && !self.reads_receiver_key
    }
}

/// Optional analyzer hints on a modeled method, free function, or [`ModelEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MethodHints {
    /// Whether calling this method mutates receiver cryptographic configuration state tracked
    /// across setup epochs (`Some(false)` preserves those properties; `Some(true)` modifies them;
    /// `None` is unspecified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutates_receiver: Option<bool>,
    /// Whether calls matching this entry are emitted in call-inventory views.
    /// Defaults to `true`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub call_inventory: bool,
    /// Optional grouped combiner or streaming accumulator hints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub combiner: Option<CombinerHints>,
    /// Whether this method performs a fluent builder chaining step returning a builder instance.
    #[serde(default, skip_serializing_if = "is_false")]
    pub chainable_builder_step: bool,
    /// Whether this call suppresses receiver-origin propagation for downstream operations.
    #[serde(default, skip_serializing_if = "is_false")]
    pub suppress_receiver_origin: bool,
    /// Whether consolidation anchors this call's span on its first argument.
    #[serde(default, skip_serializing_if = "is_false")]
    pub consolidate_first_arg_span: bool,
}

impl Default for MethodHints {
    fn default() -> Self {
        Self {
            mutates_receiver: None,
            call_inventory: true,
            combiner: None,
            chainable_builder_step: false,
            suppress_receiver_origin: false,
            consolidate_first_arg_span: false,
        }
    }
}

impl MethodHints {
    /// Returns `true` when all hint fields are at their default values (`call_inventory: true`,
    /// all optional hints unset).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mutates_receiver.is_none()
            && self.call_inventory
            && self.combiner.is_none()
            && !self.chainable_builder_step
            && !self.suppress_receiver_origin
            && !self.consolidate_first_arg_span
    }
}

/// Optional analyzer hints on a modeled API type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TypeHints {
    /// Typestate finite-state machine used for lifecycle transitions and ordering checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typestate: Option<TypestateSpec>,
    /// Whether single-operation sites on this type are eligible for consolidation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub single_op_consolidatable: bool,
}

impl TypeHints {
    /// Returns `true` when all type-level hint fields are at their empty/default values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.typestate.is_none() && !self.single_op_consolidatable
    }
}

/// Method specification inside an API type model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MethodModel {
    /// Matching fully-qualified signatures or wildcard stems (`pkg.Type.method(*)`).
    pub symbols: Vec<String>,
    /// Positional parameter bindings.
    #[serde(default)]
    pub params: Vec<ModelParamSpec>,
    /// Additional source-proven setup requirements for an operation-emitting transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emits_when: Option<EmissionPrerequisites>,
    /// Optional return binding, modeled return type, or dynamic `{ from_arg, map, fallback }` contract.
    #[serde(default)]
    pub returns: Option<ReturnSpec>,
    /// Optional algorithm-selection source declared for this factory call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<SelectorSpec>,
    /// Operation configured on the typed return value of a factory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns_operation: Option<Operation>,
    /// Go public interface methods or free functions acting on this exact producer's return.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub return_consumers: BTreeMap<String, ReturnConsumer>,
    /// Existing key field returned directly by this zero-argument method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns_key_field: Option<String>,
    /// Optional implied bare canonical algorithm value.
    #[serde(default)]
    pub implies: Option<Implies>,
    /// Candidate bare canonical algorithm values implied when multiple algorithms are possible.
    #[serde(default)]
    pub implies_any: Vec<Implies>,
    /// Optional fixed operation kind implied by calling this method.
    #[serde(default)]
    pub operation: Option<Operation>,
    /// Receiver initialization modes in which this terminal may run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_opmodes: Vec<Operation>,
    /// Optional explicit API call lifecycle.
    #[serde(default)]
    pub lifecycle: Option<CallLifecycle>,
    /// Starts a fresh cryptographic setup epoch, discarding prior configuration.
    /// Cumulative setters leave this false even when their call role is configure.
    #[serde(default)]
    pub reinitializes: bool,
    /// Optional key origin implied by calling this method (`kms`, `hsm`, `negotiated`).
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::key_origin_schema")
    )]
    pub key_origin: Option<KeyOrigin>,
    /// Whether this entry emits a default-configured usage even when called with no explicit arguments.
    #[serde(default)]
    pub implicit: bool,
    /// Hygiene observation rules attached to this method or function entry.
    #[serde(default)]
    pub observations: Vec<ObservationRule>,
    /// Argument-conditioned overrides evaluated first-match-wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when_arg: Vec<WhenArgRule>,
    /// Generic type parameter bindings on this method or free function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_params: Vec<TypeParamSpec>,
    /// Secondary cryptographic operations emitted alongside the primary operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub companion_operations: Vec<CompanionOperationSpec>,
    /// Whether this method inherits an operation selected by its enclosing factory/constructor
    /// (for example via factory `when_arg` overrides) instead of using its static fallback.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inherit_factory_operation: bool,
    /// Anchoring mechanism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_kind: Option<qlens_core::ConfigurationAnchorKind>,
    /// Optional serialized format classification overriding the enclosing model default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_format: Option<qlens_core::StoredFormat>,
    /// Whether this method registers callback or method-reference handlers in a registry.
    #[serde(default, skip_serializing_if = "is_false")]
    pub registration_callback: bool,
    /// Whether this method mutates or derives entries in a keyset builder or handle.
    #[serde(default, skip_serializing_if = "is_false")]
    pub keyset_mutator: bool,
    /// Optional usage consolidation classification overriding any enclosing type default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consolidate_kind: Option<ConsolidateKind>,
    /// Whether this call spawns a child handle derived from the receiver state.
    #[serde(default, skip_serializing_if = "is_false")]
    pub spawns_child_handle: bool,
    /// Whether this call inherits the algorithm configured on its receiver instance.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inherits_receiver_algorithm: bool,
    /// Whether this call consumes a cryptographic configuration object.
    #[serde(default, skip_serializing_if = "is_false")]
    pub config_consumer: bool,
    /// Optional analyzer hints scoped under `hints:`.
    #[serde(default, skip_serializing_if = "MethodHints::is_empty")]
    pub hints: MethodHints,
}

impl MethodModel {
    /// Returns the declared `mutates_receiver` hint, if any.
    #[must_use]
    pub const fn mutates_receiver(&self) -> Option<bool> {
        self.hints.mutates_receiver
    }

    /// Returns whether calls matching this entry are emitted in call-inventory views.
    #[must_use]
    pub const fn call_inventory(&self) -> bool {
        self.hints.call_inventory
    }

    /// Returns the grouped combiner hints, if declared.
    #[must_use]
    pub const fn combiner(&self) -> Option<&CombinerHints> {
        self.hints.combiner.as_ref()
    }

    /// Returns the declared combiner phase, if any.
    #[must_use]
    pub fn combiner_phase(&self) -> Option<CombinerPhase> {
        self.hints.combiner.as_ref()?.phase
    }

    /// Returns the declared combiner destination buffer argument index, if any.
    #[must_use]
    pub fn combiner_dest_arg(&self) -> Option<usize> {
        self.hints.combiner.as_ref()?.dest_arg
    }

    /// Returns whether this combiner clears or overwrites its destination buffer.
    #[must_use]
    pub fn combiner_clears_dest(&self) -> bool {
        self.hints
            .combiner
            .as_ref()
            .is_some_and(|combiner| combiner.clears_dest)
    }

    /// Returns the declared positional combiner inputs, if any.
    #[must_use]
    pub fn combiner_inputs(&self) -> &[CombinerInput] {
        self.hints
            .combiner
            .as_ref()
            .map_or(&[], |combiner| combiner.inputs.as_slice())
    }

    /// Returns the declared `(offset, len)` argument index pair, if any.
    #[must_use]
    pub fn combiner_offset_len_args(&self) -> Option<[usize; 2]> {
        self.hints.combiner.as_ref()?.offset_len_args
    }

    /// Returns the declared combiner receiver key field name, if any.
    #[must_use]
    pub fn combiner_key_field(&self) -> Option<&str> {
        self.hints.combiner.as_ref()?.key_field.as_deref()
    }

    /// Returns whether this combiner reads key material stored on the receiver instance.
    #[must_use]
    pub fn combiner_reads_receiver_key(&self) -> bool {
        self.hints
            .combiner
            .as_ref()
            .is_some_and(|combiner| combiner.reads_receiver_key)
    }

    /// Returns whether this method is a chainable fluent builder step.
    #[must_use]
    pub const fn chainable_builder_step(&self) -> bool {
        self.hints.chainable_builder_step
    }

    /// Returns whether this call suppresses receiver-origin propagation.
    #[must_use]
    pub const fn suppress_receiver_origin(&self) -> bool {
        self.hints.suppress_receiver_origin
    }

    /// Returns whether consolidation anchors this call's span on its first argument.
    #[must_use]
    pub const fn consolidate_first_arg_span(&self) -> bool {
        self.hints.consolidate_first_arg_span
    }
}

/// Typestate transition rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum StateSet {
    /// Single source state.
    Single(String),
    /// Set of allowed source states.
    Many(Vec<String>),
}

/// Side effect emitted when a typestate transition runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TypestateEffect {
    /// Emits a cryptographic usage operation fact.
    Operation,
}

/// Destination state of a typestate transition edge.
///
/// Separates the lifecycle-significant `updated` target from arbitrary named automaton states.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypestateTarget {
    /// Streaming/incremental update state (`"updated"`).
    Updated,
    /// Named automaton state identifier.
    State(String),
}

impl TypestateTarget {
    /// Returns the wire state name slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Updated => "updated",
            Self::State(name) => name.as_str(),
        }
    }

    /// Returns `true` when this transition targets the streaming `updated` state.
    #[must_use]
    pub const fn is_updated(&self) -> bool {
        matches!(self, Self::Updated)
    }
}

impl fmt::Display for TypestateTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TypestateTarget {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "updated" {
            Ok(Self::Updated)
        } else {
            Ok(Self::State(s.to_owned()))
        }
    }
}

impl PartialEq<&str> for TypestateTarget {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for TypestateTarget {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<TypestateTarget> for String {
    fn eq(&self, other: &TypestateTarget) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Serialize for TypestateTarget {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TypestateTarget {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if raw.is_empty() {
            return Err(serde::de::Error::custom(
                "typestate transition target must not be empty",
            ));
        }
        Ok(if raw == "updated" {
            Self::Updated
        } else {
            Self::State(raw)
        })
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for TypestateTarget {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("typestateTarget")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        crate::schema_gen::typestate_target_schema()
    }
}

/// Single transition edge in a type's typestate automaton.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TypestateTransition {
    /// Allowed pre-transition state(s).
    pub from: StateSet,
    /// Method call name (`init`, `doFinal`, ...).
    pub call: String,
    /// Post-transition state.
    pub to: TypestateTarget,
    /// Optional emission trigger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emits: Option<TypestateEffect>,
    /// Optional explicit API call lifecycle.
    #[serde(default)]
    pub lifecycle: Option<CallLifecycle>,
}

/// Typestate finite automaton for a stateful crypto API object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TypestateSpec {
    /// Valid typestate names.
    pub states: Vec<String>,
    /// Allowed method call transitions.
    pub transitions: Vec<TypestateTransition>,
}

/// Source supplying the operation kind for [`OperationFrom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperationKindSource {
    /// Inherits the operation selected by the factory that created this object.
    CreatorOperation,
    /// Reads the operation selector from a modeled parameter meaning.
    Param(ParamMeaning),
}

impl OperationKindSource {
    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CreatorOperation => "creator_operation",
            Self::Param(meaning) => meaning.as_str(),
        }
    }
}

impl fmt::Display for OperationKindSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OperationKindSource {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "creator_operation" {
            Ok(Self::CreatorOperation)
        } else {
            ParamMeaning::from_str(s).map(Self::Param)
        }
    }
}

impl Serialize for OperationKindSource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for OperationKindSource {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for OperationKindSource {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("operationKindSource")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        crate::schema_gen::operation_kind_source_schema(generator)
    }
}

/// Dynamic operation and parameter assembly bindings for a modeled type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OperationFrom {
    /// Parameter meaning providing the operation kind, or `creator_operation` for a typed return value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_from: Option<OperationKindSource>,
    /// Parameter meaning providing the algorithm spelling (`transformation`, `algorithm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_from: Option<ParamMeaning>,
    /// Parameter meaning providing the key binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_from: Option<ParamMeaning>,
    /// Additional parameter meanings merged into usage parameters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params_from: Vec<ParamMeaning>,
}

/// Declarative `when` predicate map on an [`ObservationRule`].
pub type ObservationWhen = BTreeMap<String, JsonValue>;

/// Declarative observation predicate attached to a type model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ObservationRule {
    /// Canonical observation ID (`mode_defaulted`, `static_iv`, `nonce_reuse`, ...).
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::observation_rule_id_schema")
    )]
    pub id: String,
    /// Structured predicate fields evaluated by the engine.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::observation_when_schema")
    )]
    pub when: ObservationWhen,
}

/// Struct, class, or option-object field meaning binding on a modeled type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FieldSpec {
    /// Closed semantic parameter meaning.
    pub meaning: ParamMeaning,
    /// Optional parser identifier.
    #[serde(default)]
    pub parse: Option<String>,
    /// Optional semantic value kind hint (distinct from concrete language `type`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ValueKind>,
    /// Whether the field is optional.
    #[serde(default)]
    pub optional: bool,
    /// Enumeration mapping from integer/constant codes to operation/param strings.
    #[serde(default)]
    pub enum_map: BTreeMap<String, String>,
    /// Whether `enum_map` enumerates the complete set of valid selector literals for this parameter
    /// (`KnownInvalidAttempt` when a known constant literal falls outside `enum_map`).
    #[serde(default)]
    pub closed_enum: bool,
    /// Constant symbol bindings to integer/scalar values.
    #[serde(default)]
    pub constants: BTreeMap<String, YamlScalar>,
    /// Optional modeled type name for typed field-access propagation.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
}

/// Generic type-parameter meaning binding on a modeled type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TypeParamSpec {
    /// Zero-based generic parameter position.
    pub position: usize,
    /// Closed semantic parameter meaning (`hash`, `algorithm`, ...).
    pub meaning: ParamMeaning,
    /// Optional parser identifier.
    #[serde(default)]
    pub parse: Option<String>,
    /// Enumeration mapping from type names to canonical parameter values.
    #[serde(default)]
    pub enum_map: BTreeMap<String, String>,
}

/// Stateful API type model (`javax.crypto.Cipher`, `java.security.Signature`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TypeModel {
    /// Factory calls producing instances of this type.
    #[serde(default)]
    pub factory: Vec<FactoryEntry>,
    /// Instance or static methods on this type.
    #[serde(default)]
    pub methods: BTreeMap<String, MethodModel>,
    /// Struct, property, or option-object fields on this type.
    #[serde(default)]
    pub fields: BTreeMap<String, FieldSpec>,
    /// Implied bare canonical algorithm value when constructing or calling methods on this type.
    #[serde(default)]
    pub implies: Option<Implies>,
    /// Candidate bare canonical algorithm values implied when constructing or calling methods on this type.
    #[serde(default)]
    pub implies_any: Vec<Implies>,
    /// Generic type parameter bindings.
    #[serde(default)]
    pub type_params: Vec<TypeParamSpec>,
    /// Static operation emitted by this type.
    #[serde(default)]
    pub operation: Option<Operation>,
    /// Dynamic operation and parameter assembly bindings.
    #[serde(default)]
    pub operation_from: Option<OperationFrom>,
    /// Default API call lifecycle inherited by constructors and members without explicit lifecycles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_lifecycle: Option<CallLifecycle>,
    /// Element type yielded by enumerating or indexing a modeled collection type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_type: Option<String>,
    /// Base types or interfaces whose modeled methods this type inherits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    /// Whether instances of this type are stateful data-processing engines (such as ciphers, MACs, signatures, or message digests) rather than generators or key containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful_engine: Option<bool>,
    /// Whether instances of this type act as virtual wrapper types delegating cryptographic work.
    #[serde(default, skip_serializing_if = "is_false")]
    pub virtual_wrapper: bool,
    /// Whether instances of this type represent cryptographic key objects.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_object: bool,
    /// Optional usage consolidation classification for sites on this type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consolidate_kind: Option<ConsolidateKind>,
    /// Whether instances of this type consume a cryptographic configuration object.
    #[serde(default, skip_serializing_if = "is_false")]
    pub config_consumer: bool,
    /// Optional serialized format classification overriding the enclosing model default for
    /// constructors, factories, and methods declared on this type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_format: Option<qlens_core::StoredFormat>,
    /// Named static constant or enum member bindings to scalar values on this type (for example numeric bitmasks or canonical member identifiers).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub constants: BTreeMap<String, YamlScalar>,
    /// Hygiene observation rules.
    #[serde(default)]
    pub observations: Vec<ObservationRule>,
    /// Optional analyzer hints scoped under `hints:`.
    #[serde(default, skip_serializing_if = "TypeHints::is_empty")]
    pub hints: TypeHints,
}

impl TypeModel {
    /// Returns the type's declared typestate finite-state machine, if any.
    #[must_use]
    pub const fn typestate(&self) -> Option<&TypestateSpec> {
        self.hints.typestate.as_ref()
    }

    /// Returns whether single-operation sites on this type are eligible for consolidation.
    #[must_use]
    pub const fn single_op_consolidatable(&self) -> bool {
        self.hints.single_op_consolidatable
    }

    /// Whether this exact method reads a modeled key field without a lifecycle transition.
    #[must_use]
    pub fn is_key_field_accessor(&self, owner: &str, name: &str) -> bool {
        let Some(method) = self.methods.get(name) else {
            return false;
        };
        let Some(field) = method
            .returns_key_field
            .as_ref()
            .and_then(|name| self.fields.get(name))
        else {
            return false;
        };
        let signature = format!("{owner}.{name}()");
        matches!(
            field.meaning,
            ParamMeaning::Key | ParamMeaning::PublicKey | ParamMeaning::PrivateKey
        ) && field.type_name.as_deref().is_some_and(|ty| {
            !ty.trim().is_empty()
                && Some(ty) == method.returns.as_ref().and_then(ReturnSpec::as_type)
        }) && method.symbols.as_slice() == [signature]
            && method.lifecycle == Some(CallLifecycle::Unknown)
            && method.params.is_empty()
            && method.operation.is_none()
            && method.implies.is_none()
            && method.implies_any.is_empty()
            && method.key_origin.is_none()
            && !method.reinitializes
            && !method.implicit
            && method.type_params.is_empty()
            && method.companion_operations.is_empty()
            && !method.inherit_factory_operation
            && !self
                .typestate()
                .is_some_and(|states| states.transitions.iter().any(|step| step.call == name))
    }

    /// Whether this type declares at least one fluent `{ binds: this }` setter/builder method.
    #[must_use]
    pub fn has_fluent_builder_methods(&self) -> bool {
        self.methods.values().any(|m| {
            m.returns.as_ref().and_then(ReturnSpec::as_binding) == Some(ReturnBinding::This)
        })
    }

    /// Whether calling this method can emit a usage under the declared typestate.
    #[must_use]
    pub fn emits_operation_at(&self, method: &str) -> bool {
        self.typestate().is_some_and(|states| {
            states
                .transitions
                .iter()
                .any(|step| step.call == method && step.emits == Some(TypestateEffect::Operation))
        })
    }

    /// Operation inherited by a proven return value of the given interface type.
    #[must_use]
    pub fn returned_operation(&self, method: &str, return_type: &str) -> Option<Operation> {
        let producer = self.methods.get(method)?;
        if producer.symbols.is_empty()
            || producer.returns.as_ref().and_then(ReturnSpec::as_fixed) != Some(return_type)
            || producer.lifecycle != Some(CallLifecycle::Factory)
            || producer.operation.is_some()
            || !self.typestate().is_some_and(|ts| {
                ts.transitions
                    .iter()
                    .any(|tr| tr.call == method && tr.emits.is_none())
            })
        {
            return None;
        }
        producer
            .returns_operation
            .filter(|op| *op != Operation::Unknown)
    }
}

/// Parameter string parser definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserSpec {
    /// Field delimiter (e.g. `"/"`).
    pub split: String,
    /// Ordered field roles extracted from split segments.
    pub fields: Vec<String>,
    /// Alias table path used to resolve extracted fields (`aliases/jca.yaml`).
    pub resolve_via: String,
    /// Per-field lowercase spelling aliases (`padding`, `algorithm`, etc.).
    #[serde(default)]
    pub segment_aliases: BTreeMap<String, BTreeMap<String, String>>,
    /// Separator before a trailing numeric key-size suffix (`"_"`).
    #[serde(default)]
    pub size_suffix_separator: Option<String>,
    /// Wildcard segment placeholder yielding partial `Pattern` results (`"*"`).
    #[serde(default)]
    pub wildcard_token: Option<String>,
    /// Per-field lowercase values omitted from parsed `Calg` parameters (`mode: ["none"]`).
    #[serde(default)]
    pub ignore_values: BTreeMap<String, Vec<String>>,
}

/// Pinned upstream source reference verifying an [`ApiModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModelTestCase {
    /// Upstream GitHub repository URL.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^https://github\.com/[\w.-]+/[\w.-]+$"))
    )]
    pub repo: String,
    /// Full 40-character lowercase hex commit SHA.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-f]{40}$")))]
    pub commit: String,
    /// Path inside the repository.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub path: String,
    /// Inclusive 1-based line span (for example `L134-L134`).
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^L[1-9]\d*-L[1-9]\d*$"))
    )]
    pub span: String,
    /// SHA-256 digest of the pinned upstream source file (`sha256:<64 hex>`).
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^sha256:[0-9a-f]{64}$"))
    )]
    pub source_sha256: String,
    /// Expected matching API symbol.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub symbol: String,
    /// Expected operation kind.
    pub expected_operation: Operation,
    /// Expected bare canonical algorithm implication.
    #[serde(default)]
    pub expected_algorithm: Option<Implies>,
    /// Expected extracted parameter values.
    #[serde(default)]
    pub expected_params: BTreeMap<String, YamlScalar>,
}

/// Complete API model definition loaded from `kb/models/**/*.yaml` or `models.files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ApiModel {
    /// Unique dotted model ID (`java.jca.cipher`).
    pub model: ModelId,
    /// Target library and version constraint.
    pub library: LibrarySelector,
    /// Python module whose imported binding must own a modeled free function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_module: Option<String>,
    /// Model maturity.
    pub maturity: Maturity,
    /// Object-oriented type models keyed by fully-qualified class name.
    #[serde(default)]
    pub types: BTreeMap<String, TypeModel>,
    /// Free-function models keyed by logical name.
    #[serde(default)]
    pub functions: BTreeMap<String, MethodModel>,
    /// Model-wide hygiene observation rules.
    #[serde(default)]
    pub observations: Vec<ObservationRule>,
    /// Reusable parameter string parsers.
    #[serde(default)]
    pub parsers: BTreeMap<String, ParserSpec>,
    /// Direct symbol -> bare canonical algorithm implications.
    #[serde(default)]
    pub implies: BTreeMap<String, Implies>,
    /// Direct symbol -> candidate bare canonical algorithm implications.
    #[serde(default)]
    pub implies_any: BTreeMap<String, Vec<Implies>>,
    /// Flat module specifier alias map for this model's ecosystem.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub module_aliases: BTreeMap<String, String>,
    /// Optional default root module alias exported by a JavaScript/TypeScript model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_root: Option<String>,
    /// Priority used to rank competing models declaring the same short package name (higher wins; defaults to 0).
    #[serde(default)]
    pub precedence: i32,
    /// Short alias identifiers excluded when seeding unimported short aliases for this model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_unimported_short_aliases: Vec<String>,
    /// Whether this model seeds unimported short type or module aliases during indexing.
    /// Defaults to `true`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub seed_unimported_shorts: bool,
    /// Default serialized format classification for operations emitted by this model (for example
    /// [`qlens_core::StoredFormat::Identified`] for self-describing token or message envelopes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_format: Option<qlens_core::StoredFormat>,
    /// Real open-source call-site test references.
    #[serde(default)]
    pub tests: Vec<ModelTestCase>,
    /// Authoritative citations.
    #[serde(default)]
    pub refs: Vec<String>,
}

/// Role of a symbol match returned by [`crate::Kb::models_for_symbol`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelCallKind {
    /// Factory / constructor call.
    Factory,
    /// Method on a modeled type.
    Method,
    /// Free/static function model entry.
    Function,
}

/// Indexed symbol binding returned by [`crate::Kb::models_for_symbol`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelEntry {
    /// Owning model ID.
    pub model_id: ModelId,
    /// Owning library selector (including optional semver constraint).
    pub library: LibrarySelector,
    /// Owning type name when part of `types`, or `None` for free functions.
    pub type_name: Option<String>,
    /// Factory/method/function logical name.
    pub call_name: String,
    /// Kind of call (`factory`, `method`, `function`).
    pub call_kind: ModelCallKind,
    /// Exact or wildcard symbol pattern in the KB.
    pub symbol_pattern: String,
    /// Parameter specifications on this call.
    pub params: Vec<ModelParamSpec>,
    /// Return role or fixed return type FQN, if constant.
    pub returns: Option<String>,
    /// Full return specification (fixed string or dynamic `{ from_arg, map, fallback }`).
    pub returns_spec: Option<ReturnSpec>,
    /// Optional algorithm-selection source for a factory call.
    pub selector: Option<SelectorSpec>,
    /// Fixed operation kind if any.
    pub operation: Option<Operation>,
    /// Implied algorithm if any.
    pub implies: Option<Implies>,
    /// Candidate implied algorithms when multiple algorithms are possible.
    pub implies_any: Vec<Implies>,
    /// Canonical API call lifecycle.
    pub lifecycle: Option<CallLifecycle>,
    /// Argument-conditioned overrides evaluated by callers.
    pub when_arg: Vec<WhenArgRule>,
    /// Anchoring mechanism when this factory constructs an incomplete configuration.
    pub anchor_kind: Option<qlens_core::ConfigurationAnchorKind>,
    /// Optional serialized format classification for operations emitted by this entry.
    pub stored_format: Option<qlens_core::StoredFormat>,
    /// Whether this entry registers callback or method-reference handlers in a registry.
    pub registration_callback: bool,
    /// Whether this entry mutates or derives entries in a keyset builder or handle.
    pub keyset_mutator: bool,
    /// Optional usage consolidation classification for this entry.
    pub consolidate_kind: Option<ConsolidateKind>,
    /// Whether this entry spawns a child handle derived from the receiver state.
    pub spawns_child_handle: bool,
    /// Whether this entry inherits the algorithm configured on its receiver instance.
    pub inherits_receiver_algorithm: bool,
    /// Whether this entry consumes a cryptographic configuration object.
    pub config_consumer: bool,
    /// Optional analyzer hints scoped under `hints:`.
    pub hints: MethodHints,
}

impl ModelEntry {
    /// Returns the grouped combiner hints, if declared.
    #[must_use]
    pub const fn combiner(&self) -> Option<&CombinerHints> {
        self.hints.combiner.as_ref()
    }

    /// Returns the declared combiner phase, if any.
    #[must_use]
    pub fn combiner_phase(&self) -> Option<CombinerPhase> {
        self.hints.combiner.as_ref()?.phase
    }

    /// Returns the declared positional combiner inputs, if any.
    #[must_use]
    pub fn combiner_inputs(&self) -> &[CombinerInput] {
        self.hints
            .combiner
            .as_ref()
            .map_or(&[], |combiner| combiner.inputs.as_slice())
    }

    /// Returns the declared combiner destination buffer argument index, if any.
    #[must_use]
    pub fn combiner_dest_arg(&self) -> Option<usize> {
        self.hints.combiner.as_ref()?.dest_arg
    }

    /// Returns the declared `(offset, len)` argument index pair, if any.
    #[must_use]
    pub fn combiner_offset_len_args(&self) -> Option<[usize; 2]> {
        self.hints.combiner.as_ref()?.offset_len_args
    }

    /// Returns whether this combiner clears or overwrites its destination buffer.
    #[must_use]
    pub fn combiner_clears_dest(&self) -> bool {
        self.hints
            .combiner
            .as_ref()
            .is_some_and(|combiner| combiner.clears_dest)
    }

    /// Returns the declared combiner receiver key field name, if any.
    #[must_use]
    pub fn combiner_key_field(&self) -> Option<&str> {
        self.hints.combiner.as_ref()?.key_field.as_deref()
    }

    /// Returns whether this combiner reads key material stored on the receiver instance.
    #[must_use]
    pub fn combiner_reads_receiver_key(&self) -> bool {
        self.hints
            .combiner
            .as_ref()
            .is_some_and(|combiner| combiner.reads_receiver_key)
    }

    /// Returns the declared `mutates_receiver` hint, if any.
    #[must_use]
    pub const fn mutates_receiver(&self) -> Option<bool> {
        self.hints.mutates_receiver
    }

    /// Returns whether calls matching this entry are emitted in call-inventory views.
    #[must_use]
    pub const fn call_inventory(&self) -> bool {
        self.hints.call_inventory
    }

    /// Returns whether this entry performs a chainable fluent builder step.
    #[must_use]
    pub const fn chainable_builder_step(&self) -> bool {
        self.hints.chainable_builder_step
    }

    /// Returns whether this entry suppresses receiver-origin propagation.
    #[must_use]
    pub const fn suppress_receiver_origin(&self) -> bool {
        self.hints.suppress_receiver_origin
    }

    /// Returns whether consolidation anchors this entry's span on its first argument.
    #[must_use]
    pub const fn consolidate_first_arg_span(&self) -> bool {
        self.hints.consolidate_first_arg_span
    }

    /// Builds a synthetic constructor entry for `type_name` without copying fields from another entry.
    ///
    /// Leaves `when_arg`, `implies_any`, `anchor_kind`, `hints`,
    /// `registration_callback`, `keyset_mutator`, and consolidation flags at their empty defaults,
    /// sets `returns_spec` to `ReturnSpec::binding(ReturnBinding::This)` matching `returns: Some("this")`,
    /// inherits `type_model.stored_format.or(model.stored_format)`, and derives `lifecycle` once
    /// from `type_model`.
    #[must_use]
    pub fn for_type_constructor(model: &ApiModel, type_name: &str, type_model: &TypeModel) -> Self {
        let mut entry = Self {
            model_id: model.model.clone(),
            library: model.library.clone(),
            type_name: Some(type_name.to_owned()),
            call_name: "<init>".to_owned(),
            call_kind: ModelCallKind::Factory,
            symbol_pattern: type_name.to_owned(),
            params: Vec::new(),
            returns: Some("this".to_owned()),
            returns_spec: Some(ReturnSpec::binding(ReturnBinding::This)),
            selector: None,
            operation: type_model.operation,
            implies: type_model.implies.clone(),
            implies_any: Vec::new(),
            lifecycle: None,
            when_arg: Vec::new(),
            anchor_kind: None,
            stored_format: type_model.stored_format.or(model.stored_format),
            registration_callback: false,
            keyset_mutator: false,
            consolidate_kind: type_model.consolidate_kind,
            spawns_child_handle: false,
            inherits_receiver_algorithm: false,
            config_consumer: type_model.config_consumer,
            hints: MethodHints::default(),
        };
        entry.lifecycle = Some(entry.derive_call_role(Some(type_model)).into());
        entry
    }

    /// Builds a factory [`ModelEntry`] directly from a [`FactoryEntry`] declared on `type_model`.
    ///
    /// Populates every field explicitly from `model`, `type_model`, and `factory`, deriving
    /// `lifecycle` once.
    #[must_use]
    pub fn for_type_factory(
        model: &ApiModel,
        type_name: &str,
        call_name: impl Into<String>,
        type_model: &TypeModel,
        factory: &FactoryEntry,
    ) -> Self {
        let mut entry = Self {
            model_id: model.model.clone(),
            library: model.library.clone(),
            type_name: Some(type_name.to_owned()),
            call_name: call_name.into(),
            call_kind: ModelCallKind::Factory,
            symbol_pattern: factory.symbol.clone(),
            params: factory.params.clone(),
            returns: factory
                .returns
                .as_ref()
                .and_then(ReturnSpec::as_fixed)
                .map(str::to_owned),
            returns_spec: factory.returns.clone(),
            selector: factory.selector,
            operation: factory.operation.or(type_model.operation),
            implies: factory
                .implies
                .clone()
                .or_else(|| type_model.implies.clone()),
            implies_any: Vec::new(),
            lifecycle: factory.lifecycle,
            when_arg: factory.when_arg.clone(),
            anchor_kind: factory.anchor_kind,
            stored_format: factory
                .stored_format
                .or(type_model.stored_format)
                .or(model.stored_format),
            registration_callback: false,
            keyset_mutator: false,
            consolidate_kind: type_model.consolidate_kind,
            spawns_child_handle: false,
            inherits_receiver_algorithm: false,
            config_consumer: type_model.config_consumer,
            hints: MethodHints::default(),
        };
        entry.lifecycle = Some(entry.derive_call_role(Some(type_model)).into());
        entry
    }

    /// Builds a method [`ModelEntry`] directly from a [`MethodModel`] declared on `type_model`.
    ///
    /// Populates every field explicitly from `model`, `type_model`, and `method`, deriving
    /// `lifecycle` once.
    #[must_use]
    pub fn for_type_method(
        model: &ApiModel,
        type_name: &str,
        call_name: impl Into<String>,
        type_model: &TypeModel,
        method: &MethodModel,
        symbol_pattern: impl Into<String>,
    ) -> Self {
        let mut entry = Self {
            model_id: model.model.clone(),
            library: model.library.clone(),
            type_name: Some(type_name.to_owned()),
            call_name: call_name.into(),
            call_kind: ModelCallKind::Method,
            symbol_pattern: symbol_pattern.into(),
            params: method.params.clone(),
            returns: method
                .returns
                .as_ref()
                .and_then(ReturnSpec::as_fixed)
                .map(str::to_owned),
            returns_spec: method.returns.clone(),
            selector: method.selector,
            operation: method.operation.or(type_model.operation),
            implies: method
                .implies
                .clone()
                .or_else(|| type_model.implies.clone()),
            implies_any: method.implies_any.clone(),
            lifecycle: method.lifecycle,
            when_arg: method.when_arg.clone(),
            anchor_kind: method.anchor_kind,
            stored_format: method
                .stored_format
                .or(type_model.stored_format)
                .or(model.stored_format),
            registration_callback: method.registration_callback,
            keyset_mutator: method.keyset_mutator,
            consolidate_kind: method.consolidate_kind.or(type_model.consolidate_kind),
            spawns_child_handle: method.spawns_child_handle,
            inherits_receiver_algorithm: method.inherits_receiver_algorithm,
            config_consumer: method.config_consumer || type_model.config_consumer,
            hints: method.hints.clone(),
        };
        entry.lifecycle = Some(entry.derive_call_role(Some(type_model)).into());
        entry
    }

    /// Builds a free-function [`ModelEntry`] directly from a [`MethodModel`] declaration.
    ///
    /// Populates every field explicitly with `type_name: None` and `anchor_kind: None`, deriving
    /// `lifecycle` once.
    #[must_use]
    pub fn for_function_symbol(
        model: &ApiModel,
        call_name: impl Into<String>,
        symbol_pattern: impl Into<String>,
        method: &MethodModel,
    ) -> Self {
        let mut entry = Self {
            model_id: model.model.clone(),
            library: model.library.clone(),
            type_name: None,
            call_name: call_name.into(),
            call_kind: ModelCallKind::Function,
            symbol_pattern: symbol_pattern.into(),
            params: method.params.clone(),
            returns: method
                .returns
                .as_ref()
                .and_then(ReturnSpec::as_fixed)
                .map(str::to_owned),
            returns_spec: method.returns.clone(),
            selector: method.selector,
            operation: method.operation,
            implies: method.implies.clone(),
            implies_any: method.implies_any.clone(),
            lifecycle: method.lifecycle,
            when_arg: method.when_arg.clone(),
            anchor_kind: None,
            stored_format: method.stored_format.or(model.stored_format),
            registration_callback: method.registration_callback,
            keyset_mutator: method.keyset_mutator,
            consolidate_kind: method.consolidate_kind,
            spawns_child_handle: method.spawns_child_handle,
            inherits_receiver_algorithm: method.inherits_receiver_algorithm,
            config_consumer: method.config_consumer,
            hints: method.hints.clone(),
        };
        entry.lifecycle = Some(entry.derive_call_role(None).into());
        entry
    }

    /// Derives the canonical [`ApiCallRole`] for this model entry given its optional owning [`TypeModel`].
    #[must_use]
    pub fn derive_call_role(&self, type_model: Option<&TypeModel>) -> ApiCallRole {
        if let Some(lifecycle) = self.lifecycle {
            return lifecycle.into();
        }
        if let Some(default_lifecycle) = type_model.and_then(|tm| tm.default_lifecycle) {
            return default_lifecycle.into();
        }
        let effective_op = self
            .operation
            .or_else(|| type_model.and_then(|tm| tm.operation));
        match self.call_kind {
            ModelCallKind::Factory => {
                if type_model.and_then(TypeModel::typestate).is_none() {
                    match effective_op {
                        Some(Operation::KeyLoad) => return ApiCallRole::KeyLoad,
                        Some(Operation::KeyGeneration) => return ApiCallRole::KeyGeneration,
                        _ => {}
                    }
                }
                ApiCallRole::Factory
            }
            ModelCallKind::Method => {
                if let Some(ts) = type_model.and_then(TypeModel::typestate) {
                    if let Some(tr) = ts
                        .transitions
                        .iter()
                        .find(|tr| tr.call == self.call_name && tr.lifecycle.is_some())
                    {
                        if let Some(lc) = tr.lifecycle {
                            return lc.into();
                        }
                    }
                    let emits_op = ts.transitions.iter().any(|tr| {
                        tr.call == self.call_name && tr.emits == Some(TypestateEffect::Operation)
                    });
                    if emits_op {
                        return match effective_op {
                            Some(Operation::KeyGeneration) => ApiCallRole::KeyGeneration,
                            Some(Operation::KeyLoad) => ApiCallRole::KeyLoad,
                            _ => ApiCallRole::Terminal,
                        };
                    }
                    if ts
                        .transitions
                        .iter()
                        .any(|tr| tr.call == self.call_name && tr.to.is_updated())
                    {
                        return ApiCallRole::Update;
                    }
                    return ApiCallRole::Configure;
                }
                match effective_op {
                    Some(Operation::KeyGeneration) => ApiCallRole::KeyGeneration,
                    Some(Operation::KeyLoad) => ApiCallRole::KeyLoad,
                    _ if self.returns.as_deref() == Some("this") && self.operation.is_none() => {
                        ApiCallRole::Configure
                    }
                    _ => ApiCallRole::OneShot,
                }
            }
            ModelCallKind::Function => match effective_op {
                Some(Operation::KeyGeneration) => ApiCallRole::KeyGeneration,
                Some(Operation::KeyLoad) => ApiCallRole::KeyLoad,
                _ => ApiCallRole::OneShot,
            },
        }
    }
}

/// Pattern matcher for source/sink inference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourcePattern {
    /// Parameter variable names matched by heuristic purpose rules.
    #[serde(default)]
    pub param_names: Vec<String>,
    /// Whether HTTP form inputs match.
    #[serde(default)]
    pub http_form: Option<bool>,
    /// Config/env key globs.
    #[serde(default)]
    pub key_patterns: Vec<String>,
}

/// Pinned upstream source reference verifying a [`SinkDef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SinkTestCase {
    /// Upstream GitHub repository URL.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^https://github\.com/[\w.-]+/[\w.-]+$"))
    )]
    pub repo: String,
    /// Full 40-character lowercase hex commit SHA.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-f]{40}$")))]
    pub commit: String,
    /// Path inside the repository.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub path: String,
    /// Inclusive 1-based line span (for example `L41-L41`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^L[1-9]\d*-L[1-9]\d*$"))
    )]
    pub span: Option<String>,
    /// SHA-256 digest of the pinned upstream source file (`sha256:<64 hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^sha256:[0-9a-f]{64}$"))
    )]
    pub source_sha256: Option<String>,
    /// Optional context note for the pinned source citation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Expected matching source or sink symbol.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub symbol: String,
    /// Optional expected cryptographic operation emitted at this call site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_operation: Option<Operation>,
}

/// Source or sink model entry (`kb/sinks/*.yaml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SinkDef {
    /// Unique sink/source ID (`sink.network.java.socket`).
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^(sink|source)\.[a-z0-9._-]+$"))
    )]
    pub id: String,
    /// Semantic kind (`network_out`, `object_store_write`, `credential`, `compare`, ...).
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub kind: String,
    /// Entry maturity.
    pub maturity: Maturity,
    /// Fully-qualified API symbols or wildcard stems.
    #[serde(default)]
    pub symbols: Vec<String>,
    /// Zero-based positional argument carrying the data sent or written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_arg: Option<usize>,
    /// Receiver factory symbols establishing sink origin.
    #[serde(default)]
    pub receiver_origin: Vec<String>,
    /// Pattern-based source rules.
    #[serde(default)]
    pub patterns: Option<SourcePattern>,
    /// Inferred purpose contributed by reaching this sink/from this source.
    pub purpose: Purpose,
    /// Optional base weight in `[0.0, 1.0]`.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::unit_interval_schema")
    )]
    pub base_weight: Option<f64>,
    /// Authoritative citations.
    #[serde(default)]
    pub refs: Vec<String>,
    /// Pinned real-source verification records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<SinkTestCase>,
}

impl SinkDef {
    /// Whether this argument may carry the data consumed by the sink.
    #[must_use]
    pub fn accepts_data_arg(&self, index: usize) -> bool {
        self.data_arg.is_none_or(|position| index == position)
    }
}

pub use crate::recipe::{
    AstGrepRule, BehaviorTestSpec, DependencySpec, EditSetMember, EnsureImport, ProfileEdit,
    RecipeChoice, RecipeDef, RecipePatch, RecipeSelectors, RecipeSnippet, RecipeStageSpec,
    RecipeStrategy, RecipeTest, RecipeTestEdit,
};

/// Closed policy verdict enum matching `qlens-qlg::Verdict` without depending on `qlens-qlg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PolicyVerdict {
    /// Recommended best practice.
    BestPractice,
    /// Acceptable under the evaluated policy.
    Acceptable,
    /// Deprecated with an upcoming disallow deadline.
    Deprecated,
    /// Explicitly disallowed.
    Disallowed,
    /// Non-compliant with immediate remediation required.
    NonCompliant,
    /// Undecided because one or more policy inputs were unresolved.
    NeedsReview,
    /// Excluded or not applicable under the policy rules.
    NotApplicable,
}

impl PolicyVerdict {
    /// All valid policy verdict variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::BestPractice,
        Self::Acceptable,
        Self::Deprecated,
        Self::Disallowed,
        Self::NonCompliant,
        Self::NeedsReview,
        Self::NotApplicable,
    ];

    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BestPractice => "best_practice",
            Self::Acceptable => "acceptable",
            Self::Deprecated => "deprecated",
            Self::Disallowed => "disallowed",
            Self::NonCompliant => "non_compliant",
            Self::NeedsReview => "needs_review",
            Self::NotApplicable => "not_applicable",
        }
    }
}

impl fmt::Display for PolicyVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PolicyVerdict {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.as_str() == s)
            .ok_or_else(|| format!("unknown policy verdict `{s}`"))
    }
}

/// Validates a strict `YYYY-MM-DD` calendar date string.
fn is_valid_iso_date(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        raw[0..4].parse::<u32>(),
        raw[5..7].parse::<u32>(),
        raw[8..10].parse::<u32>(),
    ) else {
        return false;
    };
    if !raw[0..4].bytes().all(|b| b.is_ascii_digit())
        || !raw[5..7].bytes().all(|b| b.is_ascii_digit())
        || !raw[8..10].bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

/// Validates a `${params....}` deadline template expression (supporting optional indexed
/// `[params.<key>]` lookup segments such as `${params.categories[params.category].exclusive}`).
fn is_valid_deadline_template(raw: &str) -> bool {
    let Some(inner) = raw
        .strip_prefix("${params.")
        .and_then(|s| s.strip_suffix('}'))
    else {
        return false;
    };
    let is_path_ident = |s: &str| {
        !s.is_empty()
            && s.split('.').all(|seg| {
                !seg.is_empty()
                    && seg
                        .bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
            })
    };
    if let Some((prefix, rest)) = inner.split_once('[') {
        let Some((index_expr, suffix)) = rest.split_once(']') else {
            return false;
        };
        let Some(index_key) = index_expr.strip_prefix("params.") else {
            return false;
        };
        let valid_suffix = suffix.is_empty() || suffix.strip_prefix('.').is_some_and(is_path_ident);
        is_path_ident(prefix) && is_path_ident(index_key) && valid_suffix
    } else {
        is_path_ident(inner)
    }
}

/// Policy rule deadline literal (`YYYY-MM-DD`) or `${params....}` template expression.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyDeadline {
    /// Concrete ISO-8601 calendar date (`YYYY-MM-DD`).
    Date(String),
    /// Parameter template expression (`${params.foo}` or `${params.map[params.key].field}`).
    Template(String),
}

impl PolicyDeadline {
    /// Returns the raw date or template string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Date(s) | Self::Template(s) => s.as_str(),
        }
    }
}

impl fmt::Display for PolicyDeadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PolicyDeadline {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if is_valid_iso_date(s) {
            Ok(Self::Date(s.to_owned()))
        } else if is_valid_deadline_template(s) {
            Ok(Self::Template(s.to_owned()))
        } else {
            Err(format!(
                "invalid policy deadline `{s}`: expected YYYY-MM-DD date or ${{params....}} template"
            ))
        }
    }
}

impl Serialize for PolicyDeadline {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PolicyDeadline {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PolicyDeadline {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("policyDeadline")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        crate::schema_gen::policy_deadline_schema()
    }
}

/// Escalated verdict transition applied after a policy rule's deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PolicyThen {
    /// Escalated verdict after `deadline`.
    pub verdict: PolicyVerdict,
    /// Optional override escalation deadline (defaults to the rule's `deadline`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<PolicyDeadline>,
}

/// Single rule inside a policy pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PolicyRuleDef {
    /// Rule identifier (`ir8547.qv-pke.112`).
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[a-z0-9][a-z0-9._-]*$"))
    )]
    pub id: String,
    /// Optional human-readable title.
    #[serde(default)]
    pub title: Option<String>,
    /// Three-valued CEL-subset expression.
    #[serde(rename = "match")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub matcher: String,
    /// Resulting verdict on `True`.
    pub verdict: PolicyVerdict,
    /// Optional deadline date or `${params....}` expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<PolicyDeadline>,
    /// Optional escalated verdict transition after `deadline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub then: Option<PolicyThen>,
    /// Optional rationale string.
    #[serde(default)]
    pub rationale: Option<String>,
    /// Linked KB recipe URIs (`kb:recipe/...`).
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::policy_remediation_schema")
    )]
    pub remediation: Vec<String>,
}

/// Policy pack data definition loaded from `kb/policies/*.yaml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PolicyPackDef {
    /// Policy pack ID (`nist-ir-8547`, `qlens-hygiene`).
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[a-z0-9][a-z0-9._-]*$"))
    )]
    pub policy: String,
    /// Pack version (`2025.1`).
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub version: String,
    /// Optional human-readable title.
    #[serde(default)]
    pub title: Option<String>,
    /// Pack maturity.
    pub maturity: Maturity,
    /// Reference links/standards.
    #[serde(default)]
    pub refs: Vec<String>,
    /// Inherited parent policy pack IDs.
    #[serde(default)]
    pub extends: Vec<String>,
    /// Configurable parameters referenced in rules/deadlines.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::open_object_schema")
    )]
    pub params: BTreeMap<String, JsonValue>,
    /// Whether evaluating this policy pack requires TLS configuration recovery over protocol configuration usages lacking an explicit protocol kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_tls_config_recovery: Option<bool>,
    /// Policy evaluation rules.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub rules: Vec<PolicyRuleDef>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystem_parse_round_trips_open_tokens_and_rejects_invalid_syntax() {
        for raw in ["jca", "openssl", "cloud-tls", "x509-oid", "xml", "pkcs11"] {
            let parsed = raw.parse::<Ecosystem>().expect("valid ecosystem token");
            assert_eq!(parsed.as_str(), raw);
            assert_eq!(parsed.to_string(), raw);
        }

        for invalid in ["", "JCA", "cloud_tls", "x509.oid", "1eco", "  jca  "] {
            assert!(
                invalid.parse::<Ecosystem>().is_err(),
                "accepted invalid ecosystem token `{invalid}`"
            );
        }
    }
}
