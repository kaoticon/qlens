// Breadcrumb: crates/qlens-core/src/assets.rs — Cryptographic asset types (Algorithm, Key, Certificate, Protocol, Library).
//! Cryptographic asset types (`Algorithm`, `Key`, `Certificate`, `Protocol`, `Library`).
//!

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::calg::Calg;
use crate::ids::{CertId, IdError, KeyId, LibId, ProtoId};

/// Structured JSON-subset value for `Evidence.detail`, `cyclonedx`, and algorithm `params`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum DetailValue {
    /// Null value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer.
    Uint(u64),
    /// String value.
    String(String),
    /// Ordered array of detail values.
    Array(Vec<DetailValue>),
    /// Sorted map of detail fields.
    Object(BTreeMap<String, DetailValue>),
}

impl DetailValue {
    /// Returns the inner string slice if this is [`DetailValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the unsigned integer value if this is [`DetailValue::Uint`] or a non-negative [`DetailValue::Int`].
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(u) => Some(*u),
            Self::Int(i) => u64::try_from(*i).ok(),
            _ => None,
        }
    }

    /// Returns the signed integer value if this is [`DetailValue::Int`] or fits in `i64`.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::Uint(u) => i64::try_from(*u).ok(),
            _ => None,
        }
    }

    /// Returns the boolean value if this is [`DetailValue::Bool`].
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the array slice if this is [`DetailValue::Array`].
    #[must_use]
    pub fn as_array(&self) -> Option<&[DetailValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    /// Returns the map reference if this is [`DetailValue::Object`].
    #[must_use]
    pub fn as_object(&self) -> Option<&BTreeMap<String, DetailValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

/// Precomputed CycloneDX `cryptoProperties` payload stored on an asset for CBOM export.
pub type CycloneDxData = BTreeMap<String, DetailValue>;

/// Error returned when parsing an [`AssetId`], [`NistQuantumLevel`], or OID.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AssetError {
    /// Underlying identifier parsing failure.
    #[error(transparent)]
    Id(#[from] IdError),

    /// Underlying `calg` URI parsing failure.
    #[error(transparent)]
    Calg(#[from] crate::calg::CalgError),

    /// Asset ID did not match any known asset ID prefix.
    #[error("unrecognized asset ID `{0}`")]
    UnknownAssetId(String),

    /// NIST quantum security level was outside `0..=5`.
    #[error("invalid NIST quantum security level `{0}`: must be in 0..=5")]
    InvalidNistLevel(u8),

    /// OID did not match `^[0-2](\.[0-9]+)+$`.
    #[error("invalid OID `{0}`")]
    InvalidOid(String),

    /// Post-quantum hardness assumption identifier did not match `<class>.<structure>.<problem>`.
    #[error(
        "invalid PQ assumption `{0}`: expected ^[a-z][a-z0-9-]*\\.[a-z][a-z0-9-]*\\.[a-z][a-z0-9-]*$"
    )]
    InvalidPqAssumption(String),
}

/// Validated ASN.1 Object Identifier formatted as dotted integers (`^[0-2](\.[0-9]+)+$`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(String);

impl Oid {
    /// Validates and wraps a dotted-decimal OID string.
    ///
    /// # Errors
    ///
    /// Returns [`AssetError::InvalidOid`] if `s` violates `^[0-2](\.[0-9]+)+$`.
    pub fn new(s: impl Into<String>) -> Result<Self, AssetError> {
        let s = s.into();
        let mut arcs = s.split('.');
        let Some(first) = arcs.next() else {
            return Err(AssetError::InvalidOid(s));
        };
        if !matches!(first, "0" | "1" | "2") {
            return Err(AssetError::InvalidOid(s));
        }
        let mut count = 1usize;
        for arc in arcs {
            if arc.is_empty() || !arc.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AssetError::InvalidOid(s));
            }
            count += 1;
        }
        if count < 2 {
            return Err(AssetError::InvalidOid(s));
        }
        Ok(Self(s))
    }

    /// Returns the dotted-decimal OID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Oid {
    type Err = AssetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for Oid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Oid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Oid {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Oid")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[0-2](\\.[0-9]+)+$",
        })
    }
}

/// Top-level cryptographic asset discriminant (`kind` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// Cryptographic algorithm (`calg:...`).
    Algorithm,
    /// Cryptographic key (`key:...`).
    Key,
    /// X.509 certificate (`cert:...`).
    Certificate,
    /// Transport or message protocol configuration (`proto:...`).
    Protocol,
    /// In-house wrapper library (`lib:...`).
    Library,
}

impl AssetKind {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Algorithm,
        Self::Key,
        Self::Certificate,
        Self::Protocol,
        Self::Library,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Algorithm => "algorithm",
            Self::Key => "key",
            Self::Certificate => "certificate",
            Self::Protocol => "protocol",
            Self::Library => "library",
        }
    }
}

/// Polymorphic identifier across all five asset variants.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AssetId {
    /// Algorithm asset ID (`calg:...`).
    Algorithm(Calg),
    /// Key asset ID (`key:...`).
    Key(KeyId),
    /// Certificate asset ID (`cert:...`).
    Certificate(CertId),
    /// Protocol configuration asset ID (`proto:...`).
    Protocol(ProtoId),
    /// In-house wrapper library ID (`lib:...`).
    Library(LibId),
}

impl AssetId {
    /// Formats this asset ID into its canonical string form.
    #[must_use]
    pub fn to_canonical_string(&self) -> String {
        match self {
            Self::Algorithm(id) => id.to_canonical(),
            Self::Key(id) => id.to_canonical_string(),
            Self::Certificate(id) => id.to_canonical_string(),
            Self::Protocol(id) => id.to_canonical_string(),
            Self::Library(id) => id.to_canonical_string(),
        }
    }

    /// Parses any valid QLG asset identifier (`calg:`, `key:`, `cert:`, `proto:`, or `lib:`).
    ///
    /// # Errors
    ///
    /// Returns [`AssetError`] if the prefix or payload is invalid.
    pub fn parse(s: &str) -> Result<Self, AssetError> {
        if Calg::has_scheme(s) {
            Ok(Self::Algorithm(Calg::parse(s)?))
        } else if s.starts_with("key:") {
            Ok(Self::Key(KeyId::parse(s)?))
        } else if s.starts_with("cert:") {
            Ok(Self::Certificate(CertId::parse(s)?))
        } else if s.starts_with("proto:") {
            Ok(Self::Protocol(ProtoId::parse(s)?))
        } else if s.starts_with("lib:") {
            Ok(Self::Library(LibId::parse(s)?))
        } else {
            Err(AssetError::UnknownAssetId(s.to_owned()))
        }
    }

    const fn prefix_rank(&self) -> u8 {
        // Matches ASCII byte order: "calg:" < "cert:" < "key:" < "lib:" < "proto:".
        match self {
            Self::Algorithm(_) => 0,
            Self::Certificate(_) => 1,
            Self::Key(_) => 2,
            Self::Library(_) => 3,
            Self::Protocol(_) => 4,
        }
    }
}

impl Ord for AssetId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Algorithm(a), Self::Algorithm(b)) => a.cmp(b),
            (Self::Certificate(a), Self::Certificate(b)) => a.cmp(b),
            (Self::Key(a), Self::Key(b)) => a.cmp(b),
            (Self::Library(a), Self::Library(b)) => a.cmp(b),
            (Self::Protocol(a), Self::Protocol(b)) => a.cmp(b),
            _ => self.prefix_rank().cmp(&other.prefix_rank()),
        }
    }
}

impl PartialOrd for AssetId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl FromStr for AssetId {
    type Err = AssetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for AssetId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical_string())
    }
}

impl<'de> Deserialize<'de> for AssetId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for AssetId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("AssetId")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                generator.subschema_for::<Calg>(),
                generator.subschema_for::<KeyId>(),
                generator.subschema_for::<CertId>(),
                generator.subschema_for::<ProtoId>(),
                generator.subschema_for::<LibId>(),
            ]
        })
    }
}

/// Quantum vulnerability classification of an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum QuantumStatusKind {
    /// Broken in polynomial time by Shor's algorithm.
    ShorBroken,
    /// Effective security reduced by Grover's algorithm (typically halved).
    GroverReduced,
    /// Standardized or believed post-quantum safe.
    PqSafe,
    /// Hybrid construction containing at least one PQ-safe component.
    HybridPq,
    /// Non-cryptographic checksum or non-security usage.
    NotApplicable,
    /// Status cannot be determined because algorithm or parameters are unresolved.
    Unknown,
}

impl QuantumStatusKind {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::ShorBroken,
        Self::GroverReduced,
        Self::PqSafe,
        Self::HybridPq,
        Self::NotApplicable,
        Self::Unknown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ShorBroken => "shor_broken",
            Self::GroverReduced => "grover_reduced",
            Self::PqSafe => "pq_safe",
            Self::HybridPq => "hybrid_pq",
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "unknown",
        }
    }
}

/// Validated post-quantum hardness assumption identifier (`<class>.<structure>.<problem>`).
///
/// The canonical vocabulary and ancestry hierarchy are defined in the Knowledge Base
/// (`algorithms/ecosystems.yaml`) and validated at KB load time. This type enforces only the
/// structural three-segment dotted grammar so `qlens-core` stays independent of `qlens-kb`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqAssumption(Box<str>);

impl PqAssumption {
    /// JSON Schema pattern enforced on canonical post-quantum assumption identifiers.
    pub const PATTERN: &'static str = r"^[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*$";

    /// Returns `true` when `segment` matches `^[a-z][a-z0-9-]*$`.
    fn is_valid_segment(segment: &str) -> bool {
        let bytes = segment.as_bytes();
        !bytes.is_empty()
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }

    /// Validates and constructs a [`PqAssumption`] identifier.
    ///
    /// # Errors
    ///
    /// Returns [`AssetError::InvalidPqAssumption`] if `raw` does not consist of three
    /// dot-separated segments matching `^[a-z][a-z0-9-]*$`.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, AssetError> {
        let value = raw.as_ref();
        let mut parts = value.split('.');
        let valid = parts.next().is_some_and(Self::is_valid_segment)
            && parts.next().is_some_and(Self::is_valid_segment)
            && parts.next().is_some_and(Self::is_valid_segment)
            && parts.next().is_none();
        if !valid {
            return Err(AssetError::InvalidPqAssumption(value.to_owned()));
        }
        Ok(Self(value.into()))
    }

    /// Canonical three-segment dotted identifier (`<class>.<structure>.<problem>`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the one-segment `<class>` prefix of this assumption identifier.
    #[must_use]
    pub fn class(&self) -> &str {
        self.0
            .split_once('.')
            .map_or(self.0.as_ref(), |(class, _)| class)
    }

    /// Returns the two-segment `<class>.<structure>` prefix of this assumption identifier.
    #[must_use]
    pub fn group(&self) -> &str {
        self.0
            .rsplit_once('.')
            .map_or(self.0.as_ref(), |(group, _)| group)
    }

    /// Returns the one-segment (`<class>`) and two-segment (`<class>.<structure>`) prefix ancestors.
    #[must_use]
    pub fn ancestors(&self) -> [&str; 2] {
        [self.class(), self.group()]
    }
}

impl fmt::Display for PqAssumption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PqAssumption {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for PqAssumption {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl FromStr for PqAssumption {
    type Err = AssetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for PqAssumption {
    type Error = AssetError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl Serialize for PqAssumption {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PqAssumption {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PqAssumption {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("PqAssumption")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": Self::PATTERN,
            "description": "Validated post-quantum hardness assumption identifier (`<class>.<structure>.<problem>`)."
        })
    }
}

/// Quantum security status, post-Grover effective strength in bits, and post-quantum assumption legs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct QuantumStatus {
    /// Vulnerability class.
    pub status: QuantumStatusKind,
    /// Effective post-quantum bit strength (`0` for Shor-broken, halved for Grover-reduced, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_bits: Option<u16>,
    /// Post-quantum hardness assumption legs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_assumptions: Vec<Vec<PqAssumption>>,
}

/// NIST post-quantum security category (`0` = quantum-vulnerable, `1..=5` = NIST levels 1–5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NistQuantumLevel {
    /// No post-quantum security.
    Level0,
    /// NIST security category 1 (equivalent to AES-128).
    Level1,
    /// NIST security category 2 (equivalent to SHA-256 collision search).
    Level2,
    /// NIST security category 3 (equivalent to AES-192).
    Level3,
    /// NIST security category 4 (equivalent to SHA-384 collision search).
    Level4,
    /// NIST security category 5 (equivalent to AES-256).
    Level5,
}

impl NistQuantumLevel {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Level0,
        Self::Level1,
        Self::Level2,
        Self::Level3,
        Self::Level4,
        Self::Level5,
    ];

    /// Numeric level `0..=5`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Level0 => 0,
            Self::Level1 => 1,
            Self::Level2 => 2,
            Self::Level3 => 3,
            Self::Level4 => 4,
            Self::Level5 => 5,
        }
    }

    /// Constructs a [`NistQuantumLevel`] from an integer in `0..=5`.
    ///
    /// # Errors
    ///
    /// Returns [`AssetError::InvalidNistLevel`] for integers outside `0..=5`.
    pub const fn from_u8(v: u8) -> Result<Self, AssetError> {
        match v {
            0 => Ok(Self::Level0),
            1 => Ok(Self::Level1),
            2 => Ok(Self::Level2),
            3 => Ok(Self::Level3),
            4 => Ok(Self::Level4),
            5 => Ok(Self::Level5),
            other => Err(AssetError::InvalidNistLevel(other)),
        }
    }
}

impl Serialize for NistQuantumLevel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for NistQuantumLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = u8::deserialize(deserializer)?;
        Self::from_u8(v).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for NistQuantumLevel {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("NistQuantumLevel")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "enum": [0, 1, 2, 3, 4, 5],
        })
    }
}

/// Canonical algorithm metadata returned by the knowledge base without graph site links.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AlgorithmDescriptor {
    /// Canonical `calg:` URI.
    pub id: Calg,
    /// Algorithm family (e.g., `AES`, `RSA`, `ML-KEM`).
    pub family: String,
    /// CycloneDX primitive category (e.g., `ae`, `pke`, `kem`, `hash`).
    pub primitive: String,
    /// Optional named parameter set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_set: Option<String>,
    /// Algorithm parameter map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, DetailValue>,
    /// Quantum security classification.
    pub quantum: QuantumStatus,
    /// Classical security level in bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_bits: Option<u16>,
    /// Optional ASN.1 OID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<Oid>,
    /// Optional NIST quantum security category (`0..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist_level: Option<NistQuantumLevel>,
    /// Precomputed CycloneDX `cryptoProperties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cyclonedx: Option<CycloneDxData>,
}

/// Key material type (`private`, `public`, or `secret`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum KeyType {
    /// Asymmetric private key.
    Private,
    /// Asymmetric public key.
    Public,
    /// Symmetric secret key.
    Secret,
}

impl KeyType {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Private, Self::Public, Self::Secret];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Public => "public",
            Self::Secret => "secret",
        }
    }
}

/// Storage backing for a cryptographic key asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum KeyStorage {
    /// Stored in a standalone key file (PEM/DER/SSH).
    File,
    /// Stored in a keystore container (PKCS#12/JKS).
    Keystore,
    /// Managed by a cloud KMS.
    Kms,
    /// Stored in an HSM.
    Hsm,
    /// Hardcoded literal in source code.
    Literal,
    /// Stored in a configuration file or environment file.
    Config,
    /// Storage not recorded by source analysis; set by importers when present.
    Unknown,
}

impl KeyStorage {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::File,
        Self::Keystore,
        Self::Kms,
        Self::Hsm,
        Self::Literal,
        Self::Config,
        Self::Unknown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Keystore => "keystore",
            Self::Kms => "kms",
            Self::Hsm => "hsm",
            Self::Literal => "literal",
            Self::Config => "config",
            Self::Unknown => "unknown",
        }
    }
}

/// Supported protocol families for protocol assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    /// TLS.
    Tls,
    /// DTLS.
    Dtls,
    /// SSH.
    Ssh,
    /// IPsec.
    Ipsec,
    /// JOSE / JWT / JWE / JWS.
    Jose,
    /// COSE.
    Cose,
    /// SAML.
    Saml,
}

impl ProtocolKind {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Tls,
        Self::Dtls,
        Self::Ssh,
        Self::Ipsec,
        Self::Jose,
        Self::Cose,
        Self::Saml,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Dtls => "dtls",
            Self::Ssh => "ssh",
            Self::Ipsec => "ipsec",
            Self::Jose => "jose",
            Self::Cose => "cose",
            Self::Saml => "saml",
        }
    }
}

/// Endpoint role for a protocol asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProtocolRole {
    /// Client endpoint.
    Client,
    /// Server endpoint.
    Server,
    /// Both client and server.
    Both,
    /// Role absent from the imported record or TLS configuration scope.
    Unknown,
}

impl ProtocolRole {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Client, Self::Server, Self::Both, Self::Unknown];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
            Self::Both => "both",
            Self::Unknown => "unknown",
        }
    }
}
