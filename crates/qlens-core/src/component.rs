// Breadcrumb: crates/qlens-core/src/component.rs — Software component vocabulary types (Purl, PqCapability, enums).
//! Software component vocabulary types (`Purl`, `PqCapability`, and classification enums).
//!

use std::fmt;
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Error returned when parsing a Package URL ([`Purl`]).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid purl `{0}`: must start with `pkg:` followed by a package type")]
pub struct PurlError(pub String);

/// Validated Package URL (`pkg:...`) matching QLG schema pattern `^pkg:`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Purl(String);

impl Purl {
    /// Validates and wraps a Package URL string (`^pkg:<type>/<name>...`).
    ///
    /// # Errors
    ///
    /// Returns [`PurlError`] if `raw` does not start with `pkg:` or has an empty suffix.
    pub fn new(raw: impl Into<String>) -> Result<Self, PurlError> {
        let s = raw.into();
        let Some(rest) = s.strip_prefix("pkg:") else {
            return Err(PurlError(s));
        };
        if rest.is_empty() || rest.starts_with('/') {
            return Err(PurlError(s));
        }
        Ok(Self(s))
    }

    /// Returns the full purl string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Purl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Purl {
    type Err = PurlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for Purl {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Purl {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Purl {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Purl")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^pkg:",
        })
    }
}

/// Role of a software component within the scanned system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ComponentRole {
    /// Root scanned application or service.
    Application,
    /// Software library dependency.
    Library,
    /// Language runtime or standard library (JDK, Go stdlib, .NET, Python).
    Runtime,
    /// System package (OpenSSL, BoringSSL, etc.).
    System,
}

impl ComponentRole {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Application,
        Self::Library,
        Self::Runtime,
        Self::System,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Library => "library",
            Self::Runtime => "runtime",
            Self::System => "system",
        }
    }
}

/// Dependency inclusion scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Required at runtime.
    Runtime,
    /// Development-only dependency.
    Dev,
    /// Test-only dependency.
    Test,
    /// Build-time dependency.
    Build,
    /// Optional dependency.
    Optional,
}

impl Scope {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Runtime,
        Self::Dev,
        Self::Test,
        Self::Build,
        Self::Optional,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Dev => "dev",
            Self::Test => "test",
            Self::Build => "build",
            Self::Optional => "optional",
        }
    }
}

/// Cryptographic role classification of a library component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CryptoClass {
    /// Implements cryptographic primitives (OpenSSL, BouncyCastle, RustCrypto).
    CryptoProvider,
    /// Implements cryptographic protocols over providers (rustls, Netty SSL, Paramiko).
    CryptoProtocol,
    /// Uses cryptography on behalf of callers (jjwt, Spring Security).
    CryptoConsumer,
    /// No cryptographic functionality known to the KB.
    NoneKnown,
}

impl CryptoClass {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::CryptoProvider,
        Self::CryptoProtocol,
        Self::CryptoConsumer,
        Self::NoneKnown,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CryptoProvider => "crypto_provider",
            Self::CryptoProtocol => "crypto_protocol",
            Self::CryptoConsumer => "crypto_consumer",
            Self::NoneKnown => "none_known",
        }
    }
}

/// Post-quantum readiness status of a component version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PqCapabilityStatus {
    /// The version currently in use supports the required PQC features.
    Now,
    /// An upgrade to `min_version` adds PQC support.
    Upgrade,
    /// No PQC-capable release is known in the KB.
    NoneKnown,
    /// Capability has not been curated for this library.
    Unknown,
}

impl PqCapabilityStatus {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Now, Self::Upgrade, Self::NoneKnown, Self::Unknown];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Now => "now",
            Self::Upgrade => "upgrade",
            Self::NoneKnown => "none_known",
            Self::Unknown => "unknown",
        }
    }
}

/// Version distance required to reach PQC capability when `status == Upgrade`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PqUpgradeDistance {
    /// Patch-level upgrade.
    Patch,
    /// Minor-version upgrade.
    Minor,
    /// Major-version upgrade.
    Major,
}

impl PqUpgradeDistance {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Patch, Self::Minor, Self::Major];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
        }
    }
}

/// PQC capability details for a component.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PqCapability {
    /// Current capability status.
    pub status: PqCapabilityStatus,
    /// Minimum version supporting the required PQC features when `status == Upgrade`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// Semver upgrade distance to `min_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<PqUpgradeDistance>,
    /// Supported PQC features (for example `ml-kem`, `tls.group.x25519mlkem768`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

/// Origin of the dependency crypto summary for a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SummarySource {
    /// Curated API model in the Knowledge Base.
    Kb,
    /// Computed locally from source or vendored dependencies.
    Local,
    /// Loaded from a signed summary OCI bundle.
    Bundle,
    /// No summary available.
    None,
}

impl SummarySource {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Kb, Self::Local, Self::Bundle, Self::None];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kb => "kb",
            Self::Local => "local",
            Self::Bundle => "bundle",
            Self::None => "none",
        }
    }
}

/// How a library component selects cryptographic algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AlgorithmSelection {
    /// The component selects algorithms via a provider registry or configuration interface.
    ProviderSelectable,
    /// The application call specifies the algorithm directly and no provider switch is exposed.
    CallSelected,
    /// Algorithm selection mechanism was not determinable from component metadata.
    Unknown,
}

impl AlgorithmSelection {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::ProviderSelectable, Self::CallSelected, Self::Unknown];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderSelectable => "provider_selectable",
            Self::CallSelected => "call_selected",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for AlgorithmSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
