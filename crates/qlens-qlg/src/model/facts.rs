// Breadcrumb: crates/qlens-qlg/src/model/facts.rs — QLG asset, site, flow, evidence, usage, diagnostic, and fact container types.
//! QLG asset, site, flow, evidence, usage, diagnostic, and fact container types.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use super::{Component, Timestamp};
use qlens_core::{
    Agility, AlgorithmDescriptor, ApiCallRecord, AssetId, AssetKind, BaselineState, ByteSpan, Calg,
    CertId, Classified, ComponentId, Confidence, ConfigurationRecord, Contingent, CycloneDxData,
    DerivationStep, DetailValue, DiagnosticLevel, Digest, EvidenceId, EvidenceKind, Exposure,
    FlowId, FlowRole, FlowStep, Implementation, KeyBinding, KeyId, KeyStorage, KeyType, LibId,
    LibraryRef, ModelRef, NegotiationFloor, NistQuantumLevel, Observation, Oid, Operation, Origin,
    ParamRole, ParamValue, ProtoId, ProtocolKind, ProtocolRole, Purpose, QuantumStatus, Range,
    Reachability, RepoPath, SiteId, StoredFormat, Tier, TransitionPosture, UsageId, Value,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// Half-open UTF-8 byte offsets into a displayed site excerpt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct Highlight {
    /// Inclusive UTF-8 byte offset.
    pub start: usize,
    /// Exclusive UTF-8 byte offset.
    pub end: usize,
}

/// Cryptographic algorithm asset (`kind: algorithm`).
///
/// Keyed solely by pure [`Calg`] identity (`calg:<registry-id>[@<parameter-set>]`). Parameter-
/// dependent security strengths (such as AES-128 vs AES-256 or RSAES-OAEP SHA-1 vs SHA-256)
/// intentionally remain on `Usage` and `ConfigurationRecord` so per-usage precision is never lost
/// when multiple parameterizations share the same [`AlgorithmAsset`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AlgorithmAsset {
    /// Canonical `calg:` identifier.
    pub id: Calg,
    /// Algorithm family (e.g., `AES`, `RSA`, `ML-KEM`).
    pub family: String,
    /// CycloneDX primitive class (e.g., `ae`, `pke`, `kem`, `hash`).
    pub primitive: String,
    /// Optional named parameter set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_set: Option<String>,
    /// Canonical parameter map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, DetailValue>,
    /// Quantum security status.
    pub quantum: QuantumStatus,
    /// Classical security level in bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_bits: Option<u16>,
    /// Optional ASN.1 Object Identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<Oid>,
    /// Optional NIST quantum security category (`0..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist_level: Option<NistQuantumLevel>,
    /// Sites referencing this asset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteId>,
    /// Precomputed CycloneDX `cryptoProperties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cyclonedx: Option<CycloneDxData>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl AlgorithmAsset {
    /// Builds an [`AlgorithmAsset`] from a KB [`AlgorithmDescriptor`] and site references.
    #[must_use]
    pub fn from_descriptor(desc: AlgorithmDescriptor, sites: Vec<SiteId>) -> Self {
        Self {
            id: desc.id,
            family: desc.family,
            primitive: desc.primitive,
            parameter_set: desc.parameter_set,
            params: desc.params,
            quantum: desc.quantum,
            classical_bits: desc.classical_bits,
            oid: desc.oid,
            nist_level: desc.nist_level,
            sites,
            cyclonedx: desc.cyclonedx,
            extra: BTreeMap::new(),
        }
    }
}

/// Cryptographic key asset (`kind: key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KeyAsset {
    /// Key ID (`key:spki-sha256:<hex>` or `key:local:<b32>`).
    pub id: KeyId,
    /// Key role (`private`, `public`, or `secret`).
    pub key_type: KeyType,
    /// Canonical algorithm associated with the key, when known (null for shrouded containers).
    #[serde(default)]
    pub algorithm: Option<Calg>,
    /// Optional key size in bits (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<NonZeroU32>,
    /// Optional elliptic curve identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    /// Whether key material is encrypted at rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_at_rest: Option<bool>,
    /// Storage backend category.
    pub storage: KeyStorage,
    /// Sites where this key asset appears.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteId>,
    /// Precomputed CycloneDX `cryptoProperties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cyclonedx: Option<CycloneDxData>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// X.509 certificate asset (`kind: certificate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CertificateAsset {
    /// Certificate SHA-256 ID (`cert:sha256:<hex>`).
    pub id: CertId,
    /// Subject distinguished name.
    pub subject: String,
    /// Issuer distinguished name.
    pub issuer: String,
    /// Optional hex serial number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Validity start timestamp (RFC 3339).
    pub not_before: Timestamp,
    /// Validity end timestamp (RFC 3339).
    pub not_after: Timestamp,
    /// Subject public key ID.
    pub public_key: KeyId,
    /// Signature algorithm `calg`.
    pub signature_algorithm: Calg,
    /// Resolved issuer certificate ID, when in scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_certificate: Option<CertId>,
    /// Whether this certificate is self-signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_signed: Option<bool>,
    /// Key Usage flags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_usage: Vec<String>,
    /// Extended Key Usage OIDs or names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ext_key_usage: Vec<String>,
    /// Sites referencing this certificate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteId>,
    /// Precomputed CycloneDX `cryptoProperties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cyclonedx: Option<CycloneDxData>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Protocol configuration asset (`kind: protocol`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProtocolAsset {
    /// Protocol ID (`proto:<b32>`).
    pub id: ProtoId,
    /// Protocol family (`tls`, `dtls`, `ssh`, `ipsec`, `jose`, `cose`, `saml`).
    pub protocol: ProtocolKind,
    /// Endpoint role (`client`, `server`, `both`, `unknown`).
    pub role: ProtocolRole,
    /// Enabled protocol versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Value<Vec<String>>>,
    /// Enabled cipher suites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher_suites: Option<Value<Vec<String>>>,
    /// Enabled key-exchange groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Value<Vec<String>>>,
    /// Enabled signature algorithms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithms: Option<Value<Vec<String>>>,
    /// Whether peer verification is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_peer: Option<bool>,
    /// Sites referencing this protocol configuration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteId>,
    /// Precomputed CycloneDX `cryptoProperties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cyclonedx: Option<CycloneDxData>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// In-house cryptographic wrapper asset (`kind: library`, `subkind: in_house_wrapper`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InHouseLibrary {
    /// Library asset ID (`lib:<b32>`).
    pub id: LibId,
    /// Fully qualified wrapper symbol.
    pub symbol: String,
    /// Call-site blast radius (`>= 1`).
    pub blast_radius: NonZeroU32,
    /// Sites defining this wrapper.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteId>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Unified cryptographic asset node using the flat QLG `kind`-tagged schema layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asset {
    /// Algorithm definition (`calg:...`).
    Algorithm(AlgorithmAsset),
    /// Cryptographic key (`key:...`).
    Key(KeyAsset),
    /// X.509 certificate (`cert:...`).
    Certificate(CertificateAsset),
    /// Protocol configuration (`proto:...`).
    Protocol(ProtocolAsset),
    /// In-house wrapper (`lib:...`).
    Library(InHouseLibrary),
}

impl Asset {
    /// Returns the polymorphic [`AssetId`] for this asset.
    #[must_use]
    pub fn id(&self) -> AssetId {
        match self {
            Self::Algorithm(a) => AssetId::Algorithm(a.id.clone()),
            Self::Key(k) => AssetId::Key(k.id),
            Self::Certificate(c) => AssetId::Certificate(c.id),
            Self::Protocol(p) => AssetId::Protocol(p.id),
            Self::Library(l) => AssetId::Library(l.id),
        }
    }

    /// Returns the wire [`AssetKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> AssetKind {
        match self {
            Self::Algorithm(_) => AssetKind::Algorithm,
            Self::Key(_) => AssetKind::Key,
            Self::Certificate(_) => AssetKind::Certificate,
            Self::Protocol(_) => AssetKind::Protocol,
            Self::Library(_) => AssetKind::Library,
        }
    }

    /// Adds site references in canonical order, removing duplicates.
    pub fn merge_sites(&mut self, extra: &[SiteId]) {
        let sites = match self {
            Self::Algorithm(a) => &mut a.sites,
            Self::Key(k) => &mut k.sites,
            Self::Certificate(c) => &mut c.sites,
            Self::Protocol(p) => &mut p.sites,
            Self::Library(l) => &mut l.sites,
        };
        qlens_core::ids::merge_site_ids(sites, extra);
    }

    /// Combines observations of the same asset, filling missing parameters
    /// without overwriting earlier evidence. A different ID replaces the asset.
    #[must_use]
    pub fn merge_observation(mut self, incoming: Self) -> Self {
        if self == incoming || self.id() != incoming.id() {
            return incoming;
        }
        self.merge_sites(incoming.sites());
        match (&mut self, incoming) {
            (Self::Algorithm(a), Self::Algorithm(b)) => {
                a.oid = a.oid.take().or(b.oid);
                a.nist_level = a.nist_level.or(b.nist_level);
                a.classical_bits = a.classical_bits.or(b.classical_bits);
            }
            (Self::Key(a), Self::Key(b)) => {
                a.size = a.size.or(b.size);
                a.curve = a.curve.take().or(b.curve);
            }
            (Self::Certificate(a), Self::Certificate(b)) => {
                a.issuer_certificate = a.issuer_certificate.or(b.issuer_certificate);
            }
            _ => {}
        }
        self
    }

    /// Returns all site IDs directly referenced on this asset.
    #[must_use]
    pub fn sites(&self) -> &[SiteId] {
        match self {
            Self::Algorithm(a) => &a.sites,
            Self::Key(k) => &k.sites,
            Self::Certificate(c) => &c.sites,
            Self::Protocol(p) => &p.sites,
            Self::Library(l) => &l.sites,
        }
    }
}

#[derive(Serialize)]
struct WireAlgorithmAsset<'a> {
    id: &'a Calg,
    kind: AssetKind,
    family: &'a str,
    primitive: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameter_set: &'a Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    params: &'a BTreeMap<String, DetailValue>,
    quantum: &'a QuantumStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    classical_bits: &'a Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oid: &'a Option<Oid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nist_level: &'a Option<NistQuantumLevel>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sites: &'a Vec<SiteId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cyclonedx: &'a Option<CycloneDxData>,
    #[serde(flatten)]
    extra: &'a BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
struct WireKeyAsset<'a> {
    id: KeyId,
    kind: AssetKind,
    key_type: KeyType,
    algorithm: &'a Option<Calg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    curve: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encrypted_at_rest: Option<bool>,
    storage: KeyStorage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sites: &'a Vec<SiteId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cyclonedx: &'a Option<CycloneDxData>,
    #[serde(flatten)]
    extra: &'a BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
struct WireCertAsset<'a> {
    id: CertId,
    kind: AssetKind,
    subject: &'a str,
    issuer: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    serial: &'a Option<String>,
    not_before: &'a Timestamp,
    not_after: &'a Timestamp,
    public_key: KeyId,
    signature_algorithm: &'a Calg,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_certificate: Option<CertId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    self_signed: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    key_usage: &'a Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ext_key_usage: &'a Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sites: &'a Vec<SiteId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cyclonedx: &'a Option<CycloneDxData>,
    #[serde(flatten)]
    extra: &'a BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
struct WireProtocolAsset<'a> {
    id: ProtoId,
    kind: AssetKind,
    protocol: ProtocolKind,
    role: ProtocolRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    versions: &'a Option<Value<Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cipher_suites: &'a Option<Value<Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: &'a Option<Value<Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_algorithms: &'a Option<Value<Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_peer: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sites: &'a Vec<SiteId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cyclonedx: &'a Option<CycloneDxData>,
    #[serde(flatten)]
    extra: &'a BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
struct WireLibraryAsset<'a> {
    id: LibId,
    kind: AssetKind,
    subkind: &'static str,
    symbol: &'a str,
    blast_radius: NonZeroU32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sites: &'a Vec<SiteId>,
    #[serde(flatten)]
    extra: &'a BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct DeLibraryAsset {
    id: LibId,
    subkind: String,
    symbol: String,
    blast_radius: NonZeroU32,
    #[serde(default)]
    sites: Vec<SiteId>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

impl Serialize for Asset {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Algorithm(a) => WireAlgorithmAsset {
                id: &a.id,
                kind: AssetKind::Algorithm,
                family: &a.family,
                primitive: &a.primitive,
                parameter_set: &a.parameter_set,
                params: &a.params,
                quantum: &a.quantum,
                classical_bits: &a.classical_bits,
                oid: &a.oid,
                nist_level: &a.nist_level,
                sites: &a.sites,
                cyclonedx: &a.cyclonedx,
                extra: &a.extra,
            }
            .serialize(serializer),
            Self::Key(k) => WireKeyAsset {
                id: k.id,
                kind: AssetKind::Key,
                key_type: k.key_type,
                algorithm: &k.algorithm,
                size: k.size,
                curve: &k.curve,
                encrypted_at_rest: k.encrypted_at_rest,
                storage: k.storage,
                sites: &k.sites,
                cyclonedx: &k.cyclonedx,
                extra: &k.extra,
            }
            .serialize(serializer),
            Self::Certificate(c) => WireCertAsset {
                id: c.id,
                kind: AssetKind::Certificate,
                subject: &c.subject,
                issuer: &c.issuer,
                serial: &c.serial,
                not_before: &c.not_before,
                not_after: &c.not_after,
                public_key: c.public_key,
                signature_algorithm: &c.signature_algorithm,
                issuer_certificate: c.issuer_certificate,
                self_signed: c.self_signed,
                key_usage: &c.key_usage,
                ext_key_usage: &c.ext_key_usage,
                sites: &c.sites,
                cyclonedx: &c.cyclonedx,
                extra: &c.extra,
            }
            .serialize(serializer),
            Self::Protocol(p) => WireProtocolAsset {
                id: p.id,
                kind: AssetKind::Protocol,
                protocol: p.protocol,
                role: p.role,
                versions: &p.versions,
                cipher_suites: &p.cipher_suites,
                groups: &p.groups,
                signature_algorithms: &p.signature_algorithms,
                verify_peer: p.verify_peer,
                sites: &p.sites,
                cyclonedx: &p.cyclonedx,
                extra: &p.extra,
            }
            .serialize(serializer),
            Self::Library(l) => WireLibraryAsset {
                id: l.id,
                kind: AssetKind::Library,
                subkind: "in_house_wrapper",
                symbol: &l.symbol,
                blast_radius: l.blast_radius,
                sites: &l.sites,
                extra: &l.extra,
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Asset {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut obj = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        let kind_val = obj
            .remove("kind")
            .ok_or_else(|| de::Error::missing_field("kind"))?;
        let kind = AssetKind::deserialize(kind_val).map_err(de::Error::custom)?;
        let val = serde_json::Value::Object(obj);
        match kind {
            AssetKind::Algorithm => serde_json::from_value(val)
                .map(Self::Algorithm)
                .map_err(de::Error::custom),
            AssetKind::Key => serde_json::from_value(val)
                .map(Self::Key)
                .map_err(de::Error::custom),
            AssetKind::Certificate => serde_json::from_value(val)
                .map(Self::Certificate)
                .map_err(de::Error::custom),
            AssetKind::Protocol => serde_json::from_value(val)
                .map(Self::Protocol)
                .map_err(de::Error::custom),
            AssetKind::Library => {
                let raw: DeLibraryAsset = serde_json::from_value(val).map_err(de::Error::custom)?;
                if raw.subkind != "in_house_wrapper" {
                    return Err(de::Error::custom(format!(
                        "unsupported library asset subkind `{}`",
                        raw.subkind
                    )));
                }
                Ok(Self::Library(InHouseLibrary {
                    id: raw.id,
                    symbol: raw.symbol,
                    blast_radius: raw.blast_radius,
                    sites: raw.sites,
                    extra: raw.extra,
                }))
            }
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Asset {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Asset")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "required": ["id", "kind"],
            "properties": {
                "kind": generator.subschema_for::<AssetKind>(),
                "sites": { "type": "array", "items": generator.subschema_for::<SiteId>() },
                "cyclonedx": { "type": "object" }
            },
            "allOf": [
                {
                    "if": { "properties": { "kind": { "const": "algorithm" } } },
                    "then": generator.subschema_for::<AlgorithmAsset>()
                },
                {
                    "if": { "properties": { "kind": { "const": "key" } } },
                    "then": generator.subschema_for::<KeyAsset>()
                },
                {
                    "if": { "properties": { "kind": { "const": "certificate" } } },
                    "then": generator.subschema_for::<CertificateAsset>()
                },
                {
                    "if": { "properties": { "kind": { "const": "protocol" } } },
                    "then": generator.subschema_for::<ProtocolAsset>()
                },
                {
                    "if": { "properties": { "kind": { "const": "library" } } },
                    "then": {
                        "allOf": [
                            generator.subschema_for::<InHouseLibrary>(),
                            {
                                "required": ["subkind"],
                                "properties": {
                                    "subkind": { "const": "in_house_wrapper" }
                                }
                            }
                        ]
                    }
                }
            ]
        })
    }
}

/// Source, config, or artifact location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Site {
    /// Stable site ID (`s:<b32>`).
    pub id: SiteId,
    /// Owning component (`c:<b32>`).
    pub component: ComponentId,
    /// Normalized workspace-relative file path (or `image:<digest>/<path>[!/<inner>...]` / `<path>!/<inner>`).
    pub file: RepoPath,
    /// 1-based source range.
    pub range: Range,
    /// Optional 0-based, end-exclusive byte offset range into the innermost addressed file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<ByteSpan>,
    /// Enclosing symbol name, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// File/site origin category.
    pub origin: Origin,
    /// Single-line snippet excerpt (`None` when `output.excerpts = false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    /// Optional byte-offset alignment for the highlighted expression inside `excerpt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt_highlight: Option<Highlight>,
    /// BLAKE3 digest of the snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet_hash: Option<Digest>,
    /// Optional structured API call record when this site represents a syntactic cryptographic API invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_call: Option<ApiCallRecord>,
    /// Configuration-only records anchored at this site when setup has no evidenced terminal operation in scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configurations: Vec<ConfigurationRecord>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Site {
    /// Whether this location describes an artifact. Source calls may also have byte spans.
    /// Older compiled reports can carry a source origin with a fallback range or
    /// a debug line mapped from JVM or CIL bytecode.
    #[must_use]
    pub fn is_artifact(&self) -> bool {
        let start = self.range.start;
        let placeholder = start == self.range.end && start.line == 1 && start.column == 1;
        let path = self.file.as_str();
        self.origin == Origin::Artifact
            || (self.bytes.is_some()
                && (placeholder
                    || path.ends_with(".class")
                    || path.ends_with(".dll")
                    || path.ends_with(".exe")))
    }
}

/// Ordered data-flow path explaining a value, key origin, or sink reachability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Flow {
    /// Content-addressed flow ID (`f:<b32>`).
    pub id: FlowId,
    /// Semantic role of the path.
    pub role: FlowRole,
    /// Calibrated confidence score.
    pub confidence: Confidence,
    /// Ordered steps from origin to sink/target.
    pub steps: Vec<FlowStep>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Concrete evidence item supporting one or more facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Evidence {
    /// Content-addressed evidence ID (`e:<b32>`).
    pub id: EvidenceId,
    /// Evidence category.
    pub kind: EvidenceKind,
    /// Associated source or artifact site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<SiteId>,
    /// Matching KB API model reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelRef>,
    /// Structured evidence details.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub detail: BTreeMap<String, DetailValue>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Concrete cryptographic usage fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Usage {
    /// Stable content-addressed usage identifier (`u:<b32>`).
    pub id: UsageId,
    /// Cryptographic operation.
    pub operation: Operation,
    /// Canonical algorithm (`Value<Calg>`).
    pub algorithm: Value<Calg>,
    /// Extracted cryptographic parameters keyed by canonical role.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<ParamRole, Value<ParamValue>>,
    /// Key binding when this operation consumes a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyBinding>,
    /// Inferred purpose classification.
    pub purpose: Classified<Purpose>,
    /// Quantum security status.
    pub quantum: QuantumStatus,
    /// Classical security strength in bits, when resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_bits: Option<u16>,
    /// Quantum threat exposure classification.
    pub exposure: Exposure,
    /// Upstream usages determining exposure (for example key wrapping).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exposure_basis: Vec<UsageId>,
    /// Contingent quantum exposure if the PQ hardness assumption(s) in `pq_assumptions` fall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contingent: Option<Contingent>,
    /// Cryptographic agility characteristics.
    pub agility: Agility,
    /// Observed post-quantum transition posture for this usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition_posture: Option<TransitionPosture>,
    /// Policy floor status for offered options when `agility.binding == negotiated`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiation_floor: Option<NegotiationFloor>,
    /// Algorithm-identification status when persisting or reading a serialized cryptographic blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_format: Option<StoredFormat>,
    /// Static reachability from application entry points.
    pub reachability: Reachability,
    /// Origin category of the usage site (mirrors the owning `Site.origin` for direct policy projection).
    pub origin: Origin,
    /// Implementation category.
    pub implementation: Implementation,
    /// Providing component or in-house library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<LibraryRef>,
    /// Primary source or artifact site ID.
    pub site: SiteId,
    /// Ordered, deduplicated contributing API call site IDs (`s:<b32>`) assembled into this operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_sites: Vec<SiteId>,
    /// Wrapper or dependency call chain, outermost first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<SiteId>,
    /// Associated data-flow paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<FlowId>,
    /// Neutral classical-hygiene observations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<Observation>,
    /// Environment profile name when config forked across profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_profile: Option<String>,
    /// Path condition when present only on some control-flow branches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    /// Baseline status when scanned with `--baseline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BaselineState>,
    /// Highest contributing resolution tier.
    pub tier: Tier,
    /// Calibrated confidence score.
    pub confidence: Confidence,
    /// Ordered provenance derivation chain.
    pub derivation: Vec<DerivationStep>,
    /// Supporting evidence IDs (non-empty).
    pub evidence: Vec<EvidenceId>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Non-fatal scan diagnostic recorded during discovery, parsing, or analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Diagnostic {
    /// Diagnostic severity level.
    pub level: DiagnosticLevel,
    /// Machine-readable diagnostic code.
    pub code: String,
    /// Human-readable description.
    pub message: String,
    /// Optional workspace-relative file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<RepoPath>,
    /// Optional source site ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<SiteId>,
    /// Optional 1-based source range associated with the diagnostic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<Range>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Container holding the six QLG fact entity collections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Facts {
    /// Scanned root and dependency components.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<Component>,
    /// Algorithms, keys, certificates, protocols, and in-house wrappers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<Asset>,
    /// Source, config, and artifact locations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<Site>,
    /// Data-flow paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<Flow>,
    /// Supporting evidence items.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    /// Cryptographic usages.
    #[serde(default)]
    pub usages: Vec<Usage>,
}
