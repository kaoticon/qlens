// Breadcrumb: crates/qlens-qlg/src/model/header.rs — QLG header, tool, subject, scope, stats, and component records.
//! QLG header, tool, subject, scope, stats, and component records.

use std::collections::BTreeMap;

#[cfg(feature = "schema")]
use super::const_u32_1;
use super::{DocKind, DocUrn, FormatVersion, Timestamp};
use qlens_core::{
    compute_composite_root_digest, AlgorithmSelection, ApiCallInventory, ComponentId,
    ComponentRole, CryptoClass, Digest, ImageSubject, PqCapability, Purl, Scope as DepScope,
    SubjectKind, SummarySource, Tier, VcsType,
};
use serde::{Deserialize, Serialize};

/// Entry replaced by a KB supplement layer inside [`KbLayerProvenance`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct KbLayerReplacement {
    /// Replaced document kind.
    pub kind: String,
    /// Replaced document identifier.
    pub id: String,
    /// Digest of the predecessor document replaced by the layer.
    pub predecessor: Digest,
}

/// Supplement layer provenance entry inside [`KbProvenance`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct KbLayerProvenance {
    /// Publisher namespace for the supplement layer.
    pub namespace: String,
    /// Content digest of the supplement bundle.
    pub digest: Digest,
    /// Documents replaced by this supplement layer.
    #[serde(default)]
    pub replaces: Vec<KbLayerReplacement>,
}

/// Closed kind vocabulary for local KB overlays inside [`KbProvenance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum KbLocalProvenanceKind {
    /// Local API model overlay.
    ApiModel,
    /// Local remediation recipe overlay.
    Recipe,
}

/// Local overlay input recorded inside [`KbProvenance`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct KbLocalProvenance {
    /// Kind of local overlay input.
    pub kind: KbLocalProvenanceKind,
    /// Content digest of the local overlay input.
    pub digest: Digest,
}

/// Effective KB inputs in application order (`tool.kb.provenance`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct KbProvenance {
    /// Schema version (must equal `1`).
    #[cfg_attr(feature = "schema", schemars(schema_with = "const_u32_1"))]
    pub version: u32,
    /// Base KB bundle digest.
    pub base: Digest,
    /// Applied supplement layers in order.
    #[serde(default)]
    pub layers: Vec<KbLayerProvenance>,
    /// Applied local overlay inputs in order.
    #[serde(default)]
    pub local: Vec<KbLocalProvenance>,
}

/// Knowledge Base bundle reference embedded inside [`ToolInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KbRef {
    /// KB release or bundle version string.
    pub version: String,
    /// Content digest of the KB bundle.
    pub digest: Digest,
    /// Effective KB provenance chain when layers or local overlays were applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<KbProvenance>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Policy pack identity and content digest (`#/$defs/policyRef`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PolicyRef {
    /// Policy pack identifier (for example `nist-ir-8547`).
    pub id: String,
    /// Policy pack version string.
    pub version: String,
    /// Content digest of the policy pack definition.
    pub digest: Digest,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Scanner and configuration provenance (`tool` member of QLG documents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ToolInfo {
    /// Tool name (typically `"qlens"`).
    pub name: String,
    /// Tool semantic version string.
    pub version: String,
    /// Knowledge Base version and digest used for the scan.
    pub kb: KbRef,
    /// Active policy packs recorded with the scan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<PolicyRef>,
    /// Digest of the effective runtime configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<Digest>,
    /// Whether paths were redacted when saving the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths_redacted: Option<bool>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// VCS metadata attached to [`Subject`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VcsInfo {
    /// Version-control system type (`git`, `hg`, or `svn`).
    #[serde(rename = "type")]
    pub vcs_type: VcsType,
    /// Upstream repository URL, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Checked-out commit or revision identifier.
    pub revision: String,
    /// Active branch name, if not detached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Whether the working tree had uncommitted modifications during scanning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty: Option<bool>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Scanned repository, directory, archive, container image, or composite subject description (`subject`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Subject {
    /// Subject category (`repository`, `directory`, `archive`, `image`, or `composite`).
    pub kind: SubjectKind,
    /// Human-readable project, image, or archive name.
    pub name: String,
    /// Optional VCS provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs: Option<VcsInfo>,
    /// Container image metadata (required when `kind == SubjectKind::Image`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageSubject>,
    /// Constituent subjects (required when `kind == SubjectKind::Composite`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Subject>,
    /// Cryptographic digest over the scanned input tree (or manifest digest for `image`, or JCS array SHA-256 for `composite`).
    pub root_digest: Digest,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Subject {
    /// Constructs a QLG 1.0 `image` subject (`subject.kind = "image"`, `root_digest = image.digest`).
    #[must_use]
    pub fn new_image(name: impl Into<String>, image: ImageSubject) -> Self {
        let root_digest = image.digest;
        Self {
            kind: SubjectKind::Image,
            name: name.into(),
            vcs: None,
            image: Some(image),
            parts: Vec::new(),
            root_digest,
            extra: BTreeMap::new(),
        }
    }

    /// Constructs a QLG 1.0 `composite` subject (`subject.kind = "composite"`, `parts` sorted by `root_digest`,
    /// `root_digest` = SHA-256 of the JCS array of part root digests).
    #[must_use]
    pub fn new_composite(name: impl Into<String>, mut parts: Vec<Self>) -> Self {
        parts.sort_by_key(|p| p.root_digest);
        let digests: Vec<Digest> = parts.iter().map(|p| p.root_digest).collect();
        let root_digest = compute_composite_root_digest(&digests);
        Self {
            kind: SubjectKind::Composite,
            name: name.into(),
            vcs: None,
            image: None,
            parts,
            root_digest,
            extra: BTreeMap::new(),
        }
    }

    /// Returns the attached [`ImageSubject`] metadata when present.
    #[must_use]
    pub const fn image(&self) -> Option<&ImageSubject> {
        self.image.as_ref()
    }

    /// Sets `subject.image`, updates `kind` to [`SubjectKind::Image`], and sets `root_digest` to `image.digest`.
    pub fn set_image(&mut self, image: ImageSubject) {
        self.kind = SubjectKind::Image;
        self.root_digest = image.digest;
        self.image = Some(image);
    }

    /// Returns the constituent `parts` slice of a `composite` subject.
    #[must_use]
    pub fn parts(&self) -> &[Self] {
        &self.parts
    }

    /// Sets `subject.parts` sorted by `root_digest`, updates `kind` to [`SubjectKind::Composite`],
    /// and recomputes `root_digest` as SHA-256 of the JCS array of part root digests.
    pub fn set_parts(&mut self, mut parts: Vec<Self>) {
        parts.sort_by_key(|p| p.root_digest);
        let digests: Vec<Digest> = parts.iter().map(|p| p.root_digest).collect();
        self.kind = SubjectKind::Composite;
        self.root_digest = compute_composite_root_digest(&digests);
        self.parts = parts;
    }
}

/// Configured analysis scope and active tiers (`scope`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Scope {
    /// Source/artifact languages detected and analyzed.
    pub languages: Vec<String>,
    /// Resolution tiers executed during the scan.
    pub tiers_used: Vec<Tier>,
    /// Configured inclusion path globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Configured exclusion path globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Enabled analyzers contributing facts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analyzers: Vec<String>,
    /// Total analysis budget hits encountered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_hits: Option<u64>,
    /// Producer coverage metadata for API-call inventory collection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_call_inventory: Option<ApiCallInventory>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Reference to another QLG document (`#/$defs/docRef`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DocRef {
    /// Target document URN or identifier.
    pub id: String,
    /// Canonical content digest of the referenced document.
    pub digest: Digest,
    /// Optional VCS revision identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Scan counts and timings (`stats`, excluded from [`crate::canonical_digest`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Stats {
    /// Total files scanned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_scanned: Option<u64>,
    /// Total usage records emitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usages: Option<u64>,
    /// Elapsed wall-clock duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Number of Tier 1 vs Tier 2 symbol resolution disagreements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_conflicts: Option<u64>,
    /// Per-policy-pack count of usages that matched no rule of that pack. Omitted on merged documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_unmatched: Option<BTreeMap<String, u64>>,
    /// Additional read-only statistics fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Envelope header metadata shared by JSON and NDJSON QLG documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Header {
    /// QLG specification version (`"1.0"`).
    pub qlg: FormatVersion,
    /// Document kind (`scan`, `assessment`, or `diff`).
    #[serde(rename = "type")]
    pub kind: DocKind,
    /// Unique document URN.
    pub id: DocUrn,
    /// Document creation timestamp (excluded from canonical digest).
    pub created: Timestamp,
    /// Scanner tool and active pack metadata.
    pub tool: ToolInfo,
    /// Scanned subject identity and root digest.
    pub subject: Subject,
    /// Analysis scope (required for `scan` documents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    /// Reference to the base scan document for `assessment` overlays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts_ref: Option<DocRef>,
}

/// Software component (root application, dependency, runtime, or system package).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Component {
    /// Stable component identifier (`c:<b32>`).
    pub id: ComponentId,
    /// Package URL, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<Purl>,
    /// Component name.
    pub name: String,
    /// Component version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Component role (`application`, `library`, `runtime`, `system`).
    pub role: ComponentRole,
    /// Dependency inclusion scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<DepScope>,
    /// Whether this component is a direct dependency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<bool>,
    /// Cryptographic library classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_class: Option<CryptoClass>,
    /// Post-quantum migration readiness summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_capability: Option<PqCapability>,
    /// Source of dependency summaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_source: Option<SummarySource>,
    /// Mechanism by which this component selects cryptographic algorithms, when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_selection: Option<AlgorithmSelection>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
