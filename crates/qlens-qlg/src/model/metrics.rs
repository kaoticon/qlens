// Breadcrumb: crates/qlens-qlg/src/model/metrics.rs — QLG agility metrics, posture counts, annotations, and suppressions.
//! QLG agility metrics, posture counts, annotations, and suppressions.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;

use super::{
    decimal_1, decimal_3, opt_decimal_1, opt_decimal_3, AnyEntityId, Date, DecisionOutcome,
    Timestamp,
};
use qlens_core::{
    AgilityBinding, AlgorithmSelection, AnnotationId, ApiCallCoverageStatus, Digest, KeyStorage,
    NegotiationFloor, Origin, Purpose, Reachability, SeriesEvidence, SiteId, StoredFormat,
    TransitionPosture,
};
use serde::{Deserialize, Serialize};

/// Reason `AgilityMetrics::score` is `null` (`#/$defs/metrics/properties/agility/properties/reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ScoreNullReason {
    /// No usages matched the configured agility scope filters.
    NoInScopeUsages,
}

define_string_enum_methods!(ScoreNullReason, [
    NoInScopeUsages => "no_in_scope_usages",
]);

/// Uncertainty interval `[min, max]` on `0..=100` for [`AgilityMetrics::score`], emitted at 1 decimal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ScoreRange {
    /// Lower bound `[0, 100]`.
    #[serde(with = "decimal_1")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "f64", range(min = 0.0, max = 100.0))
    )]
    pub min: f64,
    /// Upper bound `[0, 100]`.
    #[serde(with = "decimal_1")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "f64", range(min = 0.0, max = 100.0))
    )]
    pub max: f64,
}

/// Uncertainty interval `[min, max]` on `[0.0, 1.0]` for [`SubScore`], emitted at 3 decimals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UnitRange {
    /// Lower bound `[0, 1]`.
    #[serde(with = "decimal_3")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "f64", range(min = 0.0, max = 1.0))
    )]
    pub min: f64,
    /// Upper bound `[0, 1]`.
    #[serde(with = "decimal_3")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "f64", range(min = 0.0, max = 1.0))
    )]
    pub max: f64,
}

/// Sub-score computation status (`#/$defs/subScore/properties/status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SubScoreStatus {
    /// Sub-score was computed cleanly.
    Computed,
    /// No items in scope apply to this sub-score.
    NotApplicable,
    /// Required inputs were missing so the sub-score was skipped.
    NotComputed,
}

define_string_enum_methods!(SubScoreStatus, [
    Computed => "computed",
    NotApplicable => "not_applicable",
    NotComputed => "not_computed",
]);

/// Single agility sub-score (`#/$defs/subScore`), emitted at 3 decimal places.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SubScore {
    /// Computation status (`computed`, `not_applicable`, or `not_computed`).
    pub status: SubScoreStatus,
    /// Point estimate in `[0, 1]` (required when `status == Computed`).
    #[serde(
        with = "opt_decimal_3",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<f64>", range(min = 0.0, max = 1.0))
    )]
    pub value: Option<f64>,
    /// Uncertainty interval (required when `status == Computed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<UnitRange>,
    /// Usage or component count over which the sub-score was computed (required when `status == Computed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// Count of unknown items widened into `range`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<u64>,
    /// Distinct migration points counted for centralization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_points: Option<u64>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Effective sub-score weights used in `agility@1` (`#/$defs/metrics/properties/agility/properties/weights`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AgilityWeights {
    /// Binding weight.
    #[serde(with = "decimal_3")]
    #[cfg_attr(feature = "schema", schemars(with = "f64", range(min = 0.0)))]
    pub binding: f64,
    /// Centralization weight.
    #[serde(with = "decimal_3")]
    #[cfg_attr(feature = "schema", schemars(with = "f64", range(min = 0.0)))]
    pub centralization: f64,
    /// Library PQC readiness weight.
    #[serde(with = "decimal_3")]
    #[cfg_attr(feature = "schema", schemars(with = "f64", range(min = 0.0)))]
    pub library_readiness: f64,
    /// Fixability weight.
    #[serde(with = "decimal_3")]
    #[cfg_attr(feature = "schema", schemars(with = "f64", range(min = 0.0)))]
    pub fixability: f64,
}

/// Scope filter summary for `agility@1` (`#/$defs/metrics/properties/agility/properties/scope`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AgilityScope {
    /// Included origin categories.
    pub origins: Vec<Origin>,
    /// Included reachability categories.
    pub reachability: Vec<Reachability>,
    /// Purposes excluded from agility debt.
    pub excluded_purposes: Vec<Purpose>,
    /// Count of in-scope usages.
    pub usages: u64,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Four agility sub-scores (`#/$defs/metrics/properties/agility/properties/sub_scores`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AgilitySubScores {
    /// Parameter/algorithm binding score.
    pub binding: SubScore,
    /// Centralization of crypto sites score.
    pub centralization: SubScore,
    /// Dependency library PQC readiness score.
    pub library_readiness: SubScore,
    /// Safe remediation fixability score.
    pub fixability: SubScore,
}

/// Top contributor to agility debt (`#/$defs/metrics/properties/agility/properties/top_contributors`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AgilityContributor {
    /// Migration point site ID.
    pub migration_point: SiteId,
    /// Dominant algorithm binding at `migration_point`.
    pub binding: AgilityBinding,
    /// Usage count anchored at `migration_point` (`>= 1`).
    pub usages: NonZeroU32,
    /// Weighted agility debt contributed by `migration_point`.
    #[serde(with = "decimal_3")]
    #[cfg_attr(feature = "schema", schemars(with = "f64", range(min = 0.0)))]
    pub debt: f64,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Repository crypto agility metrics (`agility@1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AgilityMetrics {
    /// Method identifier (`agility@<N>`).
    pub method: String,
    /// Repository agility score `0..=100` rounded to 1 decimal place, or `null` when out of scope.
    #[serde(with = "opt_decimal_1")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<f64>", range(min = 0.0, max = 100.0))
    )]
    pub score: Option<f64>,
    /// Required explanation when `score` is `null`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ScoreNullReason>,
    /// Score uncertainty range (required when `score` is non-null).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<ScoreRange>,
    /// Effective sub-score weights.
    pub weights: AgilityWeights,
    /// Usage scope filters applied.
    pub scope: AgilityScope,
    /// Component sub-scores.
    pub sub_scores: AgilitySubScores,
    /// Ranked top debt contributors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_contributors: Vec<AgilityContributor>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Method version identifier emitted by the `agility-context@1` context reporter.
pub const AGILITY_CONTEXT_METHOD_V1: &str = "agility-context@1";

/// Key enum for transition posture counts, including `unobserved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PostureCountKey {
    /// Usages offering only policy-passing algorithms with at least one post-quantum option.
    NewOnly,
    /// Usages offering both a post-quantum and a classical algorithm for the same operation.
    Hybrid,
    /// Usages offering a policy-passing algorithm while still accepting a deprecated or disallowed one.
    ClassicalFallback,
    /// Usages where every offered algorithm is deprecated or disallowed under policy.
    OldOnly,
    /// In-scope usages without an observed posture.
    Unobserved,
}

define_string_enum_methods!(PostureCountKey, [
    NewOnly => "new_only",
    Hybrid => "hybrid",
    ClassicalFallback => "classical_fallback",
    OldOnly => "old_only",
    Unobserved => "unobserved",
]);

impl From<TransitionPosture> for PostureCountKey {
    fn from(posture: TransitionPosture) -> Self {
        match posture {
            TransitionPosture::NewOnly => Self::NewOnly,
            TransitionPosture::Hybrid => Self::Hybrid,
            TransitionPosture::ClassicalFallback => Self::ClassicalFallback,
            TransitionPosture::OldOnly => Self::OldOnly,
        }
    }
}

/// In-scope usage counts grouped by transition posture (`metrics.agility_context.posture`).
pub type PostureCounts = BTreeMap<PostureCountKey, u64>;

/// Document key asset counts grouped by storage category (`metrics.agility_context.keys_by_storage`).
pub type KeysByStorageCounts = BTreeMap<KeyStorage, u64>;

/// Document certificate signature and horizon expiration counts (`metrics.agility_context.certificates`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CertificateContextCounts {
    /// Certificates signed with a policy-deprecated signature algorithm.
    pub deprecated_signature: u64,
    /// Certificates signed with a policy-disallowed or non-compliant signature algorithm.
    pub disallowed_signature: u64,
    /// Certificates whose `not_after` falls within `horizon_days` of the evaluation reference time.
    pub expiring_within_horizon: u64,
    /// Configured expiration horizon in days.
    pub horizon_days: u32,
}

/// Negotiated usage counts grouped by offered floor status (`metrics.agility_context.negotiation`).
pub type NegotiationCounts = BTreeMap<NegotiationFloor, u64>;

/// Persisted-blob usage counts grouped by stored format identification (`metrics.agility_context.stored_format`).
pub type StoredFormatCounts = BTreeMap<StoredFormat, u64>;

/// Component counts grouped by algorithm selection mechanism (`metrics.agility_context.algorithm_selection`).
pub type AlgorithmSelectionCounts = BTreeMap<AlgorithmSelection, u64>;

/// Repository cryptographic agility context summary (`metrics.agility_context`, `agility-context@1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AgilityContext {
    /// Method identifier (for example `"agility-context@1"`).
    pub method: String,
    /// Scan API-call inventory status (`null` when `scope.api_call_inventory` is absent).
    #[serde(default)]
    pub inventory_status: Option<ApiCallCoverageStatus>,
    /// In-scope usage transition posture counts.
    pub posture: PostureCounts,
    /// Document key asset counts by storage kind.
    pub keys_by_storage: KeysByStorageCounts,
    /// Document certificate signature and expiration horizon counts.
    pub certificates: CertificateContextCounts,
    /// Negotiated usage floor counts.
    pub negotiation: NegotiationCounts,
    /// Stored-format identification counts.
    pub stored_format: StoredFormatCounts,
    /// Component algorithm-selection counts.
    pub algorithm_selection: AlgorithmSelectionCounts,
}

/// Summary of policy-free usage guidance coverage (`metrics.usage_guidance`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UsageGuidanceMetrics {
    /// Distinct usages carrying at least one policy-free manual guidance plan.
    pub usages_with_guidance: usize,
    /// Total usages present in the document inventory.
    pub inventory_usages: usize,
}

/// Summary of remediation decision coverage across findings (`metrics.remediation_decisions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RemediationDecisionMetrics {
    /// Distinct findings requiring a remediation decision.
    pub in_scope: usize,
    /// Findings with a computed remediation decision.
    pub computed: usize,
    /// Counts grouped by [`DecisionOutcome`].
    pub by_outcome: BTreeMap<DecisionOutcome, u64>,
}

/// Derived repository-level metrics container (`metrics`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Metrics {
    /// Agility score breakdown (`agility@1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agility: Option<AgilityMetrics>,
    /// Cryptographic agility context counts (`agility-context@1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agility_context: Option<AgilityContext>,
    /// Coverage summary for policy-free usage guidance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_guidance: Option<UsageGuidanceMetrics>,
    /// Coverage summary for per-finding remediation decisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_decisions: Option<RemediationDecisionMetrics>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Annotation classification (`#/$defs/annotation/properties/kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AnnotationKind {
    /// Policy-gate suppression with documented rationale (`>= 10` chars).
    Suppression,
    /// Triage note.
    Triage,
    /// Human or assistant explanation.
    Explanation,
    /// Declared data confidentiality lifetime.
    DataLifetime,
    /// General annotation note.
    Note,
    /// Human cryptographic purpose assertion recorded beside the inferred purpose.
    Purpose,
    /// Marks an in-house function as a cryptographic wrapper.
    Wrapper,
    /// Explicit human deployment attestation on a patch series.
    Attestation,
}

define_string_enum_methods!(AnnotationKind, [
    Suppression => "suppression",
    Triage => "triage",
    Explanation => "explanation",
    DataLifetime => "data_lifetime",
    Note => "note",
    Purpose => "purpose",
    Wrapper => "wrapper",
    Attestation => "attestation",
]);

/// Author category for an [`Annotation`] (`#/$defs/annotation/properties/author/properties/type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AnnotationAuthorType {
    /// Human engineer or reviewer.
    Human,
    /// LLM assistant.
    Llm,
    /// Automated tool or inline comment importer.
    Tool,
}

define_string_enum_methods!(AnnotationAuthorType, [
    Human => "human",
    Llm => "llm",
    Tool => "tool",
]);

/// Provenance of an [`Annotation`] (`#/$defs/annotation/properties/author`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AnnotationAuthor {
    /// Human author.
    Human {
        /// Reviewer name or email.
        name: String,
    },
    /// LLM assistant author.
    Llm {
        /// Assistant identifier.
        name: String,
        /// Model name.
        model: String,
        /// Digest of the sanitized prompt.
        prompt_digest: Digest,
    },
    /// Automated tool author.
    Tool {
        /// Tool identifier.
        name: String,
    },
}

/// Structured deployment attestation payload on [`AnnotationKind::Attestation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AttestationRecord {
    /// Attested evidence identifier from the closed `SeriesEvidence` set.
    pub evidence: SeriesEvidence,
    /// Optional value (for example an RFC 3339 timestamp for `no_legacy_writes_since`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Optional 1-based stage index targeted by the attestation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<NonZeroU32>,
}

/// Human or assistant annotation layered atop QLG facts (`#/$defs/annotation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Annotation {
    /// Content-addressed annotation ID (`n:<b32>`).
    pub id: AnnotationId,
    /// Subject entity ID (including [`SeriesId`] for [`AnnotationKind::Attestation`]).
    pub subject: AnyEntityId,
    /// Annotation category.
    pub kind: AnnotationKind,
    /// Author provenance.
    pub author: AnnotationAuthor,
    /// Annotation text body (`>= 10` chars when `kind == Suppression`).
    pub body: String,
    /// Creation timestamp (RFC 3339).
    pub created: Timestamp,
    /// Optional suppression expiration date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Date>,
    /// Optional origin pointer (for example `inline:src/...:87`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Optional policy rule ID (or `"*"`) targeted by a `suppression` annotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Attestation details (required when `kind == Attestation`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<AttestationRecord>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Annotation {
    /// Returns a typed [`crate::suppression::Suppression`] view when this annotation represents a
    /// suppression with a valid expiration date.
    #[must_use]
    pub fn as_suppression(&self) -> Option<crate::suppression::Suppression<'_>> {
        crate::suppression::Suppression::from_annotation(self)
    }
}
