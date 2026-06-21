// Breadcrumb: crates/qlens-qlg/src/model/judgments.rs — QLG verdict, assessment, priority, remediation, and patch records.
//! QLG verdict, assessment, priority, remediation, and patch records.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;

#[cfg(feature = "schema")]
use super::const_u32_1;
use super::{AnyEntityId, Date, PolicyRef};
use qlens_core::{
    AssessmentId, BehaviorTestKind, BehaviorTestOutcome, Confidence, ConfigId, Digest, EvidenceId,
    Exposure, Origin, PatchId, PriorityId, Purpose, Range, Reachability, RemediationId, RepoPath,
    SeriesEvidence, SeriesId, SeriesStageStatus, SiteId, StageKind, UsageId, Value,
};
use serde::{de, Deserialize, Deserializer, Serialize};

/// Policy assessment verdict (`#/$defs/verdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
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

define_string_enum_methods!(Verdict, [
    BestPractice => "best_practice",
    Acceptable => "acceptable",
    Deprecated => "deprecated",
    Disallowed => "disallowed",
    NonCompliant => "non_compliant",
    NeedsReview => "needs_review",
    NotApplicable => "not_applicable",
]);

impl Verdict {
    /// Severity ordering shared by policy gates and standard report writers.
    #[must_use]
    pub const fn gate_rank(self) -> u8 {
        match self {
            Self::BestPractice | Self::Acceptable | Self::NotApplicable => 0,
            Self::NeedsReview => 1,
            Self::Deprecated => 2,
            Self::Disallowed | Self::NonCompliant => 3,
        }
    }

    /// Whether policy evaluation requires a remediation disposition.
    #[must_use]
    pub const fn requires_decision(self) -> bool {
        matches!(
            self,
            Self::Deprecated | Self::Disallowed | Self::NonCompliant | Self::NeedsReview
        )
    }
}

/// Future verdict transition after a deprecation deadline (`#/$defs/assessment/properties/then`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThenTransition {
    /// Target verdict once the transition deadline passes.
    pub verdict: Verdict,
    /// Effective deadline date.
    pub deadline: Date,
}

/// Candidate-specific verdict computed for `needs_review` assessments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CandidateVerdict {
    /// Candidate value evaluated against the policy rule.
    pub value: serde_json::Value,
    /// Verdict produced for this candidate value.
    pub verdict: Verdict,
}

/// Planning disposition for an individual policy finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    /// A strategy has a concrete proposed edit, subject to verification.
    EditCandidate,
    /// An unresolved fact or ambiguous edit owner requires operator input.
    NeedsInput,
    /// A strategy describes a manual or staged migration.
    MigrationPlan,
    /// The requested target contradicts a known constraint.
    IncompatibleTarget,
    /// No supported strategy addresses this policy finding.
    Unsupported,
}

define_string_enum_methods!(DecisionOutcome, [
    EditCandidate => "edit_candidate",
    NeedsInput => "needs_input",
    MigrationPlan => "migration_plan",
    IncompatibleTarget => "incompatible_target",
    Unsupported => "unsupported",
]);

/// Versioned per-finding plan. Its identity is the enclosing assessment and effective target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RemediationDecision {
    /// Decision contract version (`1`).
    #[serde(deserialize_with = "decision_version")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "const_u32_1"))]
    pub version: u32,
    /// Effective target profile digest. Absence denotes the default planner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_profile: Option<Digest>,
    /// Plan disposition independent of verification.
    pub outcome: DecisionOutcome,
    /// Machine-readable reason for this disposition.
    pub reason: String,
    /// Recorded source sites supporting this finding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_sites: Vec<SiteId>,
    /// Source or artifact evidence underlying the triggering fact.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceId>,
    /// Unique proposed change site, when established.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_point: Option<SiteId>,
    /// Inputs still needed to select or verify the migration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_inputs: Vec<String>,
    /// Action the operator can take given the current evidence.
    pub next_action: String,
    /// Status of the checks required to offer an edit.
    pub verification: VerificationStatus,
    /// Non-conflicting patches that passed the required checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<PatchId>,
    /// Check or conflict diagnostic when an edit cannot be offered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

pub(super) fn decision_version<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<u32, D::Error> {
    let version = u32::deserialize(deserializer)?;
    if version == 1 {
        Ok(version)
    } else {
        Err(de::Error::custom(format!(
            "unsupported remediation decision version {version}"
        )))
    }
}

/// Policy assessment layered over facts (`#/$defs/assessment`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Assessment {
    /// Assessment identifier (`a:<b32>`).
    pub id: AssessmentId,
    /// Evaluated fact entity (`asset`, `component`, `usage`, `site`, or `config`).
    pub subject: AnyEntityId,
    /// Optional configuration record identifier when assessing a standalone configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration_id: Option<ConfigId>,
    /// Policy pack version and digest that produced this verdict.
    pub policy: PolicyRef,
    /// Matching rule identifier inside the policy pack.
    pub rule: String,
    /// Resulting policy verdict.
    pub verdict: Verdict,
    /// Transition or compliance deadline, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<Date>,
    /// Scheduled verdict escalation after `deadline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub then: Option<ThenTransition>,
    /// Human-readable explanation of why the rule matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    /// Candidate verdicts when `verdict == needs_review`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_verdicts: Vec<CandidateVerdict>,
    /// Recipes authorized by the policy rule. None denotes historical data without recorded provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_recipes: Option<Vec<String>>,
    /// Optional CWE taxonomy identifiers attached by the policy rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cwe: Vec<String>,
    /// Optional non-CWE external reference identifiers attached by the policy rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    /// Computed remediation disposition for this assessment under the effective target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<RemediationDecision>,
    /// Bound remediation plan IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation: Vec<RemediationId>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Cross-policy urgency tier (`#/$defs/priorityLevel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PriorityLevel {
    /// Critical finding requiring immediate action.
    Critical,
    /// High-priority finding.
    High,
    /// Medium-priority finding.
    Medium,
    /// Low-priority finding.
    Low,
    /// Informational finding.
    Info,
}

define_string_enum_methods!(PriorityLevel, [
    Critical => "critical",
    High => "high",
    Medium => "medium",
    Low => "low",
    Info => "info",
]);

/// Priority pack provenance (`#/$defs/priority/properties/pack`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PriorityPackRef {
    /// Priority pack identifier (for example `qlens-default`).
    pub id: String,
    /// Priority pack version string.
    pub version: String,
    /// SHA-256 or BLAKE3 content digest.
    pub digest: Digest,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Counterfactual priority outcome when `Priority::uncertain` is `true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PriorityAlternative {
    /// Alternative priority level if unknowns resolve benignly.
    pub level: PriorityLevel,
    /// Rule ID that would match in that case.
    pub rule: String,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Explainable input snapshot consumed by a priority rule (`#/$defs/priority/properties/inputs`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PriorityInputs {
    /// Worst policy verdict across evaluated packs.
    pub worst_verdict: Verdict,
    /// Policy `id@version` strings contributing to `worst_verdict`.
    pub policies: Vec<String>,
    /// Earliest policy deadline, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_deadline: Option<Date>,
    /// Usage quantum threat exposure.
    pub exposure: Exposure,
    /// Usage static reachability.
    pub reachability: Reachability,
    /// Usage inferred purpose.
    pub purpose: Purpose,
    /// Usage site origin.
    pub origin: Origin,
    /// Required data confidentiality lifetime in years, if configured or unresolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_lifetime_years: Option<Value<serde_json::Value>>,
    /// Whether the usage is exposed to an untrusted network boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internet_facing: Option<Value<serde_json::Value>>,
    /// Usage calibrated confidence.
    pub confidence: Confidence,
    /// Agility blast radius at migration point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius: Option<NonZeroU32>,
    /// Hygiene observation IDs present on the usage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<String>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Cross-policy finding priority (`#/$defs/priority`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Priority {
    /// Content-addressed priority ID (`pri:<b32>`).
    pub id: PriorityId,
    /// Target usage ID (`u:<b32>`).
    pub subject: UsageId,
    /// Scoring method version (`priority@<N>`).
    pub method: String,
    /// Priority pack metadata.
    pub pack: PriorityPackRef,
    /// Computed urgency tier.
    pub level: PriorityLevel,
    /// 1-based rank across all prioritized usages.
    pub rank: NonZeroU32,
    /// Identifier of the first matching priority rule.
    pub rule: String,
    /// Whether the match depended on unresolved risk inputs.
    pub uncertain: bool,
    /// Names of unresolved inputs (required when `uncertain == true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknowns: Vec<String>,
    /// Alternative level/rule if unknowns resolve benignly (required when `uncertain == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alternative: Option<PriorityAlternative>,
    /// Reproducible input snapshot evaluated by `rule`.
    pub inputs: PriorityInputs,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Dependency upgrade distance required by a remediation or patch prerequisite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PrerequisiteUpgrade {
    /// Already meets version constraint.
    None,
    /// Patch upgrade required.
    Patch,
    /// Minor upgrade required.
    Minor,
    /// Major upgrade required.
    Major,
}

define_string_enum_methods!(PrerequisiteUpgrade, [
    None => "none",
    Patch => "patch",
    Minor => "minor",
    Major => "major",
]);

/// Component version prerequisite for executing a remediation or applying a patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Prerequisite {
    /// Component purl or name (`pkg:generic/jdk@21.0.5`).
    pub component: String,
    /// Required version constraint (for example `>=24`).
    pub required: String,
    /// Distance between current version and `required`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<PrerequisiteUpgrade>,
}

/// Safety classification for a remediation strategy (`#/$defs/remediation/properties/safety`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RemediationSafety {
    /// Drop-in compatible replacement without wire or data format breaks.
    DropIn,
    /// Changes protocol negotiation or wire format with peers.
    InteropChange,
    /// Changes persisted data formats/ciphertexts and requires key/data migration (no auto-patch).
    DataMigration,
}

define_string_enum_methods!(RemediationSafety, [
    DropIn => "drop_in",
    InteropChange => "interop_change",
    DataMigration => "data_migration",
]);

/// Origin of a [`Remediation`] recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RemediationOrigin {
    /// Authorized by at least one policy assessment verdict.
    PolicyAssessment,
    /// Policy-free manual usage guidance attached to an observed usage.
    UsageGuidance,
}

define_string_enum_methods!(RemediationOrigin, [
    PolicyAssessment => "policy_assessment",
    UsageGuidance => "usage_guidance",
]);

/// Language-specific code snippet hint attached to a [`Remediation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SnippetHint {
    /// Target programming or config language.
    pub language: String,
    /// Example replacement snippet text.
    pub text: String,
}

/// Single stage state inside [`RemediationSeries`] (`#/$defs/remediation/properties/series/properties/stages`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RemediationSeriesStage {
    /// 1-based stage index (`1..=4`).
    pub stage: NonZeroU32,
    /// Ordered stage kind.
    pub kind: StageKind,
    /// Current lifecycle state of this stage.
    pub status: SeriesStageStatus,
    /// Generated or linked patch ID for patch-bearing stages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<PatchId>,
    /// Evidence required before entering or applying this stage.
    #[serde(default)]
    pub entry_evidence: Vec<SeriesEvidence>,
    /// Evidence required before advancing past this stage.
    #[serde(default)]
    pub exit_evidence: Vec<SeriesEvidence>,
    /// Missing evidence currently blocking progression.
    #[serde(default)]
    pub missing_evidence: Vec<SeriesEvidence>,
}

/// Ordered patch series metadata attached to a [`Remediation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RemediationSeries {
    /// Content-addressed series ID (`ps:<b32>`).
    pub id: SeriesId,
    /// Ordered stage records.
    pub stages: Vec<RemediationSeriesStage>,
}

/// Bound remediation plan anchored at a migration point (`#/$defs/remediation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Remediation {
    /// Content-addressed remediation ID (`r:<b32>`).
    pub id: RemediationId,
    /// KB recipe identifier (for example `pke-to-mlkem`).
    pub recipe: String,
    /// Chosen migration strategy identifier.
    pub strategy: String,
    /// Safety classification.
    pub safety: RemediationSafety,
    /// Provenance distinguishing policy-authorized plans from manual usage guidance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<RemediationOrigin>,
    /// Primary source or config site where the migration happens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_point: Option<SiteId>,
    /// Number of usages resolved by this remediation (`>= 1`).
    pub affected_usages: NonZeroU32,
    /// Usage IDs addressed (`minItems: 1`).
    pub usages: Vec<UsageId>,
    /// Downstream persistence sinks requiring data migration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_sinks: Vec<SiteId>,
    /// Component upgrades required beforehand.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<Prerequisite>,
    /// Human-readable migration steps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    /// Associated verified patch IDs (must be empty when `safety == DataMigration` without `series`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<PatchId>,
    /// Example replacement snippet hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet_hint: Option<SnippetHint>,
    /// Staged patch series state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series: Option<RemediationSeries>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Safety classification for generated patches (`#/$defs/patch/properties/safety`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PatchSafety {
    /// Safe drop-in codemod.
    DropIn,
    /// Interop-changing patch requiring coordination or human review.
    InteropChange,
    /// Staged data-migration patch belonging to a [`RemediationSeries`].
    DataMigration,
}

define_string_enum_methods!(PatchSafety, [
    DropIn => "drop_in",
    InteropChange => "interop_change",
    DataMigration => "data_migration",
]);

/// Author category for a generated [`Patch`] (`#/$defs/patch/properties/author/properties/type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PatchAuthorType {
    /// Deterministic AST/template codemod tool.
    Tool,
    /// LLM-drafted patch (excluded from [`crate::canonical_digest`] and restricted to `InteropChange`).
    Llm,
}

define_string_enum_methods!(PatchAuthorType, [
    Tool => "tool",
    Llm => "llm",
]);

/// Provenance of a generated patch (`#/$defs/patch/properties/author`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PatchAuthor {
    /// Authored by a deterministic codemod tool.
    Tool {
        /// Tool identifier (for example `qlens`).
        name: String,
        /// Codemod recipe name and version.
        codemod: String,
    },
    /// Authored by an LLM assistant (must carry `safety: interop_change`).
    Llm {
        /// Assistant/provider identifier.
        name: String,
        /// Model identifier.
        model: String,
        /// Digest of the sanitized prompt sent to the model.
        prompt_digest: Digest,
    },
}

/// File digest entry recording the expected base file content for safe patch application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FileDigest {
    /// Workspace-relative file path.
    pub path: RepoPath,
    /// Expected content digest before applying edits.
    pub digest: Digest,
}

/// Base revision and file digests pinned by a [`Patch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PatchBase {
    /// Optional VCS revision at generation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Non-empty list of touched file digests.
    pub files: Vec<FileDigest>,
}

/// Single structured replacement edit inside a [`Patch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextEdit {
    /// Workspace-relative file path.
    pub file: RepoPath,
    /// 1-based range replaced by `replacement`.
    pub range: Range,
    /// Replacement text.
    pub replacement: String,
}

/// Verification status of a generated [`Patch`] (`#/$defs/patch/properties/verification/properties/status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    /// Post-patch re-scan and test commands succeeded.
    Passed,
    /// Verification failed.
    Failed,
    /// Verification has not been executed.
    NotRun,
}

define_string_enum_methods!(VerificationStatus, [
    Passed => "passed",
    Failed => "failed",
    NotRun => "not_run",
]);

/// Re-scan diff summary recorded inside [`PatchVerification`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RescanSummary {
    /// Usage IDs fixed by the patch.
    pub fixed_usages: Vec<UsageId>,
    /// Any newly introduced findings (must be empty for `Passed`).
    pub new_findings: Vec<UsageId>,
    /// Any usages whose status worsened (must be empty for `Passed`).
    pub worsened: Vec<UsageId>,
}

/// Verification command exit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandResult {
    /// Executed command string.
    pub command: String,
    /// Process exit code.
    pub exit_code: i32,
    /// Elapsed wall-clock runtime in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Single behavior test result recorded inside [`PatchVerification`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BehaviorTestResult {
    /// Behavior test name or template identifier.
    pub name: String,
    /// Closed behavior test category (`round_trip`, `negative`, `negotiation_fallback`, `legacy_read`).
    pub kind: BehaviorTestKind,
    /// Outcome (`passed`, `failed`, `timed_out`, `skipped`, `not_run`).
    pub outcome: BehaviorTestOutcome,
    /// Elapsed runtime in milliseconds (excluded from [`crate::canonical_digest`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Patch verification outcome (`#/$defs/patch/properties/verification`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PatchVerification {
    /// Overall verification status.
    pub status: VerificationStatus,
    /// Post-patch QLG re-scan comparison (required when `status == Passed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rescan: Option<RescanSummary>,
    /// Test or build commands executed with `--verify`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<CommandResult>,
    /// Behavior test results executed with `--verify` in an isolated worktree.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub behavior_tests: Vec<BehaviorTestResult>,
}

/// Series linkage metadata on a stage [`Patch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PatchSeries {
    /// Parent series identifier (`ps:<b32>`).
    pub id: SeriesId,
    /// 1-based stage index (`1..=4`).
    pub stage: NonZeroU32,
    /// Stage kind within the series.
    pub kind: StageKind,
    /// Prior stage patch IDs that must precede this stage.
    #[serde(default)]
    pub depends_on: Vec<PatchId>,
    /// Entry deployment evidence required before offering/applying this stage.
    #[serde(default)]
    pub entry_evidence: Vec<SeriesEvidence>,
    /// Exit deployment evidence required before advancing beyond this stage.
    #[serde(default)]
    pub exit_evidence: Vec<SeriesEvidence>,
}

/// Verified or drafted remediation patch (`#/$defs/patch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Patch {
    /// Content-addressed patch ID (`p:<b32>`).
    pub id: PatchId,
    /// Remediation ID this patch realizes.
    pub remediation: RemediationId,
    /// Patch safety class.
    pub safety: PatchSafety,
    /// Staged data-migration series metadata (required iff `safety == PatchSafety::DataMigration`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series: Option<PatchSeries>,
    /// Author provenance (`Tool` or `Llm`).
    pub author: PatchAuthor,
    /// Target usage IDs (`minItems: 1`).
    pub targets: Vec<UsageId>,
    /// Pinned base revision and file digests.
    pub base: PatchBase,
    /// Sorted structured replacement edits (`minItems: 1`).
    pub edits: Vec<TextEdit>,
    /// Unified diff string (`^--- `).
    pub diff: String,
    /// Component upgrades required before applying the patch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<Prerequisite>,
    /// Re-scan and test verification record.
    pub verification: PatchVerification,
    /// Conflicting patch IDs whose edits overlap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts_with: Vec<PatchId>,
    /// Forward-compatible read-only passthrough fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
