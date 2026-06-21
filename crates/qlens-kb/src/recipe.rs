// Breadcrumb: crates/qlens-kb/src/recipe.rs — Remediation recipes, behavior checks, stages and expected edits.
//! Remediation recipe definitions, closed codemod `patch` shapes (`ast-grep`, `span_template`,
//! and `edit_set`), behavior-test templates, staged migration specs, and expected corpus `tests`
//! edits.

use std::collections::BTreeMap;

use qlens_core::{
    BehaviorTestFramework, BehaviorTestKind, EditSetTarget, ManifestKind, ProfileTargetKind, Range,
    StageKind,
};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::model::Maturity;

/// An `ast-grep` structural match rule: a pattern and optional per-metavariable constraints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AstGrepRule {
    /// Non-empty `ast-grep` pattern string containing metavariables (`$VAR`, `$$$ARGS`).
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub pattern: String,
    /// Optional per-metavariable constraint rules passed to `ast-grep-core`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::open_object_schema")
    )]
    pub constraints: Option<JsonValue>,
}

/// Declarative import insertion specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EnsureImport {
    /// Lowercase source language identifier (`java`, `kotlin`, `python`, `go`, `javascript`, `typescript`, `c`, `cpp`, `csharp`, `rust`).
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_code_language_ref_schema")
    )]
    pub language: String,
    /// Native import / `use` / header string inserted once at the language's canonical position.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub import: String,
}

/// Format-preserving dependency manifest upgrade specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DependencySpec {
    /// Target manifest format (`go_mod`, `cargo`, `maven`, `gradle`, `npm`, `pyproject`, `requirements`, `csproj`, ...).
    pub manifest: ManifestKind,
    /// Unversioned PURL naming the target package (`pkg:...`).
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^pkg:")))]
    pub package: String,
    /// Semver range required by the migrated code (e.g. `">=1.24"`).
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub version: String,
}

/// Single codemod entry inside a [`RecipePatch::EditSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EditSetMember {
    /// Member identifier unique within the strategy (`[a-z0-9][a-z0-9._-]*`).
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[a-z0-9][a-z0-9._-]*$"))
    )]
    pub id: String,
    /// Fact-relative site role (`target`, `peer`, `producer`, `consumer`).
    pub at: EditSetTarget,
    /// Inner single-site codemod (`ast-grep` or `span_template`; edit sets do not nest).
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::edit_set_codemod_schema")
    )]
    pub codemod: Box<RecipePatch>,
    /// Optional imports inserted when editing this member's file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ensure_import: Vec<EnsureImport>,
}

/// A remediation strategy's declarative codemod specification, tagged by `engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "engine", deny_unknown_fields)]
pub enum RecipePatch {
    /// Source-code structural rewrite evaluated with `ast-grep-core`.
    #[serde(rename = "ast-grep")]
    AstGrep {
        /// Lowercase source language identifier (`java`, `kotlin`, `python`, `go`, `javascript`, `typescript`, `c`, `cpp`, `csharp`, `rust`).
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "crate::schema_gen::recipe_code_language_ref_schema")
        )]
        language: String,
        /// Structural pattern and metavariable constraints.
        rule: AstGrepRule,
        /// Replacement pattern referencing the rule's metavariables.
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        fix: String,
        /// Optional imports inserted once when editing the target file.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ensure_import: Vec<EnsureImport>,
    },
    /// Configuration directive span replacement evaluated with `minijinja`.
    #[serde(rename = "span_template")]
    SpanTemplate {
        /// Directive target identifier (`directive.<name>`).
        #[cfg_attr(
            feature = "schema",
            schemars(regex(pattern = r"^directive\.[A-Za-z0-9_.-]+$"))
        )]
        target: String,
        /// `minijinja` template string rendered over `values`.
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        template: String,
    },
    /// Grouped multi-site codemod resolved by recorded facts and applied atomically.
    #[serde(rename = "edit_set")]
    EditSet {
        /// Ordered non-empty list of member codemods resolved via `target`, `peer`, `producer`, or `consumer`.
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        members: Vec<EditSetMember>,
        /// Optional format-preserving dependency manifest updates (`allow_dependency_upgrade` required).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        dependency: Vec<DependencySpec>,
    },
}

/// Behavior test template reference attached to a strategy or series stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BehaviorTestSpec {
    /// Behavior test category (`round_trip`, `negative`, `negotiation_fallback`, `legacy_read`).
    pub kind: BehaviorTestKind,
    /// Target ecosystem test framework (`go_testing`, `junit`, `pytest`, `node_test`, `rust_test`, `xunit`, `nunit`, `c_binary`).
    pub framework: BehaviorTestFramework,
    /// Path relative to `kb/recipes/` naming a `minijinja` template under `behavior/`.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^behavior/[A-Za-z0-9._/-]+$"))
    )]
    pub template: String,
}

/// Single ordered stage definition inside a `data_migration` strategy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecipeStageSpec {
    /// Ordered stage kind (`dual_read`, `versioned_write`, `backfill`, `retire_legacy_read`).
    pub kind: StageKind,
    /// Optional per-stage safety override (defaults to `data_migration`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_safety_ref_schema")
    )]
    pub safety: Option<JsonValue>,
    /// Optional stage guidance steps or backfill template instructions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub steps: Vec<String>,
    /// Optional stage capability prerequisites.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_requires_schema")
    )]
    pub requires: BTreeMap<String, JsonValue>,
    /// Optional codemod producing this stage's verified patch (`dual_read`, `versioned_write`, `retire_legacy_read`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<RecipePatch>,
    /// Behavior tests required before offering this stage's patch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub behavior_tests: Vec<BehaviorTestSpec>,
    /// Real-corpus tests verifying `patch` (required whenever `patch` is present).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub tests: Vec<RecipeTest>,
}

/// One expected text edit in [`RecipeTest::path`] (or `file` in multi-file edits), in QLG `patch.edits[]` form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecipeTestEdit {
    /// Optional repository-relative target file path (defaults to [`RecipeTest::path`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub file: Option<String>,
    /// 1-based start and end line/column span replaced by the codemod.
    pub range: Range,
    /// Exact replacement text emitted for `range`.
    pub replacement: String,
}

/// A pinned upstream source file and the exact edits the strategy's codemod must produce in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecipeTest {
    /// Repository URL for the source fixture.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub repo: String,
    /// Pinned 40-character lowercase hex commit SHA.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-f]{40}$")))]
    pub commit: String,
    /// Repository-relative file path containing the migration point.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub path: String,
    /// Non-empty list of exact expected edits.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub edits: Vec<RecipeTestEdit>,
}

/// Single string selector or non-empty list of alternative selector values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum RecipeChoice {
    /// Matches a single exact selector string.
    One(String),
    /// Matches any string contained in the list.
    Many(Vec<String>),
}

impl RecipeChoice {
    /// Returns `true` when `actual` matches this selector choice.
    #[must_use]
    pub fn matches(&self, actual: &str) -> bool {
        match self {
            Self::One(expected) => expected == actual,
            Self::Many(choices) => choices.iter().any(|choice| choice == actual),
        }
    }

    /// Iterates over every configured alternative string in declaration order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        match self {
            Self::One(s) => std::slice::from_ref(s).iter().map(String::as_str),
            Self::Many(list) => list.iter().map(String::as_str),
        }
    }

    /// Returns `true` when any alternative equals a string inside `targets`.
    #[must_use]
    pub fn contains_any(&self, targets: &[&str]) -> bool {
        self.iter().any(|s| targets.contains(&s))
    }
}

/// Closed selector predicate object shared by `RecipeDef.applies_to`, `RecipeSnippet.when`,
/// and `RecipeStrategy.when`, with a namespaced `ext` extension map.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecipeSelectors {
    /// Migration profile target kinds eligible for this recipe (`applies_to.profile_kinds`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_kinds: Vec<ProfileTargetKind>,
    /// Canonical algorithm registry identifier selector(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<RecipeChoice>,
    /// Cryptographic operation selector(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<RecipeChoice>,
    /// Algorithm primitive classification selector(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primitive: Option<RecipeChoice>,
    /// Inferred purpose selector(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<RecipeChoice>,
    /// Quantum security status selector(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantum_status: Option<RecipeChoice>,
    /// Hygiene observation identifier selector(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<RecipeChoice>,
    /// Protocol selector (currently `"tls"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Provider package PURL selector (`pkg:...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Provider semver requirement selector (requires `provider`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_version: Option<String>,
    /// Required library capability feature identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feature: Option<String>,
    /// Source language selector(s) (or `"config"` with `dialect`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<RecipeChoice>,
    /// Configuration dialect selector (`nginx`, `openssl`, `haproxy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<String>,
    /// Algorithm parameter value constraints.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, JsonValue>,
    /// Namespaced extension selectors (`<namespace>:<key>` or `<namespace>.<key>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: BTreeMap<String, JsonValue>,
}

impl RecipeSelectors {
    /// Returns `true` when no selector constraints are specified.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.profile_kinds.is_empty()
            && self.algorithm.is_none()
            && self.operation.is_none()
            && self.primitive.is_none()
            && self.purpose.is_none()
            && self.quantum_status.is_none()
            && self.observation.is_none()
            && self.protocol.is_none()
            && self.provider.is_none()
            && self.provider_version.is_none()
            && self.feature.is_none()
            && self.language.is_none()
            && self.dialect.is_none()
            && self.params.is_empty()
            && self.ext.is_empty()
    }
}

/// Remediation recipe entry (`kb/recipes/*.yaml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecipeDef {
    /// Recipe identifier (`pke-to-mlkem`, `sig-to-mldsa`, `cipher-use-random-iv`, ...).
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[a-z0-9][a-z0-9._-]*$"))
    )]
    pub recipe: String,
    /// Human-readable title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Entry maturity.
    pub maturity: Maturity,
    /// Match criteria (`profile_kinds`, `operation`, `quantum_status`, `algorithm`, `params`, `observation`, `protocol`, `ext`).
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_applies_to_schema")
    )]
    pub applies_to: RecipeSelectors,
    /// Ordered migration strategies.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub strategies: Vec<RecipeStrategy>,
    /// Authoritative citations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    /// Whether this recipe was merged from a local recipe file.
    #[serde(skip)]
    pub local: bool,
}

impl RecipeDef {
    /// Returns the declared [`ProfileTargetKind`] values in `applies_to.profile_kinds`, if any.
    #[must_use]
    pub fn profile_kinds(&self) -> Vec<ProfileTargetKind> {
        self.applies_to.profile_kinds.clone()
    }

    /// Returns `true` when this recipe declares `kind` in `applies_to.profile_kinds`.
    #[must_use]
    pub fn supports_profile_kind(&self, kind: ProfileTargetKind) -> bool {
        self.applies_to.profile_kinds.contains(&kind)
    }
}

/// Optional example for one edit language and a declared evidence context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecipeSnippet {
    /// Programming language, or `config` with a specific dialect predicate.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_language_ref_schema")
    )]
    pub language: String,
    /// All selectors must match each affected usage.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_selectors_ref_schema")
    )]
    pub when: RecipeSelectors,
    /// Reviewed example shown verbatim to the operator.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"\S")))]
    pub text: String,
}

/// Target-aware operations that require source ownership and a behavior verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProfileEdit {
    /// Remove protocol tokens below the selected floor from an effective nginx listener.
    NginxProtocolFloor,
    /// Pin JWT verify algorithms to the resolved issuer policy under operator supervision.
    JwtIssuerPin,
}

impl ProfileEdit {
    /// Wire `snake_case` identifier matching the KB `profile_edit` field.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NginxProtocolFloor => "nginx_protocol_floor",
            Self::JwtIssuerPin => "jwt_issuer_pin",
        }
    }
}

/// Single remediation strategy inside a [`RecipeDef`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecipeStrategy {
    /// Strategy identifier (`hybrid-tls`, `kem-dem`, ...).
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[a-z0-9][a-z0-9._-]*$"))
    )]
    pub id: String,
    /// Optional applicability condition.
    #[serde(default, skip_serializing_if = "RecipeSelectors::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_selectors_ref_schema")
    )]
    pub when: RecipeSelectors,
    /// Safety classification (static or conditional `{class, requires_facts, otherwise}`).
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_safety_ref_schema")
    )]
    pub safety: JsonValue,
    /// Guided human-readable remediation steps.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub steps: Vec<String>,
    /// Reviewed examples for this strategy. Ambiguous matches suppress the hint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snippets: Vec<RecipeSnippet>,
    /// Capability prerequisites.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::recipe_requires_schema")
    )]
    pub requires: BTreeMap<String, JsonValue>,
    /// Optional codemod specification (`ast-grep`, `span_template`, or `edit_set`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<RecipePatch>,
    /// Behavior test templates verifying this strategy's codemod.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub behavior_tests: Vec<BehaviorTestSpec>,
    /// Ordered stage definitions for a staged data-migration strategy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub stages: Vec<RecipeStageSpec>,
    /// Operator-targeted edit operation with a dedicated behavior verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_edit: Option<ProfileEdit>,
    /// Optional unversioned PURL naming the runtime provider required by `profile_edit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^pkg:")))]
    pub profile_provider: Option<String>,
    /// Corpus test references with exact expected edits (required whenever `patch` is present).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub tests: Vec<RecipeTest>,
}
