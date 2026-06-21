// Breadcrumb: crates/qlens-kb/src/lib.rs — Knowledge Base schemas, loader, signature verification, and query API exports.
//! Knowledge Base schemas, loader, signature verification, and query API.
//!

#![deny(missing_docs)]

pub mod bundle;
pub mod certificate;
#[cfg(feature = "verify")]
mod deployment;
pub mod ext;
pub mod extension;
pub mod kb;
pub mod kb_fmt;
pub mod model;
pub mod recipe;
#[cfg(feature = "verify")]
pub mod resolve;
pub mod schema;
#[cfg(feature = "schema")]
pub mod schema_gen;
mod unique;
pub mod yaml_strict;

#[cfg(feature = "verify")]
pub use bundle::{
    attach_signatures_to_bundle, attach_signatures_to_bundle_with_kinds, build_bundle,
    build_extension_bundle, build_release_bundle, build_release_bundle_with_kinds,
    build_typed_extension_bundle_with_kinds, extract_bundle_entry, kb_import, kb_verify,
    kb_verify_with_kinds, sign_bundle_with_p256, sign_bundle_with_p256_with_kinds,
    BundleBuildOptions, BundleVerification, KbCachePointer, KbImportResult, SigstoreBundle,
    SigstoreIdentity, TrustPolicy,
};
pub use bundle::{
    compute_manifest_content_digest, BundleError, BundleManifest, ManifestFileEntry,
    MANIFEST_ENTRY_PATH, MIN_SUPPORTED_KB_SCHEMA_VERSION, PQ_SIGNATURE_ENTRY_PATH,
    SIGNATURE_ENTRY_PATH, SUPPORTED_KB_SCHEMA_VERSION,
};
#[cfg(feature = "verify")]
pub use deployment::{ArchiveEvidence, DeploymentEvidence, DeploymentPolicy, KbTrust};
pub use extension::{ExtensionManifest, ExtensionTarget};
pub use kb::{kb_info, Kb, KbError, KbInfo};
pub use model::{
    AlgorithmDef, AliasEntry, AliasMatch, AliasParamValue, AliasResolution, AliasTable,
    AliasTarget, ApiModel, AstGrepRule, BehaviorTestSpec, BindingReturnSpec, CallLifecycle,
    ClassicalSecuritySpec, ClearField, Codepoints, CombinerHints, CombinerInput, CombinerInputSpec,
    CombinerPhase, CompanionOperationSpec, ConsolidateKind, CurveDef, DependencySpec,
    DynamicReturnSpec, Ecosystem, EcosystemsDef, EditSetMember, EffectiveBitsSpec,
    EmissionPrerequisites, EnsureImport, FactoryEntry, FieldSpec, Implies, LibrarySelector,
    Maturity, MethodHints, MethodModel, ModeProperties, ModelCallKind, ModelEntry, ModelId,
    ModelLanguage, ModelParamSpec, ModelTestCase, ObservationRule, ObservationWhen,
    OidByParamsRule, OidResolution, OperationFrom, OperationKindSource, ParamMeaning,
    ParamSchemaSpec, ParamType, ParameterSetDef, ParserSpec, PolicyDeadline, PolicyPackDef,
    PolicyRuleDef, PolicyThen, PolicyVerdict, Primitive, ProfileEdit, QuantumSpec, RecipeChoice,
    RecipeDef, RecipePatch, RecipeSelectors, RecipeSnippet, RecipeStageSpec, RecipeStrategy,
    RecipeTest, RecipeTestEdit, ReturnBinding, ReturnSpec, SecurityStatus, SinkDef, SinkTestCase,
    SourcePattern, SpkiEncoding, SpkiSpec, StateSet, TypeHints, TypeModel, TypeParamSpec,
    TypeReturnSpec, TypestateEffect, TypestateSpec, TypestateTarget, TypestateTransition,
    ValueKind, WhenArgFieldEquals, WhenArgRule, WhenArgThen, WhenArgValue, YamlScalar,
};
pub use qlens_core::{
    BehaviorTestFramework, BehaviorTestKind, EditSetTarget, ManifestKind, ProfileTargetKind,
    StageKind,
};
pub use schema::{classify_kb_rel_path, validate_kb_value, KbFileKind, KbSchemaError};
pub use semver::Version;
