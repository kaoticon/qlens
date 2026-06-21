// Breadcrumb: crates/qlens-qlg/src/lib.rs — Crate root re-exporting single QLG 1.0 model, FactGraph, reader/writer, digest, and checker.
//! QLG 1.0 wire model, deterministic `FactGraph`, JSON/NDJSON reader and writer, canonical digests,
//! diff & baseline engine, witness adapters, and unified validation.

#![deny(missing_docs)]

pub mod analysis;
mod attest;
mod check;
mod convert;
pub mod diff;
pub mod digest;
mod graph;
pub mod inventory;
pub mod json;
pub mod model;
mod ndjson;
pub mod presentation;
#[cfg(feature = "schema")]
pub mod schema_gen;
mod suppression;
mod witness;

pub use attest::{
    attestation_statement, check_attestation_subject, dsse_pae, AttestError, DsseEnvelope,
    DsseSignature, DSSE_INTOTO_PAYLOAD_TYPE, INTOTO_STATEMENT_V1_TYPE, QLG_PREDICATE_TYPE_V1,
};
pub use check::{
    is_canonical_document, validate, validate_document, DanglingRef, EntityKind, OrderingError,
    QlgEntityKind, SchemaError, ValidationReport,
};
pub use convert::{ConvertError, DanglingList};
pub use diff::{apply_baseline, diff, QlgError};
pub use digest::canonical_digest;
pub use graph::{FactGraph, GraphError};
pub use inventory::{
    inventory, CallInventoryItem, ConfigurationInventoryItem, ConfigurationLink, Inventory,
    InventoryError, InventoryTotals, InventoryView, OperationInventoryItem,
};
pub use json::{convert, read, read_any, write_json, OutputFormat};
pub use model::{
    record_decision_counts, AgilityContext, AgilityContextDelta, AgilityContributor, AgilityDelta,
    AgilityMetrics, AgilityScope, AgilitySubScores, AgilityWeights, AlgorithmAsset,
    AlgorithmSelectionCounts, AlgorithmSelectionDelta, Annotation, AnnotationAuthor,
    AnnotationAuthorType, AnnotationKind, AnyEntityId, Assessment, AssessmentDelta, Asset,
    AttestationRecord, BehaviorTestResult, CandidateVerdict, CertificateAsset,
    CertificateContextCounts, CertificateContextDelta, Change, ChangeEntity, ChangeKind,
    ChangedUsage, CommandResult, Component, Date, DecisionOutcome, Diagnostic, DiffPayload,
    DocKind, DocRef, DocUrn, Document, Evidence, Facts, FileDigest, Flow, FormatVersion, Header,
    Highlight, InHouseLibrary, Judgments, KbLayerProvenance, KbLayerReplacement, KbLocalProvenance,
    KbLocalProvenanceKind, KbProvenance, KbRef, KeyAsset, KeysByStorageCounts, KeysByStorageDelta,
    LocationProjection, Metrics, MetricsDelta, ModelError, NegotiationCounts, NegotiationDelta,
    Patch, PatchAuthor, PatchAuthorType, PatchBase, PatchSafety, PatchSeries, PatchVerification,
    PolicyRef, PostureCountKey, PostureCounts, PostureDelta, Prerequisite, PrerequisiteUpgrade,
    Priority, PriorityAlternative, PriorityDelta, PriorityInputs, PriorityLevel, PriorityPackRef,
    ProtocolAsset, Remediation, RemediationDecision, RemediationDecisionMetrics, RemediationOrigin,
    RemediationSafety, RemediationSeries, RemediationSeriesStage, RescanSummary, Scope,
    ScoreNullReason, ScoreRange, Site, SnippetHint, Stats, StoredFormatCounts, StoredFormatDelta,
    SubScore, SubScoreStatus, Subject, TextEdit, ThenTransition, Timestamp, ToolInfo, UnitRange,
    Usage, UsageDiffSet, UsageGuidanceMetrics, VcsInfo, Verdict, VerificationStatus,
    AGILITY_CONTEXT_METHOD_V1,
};
pub use ndjson::{
    read_ndjson, write_ndjson, NdjsonReader, NdjsonRecord, NdjsonWriter, ReadError, WriteError,
};
pub use qlens_core::{
    canonicalize_caller_witness_detail, compute_composite_root_digest, format_reason_tokens,
    is_caller_witness_detail, merge_reason_strings, parse_reason_tokens, AlgorithmDescriptor,
    AlgorithmSelection, ApiCallCoverageEntry, ApiCallCoverageStatus, ApiCallInventory,
    ApiCallRecord, ApiCallRole, BehaviorTestKind, BehaviorTestOutcome, ByteSpan, CalleeResolution,
    CallerSetStatus, CallerWitness, CallerWitnessRecord, ConfigId, ConfigKind,
    ConfigurationAnchorKind, ConfigurationDisposition, ConfigurationRecord, Contingent,
    ImageSubject, NegotiationFloor, PqAssumption, QuestionId, QuestionKind, SeriesEvidence,
    SeriesId, SeriesKind, SeriesStageStatus, StageKind, StoredFormat, TerminalCoverage,
    TransitionPosture, WitnessError, WitnessKind, CALLER_WITNESS_SCHEMA_V1,
    RECORD_TYPE_TERMINAL_COVERAGE, RECORD_TYPE_WITNESS,
};
pub use suppression::{CalendarDate, Suppression, SuppressionRule};
pub use witness::{
    caller_witness_from_evidence, caller_witness_record_from_evidence, caller_witness_to_evidence,
    caller_witness_to_evidence_with_id, is_caller_witness_evidence,
    remap_and_canonicalize_evidence, terminal_coverage_from_evidence,
    terminal_coverage_to_evidence, terminal_coverage_to_evidence_with_id,
};
