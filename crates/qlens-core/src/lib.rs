// Breadcrumb: crates/qlens-core/src/lib.rs — Core primitive types, stable IDs, Value<T>, confidence, and derivation exports.
//! Core primitive types, stable IDs, `Value<T>`, confidence, and derivation.
//!
//! Implements the shared primitive data model and identifier rules for QLG.

#![deny(missing_docs)]

pub mod assets;
pub mod calg;
mod component;
pub mod confidence;
pub mod derivation;
pub mod facts;
pub mod ids;
mod intern;
pub mod redact;
mod remediation;
pub mod span;
mod symbol;
pub mod value;
mod witness;

pub use assets::{
    AlgorithmDescriptor, AssetError, AssetId, AssetKind, CycloneDxData, DetailValue, KeyStorage,
    KeyType, NistQuantumLevel, Oid, PqAssumption, ProtocolKind, ProtocolRole, QuantumStatus,
    QuantumStatusKind,
};
pub use calg::{AlgorithmWithParams, Calg, CalgError, ParamValue};
pub use component::{
    AlgorithmSelection, ComponentRole, CryptoClass, PqCapability, PqCapabilityStatus,
    PqUpgradeDistance, Purl, PurlError, Scope, SummarySource,
};
pub use confidence::{Confidence, ConfidenceError};
pub use derivation::{DerivationKind, DerivationStep};
pub use facts::{
    compute_composite_root_digest, Agility, AgilityBinding, ApiCallCoverageEntry,
    ApiCallCoverageStatus, ApiCallInventory, ApiCallRecord, ApiCallRole, BaselineState,
    CalleeResolution, ClassificationAlternative, Classified, ConfigurationAnchorKind,
    ConfigurationDisposition, ConfigurationRecord, Contingent, DiagnosticLevel, EvidenceKind,
    Exposure, FactError, FlowRole, FlowStep, FlowStepKind, ImageSubject, Implementation,
    KeyBinding, KeyOrigin, LibraryRef, ModelRef, NegotiationFloor, Observation, ObservationId,
    Operation, Origin, ParamRole, Purpose, RandomnessTarget, Reachability, StoredFormat,
    SubjectKind, Tier, TransitionPosture, VcsType, API_CALL_INVENTORY_PROTOCOL_VERSION,
};
pub use ids::{
    derive_native_site_id, native_site_shape_hash, AnnotationId, AnnotationKindId, AssessmentId,
    AssessmentKind, CertId, ComponentId, ComponentKind, ConfigId, ConfigKind, Digest,
    DigestAlgorithm, EvidenceId, EvidenceKindId, FlowId, FlowKind, Id, IdError, IdInput, IdKind,
    KeyId, LibId, LibKind, LocalKeyId, LocalKeyKind, PatchId, PatchKind, PriorityId, PriorityKind,
    ProtoId, ProtoKind, QuestionId, QuestionKind, RemediationId, RemediationKind, SeriesId,
    SeriesKind, SiteId, SiteKind, UsageId, UsageKind,
};
pub use intern::{Symbol, Symbols};
pub use remediation::{
    BehaviorTestFramework, BehaviorTestKind, BehaviorTestOutcome, EditSetTarget, ManifestKind,
    ProfileTargetKind, SeriesEvidence, SeriesStageStatus, StageKind, VocabularyParseError,
};
pub use span::{
    archive_site_path, classify_binary, classify_file, image_site_path, ArchiveKind, ByteSpan,
    CertificateFormat, ClassifiedFile, FileKind, PathError, Position, Range, RepoPath, Span,
    SpanError,
};
pub use symbol::SymbolPath;
pub use value::{DefaultSource, UnresolvedReason, Value};
pub use witness::{
    canonicalize_caller_witness_detail, format_reason_tokens, is_caller_witness_detail,
    merge_reason_strings, parse_reason_tokens, validate_reason_tokens, CallerSetStatus,
    CallerWitness, CallerWitnessRecord, TerminalCoverage, WitnessError, WitnessKind,
    CALLER_WITNESS_SCHEMA_V1, RECORD_TYPE_TERMINAL_COVERAGE, RECORD_TYPE_WITNESS,
};
