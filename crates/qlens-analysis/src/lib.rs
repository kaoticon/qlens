// Breadcrumb: crates/qlens-analysis/src/lib.rs — Shared local resolution and direct scan entry point.
//! Local analysis of validated frontend calls against a supplied knowledge base.
//!
//! Source text stays with the caller. The inventory carries spans and model
//! references, never excerpts, key material or payloads.

mod arg_bind;
pub mod binding;
pub mod decision;
pub mod direct;
pub mod engine;
mod inventory;
pub mod kb_index;
pub mod resolve;
pub mod site_emit;
pub mod when_arg;

use qlens_core::{
    ApiCallCoverageEntry, ApiCallCoverageStatus, ApiCallInventory, DiagnosticLevel, Digest,
    FileKind, RepoPath, SubjectKind, Tier,
};
use qlens_kb::{Kb, ModelLanguage};
use qlens_qlg::{
    Diagnostic, DocKind, DocUrn, Document, FactGraph, FormatVersion, Header, KbRef, Scope, Subject,
    Timestamp, ToolInfo,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub use qlens_frontend_common::{Frontend, FrontendError, TestPathPatterns};

/// Errors returned by local analysis, lowering validation, direct collection, and reconciliation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AnalysisError {
    /// Source lowering failed in a frontend.
    #[error(transparent)]
    Frontend(#[from] FrontendError),
    /// Invalid repository-relative source path.
    #[error(transparent)]
    Path(#[from] qlens_core::PathError),
    /// Invalid byte span bounds.
    #[error(transparent)]
    Span(#[from] qlens_core::SpanError),
    /// Confidence score fell outside `[0.0, 1.0]`.
    #[error(transparent)]
    Confidence(#[from] qlens_core::ConfidenceError),
    /// Invalid QLG identifier or timestamp scalar.
    #[error(transparent)]
    QlgModel(#[from] qlens_qlg::ModelError),
    /// Failed to insert or merge an entity in a [`FactGraph`].
    #[error(transparent)]
    Graph(#[from] qlens_qlg::GraphError),
    /// Failed to convert a [`FactGraph`] into a [`Document`].
    #[error(transparent)]
    Convert(#[from] qlens_qlg::ConvertError),
    /// Invalid witness evidence encountered while canonicalizing a [`Document`].
    #[error(transparent)]
    Witness(#[from] qlens_qlg::WitnessError),
    /// Canonical JSON serialization or analysis-report encoding failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Failed to format a timestamp as RFC 3339.
    #[error(transparent)]
    TimeFormat(#[from] time::error::Format),
    /// Unix timestamp fell outside the representable calendar range.
    #[error(transparent)]
    TimeRange(#[from] time::error::ComponentRange),
    /// Failed to read `SOURCE_DATE_EPOCH`.
    #[error(transparent)]
    Env(#[from] std::env::VarError),
    /// Failed to parse `SOURCE_DATE_EPOCH` as an integer.
    #[error(transparent)]
    ParseInt(#[from] std::num::ParseIntError),
    /// Integer conversion overflowed a `qIR` or handle index type.
    #[error(transparent)]
    IntConversion(#[from] std::num::TryFromIntError),
    /// Multiple inputs normalized to the same repository-relative path.
    #[error("Duplicate source {0}")]
    DuplicateSource(String),
    /// No configured frontend supports the input file.
    #[error("Unsupported language")]
    UnsupportedLanguage,
    /// Input bytes were not valid UTF-8.
    #[error("Invalid UTF-8 source")]
    InvalidUtf8,
    /// Emitted algorithm identifier does not exist in the supplied knowledge base.
    #[error("Unknown algorithm {0}")]
    UnknownAlgorithm(String),
    /// Lowered `qIR` failed structural validation.
    #[error("{0}")]
    IrValidation(String),
    /// Fact graph insertion or reference verification failed.
    #[error("{0}")]
    GraphValidation(String),
    /// Final scan document failed QLG validation.
    #[error("{0}")]
    DocumentValidation(String),
    /// Internal invariant or reconciliation precondition failed.
    #[error("{0}")]
    Invariant(String),
}

/// A repository-relative name and its exact source bytes.
#[derive(Clone, Debug)]
pub struct Source {
    path: String,
    content: Vec<u8>,
}

impl Source {
    /// Copies the bytes so callers may reuse their input buffers.
    #[must_use]
    pub fn new(path: &str, content: &[u8]) -> Self {
        Self {
            path: path.to_owned(),
            content: content.to_vec(),
        }
    }
}

fn language(path: &str) -> Option<(ModelLanguage, &'static str)> {
    match FileKind::from_path(path) {
        FileKind::Python => Some((ModelLanguage::Python, "python")),
        FileKind::Go => Some((ModelLanguage::Go, "go")),
        FileKind::JavaScript => Some((ModelLanguage::Js, "javascript")),
        FileKind::TypeScript => Some((ModelLanguage::Js, "typescript")),
        _ => None,
    }
}

/// Returns whether a source path has an available parser.
#[must_use]
pub fn supported(path: &str) -> bool {
    language(path).is_some()
}

/// Returns true unless the entire requested scope was evaluated.
#[must_use]
pub fn incomplete(doc: &Document) -> bool {
    doc.header.scope.as_ref().is_none_or(|scope| {
        scope.budget_hits.unwrap_or_default() > 0
            || scope.api_call_inventory.as_ref().is_none_or(|inventory| {
                !inventory.collected || inventory.status != ApiCallCoverageStatus::Complete
            })
    })
}

/// Returns final call-site, operation and standalone configuration counts.
/// Shared callers count emitted facts after deduplication.
#[must_use]
pub fn call_counts(graph: &FactGraph) -> (u64, u64, u64) {
    (
        graph.sites().filter(|s| s.api_call.is_some()).count() as u64,
        graph.usages().count() as u64,
        graph.sites().map(|s| s.configurations.len() as u64).sum(),
    )
}

/// Computes the canonical RFC 8785 (JCS) SHA-256 `tool.config_digest` over
/// `{ tool_name, tool_version, config }`.
///
/// # Errors
///
/// Returns an error if `config` cannot be serialized to canonical JCS JSON.
pub fn scan_config_digest<T: Serialize + ?Sized>(
    tool_name: &str,
    tool_version: &str,
    config: &T,
) -> Result<Digest, AnalysisError> {
    #[derive(Serialize)]
    struct Payload<'a, C: Serialize + ?Sized> {
        tool_name: &'a str,
        tool_version: &'a str,
        config: &'a C,
    }
    let jcs = serde_jcs::to_vec(&Payload {
        tool_name,
        tool_version,
        config,
    })?;
    Ok(Digest::sha256_of(&jcs))
}

/// Derives the scan identity from all three semantic inputs using QLG's unified ULID derivation.
///
/// # Errors
///
/// Returns an error if the generated identifier violates the QLG format.
pub fn scan_urn(root: &Digest, kb: &Digest, config: &Digest) -> Result<DocUrn, AnalysisError> {
    let id = qlens_qlg::diff::derive_document_ulid(b"qlens:qlg:scan:v1", &[root, kb, config]);
    Ok(DocUrn::from_parts(DocKind::Scan, &id)?)
}

/// Appends `reason` to `reasons` only if it is not already present.
fn push_unique_reason(reasons: &mut Vec<String>, reason: String) {
    if !reasons.iter().any(|existing| existing == &reason) {
        reasons.push(reason);
    }
}

/// Converts a reproducible build or scan timestamp into canonical UTC.
///
/// # Errors
///
/// Returns an error when the epoch cannot be represented as a QLG timestamp.
pub fn timestamp_from_unix_seconds(seconds: i64) -> Result<Timestamp, AnalysisError> {
    Ok(Timestamp::new(
        OffsetDateTime::from_unix_timestamp(seconds)?.format(&Rfc3339)?,
    )?)
}

fn timestamp() -> Result<Timestamp, AnalysisError> {
    let seconds = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(epoch) => epoch.trim().parse()?,
        Err(std::env::VarError::NotPresent) => OffsetDateTime::now_utc().unix_timestamp(),
        Err(e) => return Err(e.into()),
    };
    timestamp_from_unix_seconds(seconds)
}

/// Analyzes source files in canonical path order using the supplied knowledge base and default
/// direct-scan configuration.
/// Missing coverage and dynamic algorithm selections are recorded in the report.
///
/// # Errors
///
/// Returns an error on duplicate or invalid paths, invalid model data, inconsistent
/// evidence, an invalid timestamp, or an invalid output graph.
pub fn scan(sources: &[Source], kb: &Kb) -> Result<Document, AnalysisError> {
    #[derive(Serialize)]
    struct DefaultConfig {
        analyzers: [&'static str; 1],
    }
    scan_with_config(
        sources,
        kb,
        &DefaultConfig {
            analyzers: ["direct"],
        },
    )
}

/// Constructs the QLG scan [`Header`] and [`Scope`] metadata for a completed direct scan.
fn build_scan_header(
    root_digest: Digest,
    kb: &Kb,
    config: Digest,
    languages: BTreeSet<String>,
    coverage: ApiCallInventory,
) -> Result<Header, AnalysisError> {
    let tool_name = "qlens";
    let tool_version = env!("CARGO_PKG_VERSION");
    Ok(Header {
        qlg: FormatVersion::V1_0,
        kind: DocKind::Scan,
        id: scan_urn(&root_digest, &kb.digest(), &config)?,
        created: timestamp()?,
        tool: ToolInfo {
            name: tool_name.into(),
            version: tool_version.into(),
            kb: KbRef {
                version: kb.version().into(),
                digest: kb.digest(),
                provenance: None,
                extra: BTreeMap::new(),
            },
            policies: vec![],
            config_digest: Some(config),
            paths_redacted: None,
            extra: BTreeMap::new(),
        },
        subject: Subject {
            name: ".".into(),
            kind: SubjectKind::Directory,
            vcs: None,
            image: None,
            parts: Vec::new(),
            root_digest,
            extra: BTreeMap::new(),
        },
        scope: Some(Scope {
            languages: languages.into_iter().collect(),
            tiers_used: vec![Tier::Tier1],
            include: vec![],
            exclude: vec![],
            analyzers: vec!["direct".into()],
            budget_hits: Some(0),
            api_call_inventory: Some(coverage),
            extra: BTreeMap::new(),
        }),
        facts_ref: None,
    })
}

/// Scans `sources` with `kb`, hashing `config_payload` and the same effective path rules
/// used by the frontends into the scan configuration digest.
/// Missing files, syntax errors, and unresolved direct semantics remain visible in diagnostics and
/// mark coverage as partial.
///
/// # Errors
///
/// Returns an error on duplicate or invalid paths, invalid model data, inconsistent
/// evidence, invalid config serialization, an invalid timestamp, or an invalid output graph.
pub fn scan_with_config<T: Serialize + ?Sized>(
    sources: &[Source],
    kb: &Kb,
    config_payload: &T,
) -> Result<Document, AnalysisError> {
    let mut files = BTreeMap::new();
    for source in sources {
        let path = RepoPath::new(source.path.clone())?;
        if files.insert(path, source).is_some() {
            return Err(AnalysisError::DuplicateSource(source.path.clone()));
        }
    }
    let mut root = blake3::Hasher::new();
    let mut graph = FactGraph::new();
    let application = engine::application_component(".");
    let component = application.id;
    graph.insert_component(application)?;
    let frontends = direct::Frontends::new(kb);
    let mut assets = BTreeMap::new();
    let mut coverage = ApiCallInventory::complete(0, 0, 0);
    let mut languages = BTreeSet::new();
    let mut diagnostics = Vec::new();
    let mut analyzed = 0;
    if files.is_empty() {
        coverage.status = ApiCallCoverageStatus::Partial;
        push_unique_reason(&mut coverage.reasons, "No inputs".into());
        diagnostics.push(warning(None, "empty_input", "No inputs".into()));
    }
    for (path, source) in files {
        root.update(path.as_str().as_bytes());
        root.update(&[0]);
        root.update(blake3::hash(&source.content).as_bytes());
        let language = language(&source.path);
        let mut counts = inventory::Counts::default();
        let mut problem = None;
        let mut parsed = false;
        if let Some((_, name)) = language {
            languages.insert(name.to_owned());
            let input = site_emit::SourceLineIndex::from_bytes(&source.content)
                .ok_or(AnalysisError::InvalidUtf8)
                .and_then(|lines| {
                    frontends
                        .lower(&path, &source.content)
                        .map(|(module, has_errors)| (lines, module, has_errors))
                });
            match input {
                Ok((lines, module, has_errors)) => {
                    analyzed += 1;
                    parsed = true;
                    counts = direct::collect_validated(kb, &module, component, &lines)?
                        .insert(&mut graph, &mut assets)?;
                    if has_errors {
                        problem = Some(("parse_error", "Source contains syntax errors".to_owned()));
                    } else if !counts.issues.is_empty() {
                        problem = Some((
                            "unresolved",
                            counts.issues.iter().copied().collect::<Vec<_>>().join(", "),
                        ));
                    }
                }
                Err(reason) => problem = Some(("lowering_error", reason.to_string())),
            }
        } else {
            coverage.out_of_scope += 1;
            continue;
        }
        if let Some((code, message)) = &problem {
            diagnostics.push(warning(Some(path.clone()), code, message.clone()));
            coverage.status = ApiCallCoverageStatus::Partial;
            push_unique_reason(&mut coverage.reasons, message.clone());
        }
        coverage.entries.push(ApiCallCoverageEntry {
            component: Some(component),
            language: language.map(|(_, name)| name.to_owned()),
            target: Some(path.as_str().into()),
            status: if !parsed {
                ApiCallCoverageStatus::NotCollected
            } else if problem.is_some() {
                ApiCallCoverageStatus::Partial
            } else {
                ApiCallCoverageStatus::Complete
            },
            files_analyzed: Some(u64::from(parsed)),
            call_sites: Some(counts.calls),
            operations: Some(counts.operations),
            configurations: Some(counts.configurations),
            reason: problem.map(|(_, message)| message),
        });
    }
    if analyzed == 0 {
        coverage.status = ApiCallCoverageStatus::NotCollected;
        coverage.protocol_version = None;
        coverage.collected = false;
        if coverage.out_of_scope > 0 && diagnostics.is_empty() {
            let message = "No supported source files found".to_owned();
            push_unique_reason(&mut coverage.reasons, message.clone());
            diagnostics.push(warning(None, "unsupported", message));
        }
    }
    engine::insert_assets(&mut graph, kb, assets)?;
    (
        coverage.call_sites,
        coverage.operations,
        coverage.configurations,
    ) = call_counts(&graph);
    let dangling = graph.check_references();
    if !dangling.is_empty() {
        return Err(AnalysisError::GraphValidation(format!(
            "Invalid inventory references: {dangling:?}"
        )));
    }
    let root_digest = Digest::from_blake3(*root.finalize().as_bytes());
    #[derive(Serialize)]
    struct EffectiveConfig<'a, T: ?Sized> {
        scan: &'a T,
        test_paths: &'a TestPathPatterns,
    }
    let effective = EffectiveConfig {
        scan: config_payload,
        test_paths: TestPathPatterns::current(),
    };
    let config = scan_config_digest("qlens", env!("CARGO_PKG_VERSION"), &effective)?;
    let header = build_scan_header(root_digest, kb, config, languages, coverage)?;
    let mut doc = Document::from_graph(&graph, header)?;
    doc.diagnostics = diagnostics;
    doc.stats.files_scanned = Some(analyzed);
    doc.stats.usages = Some(doc.facts.usages.len() as u64);
    doc.canonicalize()?;
    let checks = qlens_qlg::validate_document(&doc);
    if !checks.is_valid() {
        return Err(AnalysisError::DocumentValidation(format!(
            "Invalid scan document: {checks:?}"
        )));
    }
    Ok(doc)
}

fn warning(file: Option<RepoPath>, code: &str, message: String) -> Diagnostic {
    Diagnostic {
        level: DiagnosticLevel::Warning,
        code: code.into(),
        file,
        message,
        site: None,
        range: None,
        extra: BTreeMap::new(),
    }
}
