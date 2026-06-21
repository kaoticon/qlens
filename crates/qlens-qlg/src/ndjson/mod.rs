// Breadcrumb: crates/qlens-qlg/src/ndjson/mod.rs — Streaming QLG 1.0 NDJSON writer, external sorter, and reader.
//! Streaming QLG 1.0 NDJSON writer, bounded-memory external sorter, and reader.
//!
//! Implements the record ordering and forward-reference rules for QLG.

mod reader;
mod writer;

pub use reader::{read_ndjson, NdjsonReader};
pub use writer::{write_ndjson, NdjsonWriter};

use std::collections::BTreeMap;
use std::io;

use qlens_core::Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;

use crate::model::{
    Annotation, Assessment, Asset, Change, Component, Diagnostic, DocKind, DocRef, DocUrn,
    Evidence, Flow, FormatVersion, Header, Metrics, MetricsDelta, Patch, Priority, Remediation,
    Scope, Site, Stats, Subject, Timestamp, ToolInfo, Usage,
};

pub(crate) const DEFAULT_MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;

/// Errors returned when reading or streaming QLG JSON/NDJSON documents.
#[derive(Debug, Error)]
pub enum ReadError {
    /// Underlying I/O error.
    #[error("I/O error while reading QLG input: {0}")]
    Io(#[from] io::Error),

    /// JSON syntax or schema-model decoding error.
    #[error("JSON parse error{}: {source}", line.map(|l| format!(" on line {l}")).unwrap_or_default())]
    Json {
        /// 1-based line number when reading NDJSON.
        line: Option<usize>,
        /// Underlying serde JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// NDJSON stream did not start with a `header` record.
    #[error("NDJSON stream missing required initial header record")]
    MissingHeader,

    /// NDJSON stream contained more than one `header` record.
    #[error("duplicate header record on line {line}")]
    DuplicateHeader {
        /// 1-based line number.
        line: usize,
    },

    /// NDJSON stream contained more than one `metrics` record.
    #[error("duplicate metrics record on line {line}")]
    DuplicateMetrics {
        /// 1-based line number.
        line: usize,
    },

    /// NDJSON stream contained more than one `trailer` record.
    #[error("duplicate trailer record on line {line}")]
    DuplicateTrailer {
        /// 1-based line number.
        line: usize,
    },

    /// NDJSON stream ended without the required closing `trailer` record.
    #[error("NDJSON stream missing required trailer record")]
    MissingTrailer,

    /// A record appeared after the closing `trailer`.
    #[error("NDJSON record `{found}` on line {line} follows the trailer")]
    RecordAfterTrailer {
        /// 1-based line number.
        line: usize,
        /// Record tag that followed the trailer.
        found: String,
    },

    /// Trailer `digest`, when present, did not match the canonical digest of the reconstructed document.
    #[error(
        "NDJSON trailer digest mismatch on line {line}: supplied {supplied}, computed {computed}"
    )]
    DigestMismatch {
        /// 1-based line number of the trailer.
        line: usize,
        /// Digest carried by the trailer.
        supplied: String,
        /// Digest recomputed from the reconstructed document.
        computed: String,
    },

    /// Record type `"t"` violated canonical QLG NDJSON record order (`docs/design/qlg.md`).
    #[error("NDJSON record `{found}` on line {line} violates canonical record order (expected `{expected_min_rank}` or later)")]
    InvalidRecordOrder {
        /// 1-based line number.
        line: usize,
        /// Minimum allowed section tag at this point.
        expected_min_rank: &'static str,
        /// Actual record tag encountered.
        found: String,
    },

    /// Unrecognized NDJSON record tag `"t"`.
    #[error("unknown NDJSON record type `{tag}` on line {line}")]
    UnknownRecordType {
        /// 1-based line number.
        line: usize,
        /// Unrecognized tag value.
        tag: String,
    },

    /// Referenced ID was missing or appeared illegally in a forward section.
    #[error("dangling NDJSON reference from `{from_id}` ({field}) -> `{target_id}`")]
    DanglingReference {
        /// Source entity ID.
        from_id: String,
        /// Field containing the unresolved target reference.
        field: &'static str,
        /// Missing target ID.
        target_id: String,
    },

    /// Two NDJSON records shared the same ID with differing payloads.
    #[error("conflicting duplicate {kind} record for ID `{id}`")]
    ConflictingDuplicateId {
        /// Entity kind name.
        kind: &'static str,
        /// Conflicting identifier.
        id: String,
    },

    /// A `caller-witness-v1` evidence record violated schema, enum, numeric, or `proof_flow` rules.
    #[error("invalid caller-witness-v1 evidence `{id}` on line {line}: {reason}")]
    InvalidCallerWitness {
        /// 1-based line number.
        line: usize,
        /// Evidence identifier.
        id: String,
        /// Validation failure description.
        reason: String,
    },
}

/// Errors returned when writing QLG JSON or streaming NDJSON documents.
#[derive(Debug, Error)]
pub enum WriteError {
    /// Underlying I/O error.
    #[error("I/O error while writing QLG output: {0}")]
    Io(#[from] io::Error),

    /// JSON serialization error.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Read error surfaced during [`crate::convert()`].
    #[error(transparent)]
    Read(#[from] ReadError),

    /// Attempted to push entities or finish before calling [`NdjsonWriter::write_header`].
    #[error("NDJSON writer requires write_header before pushing entities or finishing")]
    MissingHeader,

    /// Attempted to call [`NdjsonWriter::write_header`] more than once.
    #[error("NDJSON writer header has already been written")]
    DuplicateHeader,

    /// Invalid caller-witness evidence encountered during canonicalization.
    #[error(transparent)]
    Witness(#[from] qlens_core::WitnessError),
}

/// Single parsed record yielded by [`NdjsonReader`].
#[derive(Debug, Clone, PartialEq)]
#[expect(
    clippy::large_enum_variant,
    reason = "Streaming reader yields NdjsonRecord by value without extra per-record heap boxing for Header or entity payloads."
)]
pub enum NdjsonRecord {
    /// Initial stream header record (`"t": "header"`).
    Header {
        /// Envelope header metadata.
        header: Header,
        /// Reference to the `base` scan document for `DocKind::Diff`.
        base: Option<DocRef>,
        /// Reference to the `head` scan document for `DocKind::Diff`.
        head: Option<DocRef>,
        /// Whether `base` and `head` are comparable for `DocKind::Diff`.
        comparable: Option<bool>,
        /// Reasons why `base` and `head` are not comparable for `DocKind::Diff`.
        incomparability_reasons: Vec<String>,
        /// Metric deltas for `DocKind::Diff`.
        metrics_delta: Option<MetricsDelta>,
        /// Entity changes for `DocKind::Diff`.
        changes: Vec<Change>,
        /// Top-level document extensions carried on the stream header.
        extensions: BTreeMap<String, JsonValue>,
    },
    /// Component entity (`"t": "component"`).
    Component(Component),
    /// Cryptographic asset entity (`"t": "asset"`).
    Asset(Asset),
    /// Source or artifact site entity (`"t": "site"`).
    Site(Site),
    /// Data-flow path (`"t": "flow"`).
    Flow(Flow),
    /// Evidence item (`"t": "evidence"`).
    Evidence(Evidence),
    /// Cryptographic usage fact (`"t": "usage"`).
    Usage(Usage),
    /// Policy verdict (`"t": "assessment"`).
    Assessment(Assessment),
    /// Priority entry (`"t": "priority"`).
    Priority(Priority),
    /// Bound remediation plan (`"t": "remediation"`).
    Remediation(Remediation),
    /// Remediation patch (`"t": "patch"`).
    Patch(Patch),
    /// Derived repository metrics (`"t": "metrics"`).
    Metrics(Metrics),
    /// Human or assistant annotation (`"t": "annotation"`).
    Annotation(Annotation),
    /// Non-fatal scan diagnostic (`"t": "diagnostic"`).
    Diagnostic(Diagnostic),
    /// Closing stream trailer (`"t": "trailer"`).
    Trailer {
        /// Scan counts and timings.
        stats: Stats,
        /// Canonical document digest, if attached by the emitter.
        digest: Option<Digest>,
    },
}

#[derive(Serialize, Deserialize)]
pub(super) struct WireNdjsonHeader {
    pub(super) qlg: FormatVersion,
    #[serde(rename = "type")]
    pub(super) kind: DocKind,
    pub(super) id: DocUrn,
    pub(super) created: Timestamp,
    pub(super) tool: ToolInfo,
    pub(super) subject: Subject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) facts_ref: Option<DocRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) base: Option<DocRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) head: Option<DocRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) comparable: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) incomparability_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) metrics_delta: Option<MetricsDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) changes: Option<Vec<Change>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) extensions: BTreeMap<String, JsonValue>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct WireTrailer {
    pub(super) stats: Stats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) digest: Option<Digest>,
}

#[derive(Serialize)]
pub(super) struct WireRecordRef<'a, T: Serialize> {
    pub(super) t: &'static str,
    pub(super) v: &'a T,
}

#[derive(Deserialize)]
pub(super) struct RawRecordEnvelope {
    pub(super) t: String,
    pub(super) v: JsonValue,
}
