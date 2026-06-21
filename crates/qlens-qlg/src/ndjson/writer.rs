// Breadcrumb: crates/qlens-qlg/src/ndjson/writer.rs — Streaming QLG 1.0 NDJSON writer and bounded-memory external sorter.
//! Streaming QLG 1.0 NDJSON writer and bounded-memory external sorter.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use qlens_core::Digest;
use serde::Serialize;
use serde_json::Value as JsonValue;

use super::{WireNdjsonHeader, WireRecordRef, WireTrailer, WriteError, DEFAULT_MEMORY_LIMIT_BYTES};
use crate::convert::{
    canonicalize_assessment, canonicalize_evidence, canonicalize_header, canonicalize_site,
    canonicalize_usage,
};
use crate::digest::{canonical_digest, canonical_digest_into_scratch};
use crate::model::{
    Annotation, Assessment, Asset, Change, Component, Diagnostic, DocKind, DocRef, Evidence, Flow,
    Header, Metrics, MetricsDelta, Patch, Priority, Remediation, Site, Stats, Usage,
};

struct SortedRunSpiller {
    tag: &'static str,
    limit_bytes: usize,
    buffered_bytes: usize,
    in_mem: Vec<(String, String)>,
    spills: Vec<File>,
}

impl SortedRunSpiller {
    fn new(tag: &'static str, limit_bytes: usize) -> Self {
        Self {
            tag,
            limit_bytes: limit_bytes.max(1),
            buffered_bytes: 0,
            in_mem: Vec::new(),
            spills: Vec::new(),
        }
    }

    fn push_serialized<T: Serialize>(
        &mut self,
        sort_key: String,
        value: &T,
    ) -> Result<(), WriteError> {
        let json_payload = serde_json::to_string(value)?;
        self.buffered_bytes = self
            .buffered_bytes
            .saturating_add(sort_key.len())
            .saturating_add(json_payload.len());
        self.in_mem.push((sort_key, json_payload));
        if self.buffered_bytes >= self.limit_bytes {
            self.spill_run()?;
        }
        Ok(())
    }

    fn spill_run(&mut self) -> Result<(), WriteError> {
        if self.in_mem.is_empty() {
            return Ok(());
        }
        self.in_mem.sort_by(|a, b| a.0.cmp(&b.0));
        let mut tmp = tempfile::tempfile()?;
        {
            let mut bw = BufWriter::new(&mut tmp);
            for (key, payload) in self.in_mem.drain(..) {
                write_framed_pair(&mut bw, key.as_bytes(), payload.as_bytes())?;
            }
            bw.flush()?;
        }
        tmp.seek(SeekFrom::Start(0))?;
        self.spills.push(tmp);
        self.buffered_bytes = 0;
        Ok(())
    }

    fn flush_sorted<W: Write>(&mut self, writer: &mut W) -> Result<(), WriteError> {
        if self.spills.is_empty() && self.in_mem.is_empty() {
            return Ok(());
        }

        self.in_mem.sort_by(|a, b| a.0.cmp(&b.0));
        if self.spills.is_empty() {
            for (_, payload) in self.in_mem.drain(..) {
                write_ndjson_raw_line(writer, self.tag, &payload)?;
            }
            self.buffered_bytes = 0;
            return Ok(());
        }

        // Spill any final in-memory tail only if merging disk runs; otherwise stream directly.
        if !self.in_mem.is_empty() {
            self.spill_run()?;
        }

        let mut readers: Vec<BufReader<File>> = self.spills.drain(..).map(BufReader::new).collect();
        let mut heap: BinaryHeap<Reverse<(String, usize, String)>> = BinaryHeap::new();

        for (run_idx, reader) in readers.iter_mut().enumerate() {
            if let Some((key, payload)) = read_framed_pair(reader)? {
                heap.push(Reverse((key, run_idx, payload)));
            }
        }

        while let Some(Reverse((_, run_idx, payload))) = heap.pop() {
            write_ndjson_raw_line(writer, self.tag, &payload)?;
            if let Some((next_key, next_payload)) = read_framed_pair(&mut readers[run_idx])? {
                heap.push(Reverse((next_key, run_idx, next_payload)));
            }
        }

        self.buffered_bytes = 0;
        Ok(())
    }
}

fn write_framed_pair<W: Write>(w: &mut W, key: &[u8], payload: &[u8]) -> io::Result<()> {
    let klen = u32::try_from(key.len()).map_err(|_| io::Error::other("key exceeds u32"))?;
    let plen = u32::try_from(payload.len()).map_err(|_| io::Error::other("payload exceeds u32"))?;
    w.write_all(&klen.to_le_bytes())?;
    w.write_all(key)?;
    w.write_all(&plen.to_le_bytes())?;
    w.write_all(payload)?;
    Ok(())
}

fn read_framed_pair<R: Read>(r: &mut R) -> io::Result<Option<(String, String)>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let klen = u32::from_le_bytes(len_buf) as usize;
    let mut key_bytes = vec![0u8; klen];
    r.read_exact(&mut key_bytes)?;

    r.read_exact(&mut len_buf)?;
    let plen = u32::from_le_bytes(len_buf) as usize;
    let mut payload_bytes = vec![0u8; plen];
    r.read_exact(&mut payload_bytes)?;

    let key =
        String::from_utf8(key_bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let payload = String::from_utf8(payload_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some((key, payload)))
}

fn write_ndjson_raw_line<W: Write>(w: &mut W, tag: &str, payload: &str) -> io::Result<()> {
    writeln!(w, "{{\"t\":{tag:?},\"v\":{payload}}}")
}

/// Bounded-memory streaming NDJSON writer emitting records in canonical QLG order (`header`,
/// sorted per-kind entities, `metrics`, `annotation`, `diagnostic`, `trailer`).
pub struct NdjsonWriter<W: Write> {
    writer: W,
    header_written: bool,
    components: SortedRunSpiller,
    assets: SortedRunSpiller,
    sites: SortedRunSpiller,
    flows: SortedRunSpiller,
    evidence: SortedRunSpiller,
    usages: SortedRunSpiller,
    assessments: SortedRunSpiller,
    priorities: SortedRunSpiller,
    remediations: SortedRunSpiller,
    patches: SortedRunSpiller,
    metrics: Option<Metrics>,
    annotations: SortedRunSpiller,
    diagnostics: SortedRunSpiller,
    diagnostics_seq: u64,
}

impl<W: Write> NdjsonWriter<W> {
    /// Creates an [`NdjsonWriter`] using a 64 MiB per-collection spill threshold.
    #[must_use]
    pub fn new(w: W) -> Self {
        Self::with_memory_limit(w, DEFAULT_MEMORY_LIMIT_BYTES)
    }

    /// Creates an [`NdjsonWriter`] that spills sorted temporary runs to disk whenever a single
    /// entity collection's buffered size reaches `limit_bytes`.
    #[must_use]
    pub fn with_memory_limit(w: W, limit_bytes: usize) -> Self {
        Self {
            writer: w,
            header_written: false,
            components: SortedRunSpiller::new("component", limit_bytes),
            assets: SortedRunSpiller::new("asset", limit_bytes),
            sites: SortedRunSpiller::new("site", limit_bytes),
            flows: SortedRunSpiller::new("flow", limit_bytes),
            evidence: SortedRunSpiller::new("evidence", limit_bytes),
            usages: SortedRunSpiller::new("usage", limit_bytes),
            assessments: SortedRunSpiller::new("assessment", limit_bytes),
            priorities: SortedRunSpiller::new("priority", limit_bytes),
            remediations: SortedRunSpiller::new("remediation", limit_bytes),
            patches: SortedRunSpiller::new("patch", limit_bytes),
            metrics: None,
            annotations: SortedRunSpiller::new("annotation", limit_bytes),
            diagnostics: SortedRunSpiller::new("diagnostic", limit_bytes),
            diagnostics_seq: 0,
        }
    }

    /// Writes the initial `header` record. Must be called once before any entity push calls.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::DuplicateHeader`] if called more than once, or I/O/serialization errors.
    pub fn write_header(
        &mut self,
        header: &Header,
        extensions: &BTreeMap<String, JsonValue>,
    ) -> Result<(), WriteError> {
        self.write_diff_header(header, &DiffHeaderFields::default(), extensions)
    }

    /// Writes the initial `header` record including optional typed `DocKind::Diff` fields.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::DuplicateHeader`] if called more than once, or I/O/serialization errors.
    pub fn write_diff_header(
        &mut self,
        header: &Header,
        diff: &DiffHeaderFields<'_>,
        extensions: &BTreeMap<String, JsonValue>,
    ) -> Result<(), WriteError> {
        if self.header_written {
            return Err(WriteError::DuplicateHeader);
        }
        crate::analysis::header(extensions)?;
        let mut canon_header = header.clone();
        canonicalize_header(&mut canon_header);
        let wire = wire_header(&canon_header, diff, extensions);
        serde_json::to_writer(
            &mut self.writer,
            &WireRecordRef {
                t: "header",
                v: &wire,
            },
        )?;
        writeln!(self.writer)?;
        self.header_written = true;
        Ok(())
    }

    fn ensure_header(&self) -> Result<(), WriteError> {
        if !self.header_written {
            return Err(WriteError::MissingHeader);
        }
        Ok(())
    }

    /// Buffers a [`Component`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_component(&mut self, item: &Component) -> Result<(), WriteError> {
        self.ensure_header()?;
        self.components
            .push_serialized(item.id.to_canonical_string(), item)
    }

    /// Buffers an [`Asset`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_asset(&mut self, item: &Asset) -> Result<(), WriteError> {
        self.ensure_header()?;
        self.assets
            .push_serialized(item.id().to_canonical_string(), item)
    }

    /// Buffers a [`Site`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_site(&mut self, item: &Site) -> Result<(), WriteError> {
        self.ensure_header()?;
        let mut canon = item.clone();
        canonicalize_site(&mut canon);
        self.sites
            .push_serialized(canon.id.to_canonical_string(), &canon)
    }

    /// Buffers a [`Flow`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_flow(&mut self, item: &Flow) -> Result<(), WriteError> {
        self.ensure_header()?;
        self.flows
            .push_serialized(item.id.to_canonical_string(), item)
    }

    /// Buffers an [`Evidence`] item for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_evidence(&mut self, item: &Evidence) -> Result<(), WriteError> {
        self.ensure_header()?;
        let mut canon = item.clone();
        canonicalize_evidence(&mut canon)?;
        self.evidence
            .push_serialized(canon.id.to_canonical_string(), &canon)
    }

    /// Buffers a [`Usage`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_usage(&mut self, item: &Usage) -> Result<(), WriteError> {
        self.ensure_header()?;
        let mut canon = item.clone();
        canonicalize_usage(&mut canon);
        self.usages
            .push_serialized(canon.id.to_canonical_string(), &canon)
    }

    /// Buffers an [`Assessment`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_assessment(&mut self, item: &Assessment) -> Result<(), WriteError> {
        self.ensure_header()?;
        let mut canon = item.clone();
        canonicalize_assessment(&mut canon);
        self.assessments
            .push_serialized(canon.id.to_canonical_string(), &canon)
    }

    /// Buffers a [`Priority`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_priority(&mut self, item: &Priority) -> Result<(), WriteError> {
        self.ensure_header()?;
        self.priorities
            .push_serialized(item.id.to_canonical_string(), item)
    }

    /// Buffers a [`Remediation`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_remediation(&mut self, item: &Remediation) -> Result<(), WriteError> {
        self.ensure_header()?;
        self.remediations
            .push_serialized(item.id.to_canonical_string(), item)
    }

    /// Buffers a [`Patch`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_patch(&mut self, item: &Patch) -> Result<(), WriteError> {
        self.ensure_header()?;
        self.patches
            .push_serialized(item.id.to_canonical_string(), item)
    }

    /// Sets repository-level [`Metrics`] emitted between `patch` and `annotation` records.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written.
    pub fn set_metrics(&mut self, metrics: Metrics) -> Result<(), WriteError> {
        self.ensure_header()?;
        self.metrics = Some(metrics);
        Ok(())
    }

    /// Buffers an [`Annotation`] for canonical ID-sorted emission.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_annotation(&mut self, item: &Annotation) -> Result<(), WriteError> {
        self.ensure_header()?;
        self.annotations
            .push_serialized(item.id.to_canonical_string(), item)
    }

    /// Buffers a [`Diagnostic`] preserving stream order.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or I/O/JSON errors.
    pub fn push_diagnostic(&mut self, item: &Diagnostic) -> Result<(), WriteError> {
        self.ensure_header()?;
        let key = format!("{:020}", self.diagnostics_seq);
        self.diagnostics_seq += 1;
        self.diagnostics.push_serialized(key, item)
    }

    /// Flushes all buffered/spilled entities in canonical QLG order, writes the closing
    /// `trailer`, flushes the underlying writer, and returns it.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::MissingHeader`] if header was not written, or any I/O/JSON error.
    pub fn finish(mut self, stats: &Stats, digest: Option<&Digest>) -> Result<W, WriteError> {
        self.ensure_header()?;

        self.components.flush_sorted(&mut self.writer)?;
        self.assets.flush_sorted(&mut self.writer)?;
        self.sites.flush_sorted(&mut self.writer)?;
        self.flows.flush_sorted(&mut self.writer)?;
        self.evidence.flush_sorted(&mut self.writer)?;
        self.usages.flush_sorted(&mut self.writer)?;
        self.assessments.flush_sorted(&mut self.writer)?;
        self.priorities.flush_sorted(&mut self.writer)?;
        self.remediations.flush_sorted(&mut self.writer)?;
        self.patches.flush_sorted(&mut self.writer)?;

        if let Some(metrics) = &self.metrics {
            serde_json::to_writer(
                &mut self.writer,
                &WireRecordRef {
                    t: "metrics",
                    v: metrics,
                },
            )?;
            writeln!(self.writer)?;
        }

        self.annotations.flush_sorted(&mut self.writer)?;
        self.diagnostics.flush_sorted(&mut self.writer)?;

        let trailer = WireTrailer {
            stats: stats.clone(),
            digest: digest.copied(),
        };
        serde_json::to_writer(
            &mut self.writer,
            &WireRecordRef {
                t: "trailer",
                v: &trailer,
            },
        )?;
        writeln!(self.writer)?;
        self.writer.flush()?;
        Ok(self.writer)
    }
}

/// Borrowed optional fields written into an NDJSON header for `DocKind::Diff` documents.
#[derive(Debug, Default, Clone, Copy)]
pub struct DiffHeaderFields<'a> {
    /// Reference to the `base` scan document.
    pub base: Option<&'a DocRef>,
    /// Reference to the `head` scan document.
    pub head: Option<&'a DocRef>,
    /// Whether `base` and `head` are comparable.
    pub comparable: Option<bool>,
    /// Reasons why `base` and `head` are not comparable.
    pub incomparability_reasons: &'a [String],
    /// Metric deltas between `base` and `head`.
    pub metrics_delta: Option<&'a MetricsDelta>,
    /// Entity-level change records.
    pub changes: &'a [Change],
}

fn wire_header(
    header: &Header,
    diff: &DiffHeaderFields<'_>,
    extensions: &BTreeMap<String, JsonValue>,
) -> WireNdjsonHeader {
    let is_diff = header.kind == DocKind::Diff;
    WireNdjsonHeader {
        qlg: header.qlg,
        kind: header.kind,
        id: header.id.clone(),
        created: header.created.clone(),
        tool: header.tool.clone(),
        subject: header.subject.clone(),
        scope: header.scope.clone(),
        facts_ref: header.facts_ref.clone(),
        base: is_diff.then(|| diff.base.cloned()).flatten(),
        head: is_diff.then(|| diff.head.cloned()).flatten(),
        comparable: is_diff.then_some(diff.comparable).flatten(),
        incomparability_reasons: if is_diff {
            diff.incomparability_reasons.to_vec()
        } else {
            Vec::new()
        },
        metrics_delta: is_diff.then(|| diff.metrics_delta.cloned()).flatten(),
        changes: is_diff.then(|| diff.changes.to_vec()),
        extensions: extensions.clone(),
    }
}

fn keys_nondecreasing<I, K>(mut keys: I) -> bool
where
    I: Iterator<Item = K>,
    K: AsRef<str>,
{
    let Some(first) = keys.next() else {
        return true;
    };
    let mut prev = first.as_ref().to_owned();
    for key in keys {
        let key = key.as_ref();
        if prev.as_str() > key {
            return false;
        }
        prev.clear();
        prev.push_str(key);
    }
    true
}

/// True when every ID-keyed collection is already in the order [`NdjsonWriter`] emits.
fn ndjson_id_collections_sorted(doc: &crate::model::Document) -> bool {
    keys_nondecreasing(
        doc.facts
            .components
            .iter()
            .map(|c| c.id.to_canonical_string()),
    ) && keys_nondecreasing(
        doc.facts
            .assets
            .iter()
            .map(|a| a.id().to_canonical_string()),
    ) && keys_nondecreasing(doc.facts.sites.iter().map(|s| s.id.to_canonical_string()))
        && keys_nondecreasing(doc.facts.flows.iter().map(|f| f.id.to_canonical_string()))
        && keys_nondecreasing(
            doc.facts
                .evidence
                .iter()
                .map(|e| e.id.to_canonical_string()),
        )
        && keys_nondecreasing(doc.facts.usages.iter().map(|u| u.id.to_canonical_string()))
        && keys_nondecreasing(
            doc.judgments
                .assessments
                .iter()
                .map(|a| a.id.to_canonical_string()),
        )
        && keys_nondecreasing(
            doc.judgments
                .priorities
                .iter()
                .map(|p| p.id.to_canonical_string()),
        )
        && keys_nondecreasing(
            doc.judgments
                .remediations
                .iter()
                .map(|r| r.id.to_canonical_string()),
        )
        && keys_nondecreasing(
            doc.judgments
                .patches
                .iter()
                .map(|p| p.id.to_canonical_string()),
        )
        && keys_nondecreasing(doc.annotations.iter().map(|a| a.id.to_canonical_string()))
}

fn write_record_line<W: Write, T: Serialize>(
    w: &mut W,
    scratch: &mut Vec<u8>,
    tag: &'static str,
    value: &T,
) -> Result<(), WriteError> {
    scratch.clear();
    serde_json::to_writer(&mut *scratch, &WireRecordRef { t: tag, v: value })?;
    scratch.push(b'\n');
    w.write_all(scratch)?;
    Ok(())
}

/// Streams an already ID-ordered document one record at a time.
///
/// The only emitter-owned buffer is `scratch`, reused for the current record. Returns that
/// buffer's capacity so tests can check it stays independent of total output size.
fn write_ndjson_streaming<W: Write>(
    doc: &crate::model::Document,
    w: W,
) -> Result<usize, WriteError> {
    let mut w = io::BufWriter::new(w);
    let mut scratch = Vec::new();
    let mut canon_header = doc.header.clone();
    canonicalize_header(&mut canon_header);
    let diff = DiffHeaderFields {
        base: doc.base.as_ref(),
        head: doc.head.as_ref(),
        comparable: doc.comparable,
        incomparability_reasons: &doc.incomparability_reasons,
        metrics_delta: doc.metrics_delta.as_ref(),
        changes: &doc.changes,
    };
    let wire = wire_header(&canon_header, &diff, &doc.extensions);
    write_record_line(&mut w, &mut scratch, "header", &wire)?;
    for c in &doc.facts.components {
        write_record_line(&mut w, &mut scratch, "component", c)?;
    }
    for a in &doc.facts.assets {
        write_record_line(&mut w, &mut scratch, "asset", a)?;
    }
    for s in &doc.facts.sites {
        let mut canon = s.clone();
        canonicalize_site(&mut canon);
        write_record_line(&mut w, &mut scratch, "site", &canon)?;
    }
    for f in &doc.facts.flows {
        write_record_line(&mut w, &mut scratch, "flow", f)?;
    }
    for e in &doc.facts.evidence {
        let mut canon = e.clone();
        canonicalize_evidence(&mut canon)?;
        write_record_line(&mut w, &mut scratch, "evidence", &canon)?;
    }
    for u in &doc.facts.usages {
        let mut canon = u.clone();
        canonicalize_usage(&mut canon);
        write_record_line(&mut w, &mut scratch, "usage", &canon)?;
    }
    for a in &doc.judgments.assessments {
        let mut canon = a.clone();
        canonicalize_assessment(&mut canon);
        write_record_line(&mut w, &mut scratch, "assessment", &canon)?;
    }
    for p in &doc.judgments.priorities {
        write_record_line(&mut w, &mut scratch, "priority", p)?;
    }
    for r in &doc.judgments.remediations {
        write_record_line(&mut w, &mut scratch, "remediation", r)?;
    }
    for p in &doc.judgments.patches {
        write_record_line(&mut w, &mut scratch, "patch", p)?;
    }
    if let Some(m) = &doc.judgments.metrics {
        write_record_line(&mut w, &mut scratch, "metrics", m)?;
    }
    for n in &doc.annotations {
        write_record_line(&mut w, &mut scratch, "annotation", n)?;
    }
    for d in &doc.diagnostics {
        write_record_line(&mut w, &mut scratch, "diagnostic", d)?;
    }
    let (digest, digest_peak) = canonical_digest_into_scratch(doc, &mut scratch)?;
    let trailer = WireTrailer {
        stats: doc.stats.clone(),
        digest: Some(digest),
    };
    write_record_line(&mut w, &mut scratch, "trailer", &trailer)?;
    w.flush()?;
    Ok(scratch.capacity().max(digest_peak))
}

fn write_ndjson_buffered<W: Write>(doc: &crate::model::Document, w: W) -> Result<(), WriteError> {
    let mut writer = NdjsonWriter::new(w);
    let diff = DiffHeaderFields {
        base: doc.base.as_ref(),
        head: doc.head.as_ref(),
        comparable: doc.comparable,
        incomparability_reasons: &doc.incomparability_reasons,
        metrics_delta: doc.metrics_delta.as_ref(),
        changes: &doc.changes,
    };
    writer.write_diff_header(&doc.header, &diff, &doc.extensions)?;
    for c in &doc.facts.components {
        writer.push_component(c)?;
    }
    for a in &doc.facts.assets {
        writer.push_asset(a)?;
    }
    for s in &doc.facts.sites {
        writer.push_site(s)?;
    }
    for f in &doc.facts.flows {
        writer.push_flow(f)?;
    }
    for e in &doc.facts.evidence {
        writer.push_evidence(e)?;
    }
    for u in &doc.facts.usages {
        writer.push_usage(u)?;
    }
    for a in &doc.judgments.assessments {
        writer.push_assessment(a)?;
    }
    for p in &doc.judgments.priorities {
        writer.push_priority(p)?;
    }
    for r in &doc.judgments.remediations {
        writer.push_remediation(r)?;
    }
    for p in &doc.judgments.patches {
        writer.push_patch(p)?;
    }
    if let Some(m) = &doc.judgments.metrics {
        writer.set_metrics(m.clone())?;
    }
    for n in &doc.annotations {
        writer.push_annotation(n)?;
    }
    for d in &doc.diagnostics {
        writer.push_diagnostic(d)?;
    }
    let digest = canonical_digest(doc)?;
    writer.finish(&doc.stats, Some(&digest))?;
    Ok(())
}

/// Writes `doc` as canonical QLG NDJSON.
///
/// When every ID-keyed collection is already in canonical order, records are written one at a
/// time through a reusable scratch buffer. Otherwise the bounded external sorter orders them.
///
/// # Errors
///
/// Returns [`WriteError`] on I/O or JSON serialization failures.
pub fn write_ndjson<W: Write>(doc: &crate::model::Document, w: W) -> Result<(), WriteError> {
    crate::analysis::check(doc)?;
    if ndjson_id_collections_sorted(doc) {
        write_ndjson_streaming(doc, w)?;
        Ok(())
    } else {
        write_ndjson_buffered(doc, w)
    }
}
