// Breadcrumb: crates/qlens-qlg/src/ndjson/reader.rs — Streaming QLG 1.0 NDJSON reader and integrity validator.
//! Streaming QLG 1.0 NDJSON reader, record accumulator, and reference validator.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;

use qlens_core::{
    is_caller_witness_detail, AssetId, CallerWitnessRecord, DerivationKind, Digest, EvidenceKind,
    FlowRole, LibraryRef, WitnessKind,
};
use serde_json::Value as JsonValue;

use super::{NdjsonRecord, RawRecordEnvelope, ReadError, WireNdjsonHeader, WireTrailer};
use crate::digest::canonical_digest;
use crate::model::{
    Annotation, AnyEntityId, Assessment, Asset, Change, Component, Diagnostic, DocKind, DocRef,
    Evidence, Facts, Flow, Header, Judgments, MetricsDelta, Patch, Priority, Remediation, Site,
    Stats, Usage,
};
use crate::witness::caller_witness_record_from_evidence;

/// Streaming NDJSON record reader yielding one [`NdjsonRecord`] at a time in O(1) memory.
pub struct NdjsonReader<R: BufRead> {
    reader: R,
    line_buf: String,
    line_no: usize,
}

impl<R: BufRead> NdjsonReader<R> {
    /// Wraps a buffered reader for streaming QLG NDJSON records.
    #[must_use]
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            line_buf: String::new(),
            line_no: 0,
        }
    }

    /// Reads and parses the next non-empty NDJSON record line, returning `(line_no, record)`.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] on I/O, JSON syntax, or unknown record type errors.
    pub fn next_record(&mut self) -> Result<Option<(usize, NdjsonRecord)>, ReadError> {
        loop {
            self.line_buf.clear();
            let read = self.reader.read_line(&mut self.line_buf)?;
            if read == 0 {
                return Ok(None);
            }
            self.line_no += 1;
            let trimmed = self.line_buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            let env: RawRecordEnvelope =
                serde_json::from_str(trimmed).map_err(|source| ReadError::Json {
                    line: Some(self.line_no),
                    source,
                })?;
            let record = parse_envelope(self.line_no, env)?;
            return Ok(Some((self.line_no, record)));
        }
    }
}

impl<R: BufRead> Iterator for NdjsonReader<R> {
    type Item = Result<NdjsonRecord, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_record() {
            Ok(Some((_, rec))) => Some(Ok(rec)),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        }
    }
}

fn parse_envelope(line: usize, env: RawRecordEnvelope) -> Result<NdjsonRecord, ReadError> {
    let parse_v = |v: JsonValue| -> Result<serde_json::Value, ReadError> { Ok(v) };
    let v = parse_v(env.v)?;
    let map_json = |source: serde_json::Error| ReadError::Json {
        line: Some(line),
        source,
    };
    match env.t.as_str() {
        "header" => {
            let wire: WireNdjsonHeader = serde_json::from_value(v).map_err(map_json)?;
            crate::analysis::header(&wire.extensions).map_err(map_json)?;
            Ok(NdjsonRecord::Header {
                header: Header {
                    qlg: wire.qlg,
                    kind: wire.kind,
                    id: wire.id,
                    created: wire.created,
                    tool: wire.tool,
                    subject: wire.subject,
                    scope: wire.scope,
                    facts_ref: wire.facts_ref,
                },
                base: wire.base,
                head: wire.head,
                comparable: wire.comparable,
                incomparability_reasons: wire.incomparability_reasons,
                metrics_delta: wire.metrics_delta,
                changes: wire.changes.unwrap_or_default(),
                extensions: wire.extensions,
            })
        }
        "component" => Ok(NdjsonRecord::Component(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "asset" => Ok(NdjsonRecord::Asset(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "site" => Ok(NdjsonRecord::Site(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "flow" => Ok(NdjsonRecord::Flow(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "evidence" => Ok(NdjsonRecord::Evidence(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "usage" => Ok(NdjsonRecord::Usage(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "assessment" => Ok(NdjsonRecord::Assessment(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "priority" => Ok(NdjsonRecord::Priority(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "remediation" => Ok(NdjsonRecord::Remediation(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "patch" => Ok(NdjsonRecord::Patch(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "metrics" => Ok(NdjsonRecord::Metrics(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "annotation" => Ok(NdjsonRecord::Annotation(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "diagnostic" => Ok(NdjsonRecord::Diagnostic(
            serde_json::from_value(v).map_err(map_json)?,
        )),
        "trailer" => {
            let tr: WireTrailer = serde_json::from_value(v).map_err(map_json)?;
            Ok(NdjsonRecord::Trailer {
                stats: tr.stats,
                digest: tr.digest,
            })
        }
        other => Err(ReadError::UnknownRecordType {
            line,
            tag: other.to_owned(),
        }),
    }
}

fn record_rank(rec: &NdjsonRecord) -> (usize, &'static str) {
    match rec {
        NdjsonRecord::Header { .. } => (0, "header"),
        NdjsonRecord::Component(_) => (1, "component"),
        NdjsonRecord::Asset(_) => (2, "asset"),
        NdjsonRecord::Site(_) => (3, "site"),
        NdjsonRecord::Flow(_) => (4, "flow"),
        NdjsonRecord::Evidence(_) => (5, "evidence"),
        NdjsonRecord::Usage(_) => (6, "usage"),
        NdjsonRecord::Assessment(_) => (7, "assessment"),
        NdjsonRecord::Priority(_) => (8, "priority"),
        NdjsonRecord::Remediation(_) => (9, "remediation"),
        NdjsonRecord::Patch(_) => (10, "patch"),
        NdjsonRecord::Metrics(_) => (11, "metrics"),
        NdjsonRecord::Annotation(_) => (12, "annotation"),
        NdjsonRecord::Diagnostic(_) => (13, "diagnostic"),
        NdjsonRecord::Trailer { .. } => (14, "trailer"),
    }
}

/// Reads an NDJSON stream into a [`crate::model::Document`], enforcing canonical QLG record order
/// and resolving `exposure_basis`, `fact`-kind derivations, and intra-judgment links cleanly.
///
/// The stream must contain one header and one final trailer. A trailer `digest`, when present,
/// must equal [`canonical_digest`] of the reconstructed document. Omitting `digest` is valid.
///
/// # Errors
///
/// Returns [`ReadError`] if the stream lacks a header or trailer, repeats the trailer, places a
/// record after it, supplies a wrong digest, violates record ordering, contains conflicting
/// duplicate IDs, or holds dangling references.
/// Stateful accumulator enforcing QLG NDJSON stream order, duplicate checks,
/// inline backward-reference checks, and deferred cross-section integrity checks.
struct NdjsonAccumulator {
    header: Option<Header>,
    base: Option<DocRef>,
    head: Option<DocRef>,
    comparable: Option<bool>,
    incomparability_reasons: Vec<String>,
    metrics_delta: Option<MetricsDelta>,
    changes: Vec<Change>,
    extensions: BTreeMap<String, JsonValue>,
    facts: Facts,
    judgments: Judgments,
    annotations: Vec<Annotation>,
    diagnostics: Vec<Diagnostic>,
    stats: Stats,
    min_rank: usize,
    min_tag: &'static str,
    seen_trailer: bool,
    trailer_digest: Option<Digest>,
    trailer_line: usize,
    comp_ids: BTreeSet<String>,
    asset_ids: BTreeSet<String>,
    site_ids: BTreeSet<String>,
    call_site_ids: BTreeSet<String>,
    config_ids: BTreeSet<String>,
    flow_ids: BTreeSet<String>,
    flow_roles: BTreeMap<String, FlowRole>,
    evidence_ids: BTreeSet<String>,
    usage_ids: BTreeSet<String>,
    remediation_ids: BTreeSet<String>,
    series_ids: BTreeSet<String>,
    patch_ids: BTreeSet<String>,
}

impl NdjsonAccumulator {
    /// Creates an empty accumulator expecting a header record first.
    fn new() -> Self {
        Self {
            header: None,
            base: None,
            head: None,
            comparable: None,
            incomparability_reasons: Vec::new(),
            metrics_delta: None,
            changes: Vec::new(),
            extensions: BTreeMap::new(),
            facts: Facts::default(),
            judgments: Judgments::default(),
            annotations: Vec::new(),
            diagnostics: Vec::new(),
            stats: Stats::default(),
            min_rank: 0,
            min_tag: "header",
            seen_trailer: false,
            trailer_digest: None,
            trailer_line: 0,
            comp_ids: BTreeSet::new(),
            asset_ids: BTreeSet::new(),
            site_ids: BTreeSet::new(),
            call_site_ids: BTreeSet::new(),
            config_ids: BTreeSet::new(),
            flow_ids: BTreeSet::new(),
            flow_roles: BTreeMap::new(),
            evidence_ids: BTreeSet::new(),
            usage_ids: BTreeSet::new(),
            remediation_ids: BTreeSet::new(),
            series_ids: BTreeSet::new(),
            patch_ids: BTreeSet::new(),
        }
    }

    /// Returns `true` once a scan header has been ingested.
    fn is_scan(&self) -> bool {
        self.header
            .as_ref()
            .is_some_and(|h| h.kind == DocKind::Scan)
    }

    /// Validates stream ordering for `rec` and records it into the accumulator.
    fn ingest_record(&mut self, line: usize, rec: NdjsonRecord) -> Result<(), ReadError> {
        if self.seen_trailer {
            let (_, tag) = record_rank(&rec);
            if matches!(rec, NdjsonRecord::Trailer { .. }) {
                return Err(ReadError::DuplicateTrailer { line });
            }
            return Err(ReadError::RecordAfterTrailer {
                line,
                found: tag.to_owned(),
            });
        }
        let (rank, tag) = record_rank(&rec);
        if matches!(rec, NdjsonRecord::Header { .. }) {
            if self.header.is_some() {
                return Err(ReadError::DuplicateHeader { line });
            }
        } else if self.header.is_none() {
            return Err(ReadError::MissingHeader);
        }
        if rank < self.min_rank {
            return Err(ReadError::InvalidRecordOrder {
                line,
                expected_min_rank: self.min_tag,
                found: tag.to_owned(),
            });
        }
        self.min_rank = rank;
        self.min_tag = tag;

        match rec {
            NdjsonRecord::Header {
                header,
                base,
                head,
                comparable,
                incomparability_reasons,
                metrics_delta,
                changes,
                extensions: ext,
            } => {
                self.header = Some(header);
                self.base = base;
                self.head = head;
                self.comparable = comparable;
                self.incomparability_reasons = incomparability_reasons;
                self.metrics_delta = metrics_delta;
                self.changes = changes;
                self.extensions = ext;
                self.min_rank = 1;
                self.min_tag = "component";
            }
            NdjsonRecord::Component(c) => self.ingest_component(c)?,
            NdjsonRecord::Asset(a) => self.ingest_asset(a)?,
            NdjsonRecord::Site(s) => self.ingest_site(s)?,
            NdjsonRecord::Flow(f) => self.ingest_flow(f)?,
            NdjsonRecord::Evidence(e) => self.ingest_evidence(line, e)?,
            NdjsonRecord::Usage(u) => self.ingest_usage(u)?,
            NdjsonRecord::Assessment(a) => self.ingest_assessment(a)?,
            NdjsonRecord::Priority(p) => self.ingest_priority(p)?,
            NdjsonRecord::Remediation(r) => self.ingest_remediation(r)?,
            NdjsonRecord::Patch(p) => self.ingest_patch(p)?,
            NdjsonRecord::Metrics(m) => {
                if self.judgments.metrics.is_some() {
                    return Err(ReadError::DuplicateMetrics { line });
                }
                self.judgments.metrics = Some(m);
            }
            NdjsonRecord::Annotation(n) => self.ingest_annotation(n)?,
            NdjsonRecord::Diagnostic(d) => self.ingest_diagnostic(d)?,
            NdjsonRecord::Trailer {
                stats: tr_stats,
                digest,
            } => {
                self.stats = tr_stats;
                self.trailer_digest = digest;
                self.trailer_line = line;
                self.seen_trailer = true;
            }
        }
        Ok(())
    }

    /// Inserts a rank-1 component record after rejecting duplicate IDs.
    fn ingest_component(&mut self, c: Component) -> Result<(), ReadError> {
        if !self.comp_ids.insert(c.id.to_canonical_string()) {
            return Err(ReadError::ConflictingDuplicateId {
                kind: "component",
                id: c.id.to_canonical_string(),
            });
        }
        self.facts.components.push(c);
        Ok(())
    }

    /// Inserts a rank-2 asset record after rejecting duplicate IDs.
    fn ingest_asset(&mut self, a: Asset) -> Result<(), ReadError> {
        if !self.asset_ids.insert(a.id().to_canonical_string()) {
            return Err(ReadError::ConflictingDuplicateId {
                kind: "asset",
                id: a.id().to_canonical_string(),
            });
        }
        self.facts.assets.push(a);
        Ok(())
    }

    /// Inserts a rank-3 site record after checking its component reference and uniqueness.
    fn ingest_site(&mut self, s: Site) -> Result<(), ReadError> {
        if !self.comp_ids.contains(&s.component.to_canonical_string()) {
            return Err(ReadError::DanglingReference {
                from_id: s.id.to_canonical_string(),
                field: "component",
                target_id: s.component.to_canonical_string(),
            });
        }
        if !self.site_ids.insert(s.id.to_canonical_string()) {
            return Err(ReadError::ConflictingDuplicateId {
                kind: "site",
                id: s.id.to_canonical_string(),
            });
        }
        if s.api_call.is_some() {
            self.call_site_ids.insert(s.id.to_canonical_string());
        }
        for cfg in &s.configurations {
            self.config_ids.insert(cfg.id.to_canonical_string());
        }
        self.facts.sites.push(s);
        Ok(())
    }

    /// Inserts a rank-4 flow record after checking step site references and uniqueness.
    fn ingest_flow(&mut self, f: Flow) -> Result<(), ReadError> {
        for step in &f.steps {
            if !self.site_ids.contains(&step.site.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: f.id.to_canonical_string(),
                    field: "steps[].site",
                    target_id: step.site.to_canonical_string(),
                });
            }
        }
        if !self.flow_ids.insert(f.id.to_canonical_string()) {
            return Err(ReadError::ConflictingDuplicateId {
                kind: "flow",
                id: f.id.to_canonical_string(),
            });
        }
        self.flow_roles.insert(f.id.to_canonical_string(), f.role);
        self.facts.flows.push(f);
        Ok(())
    }

    /// Inserts a rank-5 evidence record after validating site and caller-witness references.
    fn ingest_evidence(&mut self, line: usize, e: Evidence) -> Result<(), ReadError> {
        if let Some(sid) = e.site {
            if !self.site_ids.contains(&sid.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: e.id.to_canonical_string(),
                    field: "site",
                    target_id: sid.to_canonical_string(),
                });
            }
        }
        if is_caller_witness_detail(&e.detail) {
            validate_ndjson_caller_witness(
                line,
                &e,
                &self.site_ids,
                &self.call_site_ids,
                &self.flow_ids,
                &self.flow_roles,
            )?;
        }
        if !self.evidence_ids.insert(e.id.to_canonical_string()) {
            return Err(ReadError::ConflictingDuplicateId {
                kind: "evidence",
                id: e.id.to_canonical_string(),
            });
        }
        self.facts.evidence.push(e);
        Ok(())
    }

    /// Inserts a rank-6 usage record after checking backward references and uniqueness.
    fn ingest_usage(&mut self, u: Usage) -> Result<(), ReadError> {
        check_usage_backward_refs(
            &u,
            &self.comp_ids,
            &self.asset_ids,
            &self.site_ids,
            &self.call_site_ids,
            &self.flow_ids,
            &self.evidence_ids,
        )?;
        if !self.usage_ids.insert(u.id.to_canonical_string()) {
            return Err(ReadError::ConflictingDuplicateId {
                kind: "usage",
                id: u.id.to_canonical_string(),
            });
        }
        self.facts.usages.push(u);
        Ok(())
    }

    /// Inserts a rank-7 assessment record after validating scan subject references.
    fn ingest_assessment(&mut self, a: Assessment) -> Result<(), ReadError> {
        if self.is_scan() {
            check_any_entity_ref(
                &a.id.to_canonical_string(),
                "subject",
                &a.subject,
                &EntityRefSets {
                    comp_ids: &self.comp_ids,
                    asset_ids: &self.asset_ids,
                    site_ids: &self.site_ids,
                    config_ids: &self.config_ids,
                    usage_ids: &self.usage_ids,
                    series_ids: None,
                },
            )?;
            if let Some(cfg_id) = a.configuration_id {
                let target = cfg_id.to_canonical_string();
                if !self.config_ids.contains(&target) {
                    return Err(ReadError::DanglingReference {
                        from_id: a.id.to_canonical_string(),
                        field: "configuration_id",
                        target_id: target,
                    });
                }
            }
        }
        self.judgments.assessments.push(a);
        Ok(())
    }

    /// Inserts a rank-8 priority record after validating scan usage references.
    fn ingest_priority(&mut self, p: Priority) -> Result<(), ReadError> {
        if self.is_scan() && !self.usage_ids.contains(&p.subject.to_canonical_string()) {
            return Err(ReadError::DanglingReference {
                from_id: p.id.to_canonical_string(),
                field: "subject",
                target_id: p.subject.to_canonical_string(),
            });
        }
        self.judgments.priorities.push(p);
        Ok(())
    }

    /// Inserts a rank-9 remediation record after validating scan references and uniqueness.
    fn ingest_remediation(&mut self, r: Remediation) -> Result<(), ReadError> {
        if self.is_scan() {
            if let Some(mp) = r.migration_point {
                if !self.site_ids.contains(&mp.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: r.id.to_canonical_string(),
                        field: "migration_point",
                        target_id: mp.to_canonical_string(),
                    });
                }
            }
            for uid in &r.usages {
                if !self.usage_ids.contains(&uid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: r.id.to_canonical_string(),
                        field: "usages[]",
                        target_id: uid.to_canonical_string(),
                    });
                }
            }
            for sid in &r.affected_sinks {
                if !self.site_ids.contains(&sid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: r.id.to_canonical_string(),
                        field: "affected_sinks[]",
                        target_id: sid.to_canonical_string(),
                    });
                }
            }
        }
        if !self.remediation_ids.insert(r.id.to_canonical_string()) {
            return Err(ReadError::ConflictingDuplicateId {
                kind: "remediation",
                id: r.id.to_canonical_string(),
            });
        }
        if let Some(ref series) = r.series {
            self.series_ids.insert(series.id.to_canonical_string());
        }
        self.judgments.remediations.push(r);
        Ok(())
    }

    /// Inserts a rank-10 patch record after validating remediation/target references and uniqueness.
    fn ingest_patch(&mut self, p: Patch) -> Result<(), ReadError> {
        if !self
            .remediation_ids
            .contains(&p.remediation.to_canonical_string())
        {
            return Err(ReadError::DanglingReference {
                from_id: p.id.to_canonical_string(),
                field: "remediation",
                target_id: p.remediation.to_canonical_string(),
            });
        }
        if self.is_scan() {
            for uid in &p.targets {
                if !self.usage_ids.contains(&uid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: p.id.to_canonical_string(),
                        field: "targets[]",
                        target_id: uid.to_canonical_string(),
                    });
                }
            }
        }
        if !self.patch_ids.insert(p.id.to_canonical_string()) {
            return Err(ReadError::ConflictingDuplicateId {
                kind: "patch",
                id: p.id.to_canonical_string(),
            });
        }
        self.judgments.patches.push(p);
        Ok(())
    }

    /// Inserts a rank-12 annotation record after validating scan subject references.
    fn ingest_annotation(&mut self, n: Annotation) -> Result<(), ReadError> {
        if self.is_scan() {
            check_any_entity_ref(
                &n.id.to_canonical_string(),
                "subject",
                &n.subject,
                &EntityRefSets {
                    comp_ids: &self.comp_ids,
                    asset_ids: &self.asset_ids,
                    site_ids: &self.site_ids,
                    config_ids: &self.config_ids,
                    usage_ids: &self.usage_ids,
                    series_ids: Some(&self.series_ids),
                },
            )?;
        }
        self.annotations.push(n);
        Ok(())
    }

    /// Inserts a rank-13 diagnostic record after validating optional scan site reference.
    fn ingest_diagnostic(&mut self, d: Diagnostic) -> Result<(), ReadError> {
        if self.is_scan() {
            if let Some(sid) = d.site {
                if !self.site_ids.contains(&sid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: "diagnostic".to_owned(),
                        field: "site",
                        target_id: sid.to_canonical_string(),
                    });
                }
            }
        }
        self.diagnostics.push(d);
        Ok(())
    }

    /// Verifies deferred forward/intra-section references, runs analysis checks, verifies the
    /// optional trailer digest, and returns the completed [`crate::model::Document`].
    fn finalize(self) -> Result<crate::model::Document, ReadError> {
        let Some(header_kind) = self.header.as_ref().map(|h| h.kind) else {
            return Err(ReadError::MissingHeader);
        };
        if !self.seen_trailer {
            return Err(ReadError::MissingTrailer);
        }
        self.validate_asset_refs()?;
        self.validate_site_refs()?;
        self.validate_evidence_refs()?;
        self.validate_usage_refs()?;
        self.validate_judgment_refs(header_kind)?;

        let Some(header) = self.header else {
            return Err(ReadError::MissingHeader);
        };
        let doc = crate::model::Document {
            header,
            base: self.base,
            head: self.head,
            facts: self.facts,
            judgments: self.judgments,
            comparable: self.comparable,
            incomparability_reasons: self.incomparability_reasons,
            metrics_delta: self.metrics_delta,
            annotations: self.annotations,
            changes: self.changes,
            diagnostics: self.diagnostics,
            stats: self.stats,
            extensions: self.extensions,
        };
        crate::analysis::check(&doc).map_err(|source| ReadError::Json { line: None, source })?;
        if let Some(supplied) = self.trailer_digest {
            let computed = canonical_digest(&doc).map_err(|source| ReadError::Json {
                line: Some(self.trailer_line),
                source,
            })?;
            if supplied != computed {
                return Err(ReadError::DigestMismatch {
                    line: self.trailer_line,
                    supplied: supplied.to_string(),
                    computed: computed.to_string(),
                });
            }
        }
        Ok(doc)
    }

    /// Resolves deferred site, asset, and flow references from asset records.
    fn validate_asset_refs(&self) -> Result<(), ReadError> {
        for a in &self.facts.assets {
            let aid = a.id().to_canonical_string();
            for sid in a.sites() {
                if !self.site_ids.contains(&sid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: aid,
                        field: "sites[]",
                        target_id: sid.to_canonical_string(),
                    });
                }
            }
            match a {
                Asset::Algorithm(_) | Asset::Library(_) => {}
                Asset::Key(k) => {
                    if let Some(alg) = &k.algorithm {
                        let alg_id = AssetId::Algorithm(alg.clone()).to_canonical_string();
                        if !self.asset_ids.contains(&alg_id) {
                            return Err(ReadError::DanglingReference {
                                from_id: aid,
                                field: "algorithm",
                                target_id: alg_id,
                            });
                        }
                    }
                }
                Asset::Certificate(c) => {
                    let pk_id = AssetId::Key(c.public_key).to_canonical_string();
                    if !self.asset_ids.contains(&pk_id) {
                        return Err(ReadError::DanglingReference {
                            from_id: aid,
                            field: "public_key",
                            target_id: pk_id,
                        });
                    }
                    let sig_alg =
                        AssetId::Algorithm(c.signature_algorithm.clone()).to_canonical_string();
                    if !self.asset_ids.contains(&sig_alg) {
                        return Err(ReadError::DanglingReference {
                            from_id: aid,
                            field: "signature_algorithm",
                            target_id: sig_alg,
                        });
                    }
                    if let Some(issuer_cert) = c.issuer_certificate {
                        let issuer_id = AssetId::Certificate(issuer_cert).to_canonical_string();
                        if !self.asset_ids.contains(&issuer_id) {
                            return Err(ReadError::DanglingReference {
                                from_id: aid,
                                field: "issuer_certificate",
                                target_id: issuer_id,
                            });
                        }
                    }
                }
                Asset::Protocol(p) => {
                    for (field, val) in [
                        ("versions", p.versions.as_ref()),
                        ("cipher_suites", p.cipher_suites.as_ref()),
                        ("groups", p.groups.as_ref()),
                        ("signature_algorithms", p.signature_algorithms.as_ref()),
                    ] {
                        if let Some(v) = val {
                            for fid in v.flow_refs() {
                                if !self.flow_ids.contains(&fid.to_canonical_string()) {
                                    return Err(ReadError::DanglingReference {
                                        from_id: aid,
                                        field,
                                        target_id: fid.to_canonical_string(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolves deferred library, flow, and evidence references on a site's `api_call` record.
    fn validate_site_api_call_refs(
        &self,
        sid_str: &str,
        call: &qlens_core::ApiCallRecord,
    ) -> Result<(), ReadError> {
        if let Some(lib) = &call.library {
            match lib {
                LibraryRef::Component(cid)
                    if !self.comp_ids.contains(&cid.to_canonical_string()) =>
                {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "api_call.library",
                        target_id: cid.to_canonical_string(),
                    });
                }
                LibraryRef::Library(lid)
                    if !self
                        .asset_ids
                        .contains(&AssetId::Library(*lid).to_canonical_string()) =>
                {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "api_call.library",
                        target_id: lid.to_canonical_string(),
                    });
                }
                _ => {}
            }
        }
        for pv in call.arguments.values() {
            for fid in pv.flow_refs() {
                if !self.flow_ids.contains(&fid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "api_call.arguments[].flows[]",
                        target_id: fid.to_canonical_string(),
                    });
                }
            }
        }
        for obs in &call.observations {
            for eid in &obs.evidence {
                if !self.evidence_ids.contains(&eid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "api_call.observations[].evidence[]",
                        target_id: eid.to_canonical_string(),
                    });
                }
            }
        }
        for eid in &call.evidence {
            if !self.evidence_ids.contains(&eid.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: sid_str.to_owned(),
                    field: "api_call.evidence[]",
                    target_id: eid.to_canonical_string(),
                });
            }
        }
        Ok(())
    }

    /// Resolves deferred asset, flow, evidence, and member-site references on a site configuration.
    fn validate_site_config_refs(
        &self,
        sid_str: &str,
        cfg: &qlens_core::ConfigurationRecord,
    ) -> Result<(), ReadError> {
        if let Some(ref alg_val) = cfg.algorithm {
            if let Some(calg) = alg_val.known() {
                let aid = AssetId::Algorithm(calg.clone()).to_canonical_string();
                if !self.asset_ids.contains(&aid) {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "configurations[].algorithm.value",
                        target_id: aid,
                    });
                }
            }
            for fid in alg_val.flow_refs() {
                if !self.flow_ids.contains(&fid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "configurations[].algorithm.flows[]",
                        target_id: fid.to_canonical_string(),
                    });
                }
            }
        }
        for pv in cfg.params.values() {
            for fid in pv.flow_refs() {
                if !self.flow_ids.contains(&fid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "configurations[].params[].flows[]",
                        target_id: fid.to_canonical_string(),
                    });
                }
            }
        }
        if let Some(kb) = &cfg.key {
            if let Some(kid) = kb.asset {
                let aid = AssetId::Key(kid).to_canonical_string();
                if !self.asset_ids.contains(&aid) {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "configurations[].key.asset",
                        target_id: aid,
                    });
                }
            }
            if let Some(fid) = kb.flow {
                if !self.flow_ids.contains(&fid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "configurations[].key.flow",
                        target_id: fid.to_canonical_string(),
                    });
                }
            }
        }
        for obs in &cfg.observations {
            for eid in &obs.evidence {
                if !self.evidence_ids.contains(&eid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: sid_str.to_owned(),
                        field: "configurations[].observations[].evidence[]",
                        target_id: eid.to_canonical_string(),
                    });
                }
            }
        }
        for msid in &cfg.member_sites {
            if !self.call_site_ids.contains(&msid.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: sid_str.to_owned(),
                    field: "configurations[].member_sites[]",
                    target_id: msid.to_canonical_string(),
                });
            }
        }
        for fid in &cfg.flows {
            if !self.flow_ids.contains(&fid.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: sid_str.to_owned(),
                    field: "configurations[].flows[]",
                    target_id: fid.to_canonical_string(),
                });
            }
        }
        for eid in &cfg.evidence {
            if !self.evidence_ids.contains(&eid.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: sid_str.to_owned(),
                    field: "configurations[].evidence[]",
                    target_id: eid.to_canonical_string(),
                });
            }
        }
        Ok(())
    }

    /// Resolves deferred library, flow, evidence, asset, and member-site references from site records.
    fn validate_site_refs(&self) -> Result<(), ReadError> {
        for s in &self.facts.sites {
            let sid_str = s.id.to_canonical_string();
            if let Some(call) = &s.api_call {
                self.validate_site_api_call_refs(&sid_str, call)?;
            }
            for cfg in &s.configurations {
                self.validate_site_config_refs(&sid_str, cfg)?;
            }
        }
        Ok(())
    }

    /// Resolves deferred correlated-evidence references inside caller-witness evidence records.
    fn validate_evidence_refs(&self) -> Result<(), ReadError> {
        for ev in &self.facts.evidence {
            if is_caller_witness_detail(&ev.detail) {
                let record = caller_witness_record_from_evidence(ev).map_err(|err| {
                    ReadError::InvalidCallerWitness {
                        line: 0,
                        id: ev.id.to_canonical_string(),
                        reason: err.to_string(),
                    }
                })?;
                if let CallerWitnessRecord::Witness(w) = record {
                    for corr in &w.correlated_evidence {
                        if !self.evidence_ids.contains(&corr.to_canonical_string()) {
                            return Err(ReadError::DanglingReference {
                                from_id: ev.id.to_canonical_string(),
                                field: "detail.correlated_evidence[]",
                                target_id: corr.to_canonical_string(),
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolves deferred exposure-basis, contingent-basis, and derivation references from usage records.
    fn validate_usage_refs(&self) -> Result<(), ReadError> {
        for u in &self.facts.usages {
            let uid = u.id.to_canonical_string();
            for basis in &u.exposure_basis {
                if !self.usage_ids.contains(&basis.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: uid,
                        field: "exposure_basis[]",
                        target_id: basis.to_canonical_string(),
                    });
                }
            }
            if let Some(contingent) = &u.contingent {
                for basis in &contingent.basis {
                    if !self.usage_ids.contains(&basis.to_canonical_string()) {
                        return Err(ReadError::DanglingReference {
                            from_id: uid,
                            field: "contingent.basis[]",
                            target_id: basis.to_canonical_string(),
                        });
                    }
                }
            }
            for step in &u.derivation {
                if step.kind == DerivationKind::Fact
                    && !step.reference.starts_with("import:")
                    && !self.usage_ids.contains(&step.reference)
                {
                    return Err(ReadError::DanglingReference {
                        from_id: uid,
                        field: "derivation[].ref",
                        target_id: step.reference.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Resolves deferred patch, site, evidence, remediation, and series references from judgment records.
    fn validate_judgment_refs(&self, doc_kind: DocKind) -> Result<(), ReadError> {
        for a in &self.judgments.assessments {
            if let Some(d) = &a.decision {
                for id in &d.patches {
                    if !self.patch_ids.contains(&id.to_canonical_string()) {
                        return Err(ReadError::DanglingReference {
                            from_id: a.id.to_canonical_string(),
                            field: "decision.patches[]",
                            target_id: id.to_canonical_string(),
                        });
                    }
                }
                if doc_kind == DocKind::Scan {
                    for id in d.source_sites.iter().chain(&d.migration_point) {
                        if !self.site_ids.contains(&id.to_canonical_string()) {
                            return Err(ReadError::DanglingReference {
                                from_id: a.id.to_canonical_string(),
                                field: "decision.site",
                                target_id: id.to_canonical_string(),
                            });
                        }
                    }
                    for id in &d.evidence {
                        if !self.evidence_ids.contains(&id.to_canonical_string()) {
                            return Err(ReadError::DanglingReference {
                                from_id: a.id.to_canonical_string(),
                                field: "decision.evidence[]",
                                target_id: id.to_canonical_string(),
                            });
                        }
                    }
                }
            }
            for rid in &a.remediation {
                if !self.remediation_ids.contains(&rid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: a.id.to_canonical_string(),
                        field: "remediation[]",
                        target_id: rid.to_canonical_string(),
                    });
                }
            }
        }
        for r in &self.judgments.remediations {
            for pid in &r.patches {
                if !self.patch_ids.contains(&pid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: r.id.to_canonical_string(),
                        field: "patches[]",
                        target_id: pid.to_canonical_string(),
                    });
                }
            }
            if let Some(ref series) = r.series {
                for stage in &series.stages {
                    if let Some(pid) = stage.patch {
                        if !self.patch_ids.contains(&pid.to_canonical_string()) {
                            return Err(ReadError::DanglingReference {
                                from_id: r.id.to_canonical_string(),
                                field: "series.stages[].patch",
                                target_id: pid.to_canonical_string(),
                            });
                        }
                    }
                }
            }
        }
        let series_ids: BTreeSet<String> = self
            .judgments
            .remediations
            .iter()
            .filter_map(|r| r.series.as_ref().map(|s| s.id.to_canonical_string()))
            .collect();
        for p in &self.judgments.patches {
            for cid in &p.conflicts_with {
                if !self.patch_ids.contains(&cid.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: p.id.to_canonical_string(),
                        field: "conflicts_with[]",
                        target_id: cid.to_canonical_string(),
                    });
                }
            }
            if let Some(ref series) = p.series {
                if !series_ids.contains(&series.id.to_canonical_string()) {
                    return Err(ReadError::DanglingReference {
                        from_id: p.id.to_canonical_string(),
                        field: "series.id",
                        target_id: series.id.to_canonical_string(),
                    });
                }
                for dep in &series.depends_on {
                    if !self.patch_ids.contains(&dep.to_canonical_string()) {
                        return Err(ReadError::DanglingReference {
                            from_id: p.id.to_canonical_string(),
                            field: "series.depends_on[]",
                            target_id: dep.to_canonical_string(),
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

/// Reads and validates a streaming QLG 1.0 NDJSON document from `reader`.
///
/// # Errors
///
/// Returns [`ReadError`] if the stream lacks a header or trailer, repeats the trailer, places a
/// record after it, supplies a wrong digest, violates record ordering, contains conflicting
/// duplicate IDs, or holds dangling references.
pub fn read_ndjson<R: BufRead>(reader: R) -> Result<crate::model::Document, ReadError> {
    let mut stream = NdjsonReader::new(reader);
    let mut acc = NdjsonAccumulator::new();
    while let Some((line, rec)) = stream.next_record()? {
        acc.ingest_record(line, rec)?;
    }
    acc.finalize()
}

/// Validates a `caller-witness-v1` rank-5 [`Evidence`] record inline against already-seen rank-3
/// (`site_ids`, `call_site_ids`) and rank-4 (`flow_ids`, `flow_roles`) records.
fn validate_ndjson_caller_witness(
    line: usize,
    ev: &Evidence,
    site_ids: &BTreeSet<String>,
    call_site_ids: &BTreeSet<String>,
    flow_ids: &BTreeSet<String>,
    flow_roles: &BTreeMap<String, FlowRole>,
) -> Result<(), ReadError> {
    if ev.kind != EvidenceKind::Summary {
        return Err(ReadError::InvalidCallerWitness {
            line,
            id: ev.id.to_canonical_string(),
            reason: format!(
                "caller-witness-v1 requires kind `summary`, found `{}`",
                ev.kind.as_str()
            ),
        });
    }
    let record =
        caller_witness_record_from_evidence(ev).map_err(|err| ReadError::InvalidCallerWitness {
            line,
            id: ev.id.to_canonical_string(),
            reason: err.to_string(),
        })?;
    let from_id = ev.id.to_canonical_string();
    match record {
        CallerWitnessRecord::Witness(w) => {
            let terminal_id = w.terminal_site.to_canonical_string();
            let terminal_ok = match w.witness_kind {
                WitnessKind::Caller => call_site_ids.contains(&terminal_id),
                WitnessKind::Initializer => site_ids.contains(&terminal_id),
            };
            if !terminal_ok {
                return Err(ReadError::DanglingReference {
                    from_id,
                    field: "detail.terminal_site",
                    target_id: terminal_id,
                });
            }
            let origin_id = w.origin_site.to_canonical_string();
            if !site_ids.contains(&origin_id) {
                return Err(ReadError::DanglingReference {
                    from_id,
                    field: "detail.origin_site",
                    target_id: origin_id,
                });
            }
            if let Some(cs) = w.caller_site {
                let cs_id = cs.to_canonical_string();
                if !site_ids.contains(&cs_id) {
                    return Err(ReadError::DanglingReference {
                        from_id,
                        field: "detail.caller_site",
                        target_id: cs_id,
                    });
                }
            }
            if let Some(is) = w.initializer_site {
                let is_id = is.to_canonical_string();
                if !site_ids.contains(&is_id) {
                    return Err(ReadError::DanglingReference {
                        from_id,
                        field: "detail.initializer_site",
                        target_id: is_id,
                    });
                }
            }
            for ps in &w.proof_sites {
                let ps_id = ps.to_canonical_string();
                if !site_ids.contains(&ps_id) {
                    return Err(ReadError::DanglingReference {
                        from_id,
                        field: "detail.proof_sites[]",
                        target_id: ps_id,
                    });
                }
            }
            if let Some(pf) = w.proof_flow {
                let pf_id = pf.to_canonical_string();
                if !flow_ids.contains(&pf_id) {
                    return Err(ReadError::DanglingReference {
                        from_id,
                        field: "detail.proof_flow",
                        target_id: pf_id,
                    });
                }
                if let Some(&flow_role) = flow_roles.get(&pf_id) {
                    if !matches!(flow_role, FlowRole::Link | FlowRole::ParamOrigin) {
                        return Err(ReadError::InvalidCallerWitness {
                            line,
                            id: from_id,
                            reason: format!(
                                "proof_flow `{pf_id}` must be `link` or `param_origin`, found `{}`",
                                flow_role.as_str()
                            ),
                        });
                    }
                }
            }
        }
        CallerWitnessRecord::TerminalCoverage(cov) => {
            let terminal_id = cov.terminal_site.to_canonical_string();
            if !site_ids.contains(&terminal_id) {
                return Err(ReadError::DanglingReference {
                    from_id,
                    field: "detail.terminal_site",
                    target_id: terminal_id,
                });
            }
        }
    }
    Ok(())
}

fn check_usage_backward_refs(
    u: &Usage,
    comp_ids: &BTreeSet<String>,
    asset_ids: &BTreeSet<String>,
    site_ids: &BTreeSet<String>,
    call_site_ids: &BTreeSet<String>,
    flow_ids: &BTreeSet<String>,
    evidence_ids: &BTreeSet<String>,
) -> Result<(), ReadError> {
    let uid = u.id.to_canonical_string();
    if let Some(calg) = u.algorithm.known() {
        let aid = AssetId::Algorithm(calg.clone()).to_canonical_string();
        if !asset_ids.contains(&aid) {
            return Err(ReadError::DanglingReference {
                from_id: uid,
                field: "algorithm.value",
                target_id: aid,
            });
        }
    }
    for fid in u.algorithm.flow_refs() {
        if !flow_ids.contains(&fid.to_canonical_string()) {
            return Err(ReadError::DanglingReference {
                from_id: uid,
                field: "algorithm.flows[]",
                target_id: fid.to_canonical_string(),
            });
        }
    }
    for pv in u.params.values() {
        for fid in pv.flow_refs() {
            if !flow_ids.contains(&fid.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: uid,
                    field: "params[].flows[]",
                    target_id: fid.to_canonical_string(),
                });
            }
        }
    }
    if let Some(kb) = &u.key {
        if let Some(kid) = kb.asset {
            let aid = AssetId::Key(kid).to_canonical_string();
            if !asset_ids.contains(&aid) {
                return Err(ReadError::DanglingReference {
                    from_id: uid,
                    field: "key.asset",
                    target_id: aid,
                });
            }
        }
        if let Some(fid) = kb.flow {
            if !flow_ids.contains(&fid.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: uid,
                    field: "key.flow",
                    target_id: fid.to_canonical_string(),
                });
            }
        }
    }
    if let Some(mp) = u.agility.migration_point {
        if !site_ids.contains(&mp.to_canonical_string()) {
            return Err(ReadError::DanglingReference {
                from_id: uid,
                field: "agility.migration_point",
                target_id: mp.to_canonical_string(),
            });
        }
    }
    if let Some(lib) = &u.library {
        match lib {
            LibraryRef::Component(cid) if !comp_ids.contains(&cid.to_canonical_string()) => {
                return Err(ReadError::DanglingReference {
                    from_id: uid,
                    field: "library",
                    target_id: cid.to_canonical_string(),
                });
            }
            LibraryRef::Library(lid)
                if !asset_ids.contains(&AssetId::Library(*lid).to_canonical_string()) =>
            {
                return Err(ReadError::DanglingReference {
                    from_id: uid,
                    field: "library",
                    target_id: lid.to_canonical_string(),
                });
            }
            _ => {}
        }
    }
    if !site_ids.contains(&u.site.to_canonical_string()) {
        return Err(ReadError::DanglingReference {
            from_id: uid,
            field: "site",
            target_id: u.site.to_canonical_string(),
        });
    }
    for sid in &u.via {
        if !site_ids.contains(&sid.to_canonical_string()) {
            return Err(ReadError::DanglingReference {
                from_id: uid,
                field: "via[]",
                target_id: sid.to_canonical_string(),
            });
        }
    }
    for sid in &u.call_sites {
        if !call_site_ids.contains(&sid.to_canonical_string()) {
            return Err(ReadError::DanglingReference {
                from_id: uid,
                field: "call_sites[]",
                target_id: sid.to_canonical_string(),
            });
        }
    }
    for fid in &u.flows {
        if !flow_ids.contains(&fid.to_canonical_string()) {
            return Err(ReadError::DanglingReference {
                from_id: uid,
                field: "flows[]",
                target_id: fid.to_canonical_string(),
            });
        }
    }
    for obs in &u.observations {
        for eid in &obs.evidence {
            if !evidence_ids.contains(&eid.to_canonical_string()) {
                return Err(ReadError::DanglingReference {
                    from_id: uid,
                    field: "observations[].evidence[]",
                    target_id: eid.to_canonical_string(),
                });
            }
        }
    }
    for eid in &u.evidence {
        if !evidence_ids.contains(&eid.to_canonical_string()) {
            return Err(ReadError::DanglingReference {
                from_id: uid,
                field: "evidence[]",
                target_id: eid.to_canonical_string(),
            });
        }
    }
    Ok(())
}

/// Borrowed entity ID tables used to verify polymorphic entity references in NDJSON scans.
struct EntityRefSets<'a> {
    comp_ids: &'a BTreeSet<String>,
    asset_ids: &'a BTreeSet<String>,
    site_ids: &'a BTreeSet<String>,
    config_ids: &'a BTreeSet<String>,
    usage_ids: &'a BTreeSet<String>,
    series_ids: Option<&'a BTreeSet<String>>,
}

/// Checks that `subject` resolves against the matching entity ID set in `sets`.
fn check_any_entity_ref(
    from_id: &str,
    field: &'static str,
    subject: &AnyEntityId,
    sets: &EntityRefSets<'_>,
) -> Result<(), ReadError> {
    let target = subject.to_canonical_string();
    let exists = match subject {
        AnyEntityId::Component(_) => sets.comp_ids.contains(&target),
        AnyEntityId::Asset(_) => sets.asset_ids.contains(&target),
        AnyEntityId::Site(_) => sets.site_ids.contains(&target),
        AnyEntityId::Config(_) => sets.config_ids.contains(&target),
        AnyEntityId::Usage(_) => sets.usage_ids.contains(&target),
        AnyEntityId::Series(_) => sets.series_ids.is_some_and(|ids| ids.contains(&target)),
    };
    if !exists {
        return Err(ReadError::DanglingReference {
            from_id: from_id.to_owned(),
            field,
            target_id: target,
        });
    }
    Ok(())
}
