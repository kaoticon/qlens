// Breadcrumb: crates/qlens-qlg/src/digest.rs — Streaming RFC 8785 (JCS) SHA-256 document digest computation.
//! Canonical RFC 8785 (JCS) document digest computation for QLG 1.0 documents.
//!
//! Streams canonical JCS bytes record-by-record directly into SHA-256 using a single reusable
//! record-sized scratch buffer without cloning [`Document`] or materializing a full-document
//! `serde_json::Value` tree. Excludes `created`, `stats`, `id`, `annotations`, `tool.llm`,
//! `assessments[].decision.{patches,verification,diagnostic}`, LLM-authored patches (and
//! references to them in `remediations[].patches` and `patches[].conflicts_with`), and
//! non-input keys inside `extensions["com.kaoticon.qlens.target-remediation"]`.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use qlens_core::{is_caller_witness_detail, Digest, PatchId, SubjectKind};
use serde::Serialize;
use serde_json::Value as JsonValue;
use sha2::{Digest as Sha2Digest, Sha256};

use crate::convert::{
    canonicalize_assessment, canonicalize_evidence, canonicalize_scope, canonicalize_site,
    canonicalize_subject, canonicalize_usage,
};
use crate::model::{Assessment, Asset, DocKind, Document, PatchAuthor, Site, Usage};

/// Computes the canonical SHA-256 digest of `doc` over RFC 8785 JCS bytes after canonical ID
/// sorting and removal of excluded members (`created`, `stats`, `id`, `annotations`, `tool.llm`,
/// and LLM-authored patches).
///
/// # Errors
///
/// Returns `serde_json::Error` if any floating-point field is non-finite or fails JSON encoding.
pub fn canonical_digest(doc: &Document) -> Result<Digest, serde_json::Error> {
    canonical_digest_with_peak_buffer(doc).map(|(digest, _)| digest)
}

/// Computes the canonical SHA-256 digest of `doc` while returning the peak scratch buffer
/// capacity (in bytes) allocated during record-by-record JCS streaming.
///
/// # Errors
///
/// Returns `serde_json::Error` if any floating-point field is non-finite or fails JSON encoding.
pub(crate) fn canonical_digest_with_peak_buffer(
    doc: &Document,
) -> Result<(Digest, usize), serde_json::Error> {
    let mut scratch = Vec::new();
    canonical_digest_into_scratch(doc, &mut scratch)
}

/// Writes a canonicalized evidence record into `stream`, normalizing caller-witness details when present.
fn write_canonical_evidence(
    s: &mut DigestStream<'_>,
    item: &crate::model::Evidence,
) -> Result<(), serde_json::Error> {
    if is_caller_witness_detail(&item.detail) {
        let mut canon = item.clone();
        canonicalize_evidence(&mut canon).map_err(serde::ser::Error::custom)?;
        s.write_jcs(&canon)
    } else {
        s.write_jcs(item)
    }
}

/// Writes a canonicalized patch record into `stream`, stripping LLM conflict IDs and nondeterministic durations.
fn write_canonical_patch(
    s: &mut DigestStream<'_>,
    patch: &crate::model::Patch,
    llm_patch_ids: &BTreeSet<PatchId>,
) -> Result<(), serde_json::Error> {
    let needs_canon = (!llm_patch_ids.is_empty()
        && patch
            .conflicts_with
            .iter()
            .any(|pid| llm_patch_ids.contains(pid)))
        || patch
            .verification
            .commands
            .iter()
            .any(|cmd| cmd.duration_ms.is_some())
        || patch
            .verification
            .behavior_tests
            .iter()
            .any(|bt| bt.duration_ms.is_some());
    if needs_canon {
        let mut canon = patch.clone();
        if !llm_patch_ids.is_empty() {
            canon
                .conflicts_with
                .retain(|pid| !llm_patch_ids.contains(pid));
        }
        for cmd in &mut canon.verification.commands {
            cmd.duration_ms = None;
        }
        for bt in &mut canon.verification.behavior_tests {
            bt.duration_ms = None;
        }
        s.write_jcs(&canon)
    } else {
        s.write_jcs(patch)
    }
}

/// Writes a canonicalized remediation record into `stream`, omitting references to LLM patches.
fn write_canonical_remediation(
    s: &mut DigestStream<'_>,
    rem: &crate::model::Remediation,
    llm_patch_ids: &BTreeSet<PatchId>,
) -> Result<(), serde_json::Error> {
    if !llm_patch_ids.is_empty() && rem.patches.iter().any(|pid| llm_patch_ids.contains(pid)) {
        let mut canon = rem.clone();
        canon.patches.retain(|pid| !llm_patch_ids.contains(pid));
        s.write_jcs(&canon)
    } else {
        s.write_jcs(rem)
    }
}

/// Writes the canonicalized `scope`, `sites`, `subject`, `tool`, `type`, and `usages` tail fields.
fn write_canonical_tail(
    stream: &mut DigestStream<'_>,
    doc: &Document,
    emit_facts: bool,
) -> Result<(), serde_json::Error> {
    if let Some(scope) = &doc.header.scope {
        let needs_canon = scope.api_call_inventory.as_ref().is_some_and(|inv| {
            !strictly_increasing(&inv.entries) || !strictly_increasing(&inv.reasons)
        });
        if needs_canon {
            let mut canon = scope.clone();
            canonicalize_scope(&mut canon);
            stream.write_field("scope", &canon)?;
        } else {
            stream.write_field("scope", scope)?;
        }
    }

    if emit_facts {
        stream.stream_array(
            "sites",
            &doc.facts.sites,
            false,
            |_| true,
            |a, b| a.id.cmp(&b.id),
            |s, site| {
                if site_is_canonical(site) {
                    s.write_jcs(site)
                } else {
                    let mut canon = site.clone();
                    canonicalize_site(&mut canon);
                    s.write_jcs(&canon)
                }
            },
        )?;
    }

    if doc.header.subject.kind == SubjectKind::Composite
        && !doc.header.subject.parts.is_empty()
        && !doc
            .header
            .subject
            .parts
            .windows(2)
            .all(|w| w[0].root_digest <= w[1].root_digest)
    {
        let mut canon = doc.header.subject.clone();
        canonicalize_subject(&mut canon);
        stream.write_field("subject", &canon)?;
    } else {
        stream.write_field("subject", &doc.header.subject)?;
    }

    if doc.header.tool.extra.contains_key("llm") {
        let mut canon = doc.header.tool.clone();
        canon.extra.remove("llm");
        stream.write_field("tool", &canon)?;
    } else {
        stream.write_field("tool", &doc.header.tool)?;
    }

    stream.write_field("type", &doc.header.kind)?;

    if emit_facts {
        stream.stream_array(
            "usages",
            &doc.facts.usages,
            true,
            |_| true,
            |a, b| a.id.cmp(&b.id),
            |s, usage| {
                if usage_is_canonical(usage) {
                    s.write_jcs(usage)
                } else {
                    let mut canon = usage.clone();
                    canonicalize_usage(&mut canon);
                    s.write_jcs(&canon)
                }
            },
        )?;
    }
    Ok(())
}

/// Writes the canonicalized `patches`, `priorities`, `qlg`, and `remediations` fields in RFC 8785 order.
fn write_canonical_judgments_mid(
    stream: &mut DigestStream<'_>,
    doc: &Document,
    llm_patch_ids: &BTreeSet<PatchId>,
) -> Result<(), serde_json::Error> {
    stream.stream_array(
        "patches",
        &doc.judgments.patches,
        false,
        |p| !llm_patch_ids.contains(&p.id),
        |a, b| a.id.cmp(&b.id),
        |s, patch| write_canonical_patch(s, patch, llm_patch_ids),
    )?;

    stream.stream_array(
        "priorities",
        &doc.judgments.priorities,
        false,
        |_| true,
        |a, b| a.id.cmp(&b.id),
        |s, item| s.write_jcs(item),
    )?;

    stream.write_field("qlg", &doc.header.qlg)?;

    stream.stream_array(
        "remediations",
        &doc.judgments.remediations,
        false,
        |_| true,
        |a, b| a.id.cmp(&b.id),
        |s, rem| write_canonical_remediation(s, rem, llm_patch_ids),
    )
}

/// Computes the canonical SHA-256 digest of `doc` using a caller-owned reusable `scratch` buffer,
/// returning `(digest, peak_scratch_capacity)`.
///
/// # Errors
///
/// Returns `serde_json::Error` if any floating-point field is non-finite or fails JSON encoding.
pub(crate) fn canonical_digest_into_scratch(
    doc: &Document,
    scratch: &mut Vec<u8>,
) -> Result<(Digest, usize), serde_json::Error> {
    let is_diff = doc.header.kind == DocKind::Diff;
    let is_assessment = doc.header.kind == DocKind::Assessment;
    let emit_facts = doc.header.kind == DocKind::Scan;

    let llm_patch_ids: BTreeSet<PatchId> = doc
        .judgments
        .patches
        .iter()
        .filter(|p| matches!(p.author, PatchAuthor::Llm { .. }))
        .map(|p| p.id)
        .collect();

    let mut stream = DigestStream::new(scratch);
    stream.hasher.update(b"{");

    // Emit all retained top-level keys in exact RFC 8785 (UTF-16 / ASCII) lexicographical order:
    // assessments, assets, base, changes, comparable, components, diagnostics, evidence,
    // extensions, facts_ref, flows, head, incomparability_reasons, metrics, metrics_delta,
    // patches, priorities, qlg, remediations, scope, sites, subject, tool, type, usages.
    stream.stream_array(
        "assessments",
        &doc.judgments.assessments,
        is_assessment,
        |_| true,
        |a, b| a.id.cmp(&b.id),
        write_canonical_assessment,
    )?;

    if emit_facts {
        stream.stream_array(
            "assets",
            &doc.facts.assets,
            false,
            |_| true,
            cmp_asset_id,
            |s, item| s.write_jcs(item),
        )?;
    }

    if is_diff {
        if let Some(ref base) = doc.base {
            stream.write_field("base", base)?;
        }
        stream.stream_array(
            "changes",
            &doc.changes,
            true,
            |_| true,
            |_, _| Ordering::Equal,
            |s, item| s.write_jcs(item),
        )?;
        if let Some(comparable) = doc.comparable {
            stream.write_field("comparable", &comparable)?;
        }
    }

    if emit_facts {
        stream.stream_array(
            "components",
            &doc.facts.components,
            false,
            |_| true,
            |a, b| a.id.cmp(&b.id),
            |s, item| s.write_jcs(item),
        )?;
    }

    stream.stream_array(
        "diagnostics",
        &doc.diagnostics,
        false,
        |_| true,
        |_, _| Ordering::Equal,
        |s, item| s.write_jcs(item),
    )?;

    if emit_facts {
        stream.stream_array(
            "evidence",
            &doc.facts.evidence,
            false,
            |_| true,
            |a, b| a.id.cmp(&b.id),
            write_canonical_evidence,
        )?;
    }

    if doc.extensions.keys().any(|k| k != "com.kaoticon.qlens.llm") {
        stream.stream_extensions(&doc.extensions)?;
    }

    if let Some(facts_ref) = &doc.header.facts_ref {
        stream.write_field("facts_ref", facts_ref)?;
    }

    if emit_facts {
        stream.stream_array(
            "flows",
            &doc.facts.flows,
            false,
            |_| true,
            |a, b| a.id.cmp(&b.id),
            |s, item| s.write_jcs(item),
        )?;
    }

    if is_diff {
        if let Some(ref head) = doc.head {
            stream.write_field("head", head)?;
        }
        if !doc.incomparability_reasons.is_empty() {
            stream.write_field("incomparability_reasons", &doc.incomparability_reasons)?;
        }
    }

    if let Some(metrics) = &doc.judgments.metrics {
        stream.write_field("metrics", metrics)?;
    }

    if is_diff {
        if let Some(ref md) = doc.metrics_delta {
            stream.write_field("metrics_delta", md)?;
        }
    }

    write_canonical_judgments_mid(&mut stream, doc, &llm_patch_ids)?;
    write_canonical_tail(&mut stream, doc, emit_facts)?;

    stream.hasher.update(b"}");
    Ok(stream.finish())
}

/// Incremental RFC 8785 JCS SHA-256 stream backed by a single reusable record buffer.
struct DigestStream<'a> {
    hasher: Sha256,
    scratch: &'a mut Vec<u8>,
    peak: usize,
    first_top_key: bool,
}

impl<'a> DigestStream<'a> {
    /// Initializes a stream wrapping `scratch`.
    fn new(scratch: &'a mut Vec<u8>) -> Self {
        let peak = scratch.capacity();
        Self {
            hasher: Sha256::new(),
            scratch,
            peak,
            first_top_key: true,
        }
    }

    /// Emits a top-level ASCII lowercase key prefix (`"key":` with leading `,` after the first).
    fn begin_field(&mut self, key: &str) {
        if !self.first_top_key {
            self.hasher.update(b",");
        }
        self.first_top_key = false;
        self.hasher.update(b"\"");
        self.hasher.update(key.as_bytes());
        self.hasher.update(b"\":");
    }

    /// Serializes a single value into `scratch` using RFC 8785 JCS and hashes its bytes.
    fn write_jcs<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), serde_json::Error> {
        self.scratch.clear();
        serde_jcs::to_writer(&mut *self.scratch, value)?;
        self.peak = self.peak.max(self.scratch.capacity());
        self.hasher.update(&*self.scratch);
        Ok(())
    }

    /// Emits a single top-level key and JCS-encoded value.
    fn write_field<T: Serialize + ?Sized>(
        &mut self,
        key: &str,
        value: &T,
    ) -> Result<(), serde_json::Error> {
        self.begin_field(key);
        self.write_jcs(value)
    }

    /// Streams an array field element-by-element without cloning elements unless sorting is needed.
    fn stream_array<T, I, C, F>(
        &mut self,
        field_name: &str,
        items: &[T],
        emit_when_empty: bool,
        mut include: I,
        mut cmp: C,
        mut write_item: F,
    ) -> Result<(), serde_json::Error>
    where
        I: FnMut(&T) -> bool,
        C: FnMut(&T, &T) -> Ordering,
        F: FnMut(&mut Self, &T) -> Result<(), serde_json::Error>,
    {
        let any_included = items.iter().any(&mut include);
        if !any_included && !emit_when_empty {
            return Ok(());
        }
        self.begin_field(field_name);
        self.hasher.update(b"[");
        if any_included {
            let is_sorted = items
                .windows(2)
                .all(|w| cmp(&w[0], &w[1]) != Ordering::Greater);
            if is_sorted {
                let mut first_elem = true;
                for item in items {
                    if !include(item) {
                        continue;
                    }
                    if !first_elem {
                        self.hasher.update(b",");
                    }
                    first_elem = false;
                    write_item(self, item)?;
                }
            } else {
                let mut refs: Vec<&T> = items.iter().filter(|item| include(item)).collect();
                refs.sort_by(|a, b| cmp(a, b));
                for (idx, item) in refs.into_iter().enumerate() {
                    if idx > 0 {
                        self.hasher.update(b",");
                    }
                    write_item(self, item)?;
                }
            }
        }
        self.hasher.update(b"]");
        Ok(())
    }

    /// Streams `doc.extensions` in RFC 8785 UTF-16 key order while applying target-remediation
    /// key exclusions and streaming nested JSON arrays/objects without whole-object buffering.
    fn stream_extensions(
        &mut self,
        extensions: &std::collections::BTreeMap<String, JsonValue>,
    ) -> Result<(), serde_json::Error> {
        self.begin_field("extensions");
        let mut sorted: Vec<(&String, &JsonValue)> = extensions
            .iter()
            .filter(|(k, _)| k.as_str() != "com.kaoticon.qlens.llm")
            .collect();
        sorted.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
        self.hasher.update(b"{");
        for (idx, (ext_key, ext_val)) in sorted.into_iter().enumerate() {
            if idx > 0 {
                self.hasher.update(b",");
            }
            self.write_jcs(ext_key)?;
            self.hasher.update(b":");
            // The target, its normalized scope and source evidence are semantic inputs. A proposal
            // receipt can depend on generated content, host-side behavior tooling or verification output.
            if ext_key == "com.kaoticon.qlens.target-remediation" {
                if let JsonValue::Object(report) = ext_val {
                    self.stream_json_object(report.iter().filter(|(k, _)| {
                        matches!(
                            k.as_str(),
                            "version" | "profile" | "profile_digest" | "source_digests"
                        )
                    }))?;
                    continue;
                }
            }
            self.stream_json_value(ext_val)?;
        }
        self.hasher.update(b"}");
        Ok(())
    }

    /// Streams an arbitrary [`JsonValue`] in RFC 8785 JCS order without buffering large arrays or
    /// objects in `scratch`.
    fn stream_json_value(&mut self, value: &JsonValue) -> Result<(), serde_json::Error> {
        match value {
            JsonValue::Null => {
                self.hasher.update(b"null");
                Ok(())
            }
            JsonValue::Bool(true) => {
                self.hasher.update(b"true");
                Ok(())
            }
            JsonValue::Bool(false) => {
                self.hasher.update(b"false");
                Ok(())
            }
            JsonValue::Number(_) | JsonValue::String(_) => self.write_jcs(value),
            JsonValue::Array(items) => {
                self.hasher.update(b"[");
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        self.hasher.update(b",");
                    }
                    self.stream_json_value(item)?;
                }
                self.hasher.update(b"]");
                Ok(())
            }
            JsonValue::Object(map) => self.stream_json_object(map.iter()),
        }
    }

    /// Streams JSON object entries sorted in RFC 8785 UTF-16 code-unit order.
    fn stream_json_object<'b, I>(&mut self, entries: I) -> Result<(), serde_json::Error>
    where
        I: IntoIterator<Item = (&'b String, &'b JsonValue)>,
    {
        let mut sorted: Vec<(&'b String, &'b JsonValue)> = entries.into_iter().collect();
        sorted.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
        self.hasher.update(b"{");
        for (idx, (key, val)) in sorted.into_iter().enumerate() {
            if idx > 0 {
                self.hasher.update(b",");
            }
            self.write_jcs(key)?;
            self.hasher.update(b":");
            self.stream_json_value(val)?;
        }
        self.hasher.update(b"}");
        Ok(())
    }

    /// Finalizes the SHA-256 digest and returns `(digest, peak_scratch_capacity)`.
    fn finish(self) -> (Digest, usize) {
        let hash = self.hasher.finalize();
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&hash);
        (Digest::from_sha256(raw), self.peak)
    }
}

/// Writes one [`Assessment`] record after canonicalizing `rule_recipes`/`decision` lists and
/// excluding `decision.{patches,verification,diagnostic}` without touching other records.
fn write_canonical_assessment(
    stream: &mut DigestStream<'_>,
    assessment: &Assessment,
) -> Result<(), serde_json::Error> {
    let has_decision = assessment.decision.is_some();
    let is_canon = assessment_is_canonical(assessment);
    if !has_decision && is_canon {
        return stream.write_jcs(assessment);
    }
    if !has_decision {
        let mut canon = assessment.clone();
        canonicalize_assessment(&mut canon);
        return stream.write_jcs(&canon);
    }
    let mut val = if is_canon {
        serde_json::to_value(assessment)?
    } else {
        let mut canon = assessment.clone();
        canonicalize_assessment(&mut canon);
        serde_json::to_value(&canon)?
    };
    // The canonical patch records already carry deterministic checks. Projecting those
    // checks again into a finding must not reintroduce a model-authored patch's identity.
    if let Some(decision) = val.get_mut("decision").and_then(JsonValue::as_object_mut) {
        decision.remove("patches");
        decision.remove("verification");
        decision.remove("diagnostic");
    }
    stream.write_jcs(&val)
}

/// Compares two strings in RFC 8785 UTF-16 code-unit order.
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    if a.is_ascii() && b.is_ascii() {
        return a.cmp(b);
    }
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Compares two [`Asset`] items by canonical [`qlens_core::AssetId`] order without allocating.
fn cmp_asset_id(a: &Asset, b: &Asset) -> Ordering {
    /// Returns the ASCII prefix rank matching `qlens_core::AssetId::prefix_rank`.
    const fn rank(asset: &Asset) -> u8 {
        match asset {
            Asset::Algorithm(_) => 0,
            Asset::Certificate(_) => 1,
            Asset::Key(_) => 2,
            Asset::Library(_) => 3,
            Asset::Protocol(_) => 4,
        }
    }
    match (a, b) {
        (Asset::Algorithm(x), Asset::Algorithm(y)) => x.id.cmp(&y.id),
        (Asset::Certificate(x), Asset::Certificate(y)) => x.id.cmp(&y.id),
        (Asset::Key(x), Asset::Key(y)) => x.id.cmp(&y.id),
        (Asset::Library(x), Asset::Library(y)) => x.id.cmp(&y.id),
        (Asset::Protocol(x), Asset::Protocol(y)) => x.id.cmp(&y.id),
        _ => rank(a).cmp(&rank(b)),
    }
}

/// Returns `true` when `slice` is already sorted and duplicate-free.
fn strictly_increasing<T: Ord>(slice: &[T]) -> bool {
    slice.windows(2).all(|w| w[0] < w[1])
}

/// Returns `true` when every element in `slice` is distinct.
fn all_unique<T: Ord>(slice: &[T]) -> bool {
    if slice.len() <= 1 {
        return true;
    }
    if slice.len() <= 16 {
        for i in 0..slice.len() {
            if slice[i + 1..].contains(&slice[i]) {
                return false;
            }
        }
        return true;
    }
    let mut seen = BTreeSet::new();
    slice.iter().all(|item| seen.insert(item))
}

/// Returns `true` when `site` already satisfies [`canonicalize_site`] invariants.
fn site_is_canonical(site: &Site) -> bool {
    site.configurations.windows(2).all(|w| w[0].id <= w[1].id)
        && site
            .configurations
            .iter()
            .all(|cfg| all_unique(&cfg.member_sites))
}

/// Returns `true` when `usage` already satisfies [`canonicalize_usage`] invariants.
fn usage_is_canonical(usage: &Usage) -> bool {
    strictly_increasing(&usage.evidence) && all_unique(&usage.call_sites)
}

/// Returns `true` when `assessment` already satisfies [`canonicalize_assessment`] invariants.
fn assessment_is_canonical(assessment: &Assessment) -> bool {
    assessment
        .rule_recipes
        .as_ref()
        .is_none_or(|r| strictly_increasing(r))
        && assessment.decision.as_ref().is_none_or(|d| {
            strictly_increasing(&d.source_sites)
                && strictly_increasing(&d.evidence)
                && strictly_increasing(&d.patches)
        })
}

#[cfg(test)]
mod tests {
    use super::canonical_digest;
    use crate::model::Document;

    #[test]
    fn document_rejects_non_finite_float_input() {
        for bad in ["NaN", "Infinity", "-Infinity"] {
            let raw = format!(
                r#"{{"qlg":"1.0","type":"scan","id":"urn:qlg:scan:01ARZ3NDEKTSV4RRFFQ69G5FAV","created":"2026-06-01T00:00:00Z","tool":{{"name":"qlens","version":"0.1.0","kb":{{"version":"1.0","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}}},"subject":{{"kind":"directory","name":"demo","root_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"extensions":{{"x":{bad}}}}}"#
            );
            assert!(
                serde_json::from_str::<Document>(&raw).is_err(),
                "expected deserialization error for {bad}"
            );
        }
        let base = r#"{"qlg":"1.0","type":"scan","id":"urn:qlg:scan:01ARZ3NDEKTSV4RRFFQ69G5FAV","created":"2026-06-01T00:00:00Z","tool":{"name":"qlens","version":"0.1.0","kb":{"version":"1.0","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"subject":{"kind":"directory","name":"demo","root_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}"#;
        let doc: Document = serde_json::from_str(base).expect("valid baseline doc");
        assert!(canonical_digest(&doc).is_ok());
    }
}
