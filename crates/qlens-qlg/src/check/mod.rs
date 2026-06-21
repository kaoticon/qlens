// Breadcrumb: crates/qlens-qlg/src/check/mod.rs — Unified schema, canonical ordering, and referential integrity checker.
//! Unified schema, canonical ordering, `calg` syntax, witness, and referential integrity checks.
//!
//! Embeds `schema/qlg-1.0.schema.json` (draft 2020-12) for raw JSON validation and reuses the
//! exact same typed checkers across [`validate`], [`validate_document`], and
//! [`crate::FactGraph::check_references`].

use std::collections::HashSet;
use std::hash::Hash;
use std::sync::LazyLock;

use jsonschema::Validator;
use qlens_core::{
    is_caller_witness_detail, parse_reason_tokens, AssetId, EvidenceId, SubjectKind,
    RECORD_TYPE_TERMINAL_COVERAGE, RECORD_TYPE_WITNESS,
};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::model::{Asset, Document};

mod index;
mod ordering;
mod references;
mod schema;
#[cfg(test)]
mod tests;
mod witness;

pub(crate) use self::index::EntityIndex;
use self::ordering::check_doc_ordering;
use self::references::check_doc_references;
pub(crate) use self::references::check_fact_references;
use self::schema::check_doc_schema_and_semantics;

const QLG_SCHEMA_JSON: &str = include_str!("../../schema/qlg-1.0.schema.json");

static SCHEMA_VALIDATOR: LazyLock<Validator> = LazyLock::new(|| {
    let schema: JsonValue =
        serde_json::from_str(QLG_SCHEMA_JSON).expect("embedded qlg-1.0.schema.json parses cleanly");
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .expect("embedded qlg-1.0.schema.json compiles cleanly")
});

/// QLG entity category referenced in [`DanglingRef`] and [`crate::GraphError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QlgEntityKind {
    /// Software component (`c:...`).
    Component,
    /// Cryptographic asset (`calg:...`, `key:...`, `cert:...`, `proto:...`, `lib:...`).
    Asset,
    /// Source or artifact site (`s:...`).
    Site,
    /// Incomplete configuration record (`cfg:...`).
    Config,
    /// Data-flow path (`f:...`).
    Flow,
    /// Evidence item (`e:...`).
    Evidence,
    /// Cryptographic usage (`u:...`).
    Usage,
    /// Policy assessment (`a:...`).
    Assessment,
    /// Cross-policy finding priority (`pri:...`).
    Priority,
    /// Bound remediation plan (`r:...`).
    Remediation,
    /// Remediation patch (`p:...`).
    Patch,
    /// Staged data-migration patch series (`ps:...`).
    Series,
    /// Overlay annotation (`n:...`).
    Annotation,
    /// Diagnostic record.
    Diagnostic,
}

/// Alias unifying the former `qlens_core::EntityKind` name with [`QlgEntityKind`].
pub type EntityKind = QlgEntityKind;

/// JSON Schema or semantic validation error returned by [`validate`] and [`validate_document`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
    /// JSON Pointer path within the validated instance.
    pub instance_path: String,
    /// JSON Pointer path within `qlg-1.0.schema.json`.
    pub schema_path: String,
    /// Human-readable error message.
    pub message: String,
}

/// Canonical ID ordering violation returned by [`validate`] and [`validate_document`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderingError {
    /// Name of the top-level or nested QLG array (e.g. `"usages"`, `"assets"`).
    pub collection: String,
    /// 0-based index of the violating entry.
    pub index: usize,
    /// Preceding element's ID string.
    pub previous_id: String,
    /// Violating element's ID string.
    pub current_id: String,
    /// Violation kind (`duplicate id` or `ids not sorted in ascending byte order`).
    pub reason: String,
}

/// Dangling ID reference discovered by [`validate`], [`validate_document`], or
/// [`crate::FactGraph::check_references`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DanglingRef {
    /// Kind of entity holding the dangling reference.
    pub from_kind: QlgEntityKind,
    /// Identifier of the entity holding the reference.
    pub from_id: String,
    /// Field path containing the missing reference.
    pub field: String,
    /// Expected target entity kind.
    pub target_kind: QlgEntityKind,
    /// Missing target identifier.
    pub target_id: String,
}

/// Aggregate QLG 1.0 conformance report returned by [`validate`] and [`validate_document`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Schema, canonical `calg`, witness, and semantic errors.
    pub schema_errors: Vec<SchemaError>,
    /// Dangling identifier references across facts and judgments.
    pub dangling: Vec<DanglingRef>,
    /// Unsorted or duplicate IDs inside top-level and nested entity arrays.
    pub ordering: Vec<OrderingError>,
}

impl ValidationReport {
    /// Returns `true` when zero schema, referential integrity, and ordering errors were found.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.schema_errors.is_empty() && self.dangling.is_empty() && self.ordering.is_empty()
    }
}

/// Tracks which top-level document slices are already strictly sorted for fast lookup selection.
#[derive(Default)]
pub(super) struct SortFlags {
    pub(super) components: bool,
    pub(super) assets: bool,
    pub(super) sites: bool,
    pub(super) flows: bool,
    pub(super) evidence: bool,
    pub(super) usages: bool,
    pub(super) remediations: bool,
    pub(super) patches: bool,
}

/// Validates a raw JSON QLG document by running Draft 2020-12 JSON Schema validation, decoding into
/// [`Document`], and executing the unified typed ordering, semantic, and referential checkers.
#[must_use]
pub fn validate(raw: &JsonValue) -> ValidationReport {
    let mut schema_errors = Vec::new();
    for err in SCHEMA_VALIDATOR.iter_errors(raw) {
        schema_errors.push(SchemaError {
            instance_path: err.instance_path().to_string(),
            schema_path: err.schema_path().to_string(),
            message: err.to_string(),
        });
    }
    let has_analysis = raw
        .get("extensions")
        .and_then(|v| v.get(crate::analysis::EXTENSION_KEY))
        .is_some();

    let doc = match serde_json::from_value::<Document>(raw.clone()) {
        Ok(doc) => doc,
        Err(error) => {
            if has_analysis {
                schema_errors.push(crate::analysis::schema_error(&error));
            } else {
                schema_errors.push(SchemaError {
                    instance_path: String::new(),
                    schema_path: String::new(),
                    message: format!("failed to parse QLG document: {error}"),
                });
            }
            return ValidationReport {
                schema_errors,
                dangling: Vec::new(),
                ordering: Vec::new(),
            };
        }
    };

    let mut report = validate_document(&doc);
    schema_errors.extend(report.schema_errors);
    report.schema_errors = schema_errors;
    report
}

/// Validates a typed [`Document`] directly against all QLG 1.0 structural rules, canonical `calg`
/// syntax, canonical ID ordering, `caller-witness-v1` invariants, and referential integrity
/// without materializing a `serde_json::Value` DOM.
#[must_use]
pub fn validate_document(doc: &Document) -> ValidationReport {
    let mut schema_errors = Vec::new();
    let mut sort_flags = SortFlags::default();
    let ordering = check_doc_ordering(doc, &mut sort_flags);

    check_doc_schema_and_semantics(doc, &mut schema_errors);

    let mut dangling = check_doc_references(doc, &sort_flags);
    dangling.sort();
    dangling.dedup();

    ValidationReport {
        schema_errors,
        dangling,
        ordering,
    }
}

/// Returns `true` when `doc` already satisfies [`Document::canonicalize`] with no ordering or
/// deduplication changes needed, allowing [`crate::write_json`] to skip cloning the entire tree.
#[must_use]
pub fn is_canonical_document(doc: &Document) -> bool {
    if doc.header.subject.kind == SubjectKind::Composite
        && !is_non_decreasing_by(&doc.header.subject.parts, |p| &p.root_digest)
    {
        return false;
    }

    if let Some(ref scope) = doc.header.scope {
        if let Some(ref inv) = scope.api_call_inventory {
            if !is_strictly_increasing_by(&inv.entries, |x| x)
                || !is_strictly_increasing_by(&inv.reasons, |x| x)
            {
                return false;
            }
        }
    }

    if !is_non_decreasing_by(&doc.facts.components, |c| &c.id)
        || !is_non_decreasing_assets(&doc.facts.assets)
        || !is_non_decreasing_by(&doc.facts.sites, |s| &s.id)
        || !is_non_decreasing_by(&doc.facts.flows, |f| &f.id)
        || !is_non_decreasing_by(&doc.facts.evidence, |e| &e.id)
        || !is_non_decreasing_by(&doc.facts.usages, |u| &u.id)
        || !is_non_decreasing_by(&doc.judgments.assessments, |a| &a.id)
        || !is_non_decreasing_by(&doc.judgments.priorities, |p| &p.id)
        || !is_non_decreasing_by(&doc.judgments.remediations, |r| &r.id)
        || !is_non_decreasing_by(&doc.judgments.patches, |p| &p.id)
        || !is_non_decreasing_by(&doc.annotations, |a| &a.id)
    {
        return false;
    }

    for site in &doc.facts.sites {
        if !is_non_decreasing_by(&site.configurations, |c| &c.id) {
            return false;
        }
        for cfg in &site.configurations {
            if has_duplicates_copy(&cfg.member_sites) {
                return false;
            }
        }
    }

    for ev in &doc.facts.evidence {
        if is_caller_witness_detail(&ev.detail) && !is_canonical_witness_detail(&ev.detail) {
            return false;
        }
    }

    for usage in &doc.facts.usages {
        if has_duplicates_copy(&usage.call_sites)
            || !is_strictly_increasing_by(&usage.evidence, |e| e)
        {
            return false;
        }
    }

    for assessment in &doc.judgments.assessments {
        if let Some(recipes) = &assessment.rule_recipes {
            if !is_strictly_increasing_by(recipes, |r| r) {
                return false;
            }
        }
        if let Some(d) = &assessment.decision {
            if !is_strictly_increasing_by(&d.source_sites, |x| x)
                || !is_strictly_increasing_by(&d.evidence, |x| x)
                || !is_strictly_increasing_by(&d.patches, |x| x)
            {
                return false;
            }
        }
    }

    true
}

/// Returns `true` when consecutive keys in `items` are non-decreasing.
pub(super) fn is_non_decreasing_by<T, K: Ord>(items: &[T], mut key: impl FnMut(&T) -> &K) -> bool {
    items.windows(2).all(|w| key(&w[0]) <= key(&w[1]))
}

/// Returns `true` when consecutive keys in `items` are strictly increasing.
pub(super) fn is_strictly_increasing_by<T, K: Ord>(
    items: &[T],
    mut key: impl FnMut(&T) -> &K,
) -> bool {
    items.windows(2).all(|w| key(&w[0]) < key(&w[1]))
}

/// Returns `true` when `assets` are ordered in canonical `cmp_asset` order.
pub(super) fn is_non_decreasing_assets(assets: &[Asset]) -> bool {
    assets.windows(2).all(|w| cmp_asset(&w[0], &w[1]).is_le())
}

/// Returns `true` if `items` contains any duplicate `Copy` elements.
pub(super) fn has_duplicates_copy<T: Copy + Eq + Hash>(items: &[T]) -> bool {
    if items.len() <= 1 {
        return false;
    }
    if items.len() <= 8 {
        for i in 0..items.len() {
            for j in (i + 1)..items.len() {
                if items[i] == items[j] {
                    return true;
                }
            }
        }
        return false;
    }
    let mut seen = HashSet::with_capacity(items.len());
    items.iter().any(|&item| !seen.insert(item))
}

/// Returns `true` if caller-witness or terminal-coverage detail fields are already canonical.
fn is_canonical_witness_detail(
    detail: &std::collections::BTreeMap<String, qlens_core::DetailValue>,
) -> bool {
    use qlens_core::DetailValue;
    match detail.get("record_type").and_then(DetailValue::as_str) {
        Some(RECORD_TYPE_WITNESS) => {
            if let Some(corr) = detail.get("correlated_evidence") {
                let DetailValue::Array(items) = corr else {
                    return false;
                };
                let mut prev: Option<EvidenceId> = None;
                for item in items {
                    let Some(s) = item.as_str() else {
                        return false;
                    };
                    let Ok(id) = EvidenceId::parse(s) else {
                        return false;
                    };
                    if let Some(p) = prev {
                        if p >= id {
                            return false;
                        }
                    }
                    prev = Some(id);
                }
            }
            true
        }
        Some(RECORD_TYPE_TERMINAL_COVERAGE) => {
            if let Some(reason_val) = detail.get("reason") {
                let Some(raw) = reason_val.as_str() else {
                    return false;
                };
                let Ok(tokens) = parse_reason_tokens(raw) else {
                    return false;
                };
                return is_strictly_increasing_by(&tokens, |t| t);
            }
            true
        }
        _ => false,
    }
}

/// Returns the canonical asset-kind prefix ordering rank (`calg < cert < key < lib < proto`).
pub(super) const fn asset_prefix_rank(asset: &Asset) -> u8 {
    match asset {
        Asset::Algorithm(_) => 0,
        Asset::Certificate(_) => 1,
        Asset::Key(_) => 2,
        Asset::Library(_) => 3,
        Asset::Protocol(_) => 4,
    }
}

/// Returns the canonical ordering rank for an [`AssetId`].
pub(super) const fn asset_id_prefix_rank(id: &AssetId) -> u8 {
    match id {
        AssetId::Algorithm(_) => 0,
        AssetId::Certificate(_) => 1,
        AssetId::Key(_) => 2,
        AssetId::Library(_) => 3,
        AssetId::Protocol(_) => 4,
    }
}

/// Compares two [`Asset`] variants by canonical wire prefix rank and identifier.
pub(super) fn cmp_asset(a: &Asset, b: &Asset) -> std::cmp::Ordering {
    match (a, b) {
        (Asset::Algorithm(x), Asset::Algorithm(y)) => x.id.cmp(&y.id),
        (Asset::Certificate(x), Asset::Certificate(y)) => x.id.cmp(&y.id),
        (Asset::Key(x), Asset::Key(y)) => x.id.cmp(&y.id),
        (Asset::Library(x), Asset::Library(y)) => x.id.cmp(&y.id),
        (Asset::Protocol(x), Asset::Protocol(y)) => x.id.cmp(&y.id),
        _ => asset_prefix_rank(a).cmp(&asset_prefix_rank(b)),
    }
}

/// Compares an [`Asset`] against a target [`AssetId`] for binary search.
pub(super) fn cmp_asset_to_id(asset: &Asset, target: &AssetId) -> std::cmp::Ordering {
    match (asset, target) {
        (Asset::Algorithm(a), AssetId::Algorithm(c)) => a.id.cmp(c),
        (Asset::Certificate(c), AssetId::Certificate(id)) => c.id.cmp(id),
        (Asset::Key(k), AssetId::Key(id)) => k.id.cmp(id),
        (Asset::Library(l), AssetId::Library(id)) => l.id.cmp(id),
        (Asset::Protocol(p), AssetId::Protocol(id)) => p.id.cmp(id),
        _ => asset_prefix_rank(asset).cmp(&asset_id_prefix_rank(target)),
    }
}

#[cfg(test)]
mod schema_id_tests {
    use serde_json::Value as JsonValue;

    #[test]
    fn embedded_qlg_schema_uses_kaoticon_namespace() {
        let parsed: JsonValue =
            serde_json::from_str(super::QLG_SCHEMA_JSON).expect("valid QLG schema JSON");
        assert_eq!(
            parsed["$id"].as_str(),
            Some("https://qlens.kaoticon.com/schema/qlg/1.0.schema.json")
        );
    }
}
