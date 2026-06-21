// Breadcrumb: crates/qlens-qlg/src/diff.rs — QLG 1.0 diff and baseline marking engine.
//! QLG 1.0 diff and baseline engine.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{AssetId, BaselineState, ComponentId, Digest, SiteId, SubjectKind, UsageId};
use serde::Serialize;
use serde_json::Value as JsonValue;
use thiserror::Error;

use crate::convert::ConvertError;
use crate::digest::canonical_digest;
use crate::model::{
    AgilityContextDelta, AgilityDelta, AgilityMetrics, AnyEntityId, Assessment, AssessmentDelta,
    Asset, Change, ChangeEntity, ChangeKind, ChangedUsage, Component, DiffPayload, DocKind, DocRef,
    DocUrn, Document, Facts, Header, Judgments, LocationProjection, MetricsDelta, ModelError,
    PolicyRef, Priority, PriorityDelta, PriorityLevel, Site, Stats, SubScore, Subject, Usage,
    UsageDiffSet, Verdict,
};
use crate::ndjson::{ReadError, WriteError};

/// Crockford Base32 alphabet used to derive deterministic document ULIDs.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Errors returned by QLG diff, baseline, or document transformation operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum QlgError {
    /// Input document did not have the required [`DocKind::Scan`] kind.
    #[error("{role} document must have type `scan`, found `{found}`")]
    InvalidDocKind {
        /// Role of the invalid input document (`"base"` or `"head"`).
        role: &'static str,
        /// Actual document kind encountered.
        found: DocKind,
    },

    /// Envelope or identifier validation error.
    #[error(transparent)]
    Model(#[from] ModelError),

    /// JSON serialization or deserialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Stream read error.
    #[error(transparent)]
    Read(#[from] ReadError),

    /// Stream write error.
    #[error(transparent)]
    Write(#[from] WriteError),

    /// FactGraph conversion error.
    #[error(transparent)]
    Convert(#[from] ConvertError),
}

/// Collected per-usage diff outputs and aggregated judgment deltas.
struct UsageDiffOutcome {
    usage_diff_set: UsageDiffSet,
    changes: Vec<Change>,
    assessment_deltas: Vec<AssessmentDelta>,
    priority_deltas: Vec<PriorityDelta>,
}

/// Computes added, removed, and changed usage entries plus their assessment and priority deltas.
fn diff_usages(
    base: &Document,
    head: &Document,
    base_sites: &BTreeMap<SiteId, &Site>,
    head_sites: &BTreeMap<SiteId, &Site>,
) -> Result<UsageDiffOutcome, QlgError> {
    let base_usages: BTreeMap<UsageId, &Usage> =
        base.facts.usages.iter().map(|u| (u.id, u)).collect();
    let head_usages: BTreeMap<UsageId, &Usage> =
        head.facts.usages.iter().map(|u| (u.id, u)).collect();

    // Pair removed and added usages sharing a site or snippet hash for `related` links.
    let related_usages = pair_related_usages(&base_usages, &head_usages, base_sites, head_sites);

    let mut usage_diff_set = UsageDiffSet::default();
    let mut changes = Vec::new();
    let mut assessment_deltas = Vec::new();
    let mut priority_deltas = Vec::new();

    let all_usage_ids: BTreeSet<UsageId> = base_usages
        .keys()
        .chain(head_usages.keys())
        .copied()
        .collect();

    for uid in all_usage_ids {
        let entity_id = AnyEntityId::Usage(uid);
        let a_delta = compute_assessment_delta(
            &entity_id,
            &base.judgments.assessments,
            &head.judgments.assessments,
        );
        let p_delta =
            compute_priority_delta(uid, &base.judgments.priorities, &head.judgments.priorities);

        match (base_usages.get(&uid), head_usages.get(&uid)) {
            (None, Some(head_u)) => {
                let mut clean_after = (*head_u).clone();
                clean_after.baseline = None;
                let after_val = serde_json::to_value(&clean_after)?;
                assessment_deltas.extend(a_delta.iter().cloned());
                if let Some(ref pd) = p_delta {
                    priority_deltas.push(pd.clone());
                }
                usage_diff_set.added.push((*head_u).clone());
                changes.push(Change {
                    change: ChangeKind::Added,
                    entity: ChangeEntity::Usage,
                    id: uid.to_canonical_string(),
                    related: related_usages.get(&uid.to_canonical_string()).cloned(),
                    fields: Vec::new(),
                    before: None,
                    after: Some(after_val),
                    before_location: None,
                    after_location: None,
                    priority_delta: p_delta,
                    assessment_delta: a_delta,
                });
            }
            (Some(base_u), None) => {
                let mut clean_before = (*base_u).clone();
                clean_before.baseline = None;
                let before_val = serde_json::to_value(&clean_before)?;
                assessment_deltas.extend(a_delta.iter().cloned());
                if let Some(ref pd) = p_delta {
                    priority_deltas.push(pd.clone());
                }
                usage_diff_set.removed.push((*base_u).clone());
                changes.push(Change {
                    change: ChangeKind::Removed,
                    entity: ChangeEntity::Usage,
                    id: uid.to_canonical_string(),
                    related: related_usages.get(&uid.to_canonical_string()).cloned(),
                    fields: Vec::new(),
                    before: Some(before_val),
                    after: None,
                    before_location: None,
                    after_location: None,
                    priority_delta: p_delta,
                    assessment_delta: a_delta,
                });
            }
            (Some(base_u), Some(head_u)) => {
                let (fields, before_val, after_val, before_location, after_location) =
                    diff_usage_fields(base_u, head_u, base_sites, head_sites)?;
                if !fields.is_empty() || !a_delta.is_empty() || p_delta.is_some() {
                    assessment_deltas.extend(a_delta.iter().cloned());
                    if let Some(ref pd) = p_delta {
                        priority_deltas.push(pd.clone());
                    }
                    usage_diff_set.changed.push(ChangedUsage {
                        id: uid,
                        before: (*base_u).clone(),
                        after: (*head_u).clone(),
                        before_location: before_location.clone(),
                        after_location: after_location.clone(),
                        fields: fields.clone(),
                        assessment_delta: a_delta.clone(),
                        priority_delta: p_delta.clone(),
                    });
                    changes.push(Change {
                        change: ChangeKind::Changed,
                        entity: ChangeEntity::Usage,
                        id: uid.to_canonical_string(),
                        related: None,
                        fields,
                        before: Some(before_val),
                        after: Some(after_val),
                        before_location,
                        after_location,
                        priority_delta: p_delta,
                        assessment_delta: a_delta,
                    });
                }
            }
            (None, None) => {}
        }
    }

    Ok(UsageDiffOutcome {
        usage_diff_set,
        changes,
        assessment_deltas,
        priority_deltas,
    })
}

/// Computes a schema-valid `type: "diff"` QLG [`Document`] comparing `base` and `head` scan documents.
///
/// # Errors
///
/// Returns [`QlgError::InvalidDocKind`] if either `base` or `head` is not [`DocKind::Scan`], or
/// [`QlgError::Json`] if entity serialization fails.
pub fn diff(base: &Document, head: &Document) -> Result<Document, QlgError> {
    if base.header.kind != DocKind::Scan {
        return Err(QlgError::InvalidDocKind {
            role: "base",
            found: base.header.kind,
        });
    }
    if head.header.kind != DocKind::Scan {
        return Err(QlgError::InvalidDocKind {
            role: "head",
            found: head.header.kind,
        });
    }

    let base_digest = canonical_digest(base)?;
    let head_digest = canonical_digest(head)?;

    let base_run = DocRef {
        id: base.header.id.as_str().to_owned(),
        digest: base_digest,
        revision: base.header.subject.vcs.as_ref().map(|v| v.revision.clone()),
        extra: BTreeMap::new(),
    };
    let head_run = DocRef {
        id: head.header.id.as_str().to_owned(),
        digest: head_digest,
        revision: head.header.subject.vcs.as_ref().map(|v| v.revision.clone()),
        extra: BTreeMap::new(),
    };

    let (comparable, incomparability_reasons) = check_comparability(base, head);

    let base_sites: BTreeMap<SiteId, &Site> = base.facts.sites.iter().map(|s| (s.id, s)).collect();
    let head_sites: BTreeMap<SiteId, &Site> = head.facts.sites.iter().map(|s| (s.id, s)).collect();

    let UsageDiffOutcome {
        usage_diff_set,
        mut changes,
        assessment_deltas: mut all_assessment_deltas,
        priority_deltas: all_priority_deltas,
    } = diff_usages(base, head, &base_sites, &head_sites)?;

    // Diff assets by semantic AssetId.
    diff_assets(base, head, &mut changes, &mut all_assessment_deltas)?;

    // Diff components by semantic ComponentId.
    diff_components(base, head, &mut changes, &mut all_assessment_deltas)?;

    let metrics_delta = compute_metrics_delta(base, head);

    let payload = DiffPayload {
        base_run,
        head_run,
        comparable,
        incomparability_reasons,
        usages: usage_diff_set,
        changes,
        assessment_delta: all_assessment_deltas,
        priority_delta: all_priority_deltas,
        metrics_delta,
    };

    let diff_ulid = derive_document_ulid(b"qlens:qlg:diff:v1", &[&base_digest, &head_digest]);
    let diff_urn = DocUrn::from_parts(DocKind::Diff, &diff_ulid)?;

    let mut diff_doc = Document {
        header: Header {
            qlg: head.header.qlg,
            kind: DocKind::Diff,
            id: diff_urn,
            created: head.header.created.clone(),
            tool: head.header.tool.clone(),
            subject: head.header.subject.clone(),
            scope: None,
            facts_ref: None,
        },
        base: None,
        head: None,
        facts: Facts::default(),
        judgments: Judgments {
            metrics: head.judgments.metrics.clone(),
            ..Judgments::default()
        },
        comparable: None,
        incomparability_reasons: Vec::new(),
        metrics_delta: None,
        annotations: Vec::new(),
        changes: Vec::new(),
        diagnostics: Vec::new(),
        stats: Stats::default(),
        extensions: BTreeMap::new(),
    };
    diff_doc.set_diff(payload);
    Ok(diff_doc)
}

/// Marks every usage in `head.facts.usages` with `baseline` set to `new`, `unchanged`, or
/// `changed` by comparing against `baseline.facts.usages` on semantic `UsageId`.
pub fn apply_baseline(head: &mut Document, baseline: &Document) {
    let base_sites: BTreeMap<SiteId, &Site> =
        baseline.facts.sites.iter().map(|s| (s.id, s)).collect();
    let head_sites: BTreeMap<SiteId, &Site> = head.facts.sites.iter().map(|s| (s.id, s)).collect();
    let base_usages: BTreeMap<UsageId, &Usage> =
        baseline.facts.usages.iter().map(|u| (u.id, u)).collect();

    for head_u in &mut head.facts.usages {
        let state = match base_usages.get(&head_u.id) {
            None => BaselineState::New,
            Some(base_u) => match diff_usage_fields(base_u, head_u, &base_sites, &head_sites) {
                Ok((fields, _, _, _, _)) if fields.is_empty() => BaselineState::Unchanged,
                _ => BaselineState::Changed,
            },
        };
        head_u.baseline = Some(state);
    }
}

/// Checks whether `base` and `head` were produced under comparable KB, policy, tool, and agility settings.
fn check_comparability(base: &Document, head: &Document) -> (bool, Vec<String>) {
    let mut reasons = Vec::new();

    if base.header.qlg != head.header.qlg {
        reasons.push(format!(
            "qlg format version mismatch: {} vs {}",
            base.header.qlg, head.header.qlg
        ));
    }
    check_composite_subject_comparability(&base.header.subject, &head.header.subject, &mut reasons);
    if major_minor(&base.header.tool.version) != major_minor(&head.header.tool.version) {
        reasons.push(format!(
            "tool analysis interface major.minor mismatch: {} vs {}",
            base.header.tool.version, head.header.tool.version
        ));
    }
    if base.header.tool.kb.digest != head.header.tool.kb.digest {
        reasons.push(format!(
            "kb_bundle_digest mismatch: {} vs {}",
            base.header.tool.kb.digest, head.header.tool.kb.digest
        ));
    }

    let mut base_policies: Vec<&PolicyRef> = base.header.tool.policies.iter().collect();
    let mut head_policies: Vec<&PolicyRef> = head.header.tool.policies.iter().collect();
    base_policies.sort_by(|a, b| (&a.id, &a.version, a.digest).cmp(&(&b.id, &b.version, b.digest)));
    head_policies.sort_by(|a, b| (&a.id, &a.version, a.digest).cmp(&(&b.id, &b.version, b.digest)));
    if base_policies != head_policies {
        reasons.push("policy_digest mismatch".to_owned());
    }

    if let (Some(ag_base), Some(ag_head)) = (
        base.judgments
            .metrics
            .as_ref()
            .and_then(|m| m.agility.as_ref()),
        head.judgments
            .metrics
            .as_ref()
            .and_then(|m| m.agility.as_ref()),
    ) {
        if ag_base.method != ag_head.method {
            reasons.push(format!(
                "agility method mismatch: {} vs {}",
                ag_base.method, ag_head.method
            ));
        }
        if ag_base.weights != ag_head.weights {
            reasons.push("agility weights mismatch".to_owned());
        }
        if ag_base.scope.origins != ag_head.scope.origins
            || ag_base.scope.reachability != ag_head.scope.reachability
            || ag_base.scope.excluded_purposes != ag_head.scope.excluded_purposes
        {
            reasons.push("agility scope filter mismatch".to_owned());
        }
    }

    (reasons.is_empty(), reasons)
}

/// Extracts the `(major, minor)` components from a semantic version string.
fn major_minor(version: &str) -> (&str, &str) {
    let mut parts = version.split('.');
    let major = parts.next().unwrap_or(version);
    let minor = parts.next().unwrap_or("0");
    (major, minor)
}

/// Checks whether two subjects (including [`SubjectKind::Composite`] subjects with `parts`)
/// represent comparable scan targets by matching constituent `subject.parts` by subject identity.
fn check_composite_subject_comparability(
    base_subj: &Subject,
    head_subj: &Subject,
    reasons: &mut Vec<String>,
) {
    if base_subj.kind != SubjectKind::Composite && head_subj.kind != SubjectKind::Composite {
        return;
    }
    if base_subj.kind != head_subj.kind {
        reasons.push(format!(
            "subject kind mismatch: {} vs {}",
            base_subj.kind.as_str(),
            head_subj.kind.as_str()
        ));
        return;
    }
    let base_parts = base_subj.parts();
    let head_parts = head_subj.parts();
    if base_parts.is_empty() || head_parts.is_empty() {
        return;
    }
    let base_ids: BTreeSet<(SubjectKind, String)> = base_parts
        .iter()
        .map(|p| (p.kind, subject_part_identity(p)))
        .collect();
    let head_ids: BTreeSet<(SubjectKind, String)> = head_parts
        .iter()
        .map(|p| (p.kind, subject_part_identity(p)))
        .collect();
    if base_ids != head_ids {
        reasons.push("composite subject.parts identity mismatch".to_owned());
    }
}

/// Computes the stable identity key for a constituent [`Subject`] part (ignoring transient commit or image manifest digests).
fn subject_part_identity(part: &Subject) -> String {
    if let Some(ref vcs) = part.vcs {
        if let Some(ref url) = vcs.url {
            let trimmed = url.trim().trim_end_matches('/').trim_end_matches(".git");
            if !trimmed.is_empty() {
                return trimmed.to_ascii_lowercase();
            }
        }
    }
    if let Some(img) = part.image() {
        if let Some(ref reference) = img.reference {
            let repo = reference
                .split('@')
                .next()
                .unwrap_or(reference)
                .split(':')
                .next()
                .unwrap_or(reference)
                .trim();
            if !repo.is_empty() {
                return repo.to_ascii_lowercase();
            }
        }
    }
    part.name
        .split('@')
        .next()
        .unwrap_or(&part.name)
        .split(':')
        .next()
        .unwrap_or(&part.name)
        .trim()
        .to_ascii_lowercase()
}

/// Normalizes an `image:<digest>/<inner>` site path by stripping the content digest so sites at the
/// same in-image path match across image builds when diffing composite or image documents.
fn normalize_site_path_for_diff(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("image:") {
        if let Some((_, inner)) = rest.split_once('/') {
            return format!("image:/{inner}");
        }
    }
    path.to_owned()
}

/// Computes sorted RFC 6901 JSON pointers for fields that changed between `base_u` and `head_u`,
/// ignoring the transient `baseline` marker and projecting moved [`Site`] locations into typed
/// Field-level diff result and optional site location projections for one matched usage pair.
type DiffUsageFields = (
    Vec<String>,
    JsonValue,
    JsonValue,
    Option<LocationProjection>,
    Option<LocationProjection>,
);

/// Computes the changed JSON pointers and before/after projections between matched usages.
/// [`LocationProjection`] records.
fn diff_usage_fields(
    base_u: &Usage,
    head_u: &Usage,
    base_sites: &BTreeMap<SiteId, &Site>,
    head_sites: &BTreeMap<SiteId, &Site>,
) -> Result<DiffUsageFields, serde_json::Error> {
    let mut clean_base = base_u.clone();
    clean_base.baseline = None;
    let mut clean_head = head_u.clone();
    clean_head.baseline = None;

    let before_val = serde_json::to_value(&clean_base)?;
    let after_val = serde_json::to_value(&clean_head)?;

    let mut fields = Vec::new();
    collect_json_pointers("", &before_val, &after_val, &mut fields);

    let mut before_location = None;
    let mut after_location = None;
    if base_u.site == head_u.site {
        if let (Some(bs), Some(hs)) = (base_sites.get(&base_u.site), head_sites.get(&head_u.site)) {
            if bs.file != hs.file || bs.range != hs.range {
                before_location = Some(LocationProjection {
                    site: bs.id,
                    file: bs.file.clone(),
                    range: bs.range,
                });
                after_location = Some(LocationProjection {
                    site: hs.id,
                    file: hs.file.clone(),
                    range: hs.range,
                });
            }
            if bs.file != hs.file {
                fields.push("/location/file".to_owned());
            }
            if bs.range != hs.range {
                fields.push("/location/range".to_owned());
            }
        }
    }

    fields.sort();
    fields.dedup();
    Ok((
        fields,
        before_val,
        after_val,
        before_location,
        after_location,
    ))
}

/// Recursively compares two [`JsonValue`] trees and appends RFC 6901 JSON pointers for differing leaves.
fn collect_json_pointers(
    prefix: &str,
    before: &JsonValue,
    after: &JsonValue,
    out: &mut Vec<String>,
) {
    if before == after {
        return;
    }
    match (before, after) {
        (JsonValue::Object(map_a), JsonValue::Object(map_b)) => {
            let all_keys: BTreeSet<&String> = map_a.keys().chain(map_b.keys()).collect();
            for key in all_keys {
                let escaped = escape_json_pointer_token(key);
                let child_ptr = format!("{prefix}/{escaped}");
                match (map_a.get(key), map_b.get(key)) {
                    (Some(va), Some(vb)) => {
                        collect_json_pointers(&child_ptr, va, vb, out);
                    }
                    _ => {
                        out.push(child_ptr);
                    }
                }
            }
        }
        _ => {
            if prefix.is_empty() {
                out.push("/".to_owned());
            } else {
                out.push(prefix.to_owned());
            }
        }
    }
}

/// Escapes a single token per RFC 6901 (`~` -> `~0`, `/` -> `~1`).
fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Pairs removed and added usages that share the same site or snippet hash so `Change.related`
/// links usages whose semantic ID changed at the same location.
fn pair_related_usages(
    base_usages: &BTreeMap<UsageId, &Usage>,
    head_usages: &BTreeMap<UsageId, &Usage>,
    base_sites: &BTreeMap<SiteId, &Site>,
    head_sites: &BTreeMap<SiteId, &Site>,
) -> BTreeMap<String, String> {
    let removed: Vec<&Usage> = base_usages
        .iter()
        .filter(|(id, _)| !head_usages.contains_key(id))
        .map(|(_, u)| *u)
        .collect();
    let added: Vec<&Usage> = head_usages
        .iter()
        .filter(|(id, _)| !base_usages.contains_key(id))
        .map(|(_, u)| *u)
        .collect();

    let mut related = BTreeMap::new();
    let mut matched_added = BTreeSet::new();

    for rem in &removed {
        let rem_site = base_sites.get(&rem.site);
        let candidate = added.iter().find(|add| {
            if matched_added.contains(&add.id) {
                return false;
            }
            if rem.site == add.site {
                return true;
            }
            let add_site = head_sites.get(&add.site);
            if let (Some(rs), Some(as_)) = (rem_site, add_site) {
                let norm_r = normalize_site_path_for_diff(rs.file.as_str());
                let norm_a = normalize_site_path_for_diff(as_.file.as_str());
                if norm_r == norm_a && rs.range == as_.range && rem.operation == add.operation {
                    return true;
                }
                if let (Some(rh), Some(ah)) = (&rs.snippet_hash, &as_.snippet_hash) {
                    if rh == ah && rem.operation == add.operation {
                        return true;
                    }
                }
            }
            false
        });
        if let Some(add) = candidate {
            matched_added.insert(add.id);
            related.insert(rem.id.to_canonical_string(), add.id.to_canonical_string());
            related.insert(add.id.to_canonical_string(), rem.id.to_canonical_string());
        }
    }

    related
}

/// Diffs `assets` between `base` and `head`, appending [`ChangeEntity::Asset`] entries to `changes`.
fn diff_assets(
    base: &Document,
    head: &Document,
    changes: &mut Vec<Change>,
    all_assessment_deltas: &mut Vec<AssessmentDelta>,
) -> Result<(), QlgError> {
    let base_assets: BTreeMap<AssetId, &Asset> =
        base.facts.assets.iter().map(|a| (a.id(), a)).collect();
    let head_assets: BTreeMap<AssetId, &Asset> =
        head.facts.assets.iter().map(|a| (a.id(), a)).collect();

    let all_ids: BTreeSet<AssetId> = base_assets
        .keys()
        .chain(head_assets.keys())
        .cloned()
        .collect();

    for aid in all_ids {
        let entity_id = AnyEntityId::Asset(aid.clone());
        let a_delta = compute_assessment_delta(
            &entity_id,
            &base.judgments.assessments,
            &head.judgments.assessments,
        );
        diff_generic_entity(
            ChangeEntity::Asset,
            aid.to_canonical_string(),
            base_assets.get(&aid).copied(),
            head_assets.get(&aid).copied(),
            a_delta,
            changes,
            all_assessment_deltas,
        )?;
    }
    Ok(())
}

/// Diffs `components` between `base` and `head`, appending [`ChangeEntity::Component`] entries to `changes`.
fn diff_components(
    base: &Document,
    head: &Document,
    changes: &mut Vec<Change>,
    all_assessment_deltas: &mut Vec<AssessmentDelta>,
) -> Result<(), QlgError> {
    let base_comps: BTreeMap<ComponentId, &Component> =
        base.facts.components.iter().map(|c| (c.id, c)).collect();
    let head_comps: BTreeMap<ComponentId, &Component> =
        head.facts.components.iter().map(|c| (c.id, c)).collect();

    let all_ids: BTreeSet<ComponentId> = base_comps
        .keys()
        .chain(head_comps.keys())
        .copied()
        .collect();

    for cid in all_ids {
        let entity_id = AnyEntityId::Component(cid);
        let a_delta = compute_assessment_delta(
            &entity_id,
            &base.judgments.assessments,
            &head.judgments.assessments,
        );
        diff_generic_entity(
            ChangeEntity::Component,
            cid.to_canonical_string(),
            base_comps.get(&cid).copied(),
            head_comps.get(&cid).copied(),
            a_delta,
            changes,
            all_assessment_deltas,
        )?;
    }
    Ok(())
}

/// Shared diff builder for an asset or component entity.
fn diff_generic_entity<T: Serialize>(
    entity: ChangeEntity,
    id: String,
    before_item: Option<&T>,
    after_item: Option<&T>,
    a_delta: Vec<AssessmentDelta>,
    changes: &mut Vec<Change>,
    all_assessment_deltas: &mut Vec<AssessmentDelta>,
) -> Result<(), QlgError> {
    match (before_item, after_item) {
        (None, Some(after)) => {
            all_assessment_deltas.extend(a_delta.iter().cloned());
            changes.push(Change {
                change: ChangeKind::Added,
                entity,
                id,
                related: None,
                fields: Vec::new(),
                before: None,
                after: Some(serde_json::to_value(after)?),
                before_location: None,
                after_location: None,
                priority_delta: None,
                assessment_delta: a_delta,
            });
        }
        (Some(before), None) => {
            all_assessment_deltas.extend(a_delta.iter().cloned());
            changes.push(Change {
                change: ChangeKind::Removed,
                entity,
                id,
                related: None,
                fields: Vec::new(),
                before: Some(serde_json::to_value(before)?),
                after: None,
                before_location: None,
                after_location: None,
                priority_delta: None,
                assessment_delta: a_delta,
            });
        }
        (Some(before), Some(after)) => {
            let before_val = serde_json::to_value(before)?;
            let after_val = serde_json::to_value(after)?;
            let mut fields = Vec::new();
            collect_json_pointers("", &before_val, &after_val, &mut fields);
            fields.sort();
            fields.dedup();
            if !fields.is_empty() || !a_delta.is_empty() {
                all_assessment_deltas.extend(a_delta.iter().cloned());
                changes.push(Change {
                    change: ChangeKind::Changed,
                    entity,
                    id,
                    related: None,
                    fields,
                    before: Some(before_val),
                    after: Some(after_val),
                    before_location: None,
                    after_location: None,
                    priority_delta: None,
                    assessment_delta: a_delta,
                });
            }
        }
        (None, None) => {}
    }
    Ok(())
}

/// Computes policy verdict transitions for `subject` between `base_assessments` and `head_assessments`.
fn compute_assessment_delta(
    subject: &AnyEntityId,
    base_assessments: &[Assessment],
    head_assessments: &[Assessment],
) -> Vec<AssessmentDelta> {
    let collect_for = |list: &[Assessment]| -> BTreeMap<String, Verdict> {
        let mut map = BTreeMap::new();
        for a in list.iter().filter(|a| &a.subject == subject) {
            let key = format!("{}@{}", a.policy.id, a.policy.version);
            map.entry(key)
                .and_modify(|existing| {
                    if verdict_severity(*existing) < verdict_severity(a.verdict) {
                        *existing = a.verdict;
                    }
                })
                .or_insert(a.verdict);
        }
        map
    };

    let base_map = collect_for(base_assessments);
    let head_map = collect_for(head_assessments);
    let all_policies: BTreeSet<&String> = base_map.keys().chain(head_map.keys()).collect();

    let mut deltas = Vec::new();
    for policy in all_policies {
        let before = base_map.get(policy).copied();
        let after = head_map.get(policy).copied();
        if before != after {
            deltas.push(AssessmentDelta {
                policy: policy.clone(),
                before,
                after,
            });
        }
    }
    deltas
}

/// Severity rank for policy verdicts when multiple rules within one policy match the same subject.
const fn verdict_severity(v: Verdict) -> u8 {
    match v {
        Verdict::NotApplicable => 0,
        Verdict::BestPractice => 1,
        Verdict::Acceptable => 2,
        Verdict::NeedsReview => 3,
        Verdict::Deprecated => 4,
        Verdict::Disallowed => 5,
        Verdict::NonCompliant => 6,
    }
}

/// Computes the priority level transition for `usage_id` between `base` and `head`.
fn compute_priority_delta(
    usage_id: UsageId,
    base_priorities: &[Priority],
    head_priorities: &[Priority],
) -> Option<PriorityDelta> {
    let before: Option<PriorityLevel> = base_priorities
        .iter()
        .find(|p| p.subject == usage_id)
        .map(|p| p.level);
    let after: Option<PriorityLevel> = head_priorities
        .iter()
        .find(|p| p.subject == usage_id)
        .map(|p| p.level);

    if before != after {
        Some(PriorityDelta { before, after })
    } else {
        None
    }
}

/// Computes [`MetricsDelta`] when both `base` and `head` contain `agility` or `agility_context` metrics.
fn compute_metrics_delta(base: &Document, head: &Document) -> Option<MetricsDelta> {
    let agility = match (
        base.judgments
            .metrics
            .as_ref()
            .and_then(|m| m.agility.as_ref()),
        head.judgments
            .metrics
            .as_ref()
            .and_then(|m| m.agility.as_ref()),
    ) {
        (Some(ag_base), Some(ag_head)) => Some(compute_agility_delta(ag_base, ag_head)),
        _ => None,
    };
    let agility_context = match (
        base.judgments
            .metrics
            .as_ref()
            .and_then(|m| m.agility_context.as_ref()),
        head.judgments
            .metrics
            .as_ref()
            .and_then(|m| m.agility_context.as_ref()),
    ) {
        (Some(ctx_base), Some(ctx_head)) => Some(AgilityContextDelta::between(ctx_base, ctx_head)),
        _ => None,
    };

    if agility.is_none() && agility_context.is_none() {
        None
    } else {
        Some(MetricsDelta {
            agility,
            agility_context,
        })
    }
}

/// Computes [`AgilityDelta`] between `ag_base` and `ag_head`, comparing only `method`, `weights`,
/// and scope filters (`origins`, `reachability`, `excluded_purposes`).
fn compute_agility_delta(ag_base: &AgilityMetrics, ag_head: &AgilityMetrics) -> AgilityDelta {
    let mut reasons = Vec::new();
    if ag_base.method != ag_head.method {
        reasons.push(format!(
            "agility method mismatch: {} vs {}",
            ag_base.method, ag_head.method
        ));
    }
    if ag_base.weights != ag_head.weights {
        reasons.push("agility weights mismatch".to_owned());
    }
    if ag_base.scope.origins != ag_head.scope.origins
        || ag_base.scope.reachability != ag_head.scope.reachability
        || ag_base.scope.excluded_purposes != ag_head.scope.excluded_purposes
    {
        reasons.push("agility scope filter mismatch".to_owned());
    }

    let comparable = reasons.is_empty();
    let sub_delta = |b: &SubScore, a: &SubScore| -> Option<f64> {
        match (b.value, a.value) {
            (Some(bv), Some(av)) => {
                let d = ((av - bv) * 1000.0).round() / 1000.0;
                Some(if d == 0.0 { 0.0 } else { d })
            }
            _ => None,
        }
    };

    let mut sub_scores = BTreeMap::new();
    sub_scores.insert(
        "binding".to_owned(),
        sub_delta(&ag_base.sub_scores.binding, &ag_head.sub_scores.binding),
    );
    sub_scores.insert(
        "centralization".to_owned(),
        sub_delta(
            &ag_base.sub_scores.centralization,
            &ag_head.sub_scores.centralization,
        ),
    );
    sub_scores.insert(
        "library_readiness".to_owned(),
        sub_delta(
            &ag_base.sub_scores.library_readiness,
            &ag_head.sub_scores.library_readiness,
        ),
    );
    sub_scores.insert(
        "fixability".to_owned(),
        sub_delta(
            &ag_base.sub_scores.fixability,
            &ag_head.sub_scores.fixability,
        ),
    );

    let delta = match (ag_base.score, ag_head.score) {
        (Some(b), Some(a)) => {
            let d = ((a - b) * 10.0).round() / 10.0;
            Some(if d == 0.0 { 0.0 } else { d })
        }
        _ => None,
    };

    AgilityDelta {
        comparable,
        method: ag_head.method.clone(),
        before: ag_base.score,
        after: ag_head.score,
        delta,
        sub_scores,
        incomparability_reasons: reasons,
    }
}

/// Derive a deterministic document ULID from an operation domain and ordered digests.
/// Each canonical digest is prefixed by one NUL byte, including the first digest.
#[must_use]
pub fn derive_document_ulid(domain: &[u8], digests: &[&Digest]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    for digest in digests {
        hasher.update(b"\0");
        hasher.update(digest.to_string().as_bytes());
    }
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();

    let mut out = String::with_capacity(26);
    for (idx, b) in bytes.iter().take(26).enumerate() {
        let sym = if idx == 0 {
            CROCKFORD[(b & 0x07) as usize]
        } else {
            CROCKFORD[(b & 0x1F) as usize]
        };
        out.push(char::from(sym));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use qlens_core::{EvidenceId, IdInput};
    use serde_json::json;

    /// Builds a minimal single-usage scan document with algorithm `alg_id` at a stable site.
    fn single_usage_scan(alg_id: &str, scan_ulid: &str) -> Document {
        let digest = Digest::sha256_of(b"diff-test");
        let comp_id = ComponentId::derive_from_identity("pkg:cargo/example");
        let site_id = SiteId::derive_from_parts(&comp_id, "src/lib.rs", Some("f"), &[0x55; 32], 0);
        let mut ev_in = IdInput::new();
        ev_in.with_field_str("diff-test-ev");
        let ev_id = EvidenceId::derive(&ev_in);
        let usage_id = UsageId::derive_from_parts(&site_id, "encrypt", &[], None);
        serde_json::from_value(json!({
            "qlg": "1.0",
            "type": "scan",
            "id": format!("urn:qlg:scan:{scan_ulid}"),
            "created": "2026-06-19T00:00:00Z",
            "tool": {
                "name": "qlens",
                "version": "0.1.0",
                "kb": { "version": "0.1.0", "digest": digest.to_string() },
                "policies": []
            },
            "subject": {
                "kind": "directory",
                "name": "sample",
                "root_digest": digest.to_string()
            },
            "scope": { "languages": ["rust"], "tiers_used": [1] },
            "components": [{
                "id": comp_id.to_string(),
                "role": "application",
                "name": "sample"
            }],
            "assets": [],
            "sites": [{
                "id": site_id.to_string(),
                "component": comp_id.to_string(),
                "file": "src/lib.rs",
                "range": { "start": { "line": 1, "column": 1 }, "end": { "line": 1, "column": 10 } },
                "symbol": "f",
                "origin": "first_party"
            }],
            "evidence": [{
                "id": ev_id.to_string(),
                "kind": "api_match",
                "site": site_id.to_string()
            }],
            "usages": [{
                "id": usage_id.to_string(),
                "operation": "encrypt",
                "algorithm": { "state": "resolved", "value": format!("calg:{alg_id}") },
                "purpose": { "value": "unknown", "confidence": 0.5 },
                "quantum": { "status": "grover_reduced" },
                "exposure": "not_exposed",
                "agility": { "binding": "constant", "blast_radius": 1 },
                "reachability": "reachable",
                "origin": "first_party",
                "implementation": "library",
                "site": site_id.to_string(),
                "tier": 1,
                "confidence": 0.9,
                "derivation": [{ "kind": "rule", "ref": "test" }],
                "evidence": [ev_id.to_string()]
            }]
        }))
        .expect("valid scan document")
    }

    #[test]
    fn algorithm_change_at_same_usage_id_reports_changed_and_algorithm_pointer() {
        let base = single_usage_scan("aes", "01HTEST0000000000000000001");
        let mut head = single_usage_scan("chacha20", "01HTEST0000000000000000002");
        assert_eq!(base.facts.usages[0].id, head.facts.usages[0].id);

        apply_baseline(&mut head, &base);
        assert_eq!(head.facts.usages[0].baseline, Some(BaselineState::Changed));

        let delta = diff(&base, &head).expect("diff");
        let payload = delta.diff().expect("diff payload").expect("some payload");
        assert_eq!(payload.usages.changed.len(), 1);
        assert!(
            payload.usages.changed[0]
                .fields
                .iter()
                .any(|f| f.starts_with("/algorithm/")),
            "expected /algorithm/... pointer in {:?}",
            payload.usages.changed[0].fields
        );
    }
}
