// Breadcrumb: crates/qlens-qlg/src/check/witness.rs — Unified caller-witness validation and shared error helpers.
//! Hygiene and schema validation for `caller-witness-v1` and `terminal_coverage` evidence records,
//! plus shared schema error helpers for witness details and remediation series stages.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use qlens_core::{
    is_caller_witness_detail, parse_reason_tokens, DetailValue, EvidenceId, EvidenceKind, FlowId,
    FlowRole, SiteId, UsageId, RECORD_TYPE_TERMINAL_COVERAGE, RECORD_TYPE_WITNESS,
};

use crate::model::{DocKind, Document};

use super::SchemaError;

/// Schema pointer for `caller-witness-v1` detail errors.
pub(crate) const CALLER_WITNESS_DETAIL_SCHEMA_PATH: &str = "/$defs/callerWitnessDetail";

/// Schema pointer for remediation series stage errors.
pub(crate) const STAGE_ORDER_SCHEMA_PATH: &str =
    "/$defs/remediation/properties/series/properties/stages";

/// Returns `true` when `field` is a forbidden forward `UsageId` field in `caller-witness-v1` detail.
pub(crate) fn is_forbidden_witness_key(field: &str) -> bool {
    matches!(field, "usage" | "usage_id" | "owner_usage_id")
}

/// Appends the canonical error for a forbidden forward `UsageId` key in `caller-witness-v1` detail.
pub(crate) fn push_forbidden_witness_key_error(
    field_ptr: String,
    key: &str,
    errors: &mut Vec<SchemaError>,
) {
    errors.push(SchemaError {
        instance_path: field_ptr,
        schema_path: CALLER_WITNESS_DETAIL_SCHEMA_PATH.to_owned(),
        message: format!("forbidden forward UsageId key `{key}` in caller-witness-v1 detail"),
    });
}

/// Appends the canonical error for a non-`i64` numeric value in `caller-witness-v1` detail.
pub(crate) fn push_witness_numeric_error(
    ptr: &str,
    value: impl fmt::Display,
    errors: &mut Vec<SchemaError>,
) {
    errors.push(SchemaError {
        instance_path: ptr.to_owned(),
        schema_path: CALLER_WITNESS_DETAIL_SCHEMA_PATH.to_owned(),
        message: format!(
            "caller-witness-v1 numeric value `{value}` must be a signed i64 integer (no floats or u64 > i64::MAX)"
        ),
    });
}

/// Appends the canonical error for a forbidden `UsageId`-formatted string in `caller-witness-v1` detail.
pub(crate) fn push_witness_usage_id_error(ptr: &str, value: &str, errors: &mut Vec<SchemaError>) {
    errors.push(SchemaError {
        instance_path: ptr.to_owned(),
        schema_path: CALLER_WITNESS_DETAIL_SCHEMA_PATH.to_owned(),
        message: format!(
            "forbidden forward UsageId reference `{value}` in caller-witness-v1 detail"
        ),
    });
}

/// Appends the canonical error for non-increasing remediation series stage numbers.
pub(crate) fn push_stage_number_error(ptr: String, errors: &mut Vec<SchemaError>) {
    errors.push(SchemaError {
        instance_path: ptr,
        schema_path: STAGE_ORDER_SCHEMA_PATH.to_owned(),
        message: "series stage numbers must be strictly increasing".to_owned(),
    });
}

/// Appends the canonical error for an out-of-order remediation series stage kind.
pub(crate) fn push_stage_order_error(ptr: String, kind_str: &str, errors: &mut Vec<SchemaError>) {
    errors.push(SchemaError {
        instance_path: ptr,
        schema_path: STAGE_ORDER_SCHEMA_PATH.to_owned(),
        message: format!(
            "series stage kind `{kind_str}` violates fixed migration stage order (dual_read -> versioned_write -> backfill -> retire_legacy_read)"
        ),
    });
}

/// Validates canonical semicolon-separated caller-witness reason tokens.
fn is_valid_reason_pattern(raw: &str) -> bool {
    !raw.is_empty()
        && raw.split("; ").all(|part| {
            !part.is_empty()
                && !part.contains(';')
                && !part.bytes().next().is_some_and(|b| b.is_ascii_whitespace())
                && !part.bytes().last().is_some_and(|b| b.is_ascii_whitespace())
        })
}

/// Validates typed evidence `detail` maps for hygiene invariants (`i64` bounds and no forward `UsageId`s).
pub(crate) fn check_detail_hygiene_typed(
    ptr: &str,
    map: &BTreeMap<String, DetailValue>,
    errors: &mut Vec<SchemaError>,
) {
    for (k, v) in map {
        let field_ptr = format!("{ptr}/{k}");
        if is_forbidden_witness_key(k) {
            push_forbidden_witness_key_error(field_ptr, k, errors);
            continue;
        }
        check_detail_value_hygiene(&field_ptr, v, errors);
    }
}

/// Validates a single [`DetailValue`] against QLG 1.0 witness hygiene constraints.
fn check_detail_value_hygiene(ptr: &str, val: &DetailValue, errors: &mut Vec<SchemaError>) {
    match val {
        DetailValue::Uint(u) => {
            if i64::try_from(*u).is_err() {
                push_witness_numeric_error(ptr, u, errors);
            }
        }
        DetailValue::String(s) => {
            if UsageId::parse(s).is_ok() {
                push_witness_usage_id_error(ptr, s, errors);
            }
        }
        DetailValue::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                check_detail_value_hygiene(&format!("{ptr}/{idx}"), item, errors);
            }
        }
        DetailValue::Object(obj) => check_detail_hygiene_typed(ptr, obj, errors),
        DetailValue::Null | DetailValue::Bool(_) | DetailValue::Int(_) => {}
    }
}

/// Validates a single caller/initializer witness record's schema, site alignment, tier, and proof flow.
fn check_witness_record_invariants<'a>(
    i: usize,
    item: &'a crate::model::Evidence,
    doc: &Document,
    flow_kinds: &mut Option<HashMap<FlowId, FlowRole>>,
    witness_kind_by_ev_id: &mut HashMap<EvidenceId, &'a str>,
    errors: &mut Vec<SchemaError>,
) {
    check_witness_detail_schema(i, &item.detail, errors);
    if let Some(wk) = item
        .detail
        .get("witness_kind")
        .and_then(DetailValue::as_str)
    {
        witness_kind_by_ev_id.insert(item.id, wk);
    }

    let origin_site = item.detail.get("origin_site").and_then(DetailValue::as_str);
    if let (Some(es), Some(os)) = (item.site, origin_site) {
        if let Ok(os_id) = SiteId::parse(os) {
            if es != os_id {
                errors.push(SchemaError {
                    instance_path: format!("/evidence/{i}/site"),
                    schema_path: "/$defs/callerWitnessRecord/properties/origin_site".to_owned(),
                    message: format!(
                        "caller-witness-v1 witness `Evidence.site` (`{}`) must equal `origin_site` (`{os}`)",
                        es.to_canonical_string()
                    ),
                });
            }
        }
    }

    match item
        .detail
        .get("witness_kind")
        .and_then(DetailValue::as_str)
    {
        Some("caller") => {
            if let (Some(cs), Some(os)) = (
                item.detail.get("caller_site").and_then(DetailValue::as_str),
                origin_site,
            ) {
                if cs != os {
                    errors.push(SchemaError {
                        instance_path: format!("/evidence/{i}/detail/caller_site"),
                        schema_path: "/$defs/callerWitnessRecord/properties/caller_site".to_owned(),
                        message: format!(
                            "`caller_site` (`{cs}`) must equal `origin_site` (`{os}`)"
                        ),
                    });
                }
            }
        }
        Some("initializer") => {
            if let (Some(is), Some(os)) = (
                item.detail
                    .get("initializer_site")
                    .and_then(DetailValue::as_str),
                origin_site,
            ) {
                if is != os {
                    errors.push(SchemaError {
                        instance_path: format!("/evidence/{i}/detail/initializer_site"),
                        schema_path: "/$defs/callerWitnessRecord/properties/initializer_site"
                            .to_owned(),
                        message: format!(
                            "`initializer_site` (`{is}`) must equal `origin_site` (`{os}`)"
                        ),
                    });
                }
            }
        }
        _ => {}
    }

    if let Some(tier_val) = item.detail.get("tier") {
        let ok = match tier_val {
            DetailValue::Int(t) => (0..=2).contains(t),
            DetailValue::Uint(t) => *t <= 2,
            _ => false,
        };
        if !ok {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{i}/detail/tier"),
                schema_path: "/$defs/tier".to_owned(),
                message: "witness `tier` must be an integer 0, 1, or 2 (no floats)".to_owned(),
            });
        }
    }

    if let Some(pf) = item.detail.get("proof_flow").and_then(DetailValue::as_str) {
        if let Ok(pf_id) = FlowId::parse(pf) {
            let kinds = flow_kinds
                .get_or_insert_with(|| doc.facts.flows.iter().map(|f| (f.id, f.role)).collect());
            if let Some(&flow_role) = kinds.get(&pf_id) {
                if flow_role != FlowRole::Link && flow_role != FlowRole::ParamOrigin {
                    errors.push(SchemaError {
                        instance_path: format!("/evidence/{i}/detail/proof_flow"),
                        schema_path: "/$defs/callerWitnessRecord/properties/proof_flow".to_owned(),
                        message: format!(
                            "`proof_flow` `{pf}` must be `link` or `param_origin`, found `{}`",
                            flow_role.as_str()
                        ),
                    });
                }
            }
        } else {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{i}/detail/proof_flow"),
                schema_path: "/$defs/callerWitnessRecord/properties/proof_flow".to_owned(),
                message: format!("invalid flow ID `{pf}`"),
            });
        }
    }
}

/// Validates a single terminal-coverage record's schema, site alignment, integer counts, and reason syntax.
fn check_terminal_coverage_record_invariants(
    i: usize,
    item: &crate::model::Evidence,
    errors: &mut Vec<SchemaError>,
) {
    check_terminal_coverage_schema(i, &item.detail, errors);
    let terminal_site = item
        .detail
        .get("terminal_site")
        .and_then(DetailValue::as_str);
    if let (Some(es), Some(ts)) = (item.site, terminal_site) {
        if let Ok(ts_id) = SiteId::parse(ts) {
            if es != ts_id {
                errors.push(SchemaError {
                    instance_path: format!("/evidence/{i}/site"),
                    schema_path: "/$defs/terminalCoverageRecord/properties/terminal_site"
                        .to_owned(),
                    message: format!(
                        "terminal_coverage `Evidence.site` (`{}`) must equal `terminal_site` (`{ts}`)",
                        es.to_canonical_string()
                    ),
                });
            }
        }
    }
    for int_field in ["witnessed_callers", "witnessed_initializers", "budget_hits"] {
        if let Some(v) = item.detail.get(int_field) {
            let ok = match v {
                DetailValue::Int(n) => *n >= 0,
                DetailValue::Uint(_) => true,
                _ => false,
            };
            if !ok {
                errors.push(SchemaError {
                    instance_path: format!("/evidence/{i}/detail/{int_field}"),
                    schema_path: format!("/$defs/terminalCoverageRecord/properties/{int_field}"),
                    message: format!(
                        "`{int_field}` must be a non-negative i64 integer (no floats)"
                    ),
                });
            }
        }
    }
    if let Some(raw_reason) = item.detail.get("reason").and_then(DetailValue::as_str) {
        if let Err(err) = parse_reason_tokens(raw_reason) {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{i}/detail/reason"),
                schema_path: "/$defs/terminalCoverageRecord/properties/reason".to_owned(),
                message: err.to_string(),
            });
        } else if !is_valid_reason_pattern(raw_reason) {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{i}/detail/reason"),
                schema_path: "/$defs/terminalCoverageRecord/properties/reason".to_owned(),
                message: "reason does not match schema pattern".to_owned(),
            });
        }
    }
}

/// Verifies every caller-witness and terminal-coverage record is owned by exactly one usage and counts match.
fn check_witness_usage_ownership(
    doc: &Document,
    witness_ev_indices: Vec<(usize, EvidenceId, &str)>,
    witness_kind_by_ev_id: &HashMap<EvidenceId, &str>,
    errors: &mut Vec<SchemaError>,
) {
    let mut witness_set: HashMap<EvidenceId, (usize, u32)> =
        HashMap::with_capacity(witness_ev_indices.len());
    for &(_, ev_id, _) in &witness_ev_indices {
        witness_set.insert(ev_id, (0, 0));
    }
    let mut seen_in_usage: HashSet<EvidenceId> = HashSet::new();
    for (u_idx, usage) in doc.facts.usages.iter().enumerate() {
        seen_in_usage.clear();
        for &eid in &usage.evidence {
            if witness_set.contains_key(&eid) && seen_in_usage.insert(eid) {
                if let Some(entry) = witness_set.get_mut(&eid) {
                    if entry.1 == 0 {
                        entry.0 = u_idx;
                    }
                    entry.1 += 1;
                }
            }
        }
    }

    for (ev_idx, ev_id, rt) in witness_ev_indices {
        let (owner_idx, owner_count) = witness_set.get(&ev_id).copied().unwrap_or((0, 0));
        if owner_count != 1 {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{ev_idx}/id"),
                schema_path: "/$defs/evidence".to_owned(),
                message: format!(
                    "caller-witness-v1 record `{}` must be owned by exactly one Usage (found {owner_count})",
                    ev_id.to_canonical_string()
                ),
            });
            continue;
        }
        if rt == RECORD_TYPE_TERMINAL_COVERAGE {
            let mut callers_count: i64 = 0;
            let mut initializers_count: i64 = 0;
            seen_in_usage.clear();
            for &eid in &doc.facts.usages[owner_idx].evidence {
                if seen_in_usage.insert(eid) {
                    match witness_kind_by_ev_id.get(&eid).copied() {
                        Some("caller") => callers_count += 1,
                        Some("initializer") => initializers_count += 1,
                        _ => {}
                    }
                }
            }
            let detail = &doc.facts.evidence[ev_idx].detail;
            if let Some(actual_callers) = detail.get("witnessed_callers").and_then(detail_as_i64) {
                if actual_callers != callers_count {
                    errors.push(SchemaError {
                        instance_path: format!("/evidence/{ev_idx}/detail/witnessed_callers"),
                        schema_path:
                            "/$defs/terminalCoverageRecord/properties/witnessed_callers".to_owned(),
                        message: format!(
                            "witnessed_callers ({actual_callers}) does not match owning Usage `{}` caller witness count ({callers_count})",
                            doc.facts.usages[owner_idx].id.to_canonical_string()
                        ),
                    });
                }
            }
            if let Some(actual_inits) = detail.get("witnessed_initializers").and_then(detail_as_i64)
            {
                if actual_inits != initializers_count {
                    errors.push(SchemaError {
                        instance_path: format!(
                            "/evidence/{ev_idx}/detail/witnessed_initializers"
                        ),
                        schema_path:
                            "/$defs/terminalCoverageRecord/properties/witnessed_initializers"
                                .to_owned(),
                        message: format!(
                            "witnessed_initializers ({actual_inits}) does not match owning Usage `{}` initializer witness count ({initializers_count})",
                            doc.facts.usages[owner_idx].id.to_canonical_string()
                        ),
                    });
                }
            }
        }
    }
}

/// Validates caller-witness and terminal-coverage schema invariants across `doc.facts.evidence`.
pub(super) fn check_doc_caller_witness_records(doc: &Document, errors: &mut Vec<SchemaError>) {
    if doc.facts.evidence.is_empty() {
        return;
    }

    let mut flow_kinds: Option<HashMap<FlowId, FlowRole>> = None;
    let mut witness_kind_by_ev_id: HashMap<EvidenceId, &str> = HashMap::new();
    let mut witness_ev_indices: Vec<(usize, EvidenceId, &str)> = Vec::new();

    for (i, item) in doc.facts.evidence.iter().enumerate() {
        if !is_caller_witness_detail(&item.detail) {
            continue;
        }

        if item.kind != EvidenceKind::Summary {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{i}/kind"),
                schema_path: "/$defs/evidence/allOf/0/then".to_owned(),
                message: "caller-witness-v1 evidence requires `kind == summary`".to_owned(),
            });
        }
        if item.site.is_none() {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{i}"),
                schema_path: "/$defs/evidence/allOf/0/then".to_owned(),
                message: "caller-witness-v1 evidence requires `site`".to_owned(),
            });
        }

        check_detail_hygiene_typed(&format!("/evidence/{i}/detail"), &item.detail, errors);

        let record_type = item.detail.get("record_type").and_then(DetailValue::as_str);
        if let Some(rt) = record_type {
            witness_ev_indices.push((i, item.id, rt));
        } else {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{i}/detail"),
                schema_path: CALLER_WITNESS_DETAIL_SCHEMA_PATH.to_owned(),
                message: "caller-witness-v1 detail requires `record_type`".to_owned(),
            });
            continue;
        }

        match record_type {
            Some(RECORD_TYPE_WITNESS) => check_witness_record_invariants(
                i,
                item,
                doc,
                &mut flow_kinds,
                &mut witness_kind_by_ev_id,
                errors,
            ),
            Some(RECORD_TYPE_TERMINAL_COVERAGE) => {
                check_terminal_coverage_record_invariants(i, item, errors);
            }
            _ => {
                errors.push(SchemaError {
                    instance_path: format!("/evidence/{i}/detail/record_type"),
                    schema_path: CALLER_WITNESS_DETAIL_SCHEMA_PATH.to_owned(),
                    message: "invalid `record_type` in caller-witness-v1 detail".to_owned(),
                });
            }
        }
    }

    if doc.header.kind != DocKind::Scan || witness_ev_indices.is_empty() {
        return;
    }

    check_witness_usage_ownership(doc, witness_ev_indices, &witness_kind_by_ev_id, errors);
}

/// Extracts an integer from `DetailValue::Int` or non-overflowing `DetailValue::Uint`.
fn detail_as_i64(v: &DetailValue) -> Option<i64> {
    match v {
        DetailValue::Int(n) => Some(*n),
        DetailValue::Uint(u) => i64::try_from(*u).ok(),
        _ => None,
    }
}

/// Validates schema constraints on a `caller-witness-v1` evidence `detail` map.
fn check_witness_detail_schema(
    ev_idx: usize,
    detail: &BTreeMap<String, DetailValue>,
    errors: &mut Vec<SchemaError>,
) {
    const ALLOWED: [&str; 15] = [
        "schema",
        "record_type",
        "witness_kind",
        "direction",
        "terminal_site",
        "origin_site",
        "caller_site",
        "initializer_site",
        "receiver_id",
        "callee_target",
        "path_condition",
        "proof_flow",
        "proof_sites",
        "correlated_evidence",
        "tier",
    ];
    for k in detail.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{ev_idx}/detail/{k}"),
                schema_path: "/$defs/callerWitnessRecord".to_owned(),
                message: format!("unexpected property `{k}` in callerWitnessRecord"),
            });
        }
    }
    for req in [
        "witness_kind",
        "direction",
        "terminal_site",
        "origin_site",
        "receiver_id",
        "callee_target",
    ] {
        if !detail.contains_key(req) {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{ev_idx}/detail"),
                schema_path: "/$defs/callerWitnessRecord".to_owned(),
                message: format!("missing required field `{req}`"),
            });
        }
    }
    for (field, ok) in [
        (
            "receiver_id",
            detail
                .get("receiver_id")
                .and_then(DetailValue::as_str)
                .is_some_and(|s| !s.is_empty()),
        ),
        (
            "callee_target",
            detail
                .get("callee_target")
                .and_then(DetailValue::as_str)
                .is_some_and(|s| !s.is_empty()),
        ),
        (
            "terminal_site",
            detail
                .get("terminal_site")
                .and_then(DetailValue::as_str)
                .is_some_and(|s| SiteId::parse(s).is_ok()),
        ),
        (
            "origin_site",
            detail
                .get("origin_site")
                .and_then(DetailValue::as_str)
                .is_some_and(|s| SiteId::parse(s).is_ok()),
        ),
    ] {
        if detail.contains_key(field) && !ok {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{ev_idx}/detail/{field}"),
                schema_path: format!("/$defs/callerWitnessRecord/properties/{field}"),
                message: format!("invalid `{field}`"),
            });
        }
    }
    if detail
        .get("path_condition")
        .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
    {
        errors.push(SchemaError {
            instance_path: format!("/evidence/{ev_idx}/detail/path_condition"),
            schema_path: "/$defs/callerWitnessRecord/properties/path_condition".to_owned(),
            message: "invalid `path_condition`".to_owned(),
        });
    }
    match detail.get("witness_kind").and_then(DetailValue::as_str) {
        Some("caller") => {
            if !detail
                .get("caller_site")
                .and_then(DetailValue::as_str)
                .is_some_and(|s| SiteId::parse(s).is_ok())
            {
                errors.push(SchemaError {
                    instance_path: format!("/evidence/{ev_idx}/detail"),
                    schema_path: "/$defs/callerWitnessRecord/allOf/0/then".to_owned(),
                    message: "caller witness requires valid `caller_site`".to_owned(),
                });
            }
        }
        Some("initializer") => {
            if !detail
                .get("initializer_site")
                .and_then(DetailValue::as_str)
                .is_some_and(|s| SiteId::parse(s).is_ok())
                || detail.contains_key("caller_site")
            {
                errors.push(SchemaError {
                    instance_path: format!("/evidence/{ev_idx}/detail"),
                    schema_path: "/$defs/callerWitnessRecord/allOf/1/then".to_owned(),
                    message: "initializer witness requires valid `initializer_site` without `caller_site`"
                        .to_owned(),
                });
            }
        }
        _ => {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{ev_idx}/detail/witness_kind"),
                schema_path: "/$defs/callerWitnessRecord/properties/witness_kind".to_owned(),
                message: "invalid `witness_kind`".to_owned(),
            });
        }
    }
}

/// Validates schema constraints on a `terminal-coverage` evidence `detail` map.
fn check_terminal_coverage_schema(
    ev_idx: usize,
    detail: &BTreeMap<String, DetailValue>,
    errors: &mut Vec<SchemaError>,
) {
    const ALLOWED: [&str; 8] = [
        "schema",
        "record_type",
        "terminal_site",
        "caller_set_status",
        "witnessed_callers",
        "witnessed_initializers",
        "reason",
        "budget_hits",
    ];
    for k in detail.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{ev_idx}/detail/{k}"),
                schema_path: "/$defs/terminalCoverageRecord".to_owned(),
                message: format!("unexpected property `{k}` in terminalCoverageRecord"),
            });
        }
    }
    for req in [
        "terminal_site",
        "caller_set_status",
        "witnessed_callers",
        "witnessed_initializers",
    ] {
        if !detail.contains_key(req) {
            errors.push(SchemaError {
                instance_path: format!("/evidence/{ev_idx}/detail"),
                schema_path: "/$defs/terminalCoverageRecord".to_owned(),
                message: format!("missing required field `{req}`"),
            });
        }
    }
    let status = detail
        .get("caller_set_status")
        .and_then(DetailValue::as_str);
    if status != Some("closed") && detail.get("reason").and_then(DetailValue::as_str).is_none() {
        errors.push(SchemaError {
            instance_path: format!("/evidence/{ev_idx}/detail"),
            schema_path: "/$defs/terminalCoverageRecord/allOf/0/then".to_owned(),
            message: "non-closed caller_set_status requires `reason`".to_owned(),
        });
    }
    if status == Some("none_observed")
        && (detail.get("witnessed_callers").and_then(detail_as_i64) != Some(0)
            || detail.get("witnessed_initializers").and_then(detail_as_i64) != Some(0))
    {
        errors.push(SchemaError {
            instance_path: format!("/evidence/{ev_idx}/detail"),
            schema_path: "/$defs/terminalCoverageRecord/allOf/1/then".to_owned(),
            message: "`none_observed` requires zero witnessed callers and initializers".to_owned(),
        });
    }
}
