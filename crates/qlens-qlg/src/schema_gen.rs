// Breadcrumb: crates/qlens-qlg/src/schema_gen.rs — Draft 2020-12 JSON Schema generator for QLG 1.0.
//! Generates the canonical Draft 2020-12 JSON Schema for QLG 1.0 documents from Rust types,
//! preserving compact `enum` arrays, camelCase `$defs`, witness subschemas derived from
//! `qlens_core`, and all cross-field / cardinality / pattern constraints.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{CallerSetStatus, Exposure, Operation, WitnessKind};
use schemars::generate::SchemaSettings;
use serde_json::{json, Value as JsonValue};

use crate::model::Document;

/// Canonical PascalCase-to-camelCase `$defs` renames for QLG 1.0 compatibility.
const DEF_RENAMES: &[(&str, &str)] = &[
    ("AgilityContext", "agilityContext"),
    ("Annotation", "annotation"),
    ("AnnotationId", "annotationId"),
    ("AnyEntityId", "anyEntityId"),
    ("ApiCallCoverageEntry", "apiCallCoverageEntry"),
    ("ApiCallCoverageStatus", "apiCallCoverageStatus"),
    ("ApiCallInventory", "apiCallInventory"),
    ("ApiCallRecord", "apiCall"),
    ("ApiCallRole", "apiCallRole"),
    ("Assessment", "assessment"),
    ("AssessmentId", "assessmentId"),
    ("Asset", "asset"),
    ("AssetId", "assetId"),
    ("BehaviorTestKind", "behaviorTestKind"),
    ("BehaviorTestOutcome", "behaviorTestOutcome"),
    ("Calg", "calg"),
    ("CalleeResolution", "calleeResolution"),
    ("CertId", "certId"),
    ("CertificateContextCounts", "certificateContextCounts"),
    ("CertificateContextDelta", "certificateContextDelta"),
    ("Change", "change"),
    ("Component", "component"),
    ("ComponentId", "componentId"),
    ("Confidence", "confidence"),
    ("ConfigurationAnchorKind", "configurationAnchorKind"),
    ("ConfigurationDisposition", "configurationDisposition"),
    ("ConfigurationRecord", "configurationRecord"),
    ("Date", "date"),
    ("DefaultSource", "defaultSource"),
    ("Diagnostic", "diagnostic"),
    ("Digest", "digest"),
    ("DocRef", "docRef"),
    ("Evidence", "evidence"),
    ("EvidenceId", "evidenceId"),
    ("Flow", "flow"),
    ("FlowId", "flowId"),
    ("KbProvenance", "kbProvenance"),
    ("KeyId", "keyId"),
    ("KeyOrigin", "keyOrigin"),
    ("LibId", "libId"),
    ("Metrics", "metrics"),
    ("MetricsDelta", "metricsDelta"),
    ("Operation", "operation"),
    ("Origin", "origin"),
    ("Patch", "patch"),
    ("PatchId", "patchId"),
    ("PolicyRef", "policyRef"),
    ("Position", "position"),
    ("PqAssumption", "pqAssumption"),
    ("PrerequisiteUpgrade", "prerequisiteUpgrade"),
    ("Priority", "priority"),
    ("PriorityId", "priorityId"),
    ("PriorityLevel", "priorityLevel"),
    ("ProtoId", "protoId"),
    ("Purpose", "purposeEnum"),
    ("QuantumStatus", "quantum"),
    ("Reachability", "reachability"),
    ("Remediation", "remediation"),
    ("RemediationDecision", "remediationDecision"),
    ("RemediationId", "remediationId"),
    ("RemediationOrigin", "remediationOrigin"),
    ("Scope", "scope"),
    ("SeriesEvidence", "seriesEvidence"),
    ("SeriesId", "seriesId"),
    ("SeriesStageStatus", "seriesStageStatus"),
    ("Site", "site"),
    ("SiteId", "siteId"),
    ("StageKind", "stageKind"),
    ("SubScore", "subScore"),
    ("Subject", "subject"),
    ("Tier", "tier"),
    ("ToolInfo", "tool"),
    ("UnitRange", "range01"),
    ("UnresolvedReason", "unresolvedReason"),
    ("Usage", "usage"),
    ("UsageId", "usageId"),
    ("Value", "value"),
    ("Verdict", "verdict"),
];

/// JSON pointers whose `$ref` target is inlined directly into the enclosing schema object.
const INLINE_REFS: &[&str] = &[
    "/properties/type",
    "/$defs/subject/properties/kind",
    "/$defs/subject/properties/vcs",
    "/$defs/subject/properties/vcs/properties/type",
    "/$defs/component/properties/role",
    "/$defs/component/properties/scope",
    "/$defs/component/properties/crypto_class",
    "/$defs/component/properties/pq_capability",
    "/$defs/component/properties/pq_capability/properties/status",
    "/$defs/component/properties/pq_capability/properties/upgrade",
    "/$defs/component/properties/summary_source",
    "/$defs/component/properties/algorithm_selection",
    "/$defs/asset/properties/kind",
    "/$defs/asset/allOf/0/then",
    "/$defs/asset/allOf/1/then",
    "/$defs/asset/allOf/2/then",
    "/$defs/asset/allOf/3/then",
    "/$defs/asset/allOf/4/then/allOf/0",
    "/$defs/asset/allOf/0/then/properties/nist_level",
    "/$defs/asset/allOf/1/then/properties/key_type",
    "/$defs/asset/allOf/1/then/properties/storage",
    "/$defs/asset/allOf/3/then/properties/protocol",
    "/$defs/asset/allOf/3/then/properties/role",
    "/$defs/quantum/properties/status",
    "/$defs/site/properties/origin",
    "/$defs/flow/properties/role",
    "/$defs/flow/properties/steps/items",
    "/$defs/flow/properties/steps/items/properties/kind",
    "/$defs/evidence/properties/kind",
    "/$defs/value/oneOf/1/properties/source",
    "/$defs/value/oneOf/2/properties/reason",
    "/$defs/usage/properties/operation",
    "/$defs/usage/properties/key",
    "/$defs/usage/properties/key/properties/origin",
    "/$defs/usage/properties/purpose",
    "/$defs/usage/properties/purpose/properties/for",
    "/$defs/usage/properties/exposure",
    "/$defs/usage/properties/contingent",
    "/$defs/usage/properties/contingent/properties/exposure",
    "/$defs/usage/properties/agility",
    "/$defs/usage/properties/agility/properties/binding",
    "/$defs/usage/properties/transition_posture",
    "/$defs/usage/properties/negotiation_floor",
    "/$defs/usage/properties/stored_format",
    "/$defs/usage/properties/reachability",
    "/$defs/usage/properties/origin",
    "/$defs/usage/properties/implementation",
    "/$defs/usage/properties/baseline",
    "/$defs/usage/properties/derivation/items",
    "/$defs/usage/properties/derivation/items/properties/kind",
    "/$defs/usage/properties/observations/items",
    "/$defs/priority/properties/inputs",
    "/$defs/priority/properties/inputs/properties/exposure",
    "/$defs/priority/properties/inputs/properties/reachability",
    "/$defs/priority/properties/inputs/properties/origin",
    "/$defs/remediationDecision/properties/outcome",
    "/$defs/remediationDecision/properties/verification",
    "/$defs/remediation/properties/prerequisites/items",
    "/$defs/remediation/properties/prerequisites/items/properties/upgrade",
    "/$defs/remediation/properties/safety",
    "/$defs/remediation/properties/series",
    "/$defs/patch/properties/safety",
    "/$defs/patch/properties/author",
    "/$defs/patch/properties/base",
    "/$defs/patch/properties/verification",
    "/$defs/patch/properties/verification/properties/status",
    "/$defs/patch/properties/verification/properties/behavior_tests/items",
    "/$defs/subScore/properties/status",
    "/$defs/metrics/properties/agility",
    "/$defs/metrics/properties/agility/properties/range",
    "/$defs/metrics/properties/agility/properties/reason",
    "/$defs/metrics/properties/agility/properties/weights",
    "/$defs/metrics/properties/agility/properties/scope",
    "/$defs/metrics/properties/agility/properties/sub_scores",
    "/$defs/metrics/properties/agility/properties/top_contributors/items",
    "/$defs/metrics/properties/agility/properties/top_contributors/items/properties/binding",
    "/$defs/annotation/properties/kind",
    "/$defs/annotation/properties/author",
    "/$defs/annotation/properties/attestation",
    "/$defs/diagnostic/properties/level",
    "/$defs/change/properties/change",
    "/$defs/change/properties/entity",
    "/$defs/kbProvenance/properties/layers/items",
    "/$defs/kbProvenance/properties/layers/items/properties/replaces/items",
    "/$defs/kbProvenance/properties/local/items",
    "/$defs/kbProvenance/properties/local/items/properties/kind",
];

/// Generates the Draft 2020-12 JSON Schema for [`Document`] via `schemars`.
///
/// # Panics
///
/// Panics if the generated schema cannot be converted to [`JsonValue`].
#[must_use]
pub fn generate_qlg_schema() -> JsonValue {
    let settings = SchemaSettings::draft2020_12().with(|s| {
        s.inline_subschemas = false;
    });
    let generator = settings.into_generator();
    let schema = generator.into_root_schema_for::<Document>();
    let mut root = serde_json::to_value(&schema).expect("generated QLG schema converts to JSON");

    collapse_string_const_unions(&mut root);
    strip_optional_nulls(
        &mut root,
        &[
            "MetricsDelta",
            "AgilityDelta",
            "AssessmentDelta",
            "PriorityDelta",
        ],
    );
    strip_rust_numeric_formats(&mut root);
    rename_defs(&mut root, DEF_RENAMES);
    flatten_library_asset(&mut root);
    for ptr in INLINE_REFS {
        inline_ref_at(&mut root, ptr);
    }
    inject_witness_defs(&mut root);
    apply_constraints(&mut root);
    prune_unused_defs(&mut root);
    root
}

/// Collapses `schemars` unit string enum `oneOf`/`anyOf` unions into compact `enum` arrays.
fn collapse_string_const_unions(node: &mut JsonValue) {
    let Some(obj) = node.as_object_mut() else {
        if let Some(arr) = node.as_array_mut() {
            for item in arr {
                collapse_string_const_unions(item);
            }
        }
        return;
    };

    for keyword in ["oneOf", "anyOf"] {
        let collapsed = obj
            .get(keyword)
            .and_then(JsonValue::as_array)
            .and_then(|arr| {
                if arr.is_empty() {
                    return None;
                }
                let mut values = Vec::with_capacity(arr.len());
                for branch in arr {
                    let b = branch.as_object()?;
                    if b.get("type").and_then(JsonValue::as_str) != Some("string") {
                        return None;
                    }
                    let val = b.get("const")?.as_str()?;
                    if !b
                        .keys()
                        .all(|k| matches!(k.as_str(), "type" | "const" | "description"))
                    {
                        return None;
                    }
                    values.push(JsonValue::String(val.to_owned()));
                }
                Some(values)
            });
        if let Some(values) = collapsed {
            obj.remove(keyword);
            obj.insert("enum".to_owned(), JsonValue::Array(values));
            break;
        }
    }

    for value in obj.values_mut() {
        collapse_string_const_unions(value);
    }
}

/// Removes `null` branches generated for optional fields while keeping nullable defs intact.
fn strip_optional_nulls(node: &mut JsonValue, skip_defs: &[&str]) {
    let Some(obj) = node.as_object_mut() else {
        if let Some(arr) = node.as_array_mut() {
            for item in arr {
                strip_optional_nulls(item, skip_defs);
            }
        }
        return;
    };

    if let Some(JsonValue::Array(types)) = obj.get_mut("type") {
        types.retain(|t| t.as_str() != Some("null"));
        if types.len() == 1 {
            if let Some(single) = types.pop() {
                obj.insert("type".to_owned(), single);
            }
        }
    }

    if let Some(JsonValue::Array(variants)) = obj.get_mut("enum") {
        if variants.iter().any(|v| !v.is_null()) {
            variants.retain(|v| !v.is_null());
        }
    }

    let simplified = obj.get_mut("anyOf").and_then(|any_of| {
        if let JsonValue::Array(items) = any_of {
            let non_null: Vec<JsonValue> = items
                .iter()
                .filter(|item| !is_null_schema(item))
                .cloned()
                .collect();
            if non_null.len() == 1 && non_null.len() < items.len() {
                return Some(non_null.into_iter().next().expect("len checked"));
            }
        }
        None
    });
    if let Some(JsonValue::Object(inner)) = simplified {
        obj.remove("anyOf");
        for (k, v) in inner {
            obj.entry(k).or_insert(v);
        }
    }

    for (k, v) in obj.iter_mut() {
        if k == "$defs" {
            if let Some(defs) = v.as_object_mut() {
                for (def_name, def_schema) in defs.iter_mut() {
                    if !skip_defs.contains(&def_name.as_str()) {
                        strip_optional_nulls(def_schema, skip_defs);
                    }
                }
            }
        } else {
            strip_optional_nulls(v, skip_defs);
        }
    }
}

/// Returns `true` when `schema` is strictly `{"type": "null"}`.
fn is_null_schema(schema: &JsonValue) -> bool {
    schema
        .as_object()
        .is_some_and(|map| map.len() == 1 && map.get("type") == Some(&json!("null")))
}

/// Drops Rust-width numeric `format` annotations while preserving standard JSON Schema formats.
fn strip_rust_numeric_formats(node: &mut JsonValue) {
    match node {
        JsonValue::Object(map) => {
            if let Some(fmt) = map.get("format").and_then(JsonValue::as_str) {
                if matches!(
                    fmt,
                    "int8"
                        | "int16"
                        | "int32"
                        | "int64"
                        | "int128"
                        | "isize"
                        | "uint"
                        | "uint8"
                        | "uint16"
                        | "uint32"
                        | "uint64"
                        | "uint128"
                        | "usize"
                        | "float"
                        | "double"
                ) {
                    map.remove("format");
                }
            }
            for value in map.values_mut() {
                strip_rust_numeric_formats(value);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                strip_rust_numeric_formats(item);
            }
        }
        _ => {}
    }
}

/// Renames `$defs` entries and rewrites matching `#/$defs/...` references throughout `root`.
fn rename_defs(root: &mut JsonValue, renames: &[(&str, &str)]) {
    let mapping: BTreeMap<&str, &str> = renames.iter().copied().collect();
    if let Some(defs) = root.get_mut("$defs").and_then(JsonValue::as_object_mut) {
        let old_defs = std::mem::take(defs);
        for (name, schema) in old_defs {
            let next = mapping.get(name.as_str()).copied().unwrap_or(name.as_str());
            defs.insert(next.to_owned(), schema);
        }
    }
    rewrite_refs(root, &mapping);
}

/// Recursively rewrites `#/$defs/<old>` references according to `mapping`.
fn rewrite_refs(node: &mut JsonValue, mapping: &BTreeMap<&str, &str>) {
    match node {
        JsonValue::Object(map) => {
            if let Some(JsonValue::String(reference)) = map.get_mut("$ref") {
                if let Some(name) = reference.strip_prefix("#/$defs/") {
                    if let Some(next) = mapping.get(name) {
                        *reference = format!("#/$defs/{next}");
                    }
                }
            }
            for value in map.values_mut() {
                rewrite_refs(value, mapping);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                rewrite_refs(item, mapping);
            }
        }
        _ => {}
    }
}

/// Flattens `asset.allOf[4].then` from nested `allOf` into a single `then` object with `subkind`.
fn flatten_library_asset(root: &mut JsonValue) {
    inline_ref_at(root, "/$defs/asset/allOf/4/then/allOf/0");
    let Some(then_obj) = root
        .pointer_mut("/$defs/asset/allOf/4/then")
        .and_then(JsonValue::as_object_mut)
    else {
        return;
    };
    let Some(JsonValue::Array(branches)) = then_obj.remove("allOf") else {
        return;
    };
    let mut merged_props = serde_json::Map::new();
    let mut merged_req = Vec::new();
    for branch in branches {
        if let Some(obj) = branch.as_object() {
            if let Some(props) = obj.get("properties").and_then(JsonValue::as_object) {
                for (k, v) in props {
                    merged_props.insert(k.clone(), v.clone());
                }
            }
            if let Some(req) = obj.get("required").and_then(JsonValue::as_array) {
                for item in req {
                    if !merged_req.contains(item) {
                        merged_req.push(item.clone());
                    }
                }
            }
            for (k, v) in obj {
                if k != "properties" && k != "required" {
                    then_obj.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
    }
    then_obj.insert("required".to_owned(), JsonValue::Array(merged_req));
    then_obj.insert("properties".to_owned(), JsonValue::Object(merged_props));
}

/// Replaces a `$ref` object at `pointer` with a clone of its `$defs` target, preserving siblings.
fn inline_ref_at(root: &mut JsonValue, pointer: &str) {
    let target_name = root
        .pointer(pointer)
        .and_then(|v| v.get("$ref"))
        .and_then(JsonValue::as_str)
        .and_then(|r| r.strip_prefix("#/$defs/"))
        .map(str::to_owned);
    let Some(name) = target_name else {
        return;
    };
    let Some(target) = root
        .pointer(&format!("/$defs/{name}"))
        .and_then(JsonValue::as_object)
        .cloned()
    else {
        return;
    };
    if let Some(slot) = root.pointer_mut(pointer).and_then(JsonValue::as_object_mut) {
        slot.remove("$ref");
        for (k, v) in target {
            slot.entry(k).or_insert(v);
        }
    }
}

/// Sets `key = value` on the JSON object at `pointer` when that object exists.
fn set_at(root: &mut JsonValue, pointer: &str, key: &str, value: JsonValue) {
    if let Some(obj) = root.pointer_mut(pointer).and_then(JsonValue::as_object_mut) {
        obj.insert(key.to_owned(), value);
    }
}

/// Marks a string schema or array-item schema as non-empty (`minLength: 1`).
fn require_nonempty_str(root: &mut JsonValue, pointer: &str) {
    set_at(root, pointer, "minLength", json!(1));
}

/// Marks an array schema as non-empty (`minItems: 1`).
fn require_nonempty_array(root: &mut JsonValue, pointer: &str) {
    set_at(root, pointer, "minItems", json!(1));
}

/// Injects `qlens-core` witness subschemas directly from typed enum definitions.
fn inject_witness_defs(root: &mut JsonValue) {
    let witness_kinds: Vec<&str> = WitnessKind::ALL
        .iter()
        .copied()
        .map(WitnessKind::as_str)
        .collect();
    let caller_statuses: Vec<&str> = CallerSetStatus::RECORDED
        .iter()
        .copied()
        .map(CallerSetStatus::as_str)
        .collect();
    let directions: Vec<&str> = Operation::ALL
        .iter()
        .copied()
        .filter(|op| op.is_known())
        .map(Operation::as_str)
        .collect();

    let Some(defs) = root.get_mut("$defs").and_then(JsonValue::as_object_mut) else {
        return;
    };
    defs.insert(
        "b32id".to_owned(),
        json!({ "type": "string", "pattern": "^[a-z2-7]{26}$" }),
    );
    defs.insert("witnessKind".to_owned(), json!({ "enum": witness_kinds }));
    defs.insert(
        "callerSetStatus".to_owned(),
        json!({ "enum": caller_statuses }),
    );
    defs.insert("witnessDirection".to_owned(), json!({ "enum": directions }));
    defs.insert(
        "callerWitnessRecord".to_owned(),
        json!({
            "type": "object",
            "required": [
                "schema", "record_type", "witness_kind", "direction",
                "terminal_site", "origin_site", "receiver_id", "callee_target"
            ],
            "additionalProperties": false,
            "properties": {
                "schema": { "const": qlens_core::CALLER_WITNESS_SCHEMA_V1 },
                "record_type": { "const": qlens_core::RECORD_TYPE_WITNESS },
                "witness_kind": { "$ref": "#/$defs/witnessKind" },
                "direction": { "$ref": "#/$defs/witnessDirection" },
                "terminal_site": { "$ref": "#/$defs/siteId" },
                "origin_site": { "$ref": "#/$defs/siteId" },
                "caller_site": { "$ref": "#/$defs/siteId" },
                "initializer_site": { "$ref": "#/$defs/siteId" },
                "receiver_id": { "type": "string", "minLength": 1 },
                "callee_target": { "type": "string", "minLength": 1 },
                "path_condition": { "type": "string", "minLength": 1 },
                "proof_flow": { "$ref": "#/$defs/flowId" },
                "proof_sites": {
                    "type": "array",
                    "items": { "$ref": "#/$defs/siteId" }
                },
                "correlated_evidence": {
                    "type": "array",
                    "items": { "$ref": "#/$defs/evidenceId" }
                },
                "tier": { "$ref": "#/$defs/tier" }
            },
            "allOf": [
                {
                    "if": { "properties": { "witness_kind": { "const": "caller" } } },
                    "then": { "required": ["caller_site"] }
                },
                {
                    "if": { "properties": { "witness_kind": { "const": "initializer" } } },
                    "then": {
                        "required": ["initializer_site"],
                        "not": { "required": ["caller_site"] }
                    }
                }
            ]
        }),
    );
    defs.insert(
        "terminalCoverageRecord".to_owned(),
        json!({
            "type": "object",
            "required": [
                "schema", "record_type", "terminal_site",
                "caller_set_status", "witnessed_callers", "witnessed_initializers"
            ],
            "additionalProperties": false,
            "properties": {
                "schema": { "const": qlens_core::CALLER_WITNESS_SCHEMA_V1 },
                "record_type": { "const": qlens_core::RECORD_TYPE_TERMINAL_COVERAGE },
                "terminal_site": { "$ref": "#/$defs/siteId" },
                "caller_set_status": { "$ref": "#/$defs/callerSetStatus" },
                "witnessed_callers": { "type": "integer", "minimum": 0 },
                "witnessed_initializers": { "type": "integer", "minimum": 0 },
                "reason": {
                    "type": "string",
                    "minLength": 1,
                    "pattern": "^[^;\\s]([^;]*[^;\\s])?(; [^;\\s]([^;]*[^;\\s])?)*$"
                },
                "budget_hits": { "type": "integer", "minimum": 0 }
            },
            "allOf": [
                {
                    "if": {
                        "not": {
                            "properties": { "caller_set_status": { "const": "closed" } }
                        }
                    },
                    "then": { "required": ["reason"] }
                },
                {
                    "if": {
                        "properties": { "caller_set_status": { "const": "none_observed" } }
                    },
                    "then": {
                        "properties": {
                            "witnessed_callers": { "const": 0 },
                            "witnessed_initializers": { "const": 0 }
                        }
                    }
                }
            ]
        }),
    );
    defs.insert(
        "callerWitnessDetail".to_owned(),
        json!({
            "oneOf": [
                { "$ref": "#/$defs/callerWitnessRecord" },
                { "$ref": "#/$defs/terminalCoverageRecord" }
            ]
        }),
    );
}

/// Applies all cardinality, uniqueness, pattern, length, numeric, and cross-field constraints.
fn apply_constraints(root: &mut JsonValue) {
    restore_nullable_fields(root);
    apply_cardinality_and_uniqueness_constraints(root);
    apply_string_and_numeric_constraints(root);
    apply_core_cross_field_constraints(root);
    apply_remediation_cross_field_constraints(root);
    apply_patch_constraints(root);
}

/// Restores nullable types where `null` carries semantic meaning.
fn restore_nullable_fields(root: &mut JsonValue) {
    set_at(
        root,
        "/$defs/metrics/properties/agility/properties/score",
        "type",
        json!(["number", "null"]),
    );
    set_at(
        root,
        "/$defs/metrics/properties/agility",
        "required",
        json!(["method", "score", "weights", "scope", "sub_scores"]),
    );
    if let Some(alg_field) = root.pointer_mut("/$defs/asset/allOf/1/then/properties/algorithm") {
        *alg_field = json!({ "anyOf": [{ "$ref": "#/$defs/calg" }, { "type": "null" }] });
    }
    if let Some(deadline) =
        root.pointer_mut("/$defs/priority/properties/inputs/properties/earliest_deadline")
    {
        let mut inner = deadline.clone();
        if let Some(obj) = inner.as_object_mut() {
            obj.remove("description");
            obj.remove("default");
        }
        *deadline = json!({ "anyOf": [inner, { "type": "null" }] });
    }
    if let Some(inv_status) = root.pointer_mut("/$defs/agilityContext/properties/inventory_status")
    {
        *inv_status =
            json!({ "anyOf": [{ "$ref": "#/$defs/apiCallCoverageStatus" }, { "type": "null" }] });
    }
}

/// Applies `minItems` and `uniqueItems` constraints across QLG array fields.
fn apply_cardinality_and_uniqueness_constraints(root: &mut JsonValue) {
    for ptr in [
        "/$defs/subject/properties/parts",
        "/$defs/flow/properties/steps",
        "/$defs/usage/properties/derivation",
        "/$defs/usage/properties/evidence",
        "/$defs/priority/properties/unknowns",
        "/$defs/remediation/properties/usages",
        "/$defs/remediation/properties/series/properties/stages",
        "/$defs/patch/properties/targets",
        "/$defs/patch/properties/base/properties/files",
        "/$defs/patch/properties/edits",
    ] {
        require_nonempty_array(root, ptr);
    }
    for ptr in [
        "/$defs/kbProvenance/properties/layers/items/properties/replaces",
        "/$defs/configurationRecord/properties/member_sites",
        "/$defs/usage/properties/call_sites",
        "/$defs/assessment/properties/rule_recipes",
        "/$defs/remediationDecision/properties/source_sites",
        "/$defs/remediationDecision/properties/evidence",
        "/$defs/remediationDecision/properties/patches",
    ] {
        set_at(root, ptr, "uniqueItems", json!(true));
    }
    set_at(
        root,
        "/$defs/quantum/properties/pq_assumptions/items",
        "minItems",
        json!(1),
    );
}

/// Applies non-empty string, regex pattern, nested callee-resolution, enum, and minimum constraints.
fn apply_string_and_numeric_constraints(root: &mut JsonValue) {
    for ptr in [
        "/$defs/kbProvenance/properties/layers/items/properties/replaces/items/properties/kind",
        "/$defs/kbProvenance/properties/layers/items/properties/replaces/items/properties/id",
        "/$defs/apiCallInventory/properties/protocol_version",
        "/$defs/priority/properties/rule",
        "/$defs/remediationDecision/properties/reason",
        "/$defs/remediationDecision/properties/next_action",
        "/$defs/patch/properties/verification/properties/behavior_tests/items/properties/name",
        "/$defs/annotation/properties/rule",
        "/$defs/annotation/properties/attestation/properties/value",
    ] {
        require_nonempty_str(root, ptr);
    }
    set_at(
        root,
        "/$defs/kbProvenance/properties/layers/items/properties/namespace",
        "pattern",
        json!(r"^[a-z][a-z0-9.-]{0,127}$"),
    );
    set_at(
        root,
        "/$defs/usage/properties/observations/items/properties/id",
        "pattern",
        json!(r"^[a-z_]+$"),
    );
    set_at(
        root,
        "/$defs/priority/properties/method",
        "pattern",
        json!(r"^priority@[0-9]+$"),
    );
    set_at(
        root,
        "/$defs/patch/properties/diff",
        "pattern",
        json!(r"^--- "),
    );
    set_at(
        root,
        "/$defs/metrics/properties/agility/properties/method",
        "pattern",
        json!(r"^agility@[0-9]+$"),
    );
    set_at(
        root,
        "/$defs/agilityContext/properties/method",
        "pattern",
        json!(r"^agility-context@[0-9]+$"),
    );
    set_at(
        root,
        "/$defs/change/properties/fields/items",
        "pattern",
        json!(r"^(/[^/]*)+$"),
    );

    // Nested tagged CalleeResolution constraints.
    set_at(
        root,
        "/$defs/calleeResolution/oneOf/0/properties/callee",
        "minLength",
        json!(1),
    );
    set_at(
        root,
        "/$defs/calleeResolution/oneOf/1/properties/candidates",
        "minItems",
        json!(1),
    );
    set_at(
        root,
        "/$defs/calleeResolution/oneOf/1/properties/candidates/items",
        "minLength",
        json!(1),
    );

    // Contingent quantum exposure cannot be `not_exposed`.
    set_at(
        root,
        "/$defs/usage/properties/contingent/properties/exposure",
        "enum",
        json!([
            Exposure::Hndl.as_str(),
            Exposure::ForgeryFuture.as_str(),
            Exposure::Unknown.as_str()
        ]),
    );

    // Minimum bounds on key/library assets.
    set_at(
        root,
        "/$defs/asset/allOf/1/then/properties/size",
        "minimum",
        json!(1),
    );
    set_at(
        root,
        "/$defs/asset/allOf/4/then/properties/blast_radius",
        "minimum",
        json!(1),
    );
}

/// Applies cross-field conditional constraints on `subject`, `configurationRecord`, `evidence`, and `priority`.
fn apply_core_cross_field_constraints(root: &mut JsonValue) {
    set_at(
        root,
        "/$defs/subject",
        "allOf",
        json!([
            {
                "if": { "properties": { "kind": { "const": "image" } } },
                "then": { "required": ["image"] }
            },
            {
                "if": { "properties": { "kind": { "const": "composite" } } },
                "then": { "required": ["parts"] }
            }
        ]),
    );
    if let Some(cfg) = root
        .pointer_mut("/$defs/configurationRecord")
        .and_then(JsonValue::as_object_mut)
    {
        cfg.insert(
            "if".to_owned(),
            json!({
                "properties": { "anchor_kind": { "const": "composite_literal" } },
                "required": ["anchor_kind"]
            }),
        );
        cfg.insert("then".to_owned(), json!({}));
        cfg.insert(
            "else".to_owned(),
            json!({ "properties": { "member_sites": { "minItems": 1 } } }),
        );
    }
    set_at(
        root,
        "/$defs/evidence",
        "allOf",
        json!([
            {
                "if": {
                    "required": ["detail"],
                    "properties": {
                        "detail": {
                            "type": "object",
                            "required": ["schema"],
                            "properties": {
                                "schema": { "const": qlens_core::CALLER_WITNESS_SCHEMA_V1 }
                            }
                        }
                    }
                },
                "then": {
                    "required": ["site", "detail"],
                    "properties": {
                        "kind": { "const": "summary" },
                        "site": { "$ref": "#/$defs/siteId" },
                        "detail": { "$ref": "#/$defs/callerWitnessDetail" }
                    }
                }
            }
        ]),
    );
    if let Some(pri) = root
        .pointer_mut("/$defs/priority")
        .and_then(JsonValue::as_object_mut)
    {
        pri.insert(
            "if".to_owned(),
            json!({ "properties": { "uncertain": { "const": true } } }),
        );
        pri.insert(
            "then".to_owned(),
            json!({ "required": ["unknowns", "alternative"] }),
        );
        pri.insert(
            "else".to_owned(),
            json!({
                "not": {
                    "anyOf": [
                        { "required": ["unknowns"] },
                        { "required": ["alternative"] }
                    ]
                }
            }),
        );
    }
}

/// Applies cross-field conditional constraints on remediation, metrics, and annotation records.
fn apply_remediation_cross_field_constraints(root: &mut JsonValue) {
    if let Some(dec) = root
        .pointer_mut("/$defs/remediationDecision")
        .and_then(JsonValue::as_object_mut)
    {
        dec.insert(
            "if".to_owned(),
            json!({
                "properties": { "patches": { "minItems": 1 } },
                "required": ["patches"]
            }),
        );
        dec.insert(
            "then".to_owned(),
            json!({ "properties": { "verification": { "const": "passed" } } }),
        );
    }
    if let Some(rem) = root
        .pointer_mut("/$defs/remediation")
        .and_then(JsonValue::as_object_mut)
    {
        rem.insert(
            "if".to_owned(),
            json!({
                "properties": { "safety": { "const": "data_migration" } },
                "not": { "required": ["series"] }
            }),
        );
        rem.insert(
            "then".to_owned(),
            json!({ "properties": { "patches": { "type": "array", "maxItems": 0 } } }),
        );
    }
    if let Some(sub) = root
        .pointer_mut("/$defs/subScore")
        .and_then(JsonValue::as_object_mut)
    {
        sub.insert(
            "if".to_owned(),
            json!({ "properties": { "status": { "const": "computed" } } }),
        );
        sub.insert(
            "then".to_owned(),
            json!({ "required": ["value", "range", "count"] }),
        );
        sub.insert(
            "else".to_owned(),
            json!({
                "not": {
                    "anyOf": [
                        { "required": ["value"] },
                        { "required": ["range"] }
                    ]
                }
            }),
        );
    }
    if let Some(agility) = root
        .pointer_mut("/$defs/metrics/properties/agility")
        .and_then(JsonValue::as_object_mut)
    {
        agility.insert(
            "if".to_owned(),
            json!({ "properties": { "score": { "type": "null" } } }),
        );
        agility.insert(
            "then".to_owned(),
            json!({ "required": ["reason"], "not": { "required": ["range"] } }),
        );
        agility.insert("else".to_owned(), json!({ "required": ["range"] }));
    }
    set_at(
        root,
        "/$defs/annotation",
        "allOf",
        json!([
            {
                "if": { "properties": { "kind": { "const": "suppression" } } },
                "then": { "properties": { "body": { "type": "string", "minLength": 10 } } }
            },
            {
                "if": { "properties": { "kind": { "const": "attestation" } } },
                "then": {
                    "required": ["attestation"],
                    "properties": {
                        "subject": { "$ref": "#/$defs/seriesId" },
                        "author": {
                            "type": "object",
                            "properties": { "type": { "const": "human" } }
                        }
                    }
                }
            },
            {
                "if": {
                    "properties": {
                        "kind": { "const": "attestation" },
                        "attestation": {
                            "type": "object",
                            "properties": { "evidence": { "const": "no_legacy_writes_since" } }
                        }
                    }
                },
                "then": {
                    "properties": {
                        "attestation": {
                            "required": ["value"],
                            "properties": { "value": { "type": "string", "format": "date-time" } }
                        }
                    }
                }
            }
        ]),
    );
}

/// Applies cross-field conditional constraints on `$defs/patch`.
fn apply_patch_constraints(root: &mut JsonValue) {
    set_at(
        root,
        "/$defs/patch",
        "allOf",
        json!([
            {
                "if": {
                    "properties": {
                        "author": {
                            "type": "object",
                            "properties": { "type": { "const": "llm" } }
                        }
                    }
                },
                "then": { "properties": { "safety": { "const": "interop_change" } } }
            },
            {
                "if": { "properties": { "safety": { "const": "data_migration" } } },
                "then": { "required": ["series"] }
            },
            {
                "if": { "required": ["series"] },
                "then": { "properties": { "safety": { "const": "data_migration" } } }
            },
            {
                "if": {
                    "properties": {
                        "verification": {
                            "type": "object",
                            "properties": { "status": { "const": "passed" } }
                        }
                    }
                },
                "then": {
                    "properties": {
                        "verification": {
                            "type": "object",
                            "required": ["rescan"],
                            "properties": {
                                "rescan": {
                                    "type": "object",
                                    "properties": {
                                        "new_findings": { "type": "array", "maxItems": 0 },
                                        "worsened": { "type": "array", "maxItems": 0 }
                                    }
                                },
                                "behavior_tests": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": { "outcome": { "const": "passed" } }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            {
                "if": {
                    "allOf": [
                        {
                            "properties": {
                                "verification": {
                                    "type": "object",
                                    "properties": { "status": { "const": "passed" } }
                                }
                            }
                        },
                        {
                            "not": {
                                "required": ["series"],
                                "properties": {
                                    "series": {
                                        "type": "object",
                                        "required": ["kind"],
                                        "properties": { "kind": { "const": "dual_read" } }
                                    }
                                }
                            }
                        }
                    ]
                },
                "then": {
                    "properties": {
                        "verification": {
                            "type": "object",
                            "properties": {
                                "rescan": {
                                    "type": "object",
                                    "properties": {
                                        "fixed_usages": { "type": "array", "minItems": 1 }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        ]),
    );
}

/// Removes `$defs` entries no longer reachable from the root schema or retained entrypoints.
fn prune_unused_defs(root: &mut JsonValue) {
    let mut reachable = BTreeSet::new();
    let mut queue = Vec::new();
    if let Some(obj) = root.as_object() {
        for (k, v) in obj {
            if k != "$defs" {
                collect_refs(v, &mut queue);
            }
        }
    }
    for pinned in [
        "b32id",
        "calleeResolution",
        "callerWitnessDetail",
        "callerWitnessRecord",
        "terminalCoverageRecord",
        "callerSetStatus",
        "witnessDirection",
        "witnessKind",
        "apiCallRole",
        "configurationAnchorKind",
        "configurationDisposition",
        "apiCallCoverageStatus",
        "pqAssumption",
        "stageKind",
        "seriesEvidence",
        "seriesStageStatus",
        "behaviorTestKind",
        "behaviorTestOutcome",
        "purposeEnum",
    ] {
        queue.push(pinned.to_owned());
    }
    while let Some(name) = queue.pop() {
        if reachable.insert(name.clone()) {
            if let Some(def) = root.pointer(&format!("/$defs/{name}")) {
                collect_refs(def, &mut queue);
            }
        }
    }
    if let Some(defs) = root.get_mut("$defs").and_then(JsonValue::as_object_mut) {
        defs.retain(|name, _| reachable.contains(name));
    }
}

/// Collects all local `#/$defs/<name>` targets referenced anywhere under `node`.
fn collect_refs(node: &JsonValue, out: &mut Vec<String>) {
    match node {
        JsonValue::Object(map) => {
            if let Some(name) = map
                .get("$ref")
                .and_then(JsonValue::as_str)
                .and_then(|r| r.strip_prefix("#/$defs/"))
            {
                out.push(name.to_owned());
            }
            for value in map.values() {
                collect_refs(value, out);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                collect_refs(item, out);
            }
        }
        _ => {}
    }
}
