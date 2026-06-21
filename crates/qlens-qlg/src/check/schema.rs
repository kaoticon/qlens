// Breadcrumb: crates/qlens-qlg/src/check/schema.rs — Unified structural and semantic validation for typed QLG documents.
//! Direct validation of QLG 1.0 structural rules, canonical `calg` syntax, and semantic invariants.

use std::collections::HashSet;

use qlens_core::{
    Calg, CalleeResolution, ConfigurationAnchorKind, SeriesEvidence, SubjectKind, Value,
};

use crate::model::{
    AnnotationAuthor, AnnotationKind, AnyEntityId, Asset, DocKind, Document, PatchAuthor,
    PatchSafety, VerificationStatus,
};

use super::witness::{
    check_doc_caller_witness_records, push_stage_number_error, push_stage_order_error,
    STAGE_ORDER_SCHEMA_PATH,
};
use super::{has_duplicates_copy, SchemaError};

/// Appends a [`SchemaError`] when `calg` fails syntax validation, lazily formatting `make_ptr`.
fn push_calg_err(calg: &Calg, errors: &mut Vec<SchemaError>, make_ptr: impl FnOnce() -> String) {
    if Calg::parse(&calg.to_canonical()).is_err() {
        errors.push(SchemaError {
            instance_path: make_ptr(),
            schema_path: "/$defs/calg".to_owned(),
            message: format!("non-canonical calg identifier `{calg}`"),
        });
    }
}

/// Validates that a QLG extension key uses reverse-DNS dot-separated segments.
fn is_valid_extension_key(key: &str) -> bool {
    let mut parts = key.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let is_seg = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    };
    if !is_seg(first) {
        return false;
    }
    let mut count = 1usize;
    for part in parts {
        if !is_seg(part) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Validates QLG 1.0 structural rules, patterns, and numeric bounds on `doc`.
pub(super) fn check_doc_schema_and_semantics(doc: &Document, errors: &mut Vec<SchemaError>) {
    if !doc.header.qlg.is_compatible_with(1) {
        errors.push(SchemaError {
            instance_path: "/qlg".to_owned(),
            schema_path: "/properties/qlg".to_owned(),
            message: format!("unsupported QLG major version `{}`", doc.header.qlg),
        });
    }
    if doc.header.kind == DocKind::Scan && doc.header.scope.is_none() {
        errors.push(SchemaError {
            instance_path: String::new(),
            schema_path: "/allOf/0/then".to_owned(),
            message: "`scope` is required for `scan` documents".to_owned(),
        });
    }
    if doc.header.kind == DocKind::Assessment && doc.header.facts_ref.is_none() {
        errors.push(SchemaError {
            instance_path: String::new(),
            schema_path: "/allOf/1/then".to_owned(),
            message: "`facts_ref` is required for `assessment` documents".to_owned(),
        });
    }
    if doc.header.kind == DocKind::Diff && (doc.base.is_none() || doc.head.is_none()) {
        errors.push(SchemaError {
            instance_path: String::new(),
            schema_path: "/allOf/2/then".to_owned(),
            message: "`base` and `head` are required for `diff` documents".to_owned(),
        });
    }
    if let Some(ref scope) = doc.header.scope {
        if let Some(ref inv) = scope.api_call_inventory {
            if inv.protocol_version.as_deref().is_some_and(str::is_empty) {
                errors.push(SchemaError {
                    instance_path: "/scope/api_call_inventory/protocol_version".to_owned(),
                    schema_path: "/$defs/apiCallInventory/properties/protocol_version".to_owned(),
                    message: "protocol_version must not be empty".to_owned(),
                });
            }
        }
    }
    if doc.header.subject.kind == SubjectKind::Image && doc.header.subject.image.is_none() {
        errors.push(SchemaError {
            instance_path: "/subject".to_owned(),
            schema_path: "/$defs/subject/allOf/0/then".to_owned(),
            message: "`image` is required when `subject.kind == \"image\"`".to_owned(),
        });
    }
    if doc.header.subject.kind == SubjectKind::Composite && doc.header.subject.parts.is_empty() {
        errors.push(SchemaError {
            instance_path: "/subject".to_owned(),
            schema_path: "/$defs/subject/allOf/1/then".to_owned(),
            message: "`parts` with minItems=1 is required when `subject.kind == \"composite\"`"
                .to_owned(),
        });
    }

    if let Err(error) = crate::analysis::check(doc) {
        errors.push(crate::analysis::schema_error(&error));
    }

    for k in doc.extensions.keys() {
        if !is_valid_extension_key(k) {
            errors.push(SchemaError {
                instance_path: format!("/extensions/{k}"),
                schema_path: "/properties/extensions/propertyNames".to_owned(),
                message: format!("invalid extension namespace key `{k}`"),
            });
        }
    }

    let is_overlay = doc.header.kind == DocKind::Assessment;
    if !is_overlay {
        check_facts_semantics(doc, errors);
    }
    check_judgments_semantics(doc, errors);
    check_annotations_semantics(doc, errors);
}

/// Validates asset, site, flow, usage, and witness semantic invariants for non-overlay documents.
fn check_facts_semantics(doc: &Document, errors: &mut Vec<SchemaError>) {
    for (i, asset) in doc.facts.assets.iter().enumerate() {
        match asset {
            Asset::Algorithm(a) => {
                push_calg_err(&a.id, errors, || format!("/assets/{i}/id"));
            }
            Asset::Key(k) => {
                if let Some(alg) = &k.algorithm {
                    push_calg_err(alg, errors, || format!("/assets/{i}/algorithm"));
                }
            }
            Asset::Certificate(c) => {
                push_calg_err(&c.signature_algorithm, errors, || {
                    format!("/assets/{i}/signature_algorithm")
                });
            }
            Asset::Protocol(_) | Asset::Library(_) => {}
        }
    }

    for (i, site) in doc.facts.sites.iter().enumerate() {
        if let Some(ref call) = site.api_call {
            match &call.resolution {
                CalleeResolution::Resolved { callee } => {
                    if callee.is_empty() {
                        errors.push(SchemaError {
                            instance_path: format!("/sites/{i}/api_call/resolution/callee"),
                            schema_path: "/$defs/calleeResolution".to_owned(),
                            message: "resolved api_call requires non-empty `callee`".to_owned(),
                        });
                    }
                }
                CalleeResolution::CandidateSet { candidates } => {
                    if candidates.is_empty() || candidates.iter().any(String::is_empty) {
                        errors.push(SchemaError {
                            instance_path: format!("/sites/{i}/api_call/resolution/candidates"),
                            schema_path: "/$defs/calleeResolution".to_owned(),
                            message: "candidate_set api_call requires non-empty `candidates` items"
                                .to_owned(),
                        });
                    }
                }
                CalleeResolution::Unresolved { .. } => {}
            }
        }
        for (cfg_idx, cfg) in site.configurations.iter().enumerate() {
            if cfg.anchor_kind == ConfigurationAnchorKind::CompositeLiteral {
                if site.api_call.is_some() {
                    errors.push(SchemaError {
                        instance_path: format!("/sites/{i}/api_call"),
                        schema_path: "/$defs/configurationRecord/properties/anchor_kind"
                            .to_owned(),
                        message: "composite_literal configuration anchor site must not emit synthetic `site.api_call`"
                            .to_owned(),
                    });
                }
                if cfg.member_sites.contains(&site.id) {
                    errors.push(SchemaError {
                        instance_path: format!(
                            "/sites/{i}/configurations/{cfg_idx}/member_sites"
                        ),
                        schema_path: "/$defs/configurationRecord/properties/member_sites"
                            .to_owned(),
                        message: "composite_literal configuration `member_sites` must not include its own non-call anchor site"
                            .to_owned(),
                    });
                }
            } else if cfg.member_sites.is_empty() {
                errors.push(SchemaError {
                    instance_path: format!("/sites/{i}/configurations/{cfg_idx}/member_sites"),
                    schema_path: "/$defs/configurationRecord/properties/member_sites".to_owned(),
                    message: "configuration `member_sites` must not be empty".to_owned(),
                });
            }
            if let Some(ref alg) = cfg.algorithm {
                check_value_calgs(alg, errors, || {
                    format!("/sites/{i}/configurations/{cfg_idx}/algorithm")
                });
            }
        }
        if let Some(hl) = site.excerpt_highlight {
            if hl.start >= hl.end || hl.end == 0 {
                errors.push(SchemaError {
                    instance_path: format!("/sites/{i}/excerpt_highlight"),
                    schema_path: "/$defs/site/properties/excerpt_highlight".to_owned(),
                    message: "invalid `excerpt_highlight` span".to_owned(),
                });
            }
        }
    }

    for (i, flow) in doc.facts.flows.iter().enumerate() {
        if flow.steps.is_empty() {
            errors.push(SchemaError {
                instance_path: format!("/flows/{i}/steps"),
                schema_path: "/$defs/flow/properties/steps".to_owned(),
                message: "flow `steps` must contain at least one step".to_owned(),
            });
        }
    }

    for (i, usage) in doc.facts.usages.iter().enumerate() {
        check_value_calgs(&usage.algorithm, errors, || {
            format!("/usages/{i}/algorithm")
        });
        if usage.derivation.is_empty() {
            errors.push(SchemaError {
                instance_path: format!("/usages/{i}/derivation"),
                schema_path: "/$defs/usage/properties/derivation".to_owned(),
                message: "usage `derivation` must not be empty".to_owned(),
            });
        }
        if usage.evidence.is_empty() {
            errors.push(SchemaError {
                instance_path: format!("/usages/{i}/evidence"),
                schema_path: "/$defs/usage/properties/evidence".to_owned(),
                message: "usage `evidence` must not be empty".to_owned(),
            });
        }
    }

    check_doc_caller_witness_records(doc, errors);
}

/// Validates assessment subject, recipe uniqueness, and embedded decision invariants.
fn check_assessments_semantics(doc: &Document, errors: &mut Vec<SchemaError>) {
    for (idx, item) in doc.judgments.assessments.iter().enumerate() {
        if matches!(item.subject, AnyEntityId::Series(_)) {
            errors.push(SchemaError {
                instance_path: format!("/assessments/{idx}/subject"),
                schema_path: "/$defs/assessment/properties/subject".to_owned(),
                message: format!(
                    "assessment subject `{}` cannot be a series ID",
                    item.subject.to_canonical_string()
                ),
            });
        }
        if let Some(ref recipes) = item.rule_recipes {
            if has_string_dups(recipes) {
                errors.push(SchemaError {
                    instance_path: format!("/assessments/{idx}/rule_recipes"),
                    schema_path: "/$defs/assessment/properties/rule_recipes".to_owned(),
                    message: "assessment `rule_recipes` must be unique".to_owned(),
                });
            }
        }
        if let Some(ref d) = item.decision {
            if d.reason.is_empty() {
                errors.push(SchemaError {
                    instance_path: format!("/assessments/{idx}/decision/reason"),
                    schema_path: "/$defs/remediationDecision/properties/reason".to_owned(),
                    message: "decision `reason` must not be empty".to_owned(),
                });
            }
            if d.next_action.is_empty() {
                errors.push(SchemaError {
                    instance_path: format!("/assessments/{idx}/decision/next_action"),
                    schema_path: "/$defs/remediationDecision/properties/next_action".to_owned(),
                    message: "decision `next_action` must not be empty".to_owned(),
                });
            }
            if has_duplicates_copy(&d.source_sites) {
                errors.push(SchemaError {
                    instance_path: format!("/assessments/{idx}/decision/source_sites"),
                    schema_path: "/$defs/remediationDecision/properties/source_sites".to_owned(),
                    message: "decision `source_sites` must be unique".to_owned(),
                });
            }
            if has_duplicates_copy(&d.evidence) {
                errors.push(SchemaError {
                    instance_path: format!("/assessments/{idx}/decision/evidence"),
                    schema_path: "/$defs/remediationDecision/properties/evidence".to_owned(),
                    message: "decision `evidence` must be unique".to_owned(),
                });
            }
            if !d.patches.is_empty() {
                if has_duplicates_copy(&d.patches) {
                    errors.push(SchemaError {
                        instance_path: format!("/assessments/{idx}/decision/patches"),
                        schema_path: "/$defs/remediationDecision/properties/patches".to_owned(),
                        message: "decision `patches` must be unique".to_owned(),
                    });
                }
                if d.verification != VerificationStatus::Passed {
                    errors.push(SchemaError {
                        instance_path: format!("/assessments/{idx}/decision/verification"),
                        schema_path: "/$defs/remediationDecision/then".to_owned(),
                        message:
                            "decision with non-empty `patches` requires `verification == passed`"
                                .to_owned(),
                    });
                }
            }
        }
    }
}

/// Validates remediation usage lists, safety constraints, and series stage ordering.
fn check_remediations_semantics(doc: &Document, errors: &mut Vec<SchemaError>) {
    for (r_idx, rem) in doc.judgments.remediations.iter().enumerate() {
        if rem.usages.is_empty() {
            errors.push(SchemaError {
                instance_path: format!("/remediations/{r_idx}/usages"),
                schema_path: "/$defs/remediation/properties/usages".to_owned(),
                message: "remediation `usages` must not be empty".to_owned(),
            });
        }
        if rem.safety == crate::model::RemediationSafety::DataMigration
            && rem.series.is_none()
            && !rem.patches.is_empty()
        {
            errors.push(SchemaError {
                instance_path: format!("/remediations/{r_idx}/patches"),
                schema_path: "/$defs/remediation/then".to_owned(),
                message: "data_migration remediation without `series` cannot attach `patches`"
                    .to_owned(),
            });
        }
        if let Some(ref series) = rem.series {
            if series.stages.is_empty() {
                errors.push(SchemaError {
                    instance_path: format!("/remediations/{r_idx}/series/stages"),
                    schema_path: STAGE_ORDER_SCHEMA_PATH.to_owned(),
                    message: "series `stages` must not be empty".to_owned(),
                });
            }
            let mut prev_stage_num: Option<u32> = None;
            let mut prev_kind_order: Option<u32> = None;
            for (s_idx, st) in series.stages.iter().enumerate() {
                let num = st.stage.get();
                if num > 4 {
                    errors.push(SchemaError {
                        instance_path: format!("/remediations/{r_idx}/series/stages/{s_idx}/stage"),
                        schema_path:
                            "/$defs/remediation/properties/series/properties/stages/items/properties/stage"
                                .to_owned(),
                        message: format!("stage number `{num}` exceeds maximum 4"),
                    });
                }
                if prev_stage_num.is_some_and(|p| num <= p) {
                    push_stage_number_error(
                        format!("/remediations/{r_idx}/series/stages/{s_idx}/stage"),
                        errors,
                    );
                }
                prev_stage_num = Some(num);

                let order = st.kind.stage_number();
                if prev_kind_order.is_some_and(|p| order <= p) {
                    push_stage_order_error(
                        format!("/remediations/{r_idx}/series/stages/{s_idx}/kind"),
                        st.kind.as_str(),
                        errors,
                    );
                }
                prev_kind_order = Some(order);
            }
        }
    }
}

/// Validates patch required lists, author/safety coupling, series bounds, and verification results.
fn check_patches_semantics(doc: &Document, errors: &mut Vec<SchemaError>) {
    for (p_idx, patch) in doc.judgments.patches.iter().enumerate() {
        if patch.targets.is_empty() || patch.edits.is_empty() || patch.base.files.is_empty() {
            errors.push(SchemaError {
                instance_path: format!("/patches/{p_idx}"),
                schema_path: "/$defs/patch".to_owned(),
                message: "patch `targets`, `edits`, and `base.files` must not be empty".to_owned(),
            });
        }
        if matches!(patch.author, PatchAuthor::Llm { .. })
            && patch.safety != PatchSafety::InteropChange
        {
            errors.push(SchemaError {
                instance_path: format!("/patches/{p_idx}/safety"),
                schema_path: "/$defs/patch/allOf/0/then".to_owned(),
                message: "LLM patch requires `safety == interop_change`".to_owned(),
            });
        }
        if (patch.safety == PatchSafety::DataMigration) != patch.series.is_some() {
            errors.push(SchemaError {
                instance_path: format!("/patches/{p_idx}"),
                schema_path: "/$defs/patch/allOf/1".to_owned(),
                message: "patch `series` and `safety == data_migration` must co-occur".to_owned(),
            });
        }
        if let Some(ref ps) = patch.series {
            if ps.stage.get() > 4 {
                errors.push(SchemaError {
                    instance_path: format!("/patches/{p_idx}/series/stage"),
                    schema_path: "/$defs/patch/properties/series/properties/stage".to_owned(),
                    message: "patch series stage exceeds maximum 4".to_owned(),
                });
            }
        }
        if patch.verification.status == VerificationStatus::Passed {
            let Some(ref rescan) = patch.verification.rescan else {
                errors.push(SchemaError {
                    instance_path: format!("/patches/{p_idx}/verification"),
                    schema_path: "/$defs/patch/allOf/3/then".to_owned(),
                    message: "passed patch verification requires `rescan`".to_owned(),
                });
                continue;
            };
            if !rescan.new_findings.is_empty() || !rescan.worsened.is_empty() {
                errors.push(SchemaError {
                    instance_path: format!("/patches/{p_idx}/verification/rescan"),
                    schema_path: "/$defs/patch/allOf/3/then".to_owned(),
                    message: "passed patch verification forbids `new_findings` and `worsened`"
                        .to_owned(),
                });
            }
            if patch
                .verification
                .behavior_tests
                .iter()
                .any(|t| t.outcome != qlens_core::BehaviorTestOutcome::Passed)
            {
                errors.push(SchemaError {
                    instance_path: format!("/patches/{p_idx}/verification/behavior_tests"),
                    schema_path: "/$defs/patch/allOf/3/then".to_owned(),
                    message: "passed patch requires all behavior tests to pass".to_owned(),
                });
            }
            let is_dual_read = patch
                .series
                .as_ref()
                .is_some_and(|s| s.kind == qlens_core::StageKind::DualRead);
            if !is_dual_read && rescan.fixed_usages.is_empty() {
                errors.push(SchemaError {
                    instance_path: format!("/patches/{p_idx}/verification/rescan/fixed_usages"),
                    schema_path: "/$defs/patch/allOf/4/then".to_owned(),
                    message: "passed non-dual_read patch requires non-empty `fixed_usages`"
                        .to_owned(),
                });
            }
        }
    }
}

/// Validates assessments, priorities, remediations, and patches.
fn check_judgments_semantics(doc: &Document, errors: &mut Vec<SchemaError>) {
    check_assessments_semantics(doc, errors);

    for (idx, p) in doc.judgments.priorities.iter().enumerate() {
        let valid_method = p
            .method
            .strip_prefix("priority@")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if !valid_method {
            errors.push(SchemaError {
                instance_path: format!("/priorities/{idx}/method"),
                schema_path: "/$defs/priority/properties/method".to_owned(),
                message: format!("invalid priority method `{}`", p.method),
            });
        }
        if p.rule.is_empty() {
            errors.push(SchemaError {
                instance_path: format!("/priorities/{idx}/rule"),
                schema_path: "/$defs/priority/properties/rule".to_owned(),
                message: "priority `rule` must not be empty".to_owned(),
            });
        }
        if p.uncertain {
            if p.unknowns.is_empty() || p.alternative.is_none() {
                errors.push(SchemaError {
                    instance_path: format!("/priorities/{idx}"),
                    schema_path: "/$defs/priority/then".to_owned(),
                    message: "uncertain priority requires non-empty `unknowns` and `alternative`"
                        .to_owned(),
                });
            }
        } else if !p.unknowns.is_empty() || p.alternative.is_some() {
            errors.push(SchemaError {
                instance_path: format!("/priorities/{idx}"),
                schema_path: "/$defs/priority/else".to_owned(),
                message: "certain priority must omit `unknowns` and `alternative`".to_owned(),
            });
        }
    }

    check_remediations_semantics(doc, errors);
    check_patches_semantics(doc, errors);
}

/// Validates annotation and attestation invariants.
fn check_annotations_semantics(doc: &Document, errors: &mut Vec<SchemaError>) {
    for (a_idx, ann) in doc.annotations.iter().enumerate() {
        if ann.rule.as_deref().is_some_and(str::is_empty) {
            errors.push(SchemaError {
                instance_path: format!("/annotations/{a_idx}/rule"),
                schema_path: "/$defs/annotation/properties/rule".to_owned(),
                message: "annotation `rule` must not be empty".to_owned(),
            });
        }
        match ann.kind {
            AnnotationKind::Suppression => {
                if ann.body.chars().count() < 10 {
                    errors.push(SchemaError {
                        instance_path: format!("/annotations/{a_idx}/body"),
                        schema_path: "/$defs/annotation/allOf/0/then".to_owned(),
                        message: "suppression body must be at least 10 characters".to_owned(),
                    });
                }
            }
            AnnotationKind::Attestation => {
                let Some(ref att) = ann.attestation else {
                    errors.push(SchemaError {
                        instance_path: format!("/annotations/{a_idx}"),
                        schema_path: "/$defs/annotation/allOf/1/then".to_owned(),
                        message: "attestation annotation requires `attestation` payload".to_owned(),
                    });
                    continue;
                };
                if !matches!(ann.subject, AnyEntityId::Series(_)) {
                    errors.push(SchemaError {
                        instance_path: format!("/annotations/{a_idx}/subject"),
                        schema_path: "/$defs/annotation/allOf/1/then".to_owned(),
                        message: "attestation annotation requires a series subject".to_owned(),
                    });
                }
                if !matches!(ann.author, AnnotationAuthor::Human { .. }) {
                    errors.push(SchemaError {
                        instance_path: format!("/annotations/{a_idx}/author/type"),
                        schema_path: "/$defs/annotation/allOf/1/then".to_owned(),
                        message: "attestation annotation requires human author".to_owned(),
                    });
                }
                if att.stage.is_some_and(|s| s.get() > 4) {
                    errors.push(SchemaError {
                        instance_path: format!("/annotations/{a_idx}/attestation/stage"),
                        schema_path: "/$defs/annotation/properties/attestation/properties/stage"
                            .to_owned(),
                        message: "attestation stage exceeds maximum 4".to_owned(),
                    });
                }
                if let Some(ref v) = att.value {
                    if v.is_empty() {
                        errors.push(SchemaError {
                            instance_path: format!("/annotations/{a_idx}/attestation/value"),
                            schema_path:
                                "/$defs/annotation/properties/attestation/properties/value"
                                    .to_owned(),
                            message: "attestation value must not be empty".to_owned(),
                        });
                    }
                }
                if att.evidence == SeriesEvidence::NoLegacyWritesSince {
                    let valid_ts = att
                        .value
                        .as_deref()
                        .is_some_and(|s| crate::model::Timestamp::new(s).is_ok());
                    if !valid_ts {
                        errors.push(SchemaError {
                            instance_path: format!("/annotations/{a_idx}/attestation/value"),
                            schema_path: "/$defs/annotation/allOf/2/then".to_owned(),
                            message:
                                "`no_legacy_writes_since` attestation requires RFC 3339 timestamp `value`"
                                    .to_owned(),
                        });
                    }
                }
            }
            AnnotationKind::Triage
            | AnnotationKind::Explanation
            | AnnotationKind::DataLifetime
            | AnnotationKind::Note
            | AnnotationKind::Purpose
            | AnnotationKind::Wrapper => {}
        }
    }
}

/// Checks canonical `calg` syntax on a known or candidate [`Value<Calg>`].
fn check_value_calgs(
    val: &Value<Calg>,
    errors: &mut Vec<SchemaError>,
    make_ptr: impl Fn() -> String,
) {
    match val {
        Value::Resolved { value, .. } | Value::Defaulted { value, .. } => {
            push_calg_err(value, errors, || format!("{}/value", make_ptr()));
        }
        Value::Unresolved { candidates, .. } => {
            let mut prefix: Option<String> = None;
            for (ci, cand) in candidates.iter().enumerate() {
                if Calg::parse(&cand.to_canonical()).is_err() {
                    let p = prefix.get_or_insert_with(&make_ptr);
                    push_calg_err(cand, errors, || format!("{p}/candidates/{ci}"));
                }
            }
        }
    }
}

/// Returns `true` when `items` contains duplicate strings.
fn has_string_dups(items: &[String]) -> bool {
    if items.len() <= 1 {
        return false;
    }
    if items.len() <= 8 {
        for i in 0..items.len() {
            if items[..i].contains(&items[i]) {
                return true;
            }
        }
        return false;
    }
    let mut seen = HashSet::with_capacity(items.len());
    items.iter().any(|s| !seen.insert(s.as_str()))
}
