// Breadcrumb: crates/qlens-qlg/src/check/references.rs — Unified typed referential integrity checks.
//! Unified cross-entity referential integrity checks shared by [`crate::Document`] validation
//! and [`crate::FactGraph::check_references`].

use qlens_core::{AssetId, CallerWitnessRecord, DerivationKind, LibraryRef, UsageId, WitnessKind};

use crate::model::{AnyEntityId, Asset, DocKind, Document, Evidence, Flow, Site, Usage};
use crate::witness::{caller_witness_record_from_evidence, is_caller_witness_evidence};

use super::index::EntityIndex;
use super::{DanglingRef, QlgEntityKind, SortFlags};

/// Records a missing entity reference in `out`.
fn push_dangling(
    out: &mut Vec<DanglingRef>,
    from_kind: QlgEntityKind,
    from_id: &str,
    field: &str,
    target_kind: QlgEntityKind,
    target_id: String,
) {
    out.push(DanglingRef {
        from_kind,
        from_id: from_id.to_owned(),
        field: field.to_owned(),
        target_kind,
        target_id,
    });
}

/// Checks referential integrity across all fact entities (shared with [`crate::FactGraph`]).
pub(crate) fn check_fact_references<'a>(
    assets: impl IntoIterator<Item = &'a Asset>,
    sites: impl IntoIterator<Item = &'a Site>,
    flows: impl IntoIterator<Item = &'a Flow>,
    evidence: impl IntoIterator<Item = &'a Evidence>,
    usages: impl IntoIterator<Item = &'a Usage>,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    check_asset_refs(assets, index, out);
    check_site_refs(sites, index, out);
    check_flow_refs(flows, index, out);
    check_evidence_refs(evidence, index, out);
    check_usage_refs(usages, index, out);
}

/// Verifies referential integrity across all entities, usages, judgments, and annotations in `doc`.
pub(super) fn check_doc_references(doc: &Document, flags: &SortFlags) -> Vec<DanglingRef> {
    let is_overlay = doc.header.kind == DocKind::Assessment;
    let index = EntityIndex::from_document(doc, flags, is_overlay);
    let mut out = Vec::new();

    if !is_overlay {
        check_fact_references(
            doc.facts.assets.iter(),
            doc.facts.sites.iter(),
            doc.facts.flows.iter(),
            doc.facts.evidence.iter(),
            doc.facts.usages.iter(),
            &index,
            &mut out,
        );
    }

    check_assessment_refs(doc, is_overlay, &index, &mut out);
    if !is_overlay {
        check_priority_refs(doc, &index, &mut out);
    }
    check_remediation_refs(doc, is_overlay, &index, &mut out);
    check_patch_refs(doc, is_overlay, &index, &mut out);
    if !is_overlay {
        check_annotation_refs(doc, &index, &mut out);
        check_diagnostic_refs(doc, &index, &mut out);
    }

    out
}

/// Checks asset site, key algorithm, certificate chain, and protocol flow references.
fn check_asset_refs<'a>(
    assets: impl IntoIterator<Item = &'a Asset>,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    for asset in assets {
        let from_id = asset.id().to_canonical_string();
        for &sid in asset.sites() {
            if !index.has_site(&sid) {
                push_dangling(
                    out,
                    QlgEntityKind::Asset,
                    &from_id,
                    "sites[]",
                    QlgEntityKind::Site,
                    sid.to_canonical_string(),
                );
            }
        }
        match asset {
            Asset::Key(k) => {
                if let Some(alg) = &k.algorithm {
                    if !index.has_calg(alg) {
                        push_dangling(
                            out,
                            QlgEntityKind::Asset,
                            &from_id,
                            "algorithm",
                            QlgEntityKind::Asset,
                            alg.to_canonical(),
                        );
                    }
                }
            }
            Asset::Certificate(c) => {
                if !index.has_key(&c.public_key) {
                    push_dangling(
                        out,
                        QlgEntityKind::Asset,
                        &from_id,
                        "public_key",
                        QlgEntityKind::Asset,
                        c.public_key.to_canonical_string(),
                    );
                }
                if !index.has_calg(&c.signature_algorithm) {
                    push_dangling(
                        out,
                        QlgEntityKind::Asset,
                        &from_id,
                        "signature_algorithm",
                        QlgEntityKind::Asset,
                        c.signature_algorithm.to_canonical(),
                    );
                }
                if let Some(ic) = c.issuer_certificate {
                    if !index.has_cert(&ic) {
                        push_dangling(
                            out,
                            QlgEntityKind::Asset,
                            &from_id,
                            "issuer_certificate",
                            QlgEntityKind::Asset,
                            ic.to_canonical_string(),
                        );
                    }
                }
            }
            Asset::Protocol(p) => {
                for (field, val) in [
                    ("versions.flows[]", p.versions.as_ref()),
                    ("cipher_suites.flows[]", p.cipher_suites.as_ref()),
                    ("groups.flows[]", p.groups.as_ref()),
                    (
                        "signature_algorithms.flows[]",
                        p.signature_algorithms.as_ref(),
                    ),
                ] {
                    if let Some(v) = val {
                        for &fid in v.flow_refs() {
                            if !index.has_flow(&fid) {
                                push_dangling(
                                    out,
                                    QlgEntityKind::Asset,
                                    &from_id,
                                    field,
                                    QlgEntityKind::Flow,
                                    fid.to_canonical_string(),
                                );
                            }
                        }
                    }
                }
            }
            Asset::Algorithm(_) | Asset::Library(_) => {}
        }
    }
}

/// Checks API-call library, argument flow, and observation/call evidence references on a site.
fn check_site_api_call_refs(
    api_call: &qlens_core::ApiCallRecord,
    get_id: &mut impl FnMut() -> String,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    if let Some(ref lib) = api_call.library {
        check_library_ref(
            lib,
            QlgEntityKind::Site,
            get_id,
            "api_call.library",
            index,
            out,
        );
    }
    for pv in api_call.arguments.values() {
        for &fid in pv.flow_refs() {
            if !index.has_flow(&fid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Site,
                    &s,
                    "api_call.arguments[].flows[]",
                    QlgEntityKind::Flow,
                    fid.to_canonical_string(),
                );
            }
        }
    }
    for obs in &api_call.observations {
        for &eid in &obs.evidence {
            if !index.has_evidence(&eid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Site,
                    &s,
                    "api_call.observations[].evidence[]",
                    QlgEntityKind::Evidence,
                    eid.to_canonical_string(),
                );
            }
        }
    }
    for &eid in &api_call.evidence {
        if !index.has_evidence(&eid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Site,
                &s,
                "api_call.evidence[]",
                QlgEntityKind::Evidence,
                eid.to_canonical_string(),
            );
        }
    }
}

/// Checks configuration algorithm, parameter, key, member-site, flow, and evidence references on a site.
fn check_site_config_refs(
    cfg: &qlens_core::ConfigurationRecord,
    get_id: &mut impl FnMut() -> String,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    if let Some(ref alg) = cfg.algorithm {
        for &fid in alg.flow_refs() {
            if !index.has_flow(&fid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Site,
                    &s,
                    "configurations[].algorithm.flows[]",
                    QlgEntityKind::Flow,
                    fid.to_canonical_string(),
                );
            }
        }
    }
    for pv in cfg.params.values() {
        for &fid in pv.flow_refs() {
            if !index.has_flow(&fid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Site,
                    &s,
                    "configurations[].params[].flows[]",
                    QlgEntityKind::Flow,
                    fid.to_canonical_string(),
                );
            }
        }
    }
    if let Some(ref kb) = cfg.key {
        if let Some(kid) = kb.asset {
            let aid = AssetId::Key(kid);
            if !index.has_key(&kid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Site,
                    &s,
                    "configurations[].key.asset",
                    QlgEntityKind::Asset,
                    aid.to_canonical_string(),
                );
            }
        }
        if let Some(fid) = kb.flow {
            if !index.has_flow(&fid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Site,
                    &s,
                    "configurations[].key.flow",
                    QlgEntityKind::Flow,
                    fid.to_canonical_string(),
                );
            }
        }
    }
    for &msid in &cfg.member_sites {
        if !index.has_call_site(&msid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Site,
                &s,
                "configurations[].member_sites[]",
                QlgEntityKind::Site,
                msid.to_canonical_string(),
            );
        }
    }
    for &fid in &cfg.flows {
        if !index.has_flow(&fid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Site,
                &s,
                "configurations[].flows[]",
                QlgEntityKind::Flow,
                fid.to_canonical_string(),
            );
        }
    }
    for obs in &cfg.observations {
        for &eid in &obs.evidence {
            if !index.has_evidence(&eid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Site,
                    &s,
                    "configurations[].observations[].evidence[]",
                    QlgEntityKind::Evidence,
                    eid.to_canonical_string(),
                );
            }
        }
    }
    for &eid in &cfg.evidence {
        if !index.has_evidence(&eid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Site,
                &s,
                "configurations[].evidence[]",
                QlgEntityKind::Evidence,
                eid.to_canonical_string(),
            );
        }
    }
}

/// Checks site component, API-call, and configuration references.
fn check_site_refs<'a>(
    sites: impl IntoIterator<Item = &'a Site>,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    for site in sites {
        let mut get_id = || site.id.to_canonical_string();
        if !index.has_component(&site.component) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Site,
                &s,
                "component",
                QlgEntityKind::Component,
                site.component.to_canonical_string(),
            );
        }
        if let Some(ref api_call) = site.api_call {
            check_site_api_call_refs(api_call, &mut get_id, index, out);
        }
        for cfg in &site.configurations {
            check_site_config_refs(cfg, &mut get_id, index, out);
        }
    }
}

/// Checks flow step site references.
fn check_flow_refs<'a>(
    flows: impl IntoIterator<Item = &'a Flow>,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    for flow in flows {
        let from_id = flow.id.to_canonical_string();
        for step in &flow.steps {
            if !index.has_site(&step.site) {
                push_dangling(
                    out,
                    QlgEntityKind::Flow,
                    &from_id,
                    "steps[].site",
                    QlgEntityKind::Site,
                    step.site.to_canonical_string(),
                );
            }
        }
    }
}

/// Checks evidence site references and embedded `caller-witness-v1` references.
fn check_evidence_refs<'a>(
    evidence: impl IntoIterator<Item = &'a Evidence>,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    for ev in evidence {
        let from_id = ev.id.to_canonical_string();
        if let Some(sid) = ev.site {
            if !index.has_site(&sid) {
                push_dangling(
                    out,
                    QlgEntityKind::Evidence,
                    &from_id,
                    "site",
                    QlgEntityKind::Site,
                    sid.to_canonical_string(),
                );
            }
        }
        if !is_caller_witness_evidence(ev) {
            continue;
        }
        match caller_witness_record_from_evidence(ev) {
            Ok(CallerWitnessRecord::Witness(w)) => {
                let terminal_ok = match w.witness_kind {
                    WitnessKind::Caller => index.has_call_site(&w.terminal_site),
                    WitnessKind::Initializer => index.has_site(&w.terminal_site),
                };
                if !terminal_ok {
                    push_dangling(
                        out,
                        QlgEntityKind::Evidence,
                        &from_id,
                        "detail.terminal_site",
                        QlgEntityKind::Site,
                        w.terminal_site.to_canonical_string(),
                    );
                }
                if !index.has_site(&w.origin_site) {
                    push_dangling(
                        out,
                        QlgEntityKind::Evidence,
                        &from_id,
                        "detail.origin_site",
                        QlgEntityKind::Site,
                        w.origin_site.to_canonical_string(),
                    );
                }
                if let Some(cs) = w.caller_site {
                    if !index.has_site(&cs) {
                        push_dangling(
                            out,
                            QlgEntityKind::Evidence,
                            &from_id,
                            "detail.caller_site",
                            QlgEntityKind::Site,
                            cs.to_canonical_string(),
                        );
                    }
                }
                if let Some(is) = w.initializer_site {
                    if !index.has_site(&is) {
                        push_dangling(
                            out,
                            QlgEntityKind::Evidence,
                            &from_id,
                            "detail.initializer_site",
                            QlgEntityKind::Site,
                            is.to_canonical_string(),
                        );
                    }
                }
                for ps in &w.proof_sites {
                    if !index.has_site(ps) {
                        push_dangling(
                            out,
                            QlgEntityKind::Evidence,
                            &from_id,
                            "detail.proof_sites[]",
                            QlgEntityKind::Site,
                            ps.to_canonical_string(),
                        );
                    }
                }
                if let Some(pf) = w.proof_flow {
                    if !index.has_flow(&pf) {
                        push_dangling(
                            out,
                            QlgEntityKind::Evidence,
                            &from_id,
                            "detail.proof_flow",
                            QlgEntityKind::Flow,
                            pf.to_canonical_string(),
                        );
                    }
                }
                for corr in &w.correlated_evidence {
                    if !index.has_evidence(corr) {
                        push_dangling(
                            out,
                            QlgEntityKind::Evidence,
                            &from_id,
                            "detail.correlated_evidence[]",
                            QlgEntityKind::Evidence,
                            corr.to_canonical_string(),
                        );
                    }
                }
            }
            Ok(CallerWitnessRecord::TerminalCoverage(cov)) => {
                if !index.has_site(&cov.terminal_site) {
                    push_dangling(
                        out,
                        QlgEntityKind::Evidence,
                        &from_id,
                        "detail.terminal_site",
                        QlgEntityKind::Site,
                        cov.terminal_site.to_canonical_string(),
                    );
                }
            }
            Err(_) => {}
        }
    }
}

/// Checks usage algorithm, parameter, key, and exposure-basis references.
fn check_usage_value_refs(
    usage: &Usage,
    get_id: &mut impl FnMut() -> String,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    if let Some(calg) = usage.algorithm.known() {
        if !index.has_calg(calg) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Usage,
                &s,
                "algorithm.value",
                QlgEntityKind::Asset,
                calg.to_canonical(),
            );
        }
    }
    for &fid in usage.algorithm.flow_refs() {
        if !index.has_flow(&fid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Usage,
                &s,
                "algorithm.flows[]",
                QlgEntityKind::Flow,
                fid.to_canonical_string(),
            );
        }
    }
    for pv in usage.params.values() {
        for &fid in pv.flow_refs() {
            if !index.has_flow(&fid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Usage,
                    &s,
                    "params[].flows[]",
                    QlgEntityKind::Flow,
                    fid.to_canonical_string(),
                );
            }
        }
    }
    if let Some(ref kb) = usage.key {
        if let Some(kid) = kb.asset {
            let aid = AssetId::Key(kid);
            if !index.has_key(&kid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Usage,
                    &s,
                    "key.asset",
                    QlgEntityKind::Asset,
                    aid.to_canonical_string(),
                );
            }
        }
        if let Some(fid) = kb.flow {
            if !index.has_flow(&fid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Usage,
                    &s,
                    "key.flow",
                    QlgEntityKind::Flow,
                    fid.to_canonical_string(),
                );
            }
        }
    }
    for &uid in &usage.exposure_basis {
        if !index.has_usage(&uid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Usage,
                &s,
                "exposure_basis[]",
                QlgEntityKind::Usage,
                uid.to_canonical_string(),
            );
        }
    }
    if let Some(ref cont) = usage.contingent {
        for &uid in &cont.basis {
            if !index.has_usage(&uid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Usage,
                    &s,
                    "contingent.basis[]",
                    QlgEntityKind::Usage,
                    uid.to_canonical_string(),
                );
            }
        }
    }
}

/// Checks usage migration-point, library, site, flow, evidence, and derivation references.
fn check_usage_link_refs(
    usage: &Usage,
    get_id: &mut impl FnMut() -> String,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    if let Some(mp) = usage.agility.migration_point {
        if !index.has_site(&mp) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Usage,
                &s,
                "agility.migration_point",
                QlgEntityKind::Site,
                mp.to_canonical_string(),
            );
        }
    }
    if let Some(ref lib) = usage.library {
        check_library_ref(lib, QlgEntityKind::Usage, get_id, "library", index, out);
    }
    if !index.has_site(&usage.site) {
        let s = get_id();
        push_dangling(
            out,
            QlgEntityKind::Usage,
            &s,
            "site",
            QlgEntityKind::Site,
            usage.site.to_canonical_string(),
        );
    }
    for &csid in &usage.call_sites {
        if !index.has_call_site(&csid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Usage,
                &s,
                "call_sites[]",
                QlgEntityKind::Site,
                csid.to_canonical_string(),
            );
        }
    }
    for &sid in &usage.via {
        if !index.has_site(&sid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Usage,
                &s,
                "via[]",
                QlgEntityKind::Site,
                sid.to_canonical_string(),
            );
        }
    }
    for &fid in &usage.flows {
        if !index.has_flow(&fid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Usage,
                &s,
                "flows[]",
                QlgEntityKind::Flow,
                fid.to_canonical_string(),
            );
        }
    }
    for &eid in &usage.evidence {
        if !index.has_evidence(&eid) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Usage,
                &s,
                "evidence[]",
                QlgEntityKind::Evidence,
                eid.to_canonical_string(),
            );
        }
    }
    for obs in &usage.observations {
        for &eid in &obs.evidence {
            if !index.has_evidence(&eid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Usage,
                    &s,
                    "observations[].evidence[]",
                    QlgEntityKind::Evidence,
                    eid.to_canonical_string(),
                );
            }
        }
    }
    for step in &usage.derivation {
        if step.kind == DerivationKind::Fact && !step.reference.starts_with("import:") {
            let missing =
                UsageId::parse(&step.reference).map_or(true, |uid| !index.has_usage(&uid));
            if missing {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Usage,
                    &s,
                    "derivation[].ref",
                    QlgEntityKind::Usage,
                    step.reference.clone(),
                );
            }
        }
    }
}

/// Checks usage algorithm, parameter, key, basis, site, flow, evidence, and derivation references.
fn check_usage_refs<'a>(
    usages: impl IntoIterator<Item = &'a Usage>,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    for usage in usages {
        let mut get_id = || usage.id.to_canonical_string();
        check_usage_value_refs(usage, &mut get_id, index, out);
        check_usage_link_refs(usage, &mut get_id, index, out);
    }
}

/// Checks assessment subject, optional configuration link, decision, and remediation references.
fn check_assessment_refs(
    doc: &Document,
    is_overlay: bool,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    for item in &doc.judgments.assessments {
        let mut get_id = || item.id.to_canonical_string();
        if !is_overlay {
            check_any_entity_ref(
                &item.subject,
                QlgEntityKind::Assessment,
                &mut get_id,
                index,
                out,
            );
            if let Some(cfg_id) = item.configuration_id {
                if !index.has_config(&cfg_id) {
                    let s = get_id();
                    push_dangling(
                        out,
                        QlgEntityKind::Assessment,
                        &s,
                        "configuration_id",
                        QlgEntityKind::Config,
                        cfg_id.to_canonical_string(),
                    );
                }
            }
        }
        if let Some(ref d) = item.decision {
            for &pid in &d.patches {
                if !index.has_patch(&pid) {
                    let s = get_id();
                    push_dangling(
                        out,
                        QlgEntityKind::Assessment,
                        &s,
                        "patches",
                        QlgEntityKind::Patch,
                        pid.to_canonical_string(),
                    );
                }
            }
            if !is_overlay {
                for &sid in &d.source_sites {
                    if !index.has_site(&sid) {
                        let s = get_id();
                        push_dangling(
                            out,
                            QlgEntityKind::Assessment,
                            &s,
                            "source_sites",
                            QlgEntityKind::Site,
                            sid.to_canonical_string(),
                        );
                    }
                }
                for &eid in &d.evidence {
                    if !index.has_evidence(&eid) {
                        let s = get_id();
                        push_dangling(
                            out,
                            QlgEntityKind::Assessment,
                            &s,
                            "evidence",
                            QlgEntityKind::Evidence,
                            eid.to_canonical_string(),
                        );
                    }
                }
                if let Some(mp) = d.migration_point {
                    if !index.has_site(&mp) {
                        let s = get_id();
                        push_dangling(
                            out,
                            QlgEntityKind::Assessment,
                            &s,
                            "decision.migration_point",
                            QlgEntityKind::Site,
                            mp.to_canonical_string(),
                        );
                    }
                }
            }
        }
        for &rid in &item.remediation {
            if !index.has_remediation(&rid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Assessment,
                    &s,
                    "remediation[]",
                    QlgEntityKind::Remediation,
                    rid.to_canonical_string(),
                );
            }
        }
    }
}

/// Checks priority subject references.
fn check_priority_refs(doc: &Document, index: &EntityIndex<'_>, out: &mut Vec<DanglingRef>) {
    for p in &doc.judgments.priorities {
        if !index.has_usage(&p.subject) {
            push_dangling(
                out,
                QlgEntityKind::Priority,
                &p.id.to_canonical_string(),
                "subject",
                QlgEntityKind::Usage,
                p.subject.to_canonical_string(),
            );
        }
    }
}

/// Checks remediation migration point, usage, sink, patch, and stage references.
fn check_remediation_refs(
    doc: &Document,
    is_overlay: bool,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    for rem in &doc.judgments.remediations {
        let get_id = || rem.id.to_canonical_string();
        if !is_overlay {
            if let Some(mp) = rem.migration_point {
                if !index.has_site(&mp) {
                    let s = get_id();
                    push_dangling(
                        out,
                        QlgEntityKind::Remediation,
                        &s,
                        "migration_point",
                        QlgEntityKind::Site,
                        mp.to_canonical_string(),
                    );
                }
            }
            for &uid in &rem.usages {
                if !index.has_usage(&uid) {
                    let s = get_id();
                    push_dangling(
                        out,
                        QlgEntityKind::Remediation,
                        &s,
                        "usages[]",
                        QlgEntityKind::Usage,
                        uid.to_canonical_string(),
                    );
                }
            }
            for &sid in &rem.affected_sinks {
                if !index.has_site(&sid) {
                    let s = get_id();
                    push_dangling(
                        out,
                        QlgEntityKind::Remediation,
                        &s,
                        "affected_sinks[]",
                        QlgEntityKind::Site,
                        sid.to_canonical_string(),
                    );
                }
            }
        }
        for &pid in &rem.patches {
            if !index.has_patch(&pid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Remediation,
                    &s,
                    "patches[]",
                    QlgEntityKind::Patch,
                    pid.to_canonical_string(),
                );
            }
        }
        if let Some(ref series) = rem.series {
            for st in &series.stages {
                if let Some(pid) = st.patch {
                    if !index.has_patch(&pid) {
                        let s = get_id();
                        push_dangling(
                            out,
                            QlgEntityKind::Remediation,
                            &s,
                            "series.stages[].patch",
                            QlgEntityKind::Patch,
                            pid.to_canonical_string(),
                        );
                    }
                }
            }
        }
    }
}

/// Checks patch remediation, series, target, rescan, and conflict references.
fn check_patch_refs(
    doc: &Document,
    is_overlay: bool,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    for patch in &doc.judgments.patches {
        let get_id = || patch.id.to_canonical_string();
        if !index.has_remediation(&patch.remediation) {
            let s = get_id();
            push_dangling(
                out,
                QlgEntityKind::Patch,
                &s,
                "remediation",
                QlgEntityKind::Remediation,
                patch.remediation.to_canonical_string(),
            );
        }
        if let Some(ref ps) = patch.series {
            if !index.has_series(&ps.id) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Patch,
                    &s,
                    "series.id",
                    QlgEntityKind::Series,
                    ps.id.to_canonical_string(),
                );
            }
            for &dep in &ps.depends_on {
                if !index.has_patch(&dep) {
                    let s = get_id();
                    push_dangling(
                        out,
                        QlgEntityKind::Patch,
                        &s,
                        "series.depends_on[]",
                        QlgEntityKind::Patch,
                        dep.to_canonical_string(),
                    );
                }
            }
        }
        if !is_overlay {
            for &uid in &patch.targets {
                if !index.has_usage(&uid) {
                    let s = get_id();
                    push_dangling(
                        out,
                        QlgEntityKind::Patch,
                        &s,
                        "targets[]",
                        QlgEntityKind::Usage,
                        uid.to_canonical_string(),
                    );
                }
            }
            if let Some(ref rescan) = patch.verification.rescan {
                for &uid in &rescan.fixed_usages {
                    if !index.has_usage(&uid) {
                        let s = get_id();
                        push_dangling(
                            out,
                            QlgEntityKind::Patch,
                            &s,
                            "verification.rescan.fixed_usages[]",
                            QlgEntityKind::Usage,
                            uid.to_canonical_string(),
                        );
                    }
                }
            }
        }
        for &cid in &patch.conflicts_with {
            if !index.has_patch(&cid) {
                let s = get_id();
                push_dangling(
                    out,
                    QlgEntityKind::Patch,
                    &s,
                    "conflicts_with[]",
                    QlgEntityKind::Patch,
                    cid.to_canonical_string(),
                );
            }
        }
    }
}

/// Checks annotation subject references.
fn check_annotation_refs(doc: &Document, index: &EntityIndex<'_>, out: &mut Vec<DanglingRef>) {
    for ann in &doc.annotations {
        let mut get_id = || ann.id.to_canonical_string();
        check_any_entity_ref(
            &ann.subject,
            QlgEntityKind::Annotation,
            &mut get_id,
            index,
            out,
        );
    }
}

/// Checks diagnostic site references.
fn check_diagnostic_refs(doc: &Document, index: &EntityIndex<'_>, out: &mut Vec<DanglingRef>) {
    for diag in &doc.diagnostics {
        if let Some(sid) = diag.site {
            if !index.has_site(&sid) {
                push_dangling(
                    out,
                    QlgEntityKind::Diagnostic,
                    &diag.code,
                    "site",
                    QlgEntityKind::Site,
                    sid.to_canonical_string(),
                );
            }
        }
    }
}

/// Checks a [`LibraryRef`] target against components and in-house library assets.
fn check_library_ref(
    lib: &LibraryRef,
    from_kind: QlgEntityKind,
    get_id: &mut impl FnMut() -> String,
    field: &str,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    match lib {
        LibraryRef::Component(cid) => {
            if !index.has_component(cid) {
                let s = get_id();
                push_dangling(
                    out,
                    from_kind,
                    &s,
                    field,
                    QlgEntityKind::Component,
                    cid.to_canonical_string(),
                );
            }
        }
        LibraryRef::Library(lid) => {
            if !index.has_lib(lid) {
                let s = get_id();
                push_dangling(
                    out,
                    from_kind,
                    &s,
                    field,
                    QlgEntityKind::Asset,
                    lid.to_canonical_string(),
                );
            }
        }
    }
}

/// Checks an [`AnyEntityId`] reference against the indexed entity sets.
fn check_any_entity_ref(
    target: &AnyEntityId,
    from_kind: QlgEntityKind,
    get_id: &mut impl FnMut() -> String,
    index: &EntityIndex<'_>,
    out: &mut Vec<DanglingRef>,
) {
    match target {
        AnyEntityId::Component(cid) => {
            if !index.has_component(cid) {
                let s = get_id();
                push_dangling(
                    out,
                    from_kind,
                    &s,
                    "subject",
                    QlgEntityKind::Component,
                    cid.to_canonical_string(),
                );
            }
        }
        AnyEntityId::Site(sid) => {
            if !index.has_site(sid) {
                let s = get_id();
                push_dangling(
                    out,
                    from_kind,
                    &s,
                    "subject",
                    QlgEntityKind::Site,
                    sid.to_canonical_string(),
                );
            }
        }
        AnyEntityId::Config(cfg_id) => {
            if !index.has_config(cfg_id) {
                let s = get_id();
                push_dangling(
                    out,
                    from_kind,
                    &s,
                    "subject",
                    QlgEntityKind::Config,
                    cfg_id.to_canonical_string(),
                );
            }
        }
        AnyEntityId::Usage(uid) => {
            if !index.has_usage(uid) {
                let s = get_id();
                push_dangling(
                    out,
                    from_kind,
                    &s,
                    "subject",
                    QlgEntityKind::Usage,
                    uid.to_canonical_string(),
                );
            }
        }
        AnyEntityId::Series(psid) => {
            if !index.has_series(psid) {
                let s = get_id();
                push_dangling(
                    out,
                    from_kind,
                    &s,
                    "subject",
                    QlgEntityKind::Series,
                    psid.to_canonical_string(),
                );
            }
        }
        AnyEntityId::Asset(aid) => {
            if !index.has_asset_id(aid) {
                let s = get_id();
                push_dangling(
                    out,
                    from_kind,
                    &s,
                    "subject",
                    QlgEntityKind::Asset,
                    aid.to_canonical_string(),
                );
            }
        }
    }
}
