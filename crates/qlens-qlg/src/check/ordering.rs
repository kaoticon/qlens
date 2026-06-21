// Breadcrumb: crates/qlens-qlg/src/check/ordering.rs — Canonical ordering checks for typed QLG documents.
//! Canonical ascending byte-order and duplicate-ID checks across QLG entity and nested slices.

use std::collections::HashSet;

use qlens_core::{
    is_caller_witness_detail, ComponentId, DetailValue, EvidenceId, FlowId, PatchId, RemediationId,
    SiteId, UsageId,
};

use crate::model::{Asset, DocKind, Document};

use super::{cmp_asset, OrderingError, SortFlags};

/// Checks ascending byte-order uniqueness on a typed ID slice and records any [`OrderingError`]s.
fn check_id_ordering<T, K: Ord>(
    items: &[T],
    collection: &str,
    mut key_fn: impl FnMut(&T) -> K,
    mut fmt_fn: impl FnMut(&K) -> String,
    out: &mut Vec<OrderingError>,
) -> bool {
    let mut strictly_sorted = true;
    let mut prev: Option<K> = None;
    for (index, item) in items.iter().enumerate() {
        let curr = key_fn(item);
        if let Some(ref prev_id) = prev {
            match prev_id.cmp(&curr) {
                std::cmp::Ordering::Equal => {
                    strictly_sorted = false;
                    let s = fmt_fn(&curr);
                    out.push(OrderingError {
                        collection: collection.to_owned(),
                        index,
                        previous_id: fmt_fn(prev_id),
                        current_id: s,
                        reason: "duplicate id".to_owned(),
                    });
                }
                std::cmp::Ordering::Greater => {
                    strictly_sorted = false;
                    out.push(OrderingError {
                        collection: collection.to_owned(),
                        index,
                        previous_id: fmt_fn(prev_id),
                        current_id: fmt_fn(&curr),
                        reason: "ids not sorted in ascending byte order".to_owned(),
                    });
                }
                std::cmp::Ordering::Less => {}
            }
        }
        prev = Some(curr);
    }
    strictly_sorted
}

/// Checks canonical array ordering across all entity and nested collections in `doc`.
pub(super) fn check_doc_ordering(doc: &Document, flags: &mut SortFlags) -> Vec<OrderingError> {
    let mut out = Vec::new();
    let is_overlay = doc.header.kind == DocKind::Assessment;

    if !is_overlay {
        flags.components = check_id_ordering(
            &doc.facts.components,
            "components",
            |c| c.id,
            ComponentId::to_canonical_string,
            &mut out,
        );
        flags.assets = check_asset_ordering(&doc.facts.assets, &mut out);
        flags.sites = check_id_ordering(
            &doc.facts.sites,
            "sites",
            |s| s.id,
            SiteId::to_canonical_string,
            &mut out,
        );
        flags.flows = check_id_ordering(
            &doc.facts.flows,
            "flows",
            |f| f.id,
            FlowId::to_canonical_string,
            &mut out,
        );
        flags.evidence = check_id_ordering(
            &doc.facts.evidence,
            "evidence",
            |e| e.id,
            EvidenceId::to_canonical_string,
            &mut out,
        );
        flags.usages = check_id_ordering(
            &doc.facts.usages,
            "usages",
            |u| u.id,
            UsageId::to_canonical_string,
            &mut out,
        );
    }

    check_id_ordering(
        &doc.judgments.assessments,
        "assessments",
        |a| a.id,
        |id| id.to_canonical_string(),
        &mut out,
    );
    check_id_ordering(
        &doc.judgments.priorities,
        "priorities",
        |p| p.id,
        |id| id.to_canonical_string(),
        &mut out,
    );
    flags.remediations = check_id_ordering(
        &doc.judgments.remediations,
        "remediations",
        |r| r.id,
        RemediationId::to_canonical_string,
        &mut out,
    );
    flags.patches = check_id_ordering(
        &doc.judgments.patches,
        "patches",
        |p| p.id,
        PatchId::to_canonical_string,
        &mut out,
    );
    check_id_ordering(
        &doc.annotations,
        "annotations",
        |a| a.id,
        |id| id.to_canonical_string(),
        &mut out,
    );

    if !is_overlay {
        for (site_idx, site) in doc.facts.sites.iter().enumerate() {
            let collection = format!("sites[{site_idx}].configurations");
            check_id_ordering(
                &site.configurations,
                &collection,
                |cfg| cfg.id,
                |id| id.to_canonical_string(),
                &mut out,
            );
            for (cfg_idx, cfg) in site.configurations.iter().enumerate() {
                check_member_site_dups(&cfg.member_sites, site_idx, cfg_idx, &mut out);
            }
        }

        for (u_idx, usage) in doc.facts.usages.iter().enumerate() {
            check_call_site_dups(&usage.call_sites, u_idx, &mut out);
        }

        for (ev_idx, ev) in doc.facts.evidence.iter().enumerate() {
            if !is_caller_witness_detail(&ev.detail) {
                continue;
            }
            if let Some(DetailValue::Array(corr)) = ev.detail.get("correlated_evidence") {
                let mut prev: Option<&str> = None;
                for (c_idx, c_val) in corr.iter().enumerate() {
                    let Some(curr_id) = c_val.as_str() else {
                        continue;
                    };
                    if let Some(prev_id) = prev {
                        if prev_id == curr_id {
                            out.push(OrderingError {
                                collection: format!(
                                    "evidence[{ev_idx}].detail.correlated_evidence"
                                ),
                                index: c_idx,
                                previous_id: prev_id.to_owned(),
                                current_id: curr_id.to_owned(),
                                reason: "duplicate id".to_owned(),
                            });
                        } else if prev_id > curr_id {
                            out.push(OrderingError {
                                collection: format!(
                                    "evidence[{ev_idx}].detail.correlated_evidence"
                                ),
                                index: c_idx,
                                previous_id: prev_id.to_owned(),
                                current_id: curr_id.to_owned(),
                                reason: "ids not sorted in ascending byte order".to_owned(),
                            });
                        }
                    }
                    prev = Some(curr_id);
                }
            }
        }
    }

    out
}

/// Reports duplicate site references inside a usage's `call_sites`.
fn check_call_site_dups(call_sites: &[SiteId], u_idx: usize, out: &mut Vec<OrderingError>) {
    if call_sites.len() <= 1 {
        return;
    }
    if call_sites.len() <= 8 {
        for (c_idx, &csid) in call_sites.iter().enumerate() {
            if call_sites[..c_idx].contains(&csid) {
                let s = csid.to_canonical_string();
                out.push(OrderingError {
                    collection: format!("usages[{u_idx}].call_sites"),
                    index: c_idx,
                    previous_id: s.clone(),
                    current_id: s,
                    reason: "duplicate id".to_owned(),
                });
            }
        }
        return;
    }
    let mut seen = HashSet::with_capacity(call_sites.len());
    for (c_idx, &csid) in call_sites.iter().enumerate() {
        if !seen.insert(csid) {
            let s = csid.to_canonical_string();
            out.push(OrderingError {
                collection: format!("usages[{u_idx}].call_sites"),
                index: c_idx,
                previous_id: s.clone(),
                current_id: s,
                reason: "duplicate id".to_owned(),
            });
        }
    }
}

/// Reports duplicate site references inside a configuration's `member_sites`.
fn check_member_site_dups(
    member_sites: &[SiteId],
    site_idx: usize,
    cfg_idx: usize,
    out: &mut Vec<OrderingError>,
) {
    if member_sites.len() <= 1 {
        return;
    }
    if member_sites.len() <= 8 {
        for (m_idx, &msid) in member_sites.iter().enumerate() {
            if member_sites[..m_idx].contains(&msid) {
                let s = msid.to_canonical_string();
                out.push(OrderingError {
                    collection: format!("sites[{site_idx}].configurations[{cfg_idx}].member_sites"),
                    index: m_idx,
                    previous_id: s.clone(),
                    current_id: s,
                    reason: "duplicate id".to_owned(),
                });
            }
        }
        return;
    }
    let mut seen = HashSet::with_capacity(member_sites.len());
    for (m_idx, &msid) in member_sites.iter().enumerate() {
        if !seen.insert(msid) {
            let s = msid.to_canonical_string();
            out.push(OrderingError {
                collection: format!("sites[{site_idx}].configurations[{cfg_idx}].member_sites"),
                index: m_idx,
                previous_id: s.clone(),
                current_id: s,
                reason: "duplicate id".to_owned(),
            });
        }
    }
}

/// Checks canonical asset ordering by prefix rank then identifier and appends any errors.
fn check_asset_ordering(assets: &[Asset], out: &mut Vec<OrderingError>) -> bool {
    let mut strictly_sorted = true;
    for i in 1..assets.len() {
        let ord = cmp_asset(&assets[i - 1], &assets[i]);
        match ord {
            std::cmp::Ordering::Equal => {
                strictly_sorted = false;
                let s = assets[i].id().to_canonical_string();
                out.push(OrderingError {
                    collection: "assets".to_owned(),
                    index: i,
                    previous_id: assets[i - 1].id().to_canonical_string(),
                    current_id: s,
                    reason: "duplicate id".to_owned(),
                });
            }
            std::cmp::Ordering::Greater => {
                strictly_sorted = false;
                out.push(OrderingError {
                    collection: "assets".to_owned(),
                    index: i,
                    previous_id: assets[i - 1].id().to_canonical_string(),
                    current_id: assets[i].id().to_canonical_string(),
                    reason: "ids not sorted in ascending byte order".to_owned(),
                });
            }
            std::cmp::Ordering::Less => {}
        }
    }
    strictly_sorted
}
