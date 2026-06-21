// Breadcrumb: crates/qlens-analysis/src/engine.rs
//! Deterministic graph assembly for facts emitted from source code.

use qlens_core::{AssetId, Calg, ComponentId, ComponentRole, EvidenceId, FlowId, SiteId, UsageId};
use qlens_kb::Kb;
use qlens_qlg::{Asset, Component, Evidence, FactGraph, Flow, GraphError, Site, Usage};
use std::collections::{BTreeMap, BTreeSet};

use crate::site_emit::build_code_algorithm_asset;
use crate::AnalysisError;

/// Builds the root component for a source analysis.
#[must_use]
pub fn application_component(subject_name: &str) -> Component {
    Component {
        id: ComponentId::derive_root(subject_name),
        purl: None,
        name: subject_name.to_owned(),
        version: None,
        role: ComponentRole::Application,
        scope: None,
        direct: Some(true),
        crypto_class: None,
        pq_capability: None,
        summary_source: None,
        algorithm_selection: None,
        extra: BTreeMap::new(),
    }
}

/// Facts keyed by stable identities, ready for insertion into a graph.
#[derive(Default)]
pub struct FactBatch {
    /// Source sites that anchor the facts.
    pub sites: BTreeMap<SiteId, Site>,
    /// Assets referenced by the analysis.
    pub assets: BTreeMap<AssetId, Asset>,
    /// Source flows.
    pub flows: BTreeMap<FlowId, Flow>,
    /// Supporting evidence.
    pub evidence: BTreeMap<EvidenceId, Evidence>,
    /// Observed operations.
    pub usages: BTreeMap<UsageId, Usage>,
}

impl FactBatch {
    /// Inserts facts in dependency order and returns all insertion errors in order.
    #[must_use]
    pub fn insert(self, graph: &mut FactGraph) -> Vec<GraphError> {
        let mut errors = Vec::new();
        for (_, site) in self.sites {
            if let Err(err) = graph.insert_site(site) {
                errors.push(err);
            }
        }
        for (_, asset) in self.assets {
            if let Err(err) = upsert_asset_merging_sites(graph, asset) {
                errors.push(err);
            }
        }
        for (_, flow) in self.flows {
            if let Err(err) = graph.insert_flow(flow) {
                errors.push(err);
            }
        }
        for (_, ev) in self.evidence {
            if let Err(err) = graph.insert_evidence(ev) {
                errors.push(err);
            }
        }
        for (_, usage) in self.usages {
            if let Err(err) = graph.insert_usage(usage) {
                errors.push(err);
            }
        }
        errors
    }
}

/// Resolves registry metadata and associates each algorithm with its observed sites.
///
/// # Errors
/// Returns an error for an unknown algorithm or an invalid graph insertion.
pub fn insert_assets(
    graph: &mut FactGraph,
    kb: &Kb,
    assets: BTreeMap<Calg, BTreeSet<SiteId>>,
) -> Result<(), AnalysisError> {
    for (id, sites) in assets {
        if kb.algorithm(id.registry_id()).is_none() {
            return Err(AnalysisError::UnknownAlgorithm(id.registry_id().to_owned()));
        }
        let mut asset = build_code_algorithm_asset(&id, kb);
        asset.sites = sites.into_iter().collect();
        upsert_asset_merging_sites(graph, Asset::Algorithm(asset))?;
    }
    Ok(())
}

/// Merges source sites, combining equivalent configurations from distinct functions.
#[doc(hidden)]
pub fn upsert_site_preferring_excerpt(sites: &mut BTreeMap<SiteId, Site>, incoming: Site) {
    upsert_site(sites, incoming, merge_configurations);
}

/// Consolidates repeated observations before merging facts across functions.
#[doc(hidden)]
pub fn consolidate_func_sites(sites: &mut Vec<Site>) {
    let mut map = BTreeMap::new();
    for site in sites.drain(..) {
        upsert_site(&mut map, site, append_distinct_configurations);
    }
    *sites = map.into_values().collect();
}

fn upsert_site(
    sites: &mut BTreeMap<SiteId, Site>,
    mut incoming: Site,
    apply_configurations: fn(&mut Site, Vec<qlens_core::ConfigurationRecord>),
) {
    match sites.get_mut(&incoming.id) {
        Some(existing) => {
            if existing.excerpt.is_none() && incoming.excerpt.is_some() {
                existing.excerpt = incoming.excerpt;
            } else if let (Some(ex), Some(inc)) = (&existing.excerpt, &incoming.excerpt) {
                if qlens_core::redact::contains_redaction_marker(inc)
                    && !qlens_core::redact::contains_redaction_marker(ex)
                {
                    existing.excerpt = incoming.excerpt;
                }
            }
            if existing.bytes.is_none() && incoming.bytes.is_some() {
                existing.bytes = incoming.bytes;
            }
            if existing.api_call.is_none() && incoming.api_call.is_some() {
                existing.api_call = incoming.api_call;
            } else if let (Some(ex_ac), Some(in_ac)) = (&mut existing.api_call, incoming.api_call) {
                for (k, v) in in_ac.arguments {
                    ex_ac.arguments.entry(k).or_insert(v);
                }
                for obs in in_ac.observations {
                    if !ex_ac.observations.contains(&obs) {
                        ex_ac.observations.push(obs);
                    }
                }
                for ev in in_ac.evidence {
                    if !ex_ac.evidence.contains(&ev) {
                        ex_ac.evidence.push(ev);
                    }
                }
                ex_ac.evidence.sort();
                ex_ac.evidence.dedup();
            }
            apply_configurations(existing, incoming.configurations);
            existing.configurations.sort_by_key(|a| a.id);
        }
        None => {
            incoming.configurations.sort_by_key(|a| a.id);
            sites.insert(incoming.id, incoming);
        }
    }
}

fn append_distinct_configurations(
    existing: &mut Site,
    configurations: Vec<qlens_core::ConfigurationRecord>,
) {
    for cfg in configurations {
        let duplicate = existing.configurations.iter().any(|c| {
            c.id == cfg.id
                || (c.disposition == cfg.disposition
                    && c.operation == cfg.operation
                    && c.algorithm == cfg.algorithm
                    && c.params == cfg.params
                    && c.condition == cfg.condition)
        });
        if !duplicate {
            existing.configurations.push(cfg);
        }
    }
}

fn merge_configurations(existing: &mut Site, configurations: Vec<qlens_core::ConfigurationRecord>) {
    for cfg in configurations {
        if let Some(target) = existing.configurations.iter_mut().find(|c| {
            c.id == cfg.id
                || (c.anchor_kind == cfg.anchor_kind
                    && c.disposition == cfg.disposition
                    && c.operation == cfg.operation
                    && c.algorithm == cfg.algorithm
                    && c.params == cfg.params
                    && c.key == cfg.key
                    && c.condition == cfg.condition)
        }) {
            merge_configuration_record(target, cfg);
        } else {
            existing.configurations.push(cfg);
        }
    }
}

/// Merges duplicate site-level attributes from `src` into an equivalent `ConfigurationRecord`.
fn merge_configuration_record(
    dst: &mut qlens_core::ConfigurationRecord,
    src: qlens_core::ConfigurationRecord,
) {
    qlens_core::ids::merge_site_ids(&mut dst.member_sites, &src.member_sites);
    for obs in src.observations {
        if !dst.observations.contains(&obs) {
            dst.observations.push(obs);
        }
    }
    for flow in src.flows {
        if !dst.flows.contains(&flow) {
            dst.flows.push(flow);
        }
    }
    for ev in src.evidence {
        if !dst.evidence.contains(&ev) {
            dst.evidence.push(ev);
        }
    }
    if dst.family.is_none() {
        dst.family = src.family;
    }
    if dst.primitive.is_none() {
        dst.primitive = src.primitive;
    }
    if dst.quantum.is_none() {
        dst.quantum = src.quantum;
    }
    if dst.classical_bits.is_none() {
        dst.classical_bits = src.classical_bits;
    }
    if dst.reachability.is_none() {
        dst.reachability = src.reachability;
    }
    if dst.tier.is_none() {
        dst.tier = src.tier;
    }
    if dst.confidence.is_none() {
        dst.confidence = src.confidence;
    }
}

/// Merges an asset with any prior observations of the same identity.
#[doc(hidden)]
pub fn merge_asset_into_map(map: &mut BTreeMap<AssetId, Asset>, incoming: Asset) {
    let id = incoming.id();
    let Some(existing) = map.remove(&id) else {
        map.insert(id, incoming);
        return;
    };
    let merged = existing.merge_observation(incoming);
    map.insert(id, merged);
}

fn upsert_asset_merging_sites(graph: &mut FactGraph, asset: Asset) -> Result<(), GraphError> {
    let id = asset.id();
    let Some(existing) = graph.get_asset(&id).cloned() else {
        return graph.insert_asset(asset);
    };
    let merged = existing.merge_observation(asset);
    if merged == *graph.get_asset(&id).expect("checked") {
        return Ok(());
    }
    graph.remove_asset(&id);
    graph.insert_asset(merged)
}
