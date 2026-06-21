// Breadcrumb: crates/qlens-qlg/src/graph.rs — Deterministic, order-independent FactGraph over QLG entities.
//! Deterministic, order-independent `FactGraph` container over QLG 1.0 fact entities.
//!
//! Stores components, assets, sites, flows, evidence, and usages keyed by canonical ID,
//! supports atomic order-independent merging, and reuses [`crate::check::check_fact_references`]
//! for referential integrity verification.

use std::collections::BTreeMap;

use qlens_core::{
    AssetId, CallerWitnessRecord, ComponentId, EvidenceId, FlowId, FlowRole, SiteId, UsageId,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::check::{check_fact_references, DanglingRef, EntityIndex, QlgEntityKind};
use crate::model::{Asset, Component, Evidence, Flow, Site, Usage};
use crate::witness::{caller_witness_record_from_evidence, is_caller_witness_evidence};

/// Errors returned when inserting into or merging [`FactGraph`]s.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GraphError {
    /// Attempted to insert or merge an entity whose ID already exists with different content.
    #[error("conflicting {kind:?} entity for ID `{id}`")]
    ConflictingEntity {
        /// Entity kind.
        kind: QlgEntityKind,
        /// Canonical identifier string.
        id: String,
    },

    /// Evidence payload violated domain validation rules (such as `caller-witness-v1`).
    #[error("invalid evidence `{id}`: {reason}")]
    InvalidEvidence {
        /// Canonical evidence identifier string.
        id: String,
        /// Description of the validation failure.
        reason: String,
    },
}

/// Deterministic, order-independent typed property graph of cryptographic facts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactGraph {
    components: BTreeMap<ComponentId, Component>,
    assets: BTreeMap<AssetId, Asset>,
    sites: BTreeMap<SiteId, Site>,
    flows: BTreeMap<FlowId, Flow>,
    evidence: BTreeMap<EvidenceId, Evidence>,
    usages: BTreeMap<UsageId, Usage>,
}

impl FactGraph {
    /// Creates an empty [`FactGraph`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a [`Component`]. Succeeds idempotently if an identical component already exists.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ConflictingEntity`] if a different component shares `component.id`.
    pub fn insert_component(&mut self, component: Component) -> Result<(), GraphError> {
        insert_idempotent(
            &mut self.components,
            component.id,
            component,
            QlgEntityKind::Component,
        )
    }

    /// Inserts an [`Asset`]. Succeeds idempotently if an identical asset already exists.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ConflictingEntity`] if a different asset shares the same ID.
    pub fn insert_asset(&mut self, asset: Asset) -> Result<(), GraphError> {
        let id = asset.id();
        insert_idempotent(&mut self.assets, id, asset, QlgEntityKind::Asset)
    }

    /// Inserts a [`Site`]. Succeeds idempotently if an identical site already exists.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ConflictingEntity`] if a different site shares `site.id`.
    pub fn insert_site(&mut self, site: Site) -> Result<(), GraphError> {
        insert_idempotent(&mut self.sites, site.id, site, QlgEntityKind::Site)
    }

    /// Inserts a [`Flow`]. Succeeds idempotently if an identical flow already exists.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ConflictingEntity`] if a different flow shares `flow.id`.
    pub fn insert_flow(&mut self, flow: Flow) -> Result<(), GraphError> {
        insert_idempotent(&mut self.flows, flow.id, flow, QlgEntityKind::Flow)
    }

    /// Inserts an [`Evidence`] item. Succeeds idempotently if an identical item already exists.
    ///
    /// Validates `caller-witness-v1` payloads before insertion.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::InvalidEvidence`] if a `caller-witness-v1` item violates schema rules,
    /// or [`GraphError::ConflictingEntity`] if a different item shares `item.id`.
    pub fn insert_evidence(&mut self, item: Evidence) -> Result<(), GraphError> {
        if is_caller_witness_evidence(&item) {
            caller_witness_record_from_evidence(&item).map_err(|err| {
                GraphError::InvalidEvidence {
                    id: item.id.to_string(),
                    reason: err.to_string(),
                }
            })?;
        }
        insert_idempotent(&mut self.evidence, item.id, item, QlgEntityKind::Evidence)
    }

    /// Inserts a [`Usage`]. Succeeds idempotently if an identical usage already exists.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ConflictingEntity`] if a different usage shares `usage.id`.
    pub fn insert_usage(&mut self, usage: Usage) -> Result<(), GraphError> {
        insert_idempotent(&mut self.usages, usage.id, usage, QlgEntityKind::Usage)
    }

    /// Returns an iterator over components sorted by canonical ID byte order.
    pub fn components(&self) -> impl Iterator<Item = &Component> {
        self.components.values()
    }

    /// Returns an iterator over assets sorted by canonical ID byte order.
    pub fn assets(&self) -> impl Iterator<Item = &Asset> {
        self.assets.values()
    }

    /// Returns an iterator over sites sorted by canonical ID byte order.
    pub fn sites(&self) -> impl Iterator<Item = &Site> {
        self.sites.values()
    }

    /// Returns an iterator over flows sorted by canonical ID byte order.
    pub fn flows(&self) -> impl Iterator<Item = &Flow> {
        self.flows.values()
    }

    /// Returns an iterator over evidence sorted by canonical ID byte order.
    pub fn evidence(&self) -> impl Iterator<Item = &Evidence> {
        self.evidence.values()
    }

    /// Returns an iterator over usages sorted by canonical ID byte order.
    pub fn usages(&self) -> impl Iterator<Item = &Usage> {
        self.usages.values()
    }

    /// Looks up a component by ID.
    #[must_use]
    pub fn get_component(&self, id: &ComponentId) -> Option<&Component> {
        self.components.get(id)
    }

    /// Looks up an asset by ID.
    #[must_use]
    pub fn get_asset(&self, id: &AssetId) -> Option<&Asset> {
        self.assets.get(id)
    }

    /// Looks up a site by ID.
    #[must_use]
    pub fn get_site(&self, id: &SiteId) -> Option<&Site> {
        self.sites.get(id)
    }

    /// Looks up a flow by ID.
    #[must_use]
    pub fn get_flow(&self, id: &FlowId) -> Option<&Flow> {
        self.flows.get(id)
    }

    /// Looks up an evidence item by ID.
    #[must_use]
    pub fn get_evidence(&self, id: &EvidenceId) -> Option<&Evidence> {
        self.evidence.get(id)
    }

    /// Looks up a usage by ID.
    #[must_use]
    pub fn get_usage(&self, id: &UsageId) -> Option<&Usage> {
        self.usages.get(id)
    }

    /// Removes a component by ID and returns it if present.
    pub fn remove_component(&mut self, id: &ComponentId) -> Option<Component> {
        self.components.remove(id)
    }

    /// Removes an asset by ID and returns it if present.
    pub fn remove_asset(&mut self, id: &AssetId) -> Option<Asset> {
        self.assets.remove(id)
    }

    /// Removes a site by ID and returns it if present.
    pub fn remove_site(&mut self, id: &SiteId) -> Option<Site> {
        self.sites.remove(id)
    }

    /// Removes a flow by ID and returns it if present.
    pub fn remove_flow(&mut self, id: &FlowId) -> Option<Flow> {
        self.flows.remove(id)
    }

    /// Removes an evidence item by ID and returns it if present.
    pub fn remove_evidence(&mut self, id: &EvidenceId) -> Option<Evidence> {
        self.evidence.remove(id)
    }

    /// Removes a usage by ID and returns it if present.
    pub fn remove_usage(&mut self, id: &UsageId) -> Option<Usage> {
        self.usages.remove(id)
    }

    /// Atomically and deterministically merges `other` into `self`.
    ///
    /// If any entity ID appears in both graphs with non-equal content, `self` is
    /// left unmodified and [`GraphError::ConflictingEntity`] is returned.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ConflictingEntity`] on the first conflicting ID (in canonical order).
    pub fn merge(&mut self, other: Self) -> Result<(), GraphError> {
        check_no_conflicts(
            &self.components,
            &other.components,
            QlgEntityKind::Component,
        )?;
        check_no_conflicts(&self.assets, &other.assets, QlgEntityKind::Asset)?;
        check_no_conflicts(&self.sites, &other.sites, QlgEntityKind::Site)?;
        check_no_conflicts(&self.flows, &other.flows, QlgEntityKind::Flow)?;
        check_no_conflicts(&self.evidence, &other.evidence, QlgEntityKind::Evidence)?;
        check_no_conflicts(&self.usages, &other.usages, QlgEntityKind::Usage)?;

        self.components.extend(other.components);
        self.assets.extend(other.assets);
        self.sites.extend(other.sites);
        self.flows.extend(other.flows);
        self.evidence.extend(other.evidence);
        self.usages.extend(other.usages);
        Ok(())
    }

    /// Validates all `caller-witness-v1` evidence records stored in this graph, including
    /// `proof_flow` invariants (`FlowRole::Link` or `FlowRole::ParamOrigin`).
    #[must_use]
    pub fn validate_witness_evidence(&self) -> Vec<GraphError> {
        let mut errors = Vec::new();
        for item in self.evidence.values() {
            if !is_caller_witness_evidence(item) {
                continue;
            }
            match caller_witness_record_from_evidence(item) {
                Err(err) => errors.push(GraphError::InvalidEvidence {
                    id: item.id.to_string(),
                    reason: err.to_string(),
                }),
                Ok(CallerWitnessRecord::Witness(w)) => {
                    if let Some(fid) = w.proof_flow {
                        if let Some(flow) = self.flows.get(&fid) {
                            if !matches!(flow.role, FlowRole::Link | FlowRole::ParamOrigin) {
                                errors.push(GraphError::InvalidEvidence {
                                    id: item.id.to_string(),
                                    reason: format!(
                                        "proof_flow `{fid}` must have role `link` or `param_origin`, found `{}`",
                                        flow.role.as_str()
                                    ),
                                });
                            }
                        }
                    }
                }
                Ok(CallerWitnessRecord::TerminalCoverage(_)) => {}
            }
        }
        errors
    }

    /// Checks referential integrity across all entities and returns sorted [`DanglingRef`]s.
    #[must_use]
    pub fn check_references(&self) -> Vec<DanglingRef> {
        let index = EntityIndex::from_graph(self);
        let mut out = Vec::new();
        check_fact_references(
            self.assets.values(),
            self.sites.values(),
            self.flows.values(),
            self.evidence.values(),
            self.usages.values(),
            &index,
            &mut out,
        );
        out.sort();
        out.dedup();
        out
    }
}

/// Inserts `(key, val)` into `map`, accepting exact duplicates and rejecting conflicts.
fn insert_idempotent<K, V>(
    map: &mut BTreeMap<K, V>,
    key: K,
    val: V,
    kind: QlgEntityKind,
) -> Result<(), GraphError>
where
    K: Ord + std::fmt::Display,
    V: PartialEq,
{
    if let Some(existing) = map.get(&key) {
        if *existing != val {
            return Err(GraphError::ConflictingEntity {
                kind,
                id: key.to_string(),
            });
        }
        return Ok(());
    }
    map.insert(key, val);
    Ok(())
}

/// Rejects any key shared by `dst` and `src` whose values differ.
fn check_no_conflicts<K, V>(
    dst: &BTreeMap<K, V>,
    src: &BTreeMap<K, V>,
    kind: QlgEntityKind,
) -> Result<(), GraphError>
where
    K: Ord + std::fmt::Display,
    V: PartialEq,
{
    for (k, v) in src {
        if let Some(existing) = dst.get(k) {
            if existing != v {
                return Err(GraphError::ConflictingEntity {
                    kind,
                    id: k.to_string(),
                });
            }
        }
    }
    Ok(())
}
