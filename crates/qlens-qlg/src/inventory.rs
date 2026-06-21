// Breadcrumb: crates/qlens-qlg/src/inventory.rs — First-class operation and API-call inventory projection query.
//! First-class operation and API-call inventory projection query.
//!
//! Projects a QLG `scan` [`Document`] into either:
//! - [`InventoryView::Operations`]: completed cryptographic operations (`facts.usages`) with their
//!   resolved anchor sites and contributing `call_sites`, plus incomplete `site.configurations`
//!   records and call-collection coverage metadata.
//! - [`InventoryView::Calls`]: every API-call site (`site.api_call`) in `facts.sites`, linking each
//!   call site to the completed operations (`UsageId`s) and incomplete configurations it contributes
//!   to, plus call-collection coverage metadata.
//!
//! Requesting [`InventoryView::Calls`] on a historical or unsupported scan where
//! `header.scope.api_call_inventory` is `None` or reports uncollected calls returns an explicit
//! [`InventoryError::CallInventoryUnavailable`] error with a rescan instruction instead of silently
//! returning an empty call list.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use qlens_core::{
    ApiCallCoverageStatus, ApiCallInventory, ApiCallRecord, ConfigId, ConfigurationAnchorKind,
    ConfigurationDisposition, ConfigurationRecord, SiteId, UsageId,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{DocKind, DocUrn, Document, Site, Usage};

/// Requested inventory projection view.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum InventoryView {
    /// Operation-level inventory projecting completed `usages` (with contributing `call_sites`)
    /// and incomplete `site.configurations` records.
    #[default]
    Operations,
    /// Call-level inventory projecting all `site.api_call` records with back-links to completed
    /// operations and incomplete configurations.
    Calls,
}

impl InventoryView {
    /// Returns the canonical wire and CLI identifier for this view (`"operations"` or `"calls"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operations => "operations",
            Self::Calls => "calls",
        }
    }
}

impl fmt::Display for InventoryView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InventoryView {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "operations" | "operation" | "ops" => Ok(Self::Operations),
            "calls" | "call" | "api_calls" | "api-calls" => Ok(Self::Calls),
            other => Err(format!(
                "invalid inventory view `{other}` (expected `operations` or `calls`)"
            )),
        }
    }
}

/// Errors returned by [`inventory`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InventoryError {
    /// A referenced member is absent or lacks a call record.
    #[error("invalid inventory relationship {subject}.{field}: {target} is absent or is not an API-call site")]
    InvalidRelationship {
        /// Entity containing the reference.
        subject: String,
        /// Reference property.
        field: &'static str,
        /// Invalid target.
        target: SiteId,
    },
    /// Duplicate site IDs make relationship lookup ambiguous.
    #[error("duplicate inventory site ID {0}")]
    DuplicateSite(SiteId),
    /// [`inventory`] requires a `type: "scan"` QLG document.
    #[error("inventory projection requires a `scan` document, found `{found}`")]
    UnsupportedDocumentKind {
        /// Actual document kind encountered.
        found: DocKind,
    },

    /// [`InventoryView::Calls`] was requested on a scan document where API-call inventory collection
    /// was not active or not recorded.
    #[error("API-call inventory is unavailable (status: `{status}`): {reason}")]
    CallInventoryUnavailable {
        /// Coverage status reported by the document (`not_collected` or `not_applicable`).
        status: ApiCallCoverageStatus,
        /// Human-readable explanation and rescan instruction.
        reason: String,
    },
}

/// Summary totals across an [`Inventory`] projection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryTotals {
    /// Total number of completed cryptographic operations (`facts.usages`) in the document.
    pub operations: usize,
    /// Total number of incomplete configuration-only records (`site.configurations`) in the document.
    pub configurations: usize,
    /// Total number of typed API-call sites (`site.api_call`) in the document.
    pub call_sites: usize,
}

/// A projected completed cryptographic operation in [`InventoryView::Operations`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OperationInventoryItem<'a> {
    /// Completed cryptographic operation record from `facts.usages`.
    pub usage: &'a Usage,
    /// Resolved primary anchor site (`usage.site`) from `facts.sites`, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_site: Option<&'a Site>,
    /// Resolved contributing API-call sites (`usage.call_sites`) in lifecycle order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_sites: Vec<&'a Site>,
}

/// A projected incomplete configuration-only record in [`InventoryView::Operations`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigurationInventoryItem<'a> {
    /// Anchor site hosting the configuration record.
    pub anchor_site: &'a Site,
    /// Configuration-only record attached to `anchor_site`.
    pub configuration: &'a ConfigurationRecord,
    /// Resolved contributing API-call sites (`configuration.member_sites`) in lifecycle order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_sites: Vec<&'a Site>,
}

/// Back-link from an API-call site to an incomplete configuration record it contributes to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ConfigurationLink {
    /// Anchor site ID hosting the configuration record.
    pub anchor_site: SiteId,
    /// Deterministic configuration record identifier (`configuration.id`).
    pub configuration_id: ConfigId,
    /// Disposition explaining why the configuration did not complete locally.
    pub disposition: ConfigurationDisposition,
}

/// A projected API-call site in [`InventoryView::Calls`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CallInventoryItem<'a> {
    /// Exact call site record from `facts.sites`.
    pub site: &'a Site,
    /// Structured API-call record (`site.api_call`) on `site`.
    pub api_call: &'a ApiCallRecord,
    /// Completed operations (`UsageId`s) that this call site contributes to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<UsageId>,
    /// Incomplete configuration records that this call site contributes to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configurations: Vec<ConfigurationLink>,
}

/// Projected operation or API-call inventory returned by [`inventory`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Inventory<'a> {
    /// Requested projection view (`operations` or `calls`).
    pub view: InventoryView,
    /// Source document URN (`header.id`).
    pub document_id: &'a DocUrn,
    /// Producer call-collection coverage metadata from `header.scope.api_call_inventory`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<&'a ApiCallInventory>,
    /// Summary counts across the scan document.
    pub totals: InventoryTotals,
    /// Projected completed cryptographic operations (populated for [`InventoryView::Operations`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<OperationInventoryItem<'a>>,
    /// Projected incomplete configuration-only records (populated for [`InventoryView::Operations`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configurations: Vec<ConfigurationInventoryItem<'a>>,
    /// Projected API-call sites (populated for [`InventoryView::Calls`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<CallInventoryItem<'a>>,
}

/// Validates that `coverage` confirms API-call inventory collection for [`InventoryView::Calls`].
fn ensure_call_inventory_available(
    coverage: Option<&ApiCallInventory>,
) -> Result<(), InventoryError> {
    match coverage {
        None => Err(InventoryError::CallInventoryUnavailable {
            status: ApiCallCoverageStatus::NotCollected,
            reason: "scan document does not contain `header.scope.api_call_inventory` metadata; rerun `qlens scan` with a QLG 1.0+ producer to collect API-call records".to_owned(),
        }),
        Some(inv)
            if !inv.collected
                || matches!(
                    inv.status,
                    ApiCallCoverageStatus::NotCollected | ApiCallCoverageStatus::NotApplicable
                ) =>
        {
            let detail = if inv.reasons.is_empty() {
                "API-call inventory was not collected for this scan; rerun `qlens scan` on a supported source target to collect API-call records".to_owned()
            } else {
                format!(
                    "{}; rerun `qlens scan` on a supported source target to collect API-call records",
                    inv.reasons.join("; ")
                )
            };
            Err(InventoryError::CallInventoryUnavailable {
                status: inv.status,
                reason: detail,
            })
        }
        Some(_) => Ok(()),
    }
}

/// Builds the deduplicated site index and validates usage and configuration site relationships.
fn build_validated_site_index(doc: &Document) -> Result<BTreeMap<SiteId, &Site>, InventoryError> {
    let mut site_by_id = BTreeMap::new();
    for site in &doc.facts.sites {
        if site_by_id.insert(site.id, site).is_some() {
            return Err(InventoryError::DuplicateSite(site.id));
        }
    }
    for usage in &doc.facts.usages {
        if !site_by_id.contains_key(&usage.site) {
            return Err(InventoryError::InvalidRelationship {
                subject: usage.id.to_string(),
                field: "site",
                target: usage.site,
            });
        }
        validate_members(
            &site_by_id,
            &usage.id.to_string(),
            "call_sites",
            &usage.call_sites,
        )?;
    }
    for site in &doc.facts.sites {
        for configuration in &site.configurations {
            validate_members(
                &site_by_id,
                &configuration.id.to_canonical_string(),
                "member_sites",
                &configuration.member_sites,
            )?;
        }
    }
    Ok(site_by_id)
}

/// Projects operations and configurations into [`InventoryView::Operations`].
fn build_operations_inventory<'a>(
    doc: &'a Document,
    coverage: Option<&'a ApiCallInventory>,
    totals: InventoryTotals,
    site_by_id: &BTreeMap<SiteId, &'a Site>,
) -> Inventory<'a> {
    let mut operations = Vec::with_capacity(totals.operations);
    for usage in &doc.facts.usages {
        let anchor_site = site_by_id.get(&usage.site).copied();
        let call_sites: Vec<&Site> = usage.call_sites.iter().map(|sid| site_by_id[sid]).collect();
        operations.push(OperationInventoryItem {
            usage,
            anchor_site,
            call_sites,
        });
    }

    let mut configurations = Vec::with_capacity(totals.configurations);
    for site in &doc.facts.sites {
        for cfg in &site.configurations {
            let member_sites: Vec<&Site> =
                cfg.member_sites.iter().map(|sid| site_by_id[sid]).collect();
            configurations.push(ConfigurationInventoryItem {
                anchor_site: site,
                configuration: cfg,
                member_sites,
            });
        }
    }

    Inventory {
        view: InventoryView::Operations,
        document_id: &doc.header.id,
        coverage,
        totals,
        operations,
        configurations,
        calls: Vec::new(),
    }
}

/// Projects API-call sites linked to their owning operations and configurations into [`InventoryView::Calls`].
fn build_calls_inventory<'a>(
    doc: &'a Document,
    coverage: Option<&'a ApiCallInventory>,
    totals: InventoryTotals,
) -> Inventory<'a> {
    let mut ops_by_call_site: BTreeMap<SiteId, Vec<UsageId>> = BTreeMap::new();
    for usage in &doc.facts.usages {
        if usage.call_sites.is_empty() {
            ops_by_call_site
                .entry(usage.site)
                .or_default()
                .push(usage.id);
        } else {
            for &sid in &usage.call_sites {
                ops_by_call_site.entry(sid).or_default().push(usage.id);
            }
        }
    }
    for list in ops_by_call_site.values_mut() {
        list.sort();
        list.dedup();
    }

    let mut cfgs_by_call_site: BTreeMap<SiteId, Vec<ConfigurationLink>> = BTreeMap::new();
    for site in &doc.facts.sites {
        for cfg in &site.configurations {
            let link = ConfigurationLink {
                anchor_site: site.id,
                configuration_id: cfg.id,
                disposition: cfg.disposition,
            };
            if cfg.member_sites.is_empty() {
                if cfg.anchor_kind != ConfigurationAnchorKind::CompositeLiteral {
                    cfgs_by_call_site.entry(site.id).or_default().push(link);
                }
            } else {
                for &msid in &cfg.member_sites {
                    cfgs_by_call_site
                        .entry(msid)
                        .or_default()
                        .push(link.clone());
                }
            }
        }
    }
    for list in cfgs_by_call_site.values_mut() {
        list.sort();
        list.dedup();
    }

    let mut calls = Vec::with_capacity(totals.call_sites);
    for site in &doc.facts.sites {
        let Some(ref api_call) = site.api_call else {
            continue;
        };
        let operations = ops_by_call_site.remove(&site.id).unwrap_or_default();
        let configurations = cfgs_by_call_site.remove(&site.id).unwrap_or_default();
        calls.push(CallInventoryItem {
            site,
            api_call,
            operations,
            configurations,
        });
    }

    Inventory {
        view: InventoryView::Calls,
        document_id: &doc.header.id,
        coverage,
        totals,
        operations: Vec::new(),
        configurations: Vec::new(),
        calls,
    }
}

/// Projects a QLG `scan` [`Document`] into an operation inventory ([`InventoryView::Operations`])
/// or an API-call inventory ([`InventoryView::Calls`]).
///
/// # Errors
///
/// - Returns [`InventoryError::UnsupportedDocumentKind`] if `doc.header.kind != DocKind::Scan`.
/// - Returns [`InventoryError::CallInventoryUnavailable`] when `view == InventoryView::Calls` and
///   `doc.header.scope.api_call_inventory` is `None` or reports that API-call collection was not
///   performed (`!collected` or status `not_collected` / `not_applicable`).
pub fn inventory(doc: &Document, view: InventoryView) -> Result<Inventory<'_>, InventoryError> {
    if doc.header.kind != DocKind::Scan {
        return Err(InventoryError::UnsupportedDocumentKind {
            found: doc.header.kind,
        });
    }

    let coverage = doc
        .header
        .scope
        .as_ref()
        .and_then(|s| s.api_call_inventory.as_ref());

    if view == InventoryView::Calls {
        ensure_call_inventory_available(coverage)?;
    }

    let site_by_id = build_validated_site_index(doc)?;

    let totals = InventoryTotals {
        operations: doc.facts.usages.len(),
        configurations: doc.facts.sites.iter().map(|s| s.configurations.len()).sum(),
        call_sites: doc
            .facts
            .sites
            .iter()
            .filter(|s| s.api_call.is_some())
            .count(),
    };

    match view {
        InventoryView::Operations => Ok(build_operations_inventory(
            doc,
            coverage,
            totals,
            &site_by_id,
        )),
        InventoryView::Calls => Ok(build_calls_inventory(doc, coverage, totals)),
    }
}

fn validate_members(
    sites: &BTreeMap<SiteId, &Site>,
    subject: &str,
    field: &'static str,
    members: &[SiteId],
) -> Result<(), InventoryError> {
    for target in members {
        if !sites
            .get(target)
            .is_some_and(|site| site.api_call.is_some())
        {
            return Err(InventoryError::InvalidRelationship {
                subject: subject.to_owned(),
                field,
                target: *target,
            });
        }
    }
    Ok(())
}
