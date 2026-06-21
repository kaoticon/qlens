// Breadcrumb: crates/qlens-qlg/src/check/index.rs — Shared lookup index over QLG Documents and FactGraphs.
//! Shared typed lookup index used by referential integrity checks on both [`Document`] and
//! [`FactGraph`].

use std::collections::HashSet;
use std::hash::Hash;

use qlens_core::{
    AssetId, Calg, CertId, ComponentId, ConfigId, EvidenceId, FlowId, Id, IdKind, KeyId, LibId,
    PatchId, RemediationId, SeriesId, SiteId, UsageId,
};

use crate::graph::FactGraph;
use crate::model::{Asset, Component, Document, Evidence, Flow, Patch, Remediation, Site, Usage};

use super::{asset_prefix_rank, cmp_asset_to_id, SortFlags};

/// Maps a base-32 `Id<K>` prefix to a 10-bit monotonic rank segment (`0..1024`).
#[inline]
fn id_rank_segment<K: IdKind>(id: &Id<K>) -> usize {
    const B32_RANK: [u8; 32] = [
        6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31, 0, 1, 2, 3, 4, 5,
    ];
    let b = id.as_bytes();
    let w = u16::from_be_bytes([b[0], b[1]]);
    (usize::from(B32_RANK[(w >> 11) as usize]) << 5)
        | usize::from(B32_RANK[((w >> 6) & 0x1f) as usize])
}

/// Lookup structure for typed IDs backed by sorted slices, prefix-indexed slices, sets, or graphs.
enum IdLookup<'a, T, K> {
    Sorted(&'a [T], fn(&T) -> K),
    Indexed(&'a [T], fn(&T) -> K, fn(&K) -> usize, Box<[u32; 1025]>),
    Set(HashSet<K>),
    Empty,
}

impl<'a, T, K: IdKind> IdLookup<'a, T, Id<K>> {
    /// Builds a sorted, prefix-indexed, or hashed lookup index over typed `Id<K>` entities.
    fn from_id_slice(items: &'a [T], is_sorted: bool, key: fn(&T) -> Id<K>) -> Self {
        if is_sorted && items.len() >= 1024 {
            let mut offsets = Box::new([0u32; 1025]);
            let mut cursor = 0usize;
            for (idx, item) in items.iter().enumerate() {
                let seg = id_rank_segment(&key(item));
                while cursor <= seg {
                    offsets[cursor] = idx as u32;
                    cursor += 1;
                }
            }
            let total = items.len() as u32;
            while cursor <= 1024 {
                offsets[cursor] = total;
                cursor += 1;
            }
            Self::Indexed(items, key, id_rank_segment::<K>, offsets)
        } else if is_sorted {
            Self::Sorted(items, key)
        } else {
            let mut set = HashSet::with_capacity(items.len());
            for item in items {
                set.insert(key(item));
            }
            Self::Set(set)
        }
    }
}

impl<'a, T, K: Ord + Eq + Hash + Copy> IdLookup<'a, T, K> {
    /// Searches sorted storage (using prefix segments when available) for `k`.
    #[inline]
    fn find_in_sorted(&self, k: &K) -> Option<usize> {
        match self {
            Self::Indexed(items, key, seg_fn, offsets) => {
                let seg = seg_fn(k);
                let lo = offsets[seg] as usize;
                let hi = offsets[seg + 1] as usize;
                items[lo..hi]
                    .binary_search_by(|item| key(item).cmp(k))
                    .ok()
                    .map(|rel| lo + rel)
            }
            Self::Sorted(items, key) => items.binary_search_by(|item| key(item).cmp(k)).ok(),
            Self::Set(_) | Self::Empty => None,
        }
    }

    /// Returns `true` when `k` is present in the indexed entity slice.
    #[inline]
    fn contains(&self, k: &K) -> bool {
        match self {
            Self::Indexed(..) | Self::Sorted(..) => self.find_in_sorted(k).is_some(),
            Self::Set(set) => set.contains(k),
            Self::Empty => false,
        }
    }
}

/// Asset lookup index exploiting canonical `cmp_asset` order when available.
enum AssetLookup<'a> {
    Sorted(&'a [Asset]),
    Set(HashSet<AssetId>),
    Graph(&'a FactGraph),
}

impl<'a> AssetLookup<'a> {
    /// Builds an asset lookup index from a slice and its sort flag.
    fn from_slice(items: &'a [Asset], is_sorted: bool) -> Self {
        if is_sorted {
            Self::Sorted(items)
        } else {
            Self::Set(items.iter().map(Asset::id).collect())
        }
    }

    /// Returns `true` if an asset matching `id` exists.
    fn contains_asset_id(&self, id: &AssetId) -> bool {
        match self {
            Self::Sorted(items) => items
                .binary_search_by(|asset| cmp_asset_to_id(asset, id))
                .is_ok(),
            Self::Set(set) => set.contains(id),
            Self::Graph(graph) => graph.get_asset(id).is_some(),
        }
    }

    /// Returns `true` if an `Asset::Algorithm` matching `calg` exists.
    fn contains_calg(&self, calg: &Calg) -> bool {
        match self {
            Self::Sorted(items) => items
                .binary_search_by(|asset| match asset {
                    Asset::Algorithm(a) => a.id.cmp(calg),
                    _ => asset_prefix_rank(asset).cmp(&0),
                })
                .is_ok(),
            Self::Set(set) => set.contains(&AssetId::Algorithm(calg.clone())),
            Self::Graph(graph) => graph.get_asset(&AssetId::Algorithm(calg.clone())).is_some(),
        }
    }

    /// Returns `true` if an `Asset::Key` matching `kid` exists.
    fn contains_key(&self, kid: &KeyId) -> bool {
        match self {
            Self::Sorted(items) => items
                .binary_search_by(|asset| match asset {
                    Asset::Key(k) => k.id.cmp(kid),
                    _ => asset_prefix_rank(asset).cmp(&2),
                })
                .is_ok(),
            Self::Set(set) => set.contains(&AssetId::Key(*kid)),
            Self::Graph(graph) => graph.get_asset(&AssetId::Key(*kid)).is_some(),
        }
    }

    /// Returns `true` if an `Asset::Certificate` matching `cid` exists.
    fn contains_cert(&self, cid: &CertId) -> bool {
        match self {
            Self::Sorted(items) => items
                .binary_search_by(|asset| match asset {
                    Asset::Certificate(c) => c.id.cmp(cid),
                    _ => asset_prefix_rank(asset).cmp(&1),
                })
                .is_ok(),
            Self::Set(set) => set.contains(&AssetId::Certificate(*cid)),
            Self::Graph(graph) => graph.get_asset(&AssetId::Certificate(*cid)).is_some(),
        }
    }

    /// Returns `true` if an `Asset::Library` matching `lid` exists.
    fn contains_lib(&self, lid: &LibId) -> bool {
        match self {
            Self::Sorted(items) => items
                .binary_search_by(|asset| match asset {
                    Asset::Library(l) => l.id.cmp(lid),
                    _ => asset_prefix_rank(asset).cmp(&3),
                })
                .is_ok(),
            Self::Set(set) => set.contains(&AssetId::Library(*lid)),
            Self::Graph(graph) => graph.get_asset(&AssetId::Library(*lid)).is_some(),
        }
    }
}

/// Unified typed lookup table backing referential integrity checks on both [`Document`] and
/// [`FactGraph`].
pub(crate) struct EntityIndex<'a> {
    graph: Option<&'a FactGraph>,
    components: IdLookup<'a, Component, ComponentId>,
    assets: AssetLookup<'a>,
    sites: IdLookup<'a, Site, SiteId>,
    sites_sorted_slice: Option<&'a [Site]>,
    call_sites: Option<HashSet<SiteId>>,
    configs: HashSet<ConfigId>,
    flows: IdLookup<'a, Flow, FlowId>,
    evidence: IdLookup<'a, Evidence, EvidenceId>,
    usages: IdLookup<'a, Usage, UsageId>,
    remediations: IdLookup<'a, Remediation, RemediationId>,
    patches: IdLookup<'a, Patch, PatchId>,
    series: HashSet<SeriesId>,
}

impl<'a> EntityIndex<'a> {
    /// Builds an [`EntityIndex`] over a [`Document`] exploiting verified sort order flags.
    pub(super) fn from_document(doc: &'a Document, flags: &SortFlags, is_overlay: bool) -> Self {
        let call_sites = (!is_overlay && !flags.sites).then(|| {
            doc.facts
                .sites
                .iter()
                .filter(|s| s.api_call.is_some())
                .map(|s| s.id)
                .collect()
        });
        let configs = if is_overlay {
            HashSet::new()
        } else {
            doc.facts
                .sites
                .iter()
                .flat_map(|s| s.configurations.iter().map(|cfg| cfg.id))
                .collect()
        };
        let series = doc
            .judgments
            .remediations
            .iter()
            .filter_map(|r| r.series.as_ref().map(|s| s.id))
            .collect();
        Self {
            graph: None,
            components: IdLookup::from_id_slice(&doc.facts.components, flags.components, |c| c.id),
            assets: AssetLookup::from_slice(&doc.facts.assets, flags.assets),
            sites: IdLookup::from_id_slice(&doc.facts.sites, flags.sites, |s| s.id),
            sites_sorted_slice: flags.sites.then_some(doc.facts.sites.as_slice()),
            call_sites,
            configs,
            flows: IdLookup::from_id_slice(&doc.facts.flows, flags.flows, |f| f.id),
            evidence: IdLookup::from_id_slice(&doc.facts.evidence, flags.evidence, |e| e.id),
            usages: IdLookup::from_id_slice(&doc.facts.usages, flags.usages, |u| u.id),
            remediations: IdLookup::from_id_slice(
                &doc.judgments.remediations,
                flags.remediations,
                |r| r.id,
            ),
            patches: IdLookup::from_id_slice(&doc.judgments.patches, flags.patches, |p| p.id),
            series,
        }
    }

    /// Builds an [`EntityIndex`] borrowing directly from a [`FactGraph`].
    pub(crate) fn from_graph(graph: &'a FactGraph) -> Self {
        let configs = graph
            .sites()
            .flat_map(|s| s.configurations.iter().map(|cfg| cfg.id))
            .collect();
        Self {
            graph: Some(graph),
            components: IdLookup::Empty,
            assets: AssetLookup::Graph(graph),
            sites: IdLookup::Empty,
            sites_sorted_slice: None,
            call_sites: None,
            configs,
            flows: IdLookup::Empty,
            evidence: IdLookup::Empty,
            usages: IdLookup::Empty,
            remediations: IdLookup::Empty,
            patches: IdLookup::Empty,
            series: HashSet::new(),
        }
    }

    /// Returns `true` when component `id` exists.
    pub(super) fn has_component(&self, id: &ComponentId) -> bool {
        match self.graph {
            Some(graph) => graph.get_component(id).is_some(),
            None => self.components.contains(id),
        }
    }

    /// Returns `true` when asset `id` exists.
    pub(super) fn has_asset_id(&self, id: &AssetId) -> bool {
        self.assets.contains_asset_id(id)
    }

    /// Returns `true` when algorithm asset `calg` exists.
    pub(super) fn has_calg(&self, calg: &Calg) -> bool {
        self.assets.contains_calg(calg)
    }

    /// Returns `true` when key asset `id` exists.
    pub(super) fn has_key(&self, id: &KeyId) -> bool {
        self.assets.contains_key(id)
    }

    /// Returns `true` when certificate asset `id` exists.
    pub(super) fn has_cert(&self, id: &CertId) -> bool {
        self.assets.contains_cert(id)
    }

    /// Returns `true` when library asset `id` exists.
    pub(super) fn has_lib(&self, id: &LibId) -> bool {
        self.assets.contains_lib(id)
    }

    /// Returns `true` when site `id` exists.
    pub(super) fn has_site(&self, id: &SiteId) -> bool {
        match self.graph {
            Some(graph) => graph.get_site(id).is_some(),
            None => self.sites.contains(id),
        }
    }

    /// Returns `true` when site `id` exists and carries an `api_call` record.
    pub(super) fn has_call_site(&self, id: &SiteId) -> bool {
        if let Some(graph) = self.graph {
            return graph.get_site(id).is_some_and(|s| s.api_call.is_some());
        }
        if let Some(sites) = self.sites_sorted_slice {
            return self
                .sites
                .find_in_sorted(id)
                .is_some_and(|idx| sites[idx].api_call.is_some());
        }
        self.call_sites.as_ref().is_some_and(|set| set.contains(id))
    }

    /// Returns `true` when configuration record `id` exists on any site.
    pub(super) fn has_config(&self, id: &ConfigId) -> bool {
        self.configs.contains(id)
    }

    /// Returns `true` when flow `id` exists.
    pub(super) fn has_flow(&self, id: &FlowId) -> bool {
        match self.graph {
            Some(graph) => graph.get_flow(id).is_some(),
            None => self.flows.contains(id),
        }
    }

    /// Returns `true` when evidence `id` exists.
    pub(super) fn has_evidence(&self, id: &EvidenceId) -> bool {
        match self.graph {
            Some(graph) => graph.get_evidence(id).is_some(),
            None => self.evidence.contains(id),
        }
    }

    /// Returns `true` when usage `id` exists.
    pub(super) fn has_usage(&self, id: &UsageId) -> bool {
        match self.graph {
            Some(graph) => graph.get_usage(id).is_some(),
            None => self.usages.contains(id),
        }
    }

    /// Returns `true` when remediation `id` exists.
    pub(super) fn has_remediation(&self, id: &RemediationId) -> bool {
        self.remediations.contains(id)
    }

    /// Returns `true` when patch `id` exists.
    pub(super) fn has_patch(&self, id: &PatchId) -> bool {
        self.patches.contains(id)
    }

    /// Returns `true` when patch series `id` exists.
    pub(super) fn has_series(&self, id: &SeriesId) -> bool {
        self.series.contains(id)
    }
}
