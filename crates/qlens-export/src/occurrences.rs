// Breadcrumb: crates/qlens-export/src/occurrences.rs — Asset-to-usage links for CBOM and SARIF exports.
use std::collections::BTreeMap;

use qlens_core::{LibraryRef, SiteId};
use qlens_qlg::{Asset, Document, Usage};

/// Index only explicit identity links. A supporting site or matching filename is not an occurrence.
#[doc(hidden)]
pub fn usages_by_asset(doc: &Document) -> BTreeMap<String, Vec<&Usage>> {
    let mut links = BTreeMap::<String, Vec<&Usage>>::new();
    for usage in &doc.facts.usages {
        if let Some(algorithm) = usage.algorithm.known() {
            links
                .entry(algorithm.to_canonical())
                .or_default()
                .push(usage);
        }
        if let Some(key) = usage.key.as_ref().and_then(|key| key.asset) {
            links
                .entry(key.to_canonical_string())
                .or_default()
                .push(usage);
        }
        if let Some(LibraryRef::Library(library)) = &usage.library {
            links
                .entry(library.to_canonical_string())
                .or_default()
                .push(usage);
        }
    }
    for usages in links.values_mut() {
        usages.sort_unstable_by_key(|usage| usage.id);
    }
    links
}

/// Collect the distinct direct and usage sites for one asset in ID order.
#[doc(hidden)]
pub fn asset_sites<'a>(asset: &Asset, usages: &[&'a Usage]) -> BTreeMap<SiteId, Vec<&'a Usage>> {
    let mut sites: BTreeMap<_, Vec<_>> = asset.sites().iter().map(|&id| (id, Vec::new())).collect();
    for usage in usages {
        sites.entry(usage.site).or_default().push(*usage);
    }
    sites
}
