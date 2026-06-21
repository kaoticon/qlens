// Breadcrumb: crates/qlens-export/src/loss.rs — Shared export loss accounting.
//! Information lost when converting a QLG report.

use qlens_qlg::{AnnotationKind, Document, PatchSafety, VerificationStatus};
use serde::{Deserialize, Serialize};

/// A lossy entry in an interoperability export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossEntry {
    /// Entity ID or QLG collection/field name that could not be represented.
    pub id: String,
    /// Reason for loss (with exact item count when summarizing an unmapped collection).
    pub reason: String,
}

/// A report of QLG entities, collections, and fields that could not be represented in the target export format.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossReport {
    /// List of lossy entries.
    pub entries: Vec<LossEntry>,
}

/// Appends a collection loss entry when `count > 0`.
#[doc(hidden)]
pub fn push_collection_loss(
    entries: &mut Vec<LossEntry>,
    collection: &str,
    count: usize,
    target_label: &str,
) {
    if count > 0 {
        entries.push(LossEntry {
            id: collection.to_owned(),
            reason: format!("{count} `{collection}` item(s) not mapped in {target_label} export"),
        });
    }
}

/// Collects unmapped QLG collections and subsets for SARIF 2.1.0 under the active export options.
///
/// When `include_patches` is `false` (for example Community exports without `SarifDetails`),
/// all patches are accounted as unmapped. When `include_patches` is `true`, patches dropped due
/// to failed verification, unresolved conflicts, or disallowed safety classes are counted.
#[doc(hidden)]
pub fn collect_sarif_losses(
    doc: &Document,
    opts: &crate::sarif::SarifOptions,
    include_patches: bool,
    include_interop_fixes: bool,
    entries: &mut Vec<LossEntry>,
) {
    push_collection_loss(
        entries,
        "facts.components",
        doc.facts.components.len(),
        "SARIF 2.1.0",
    );
    push_collection_loss(
        entries,
        "facts.assets",
        doc.facts.assets.len(),
        "SARIF 2.1.0",
    );
    push_collection_loss(
        entries,
        "facts.evidence",
        doc.facts.evidence.len(),
        "SARIF 2.1.0",
    );
    let single_policy = match &opts.policy {
        crate::sarif::SarifPolicyScope::Single(id) => Some(id.as_str()),
        crate::sarif::SarifPolicyScope::Combined | crate::sarif::SarifPolicyScope::All => None,
    };
    if let Some(pol_id) = single_policy {
        let filtered_by_policy = doc
            .judgments
            .assessments
            .iter()
            .filter(|a| a.policy.id != pol_id)
            .count();
        push_collection_loss(
            entries,
            "judgments.assessments.filtered_by_policy",
            filtered_by_policy,
            "SARIF 2.1.0",
        );
    }
    if !opts.include_acceptable {
        let passing_assessments = doc
            .judgments
            .assessments
            .iter()
            .filter(|a| {
                single_policy.is_none_or(|pol_id| a.policy.id == pol_id)
                    && crate::sarif::is_passing_verdict(a.verdict)
            })
            .count();
        push_collection_loss(
            entries,
            "judgments.assessments.passing",
            passing_assessments,
            "SARIF 2.1.0",
        );
    }
    let unmapped_patches = if include_patches {
        doc.judgments
            .patches
            .iter()
            .filter(|p| {
                p.verification.status != VerificationStatus::Passed
                    || !p.conflicts_with.is_empty()
                    || match p.safety {
                        PatchSafety::DropIn => false,
                        PatchSafety::InteropChange => !include_interop_fixes,
                        PatchSafety::DataMigration => true,
                    }
            })
            .count()
    } else {
        doc.judgments.patches.len()
    };
    push_collection_loss(
        entries,
        "judgments.patches.unmapped",
        unmapped_patches,
        "SARIF 2.1.0",
    );
    let non_suppression_annotations = doc
        .annotations
        .iter()
        .filter(|a| a.kind != AnnotationKind::Suppression)
        .count();
    push_collection_loss(
        entries,
        "annotations.non_suppression",
        non_suppression_annotations,
        "SARIF 2.1.0",
    );
    push_collection_loss(entries, "diagnostics", doc.diagnostics.len(), "SARIF 2.1.0");
}
