// Breadcrumb: crates/qlens-driver/src/scan.rs
//! Scan orchestration and policy/remediation assessment helpers.

use std::path::Path;

use anyhow::{ensure, Result};
pub use qlens_analysis::{
    call_counts, incomplete as is_incomplete, scan_config_digest, scan_urn,
    timestamp_from_unix_seconds, TestPathPatterns,
};
use qlens_kb::Kb;
use qlens_qlg::{DocKind, Document};
use serde::Serialize;

use crate::discover;
use crate::kb::Limits;

#[derive(Serialize)]
struct TrustMetadata<'a> {
    pq_signature: &'a str,
}

/// Discover supported and out-of-scope inputs, run the source inventory and apply the KB.
///
/// # Errors
/// Rejects invalid scan roots, input failures, invalid policy or inconsistent report data.
pub fn scan(root: &Path, kb: &Kb, limits: &Limits) -> Result<Document> {
    let mut doc = discover::scan(root, kb, limits)?;
    if let Some(pq_status) = kb.pq_signature_status() {
        doc.extensions.insert(
            "com.kaoticon.qlens.trust".to_owned(),
            serde_json::to_value(TrustMetadata {
                pq_signature: pq_status,
            })?,
        );
    }
    assess(&mut doc, kb)?;
    Ok(doc)
}

/// Replace judgments with local hygiene assessments and manual guidance.
///
/// # Errors
/// Rejects reports with mismatched knowledge provenance or unsupported document types.
pub fn assess(doc: &mut Document, kb: &Kb) -> Result<()> {
    ensure!(
        doc.header.kind == DocKind::Scan,
        "assessment requires a scan"
    );
    ensure!(
        doc.header.tool.kb.digest == kb.digest(),
        "the scan used a different KB digest"
    );
    qlens_policy::assess(doc, kb)?;
    qlens_remediate::guide(doc, kb)?;
    doc.canonicalize()?;
    let validation = qlens_qlg::validate_document(doc);
    ensure!(validation.is_valid(), "invalid assessment: {validation:?}");
    Ok(())
}
