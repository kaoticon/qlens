// Breadcrumb: crates/qlens-driver/src/export.rs
//! Interoperability report exporters returning conversion loss metadata.

use qlens_export::cbom::{to_cbom_with_details, CbomDetails};
use qlens_export::loss::collect_sarif_losses;
use qlens_export::sarif::{to_sarif_with_details, SarifDetails};
use qlens_export::{CbomOptions, LossReport, SarifOptions};
use qlens_qlg::Document;

/// Error returned when rendering or validating an interoperability export.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// Failed to export a SARIF document.
    #[error("SARIF export failed: {0}")]
    Sarif(#[source] qlens_export::ExportError),
    /// Failed to export a CycloneDX CBOM document.
    #[error("CBOM export failed: {0}")]
    Cbom(#[source] qlens_export::ExportError),
}

/// Standard output options and optional report-specific details.
#[derive(Clone, Copy)]
pub enum Export<'a> {
    /// SARIF findings, optionally enriched with additional per-finding metadata.
    Sarif(&'a SarifOptions, Option<&'a dyn SarifDetails>),
    /// CycloneDX CBOM, optionally enriched with additional usage metadata.
    Cbom(&'a CbomOptions, Option<&'a dyn CbomDetails>),
}

/// Render an interoperability report, retaining any conversion losses for the caller.
///
/// # Errors
/// Returns [`ExportError`] on serialization failures or output that fails schema validation.
pub fn export(doc: &Document, format: Export<'_>) -> Result<(String, LossReport), ExportError> {
    match format {
        Export::Sarif(options, details) => {
            let text = to_sarif_with_details(doc, options, details).map_err(ExportError::Sarif)?;
            let mut entries = Vec::new();
            collect_sarif_losses(doc, options, details.is_some(), false, &mut entries);
            Ok((text, LossReport { entries }))
        }
        Export::Cbom(options, details) => {
            to_cbom_with_details(doc, options, details).map_err(ExportError::Cbom)
        }
    }
}
