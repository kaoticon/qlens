// Breadcrumb: crates/qlens-driver/src/report.rs
//! QLG reading, validation, conversion and atomic output helpers.

use std::io::{self, Write};
use std::path::Path;

use qlens_qlg::{Document, ReadError, ValidationReport, WriteError};
use serde_json::Value;
use tempfile::NamedTempFile;
use thiserror::Error;

/// Wire representation of a QLG document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentFormat {
    /// JSON document.
    Json,
    /// Streaming NDJSON records.
    Ndjson,
}

/// Typed errors returned by QLG report reading, validation and emission.
#[derive(Debug, Error)]
pub enum ReportError {
    /// Filesystem I/O failure while reading or writing a report.
    #[error("{context}: {source}")]
    Io {
        /// Human-readable operation description.
        context: String,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// Failed to persist an atomic temporary report file.
    #[error("persist report: {0}")]
    Persist(#[from] tempfile::PersistError),
    /// Malformed or unsupported QLG wire input.
    #[error(transparent)]
    Read(#[from] ReadError),
    /// Failed to serialize or write a QLG document.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// JSON serialization error while emitting diagnostics or validation results.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Schema, ordering or referential validation failure.
    #[error("invalid QLG: {0}")]
    Invalid(String),
    /// Callback-reported failure during streaming output.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Write output atomically or stream to standard output when no path is given.
///
/// # Errors
/// Reports all serialization and output errors without truncating an existing report.
pub fn output(
    path: Option<&Path>,
    write: impl FnOnce(&mut dyn Write) -> Result<(), ReportError>,
) -> Result<(), ReportError> {
    if let Some(dest) = path {
        let mut tmp = NamedTempFile::new_in(crate::kb::parent_dir(dest)).map_err(|source| {
            ReportError::Io {
                context: format!("create temp file for {}", dest.display()),
                source,
            }
        })?;
        write(&mut tmp)?;
        tmp.as_file().sync_all().map_err(|source| ReportError::Io {
            context: format!("sync {}", dest.display()),
            source,
        })?;
        tmp.persist(dest)?;
    } else {
        let mut stdout = io::stdout().lock();
        write(&mut stdout)?;
        stdout.flush().map_err(|source| ReportError::Io {
            context: "flush stdout".to_owned(),
            source,
        })?;
    }
    Ok(())
}

/// Write exact file bytes, adding a final newline only on standard output.
///
/// # Errors
/// Propagates all file, write and flush failures.
pub fn emit_bytes(path: Option<&Path>, bytes: &[u8]) -> Result<(), ReportError> {
    output(path, |out| {
        out.write_all(bytes).map_err(|source| ReportError::Io {
            context: "write report bytes".to_owned(),
            source,
        })?;
        if path.is_none() && !bytes.ends_with(b"\n") {
            writeln!(out).map_err(|source| ReportError::Io {
                context: "write trailing newline".to_owned(),
                source,
            })?;
        }
        Ok(())
    })
}

fn check(validation: &ValidationReport) -> Result<(), ReportError> {
    if !validation.is_valid() {
        return Err(ReportError::Invalid(serde_json::to_string(validation)?));
    }
    Ok(())
}

fn decode(bytes: &[u8], require_ndjson: bool) -> Result<Document, ReportError> {
    if require_ndjson {
        Ok(qlens_qlg::read_ndjson(bytes)?)
    } else {
        // The QLG reader recognizes a stream by its header, even without a suffix.
        Ok(qlens_qlg::read(bytes)?)
    }
}

/// Read a saved QLG JSON or NDJSON report and check its schema and references.
///
/// # Errors
/// Invalid documents are rejected before any gate, conversion or assessment.
pub fn read(path: &Path) -> Result<Document, ReportError> {
    let bytes = std::fs::read(path).map_err(|source| ReportError::Io {
        context: format!("read {}", path.display()),
        source,
    })?;
    validate(&bytes, false)
}

/// Check the exact bytes the caller received and return the verified report.
/// Set `require_ndjson` for inputs declared to be streams.
///
/// # Errors
/// Rejects malformed input, schema violations and inconsistent references.
pub fn validate(bytes: &[u8], require_ndjson: bool) -> Result<Document, ReportError> {
    // Validate the original JSON first so that defaults cannot conceal missing fields.
    if let Ok(raw) = serde_json::from_slice::<Value>(bytes) {
        check(&qlens_qlg::validate(&raw))?;
    }
    let doc = decode(bytes, require_ndjson)?;
    check(&qlens_qlg::validate_document(&doc))?;
    Ok(doc)
}

/// Stream ordered records to a destination without requiring a seekable file.
///
/// # Errors
/// Propagates serialization and write failures.
pub fn write_ndjson_to(doc: &Document, writer: impl Write) -> Result<(), ReportError> {
    Ok(qlens_qlg::write_ndjson(doc, writer)?)
}

/// Write a report atomically to a file or stream it to standard output.
///
/// # Errors
/// Propagates serialization and output failures.
pub fn emit(
    path: Option<&Path>,
    doc: &Document,
    format: DocumentFormat,
) -> Result<(), ReportError> {
    output(path, |out| {
        match format {
            DocumentFormat::Json => qlens_qlg::write_json(doc, out)?,
            DocumentFormat::Ndjson => write_ndjson_to(doc, out)?,
        }
        Ok(())
    })
}

/// Convert a decoded report, restoring canonical order after any transformations.
///
/// # Errors
/// Propagates canonicalization, serialization and output failures.
pub fn convert(
    mut doc: Document,
    path: Option<&Path>,
    to: DocumentFormat,
) -> Result<(), ReportError> {
    doc.canonicalize()
        .map_err(|err| ReportError::Other(err.into()))?;
    emit(path, &doc, to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    #[test]
    fn failed_report_write_preserves_the_original_and_removes_the_partial_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scan.qlg");
        std::fs::write(&path, b"original").unwrap();
        let result = output(Some(&path), |out| {
            out.write_all(b"incomplete")
                .map_err(|source| ReportError::Io {
                    context: "write incomplete".to_owned(),
                    source,
                })?;
            Err(ReportError::Other(anyhow!("report generation failed")))
        });
        assert_eq!(result.unwrap_err().to_string(), "report generation failed");
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn malformed_reports_fail_both_compatibility_and_validating_readers() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["scan.qlg", "scan.ndjson"] {
            let path = dir.path().join(name);
            std::fs::write(
                &path,
                br#"{"t":"header","v":{}}
{"t":"site","v":"#,
            )
            .unwrap();
            assert!(qlens_qlg::read_any(&path).is_err());
            assert!(read(&path).is_err());
        }
    }
}
