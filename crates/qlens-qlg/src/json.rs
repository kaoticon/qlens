// Breadcrumb: crates/qlens-qlg/src/json.rs — Deterministic QLG 1.0 JSON writer, auto-detecting reader, and converter.
//! Deterministic QLG 1.0 JSON writer, auto-detecting reader, and format converter.
//!
//! Implements `write_json`, `read`, and `convert`.

use std::io::{BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::path::Path;

use serde_json::Value as JsonValue;

use crate::model::Document;
use crate::ndjson::{read_ndjson, write_ndjson, ReadError, WriteError};

/// Target serialization format for [`convert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Pretty-printed canonical JSON document (`.qlg.json`).
    Json,
    /// Streaming NDJSON variant in canonical QLG record order (`.qlg.ndjson`).
    Ndjson,
}

/// Writes `doc` as canonical, pretty-printed QLG JSON sorted deterministically by ID.
///
/// # Errors
///
/// Returns [`WriteError`] on I/O or JSON serialization failure.
pub fn write_json<W: Write>(doc: &Document, w: W) -> Result<(), WriteError> {
    if crate::check::is_canonical_document(doc) {
        return write_pretty_buffered(doc, w);
    }
    let mut canonical = doc.clone();
    canonical.canonicalize()?;
    write_pretty_buffered(&canonical, w)
}

/// Streams `doc` as pretty-printed JSON into `w` through a 64 KiB buffer followed by a newline.
fn write_pretty_buffered<W: Write>(doc: &Document, w: W) -> Result<(), WriteError> {
    let mut bw = BufWriter::with_capacity(64 * 1024, w);
    serde_json::to_writer_pretty(&mut bw, doc)?;
    bw.write_all(b"\n")?;
    bw.flush()?;
    Ok(())
}

/// Reads a QLG document from `r`, automatically detecting JSON vs NDJSON format.
///
/// # Errors
///
/// Returns [`ReadError`] if the stream is unreadable, syntactically invalid, or fails NDJSON
/// record order/reference rules.
pub fn read<R: Read>(r: R) -> Result<Document, ReadError> {
    let mut buf = BufReader::new(r);
    let mut first_non_empty = String::new();

    loop {
        let read = buf.read_line(&mut first_non_empty)?;
        if read == 0 {
            return serde_json::from_str("")
                .map_err(|source| ReadError::Json { line: None, source });
        }
        if !first_non_empty.trim().is_empty() {
            break;
        }
    }

    let is_ndjson = match serde_json::from_str::<JsonValue>(first_non_empty.trim()) {
        Ok(JsonValue::Object(map)) => {
            map.get("t").and_then(JsonValue::as_str) == Some("header") && map.contains_key("v")
        }
        _ => false,
    };

    let chained = BufReader::new(Cursor::new(first_non_empty.into_bytes()).chain(buf));
    if is_ndjson {
        read_ndjson(chained)
    } else {
        serde_json::from_reader(chained).map_err(|source| ReadError::Json { line: None, source })
    }
}

/// Reads a QLG document from `path` in JSON or NDJSON wire format.
///
/// Files with a `.ndjson` extension are parsed strictly as NDJSON streams; other
/// files use [`read`] to detect JSON or NDJSON from the leading record.
///
/// # Errors
///
/// Returns [`ReadError`] if `path` cannot be read, is syntactically invalid, or
/// violates NDJSON record order or reference rules.
pub fn read_any(path: &Path) -> Result<Document, ReadError> {
    let bytes = std::fs::read(path)?;
    if path.extension().is_some_and(|ext| ext == "ndjson") {
        read_ndjson(bytes.as_slice())
    } else {
        read(bytes.as_slice())
    }
}

/// Reads a QLG document from `r` (JSON or NDJSON) and writes it in `format` to `w`
/// (`qlens convert`).
///
/// # Errors
///
/// Returns [`WriteError`] if reading or writing fails.
pub fn convert<R: Read, W: Write>(r: R, w: W, format: OutputFormat) -> Result<(), WriteError> {
    let doc = read(r)?;
    match format {
        OutputFormat::Json => write_json(&doc, w),
        OutputFormat::Ndjson => write_ndjson(&doc, w),
    }
}
