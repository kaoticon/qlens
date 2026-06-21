// Breadcrumb: crates/qlens-kb/src/yaml_strict.rs — Strict YAML 1.2 validation for KB source files.
//! Strict YAML 1.2 validation rejecting anchors, aliases, explicit tags,
//! `%TAG` directives, multiple documents, and duplicate mapping keys.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use saphyr_parser::{Event, Parser, ScanError};
use serde_json::Value as JsonValue;

use crate::bundle::BundleError;
use crate::unique::Document;

/// Validation error reported with source file path and 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlStrictError {
    /// Display or relative path of the offending YAML file.
    pub path: String,
    /// One-based line number where the violation occurred.
    pub line: usize,
    /// Human-readable violation description.
    pub message: String,
}

impl fmt::Display for YamlStrictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.path, self.line, self.message)
    }
}

impl std::error::Error for YamlStrictError {}

/// Active YAML container tracked while validating the `saphyr-parser` event stream.
enum Frame {
    /// Inside a YAML sequence.
    Sequence,
    /// Inside a YAML mapping, tracking key/value alternation and seen scalar keys.
    Mapping {
        /// `true` when the next node belongs to key position; `false` for value position.
        expect_key: bool,
        /// Scalar keys already observed in this mapping.
        seen: BTreeSet<String>,
    },
}

/// Rejects explicit YAML tags (`!`, `!!`, `!<...>`), `%TAG` directives,
/// multi-document streams (`---` / `...` followed by additional content), and
/// duplicate mapping keys. When `allow_anchors` is `false`, YAML anchors
/// (`&name`) and aliases (`*name`) are also rejected.
///
/// # Errors
///
/// Returns [`YamlStrictError`] with file path and 1-based line number on the
/// first disallowed construct or syntax error encountered.
pub fn validate_strict_yaml(
    path: &str,
    content: &str,
    allow_anchors: bool,
) -> Result<(), YamlStrictError> {
    reject_tag_directives(path, content)?;

    let mut seen_document = false;
    let mut frames: Vec<Frame> = Vec::new();
    let mut anchor_scalars: BTreeMap<usize, Cow<'_, str>> = BTreeMap::new();

    for item in Parser::new_from_str(content) {
        let (event, span) =
            item.map_err(|scan_err| map_scan_error(path, &scan_err, allow_anchors))?;
        let line = span.start.line();

        match event {
            Event::DocumentStart(_) => {
                if seen_document {
                    return Err(err(path, line, "multiple YAML documents are disallowed"));
                }
                seen_document = true;
            }
            Event::DocumentEnd => {
                frames.clear();
                anchor_scalars.clear();
            }
            Event::MappingStart(anchor_id, tag) => {
                check_node_properties(path, line, anchor_id, tag.is_some(), allow_anchors)?;
                frames.push(Frame::Mapping {
                    expect_key: true,
                    seen: BTreeSet::new(),
                });
            }
            Event::MappingEnd | Event::SequenceEnd => {
                frames.pop();
                flip_mapping_expect_key(&mut frames);
            }
            Event::SequenceStart(anchor_id, tag) => {
                check_node_properties(path, line, anchor_id, tag.is_some(), allow_anchors)?;
                frames.push(Frame::Sequence);
            }
            Event::Scalar(value, _, anchor_id, tag) => {
                check_node_properties(path, line, anchor_id, tag.is_some(), allow_anchors)?;
                record_mapping_key(path, line, &mut frames, value.as_ref())?;
                if anchor_id > 0 {
                    anchor_scalars.insert(anchor_id, value);
                }
                flip_mapping_expect_key(&mut frames);
            }
            Event::Alias(anchor_id) => {
                if !allow_anchors {
                    return Err(err(path, line, "YAML aliases are disallowed"));
                }
                if let Some(key) = anchor_scalars.get(&anchor_id) {
                    record_mapping_key(path, line, &mut frames, key.as_ref())?;
                }
                flip_mapping_expect_key(&mut frames);
            }
            Event::Nothing | Event::StreamStart | Event::StreamEnd => {}
        }
    }

    Ok(())
}

/// Parses and validates a YAML document into a [`JsonValue`] with unique keys.
///
/// Enforces [`validate_strict_yaml`] before deserializing through `serde_yml`
/// with duplicate-key rejection. Error messages always carry file path and line
/// number when reported by the parser.
///
/// # Errors
///
/// Returns [`BundleError::Schema`] or [`BundleError::Yaml`] when strict YAML
/// validation, duplicate-key checking, or syntax parsing fails.
pub fn parse_strict_yaml_json(
    path: &str,
    content: &str,
    allow_anchors: bool,
) -> Result<JsonValue, BundleError> {
    validate_strict_yaml(path, content, allow_anchors)
        .map_err(|e| BundleError::Schema(e.to_string()))?;
    serde_yml::from_str::<Document>(content)
        .map(|doc| doc.0)
        .map_err(|source| {
            if let Some(loc) = source.location() {
                BundleError::Schema(format!("{path}:{}: {source}", loc.line()))
            } else {
                BundleError::Yaml {
                    path: path.to_owned(),
                    source,
                }
            }
        })
}

/// Rejects `%TAG` directives in the initial document prologue before `saphyr-parser`
/// consumes them internally without emitting an event.
fn reject_tag_directives(path: &str, content: &str) -> Result<(), YamlStrictError> {
    for (zero_idx, raw_line) in split_yaml_lines(content).enumerate() {
        let line_no = zero_idx + 1;
        let line = raw_line.strip_prefix('\u{FEFF}').unwrap_or(raw_line);
        let trimmed_start = line.trim_start_matches([' ', '\t']);
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("%TAG") {
            if rest.is_empty() || rest.starts_with([' ', '\t']) {
                return Err(err(path, line_no, "YAML %TAG directives are disallowed"));
            }
        }
        if line.starts_with('%') {
            continue;
        }
        break;
    }
    Ok(())
}

/// Splits `content` on YAML line breaks (`\r\n`, `\n`, or `\r`) to match
/// `saphyr-parser`'s 1-based line numbering.
fn split_yaml_lines(content: &str) -> impl Iterator<Item = &str> {
    let bytes = content.as_bytes();
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        if pos >= bytes.len() {
            return None;
        }
        let start = pos;
        while pos < bytes.len() && bytes[pos] != b'\n' && bytes[pos] != b'\r' {
            pos += 1;
        }
        let line = &content[start..pos];
        if pos < bytes.len() {
            if bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
                pos += 2;
            } else {
                pos += 1;
            }
        }
        Some(line)
    })
}

/// Enforces explicit-tag rejection and, when `allow_anchors` is `false`, anchor rejection.
fn check_node_properties(
    path: &str,
    line: usize,
    anchor_id: usize,
    has_tag: bool,
    allow_anchors: bool,
) -> Result<(), YamlStrictError> {
    if has_tag {
        return Err(err(path, line, "YAML explicit tags are disallowed"));
    }
    if !allow_anchors && anchor_id > 0 {
        return Err(err(path, line, "YAML anchors are disallowed"));
    }
    Ok(())
}

/// Records `key` when the enclosing container is a mapping currently expecting a key.
fn record_mapping_key(
    path: &str,
    line: usize,
    frames: &mut [Frame],
    key: &str,
) -> Result<(), YamlStrictError> {
    if let Some(Frame::Mapping {
        expect_key: true,
        seen,
    }) = frames.last_mut()
    {
        if !seen.insert(key.to_owned()) {
            return Err(err(path, line, &format!("duplicate key `{key}`")));
        }
    }
    Ok(())
}

/// Toggles key/value expectation on the enclosing mapping after finishing a child node.
fn flip_mapping_expect_key(frames: &mut [Frame]) {
    if let Some(Frame::Mapping { expect_key, .. }) = frames.last_mut() {
        *expect_key = !*expect_key;
    }
}

/// Converts a `saphyr-parser` [`ScanError`] into a [`YamlStrictError`], normalizing
/// messages for disallowed aliases and undeclared tag handles.
fn map_scan_error(path: &str, scan_err: &ScanError, allow_anchors: bool) -> YamlStrictError {
    let info = scan_err.info();
    let message = if !allow_anchors && info == "while parsing node, found unknown anchor" {
        "YAML aliases are disallowed"
    } else if info == "the handle wasn't declared" {
        "YAML explicit tags are disallowed"
    } else {
        info
    };
    err(path, scan_err.marker().line(), message)
}

/// Builds a [`YamlStrictError`] for `path` and 1-based `line`.
fn err(path: &str, line: usize, message: &str) -> YamlStrictError {
    YamlStrictError {
        path: path.to_owned(),
        line,
        message: message.to_owned(),
    }
}
