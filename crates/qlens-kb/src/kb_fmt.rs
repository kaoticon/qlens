// Breadcrumb: crates/qlens-kb/src/kb_fmt.rs — Canonical, comment-preserving formatter for KB model YAML files.
//! Comment-preserving formatter enforcing top-level list shape and canonical
//! key ordering (`model`, `library`, metadata, declarations, `tests`) on KB
//! model YAML files.

use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value as JsonValue;

use crate::yaml_strict::parse_strict_yaml_json;

/// Canonical top-level key ordering for each KB API model entry.
///
/// Identity and metadata keys appear first, declaration sections follow in the
/// middle, and pinned `tests` always appear last. Any unrecognized keys are
/// preserved deterministically in sorted order immediately before `tests`.
pub const CANONICAL_MODEL_KEYS: &[&str] = &[
    "model",
    "library",
    "maturity",
    "precedence",
    "stored_format",
    "required_module",
    "module_root",
    "module_aliases",
    "refs",
    "parsers",
    "types",
    "functions",
    "implies",
    "implies_any",
    "observations",
    "tests",
];

/// Outcome of formatting a single KB model YAML file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelFmtResult {
    /// Canonical formatted YAML content ending in a single LF newline.
    pub formatted: String,
    /// Human-readable reasons why the input differed from canonical form.
    pub reasons: Vec<String>,
}

impl ModelFmtResult {
    /// Returns `true` when the input already matches canonical formatting.
    #[must_use]
    pub fn is_formatted(&self) -> bool {
        self.reasons.is_empty()
    }
}

/// Raw line slice representing one top-level field inside a model mapping.
#[derive(Debug, Clone)]
struct KeyBlock {
    /// Unquoted YAML field name used for canonical sorting.
    field: String,
    /// Comments/blank lines attached directly before this field line.
    leading: Vec<String>,
    /// Field line followed by all indented/continuation lines belonging to it.
    lines: Vec<String>,
}

/// Line-scanning state tracking multiline quotes and block scalars.
#[derive(Debug, Default, Clone, Copy)]
struct ScanState {
    in_single: bool,
    in_double: bool,
    block_content_indent: Option<usize>,
    block_parent_indent: Option<isize>,
}

impl ScanState {
    /// Advances line state across `line` and reports whether `line` began in
    /// normal (non-continuation) block context.
    fn step(&mut self, line: &str) -> bool {
        if let Some(parent_indent) = self.block_parent_indent {
            if is_blank(line) {
                return false;
            }
            let indent = leading_spaces(line);
            let min_indent = match self.block_content_indent {
                Some(n) => n,
                None => {
                    if isize::try_from(indent).unwrap_or(isize::MAX) > parent_indent {
                        self.block_content_indent = Some(indent);
                        return false;
                    }
                    self.block_parent_indent = None;
                    0
                }
            };
            if self.block_parent_indent.is_some() {
                if indent >= min_indent {
                    return false;
                }
                self.block_parent_indent = None;
                self.block_content_indent = None;
            }
        }

        if self.in_single || self.in_double {
            self.scan_quotes_only(line);
            return false;
        }

        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            self.detect_trailing_block_scalar(line);
            if self.block_parent_indent.is_none() {
                self.scan_quotes_only(line);
            }
        }
        true
    }

    /// Detects whether `line` ends by opening a block scalar (`|` or `>`).
    fn detect_trailing_block_scalar(&mut self, line: &str) {
        let indent = leading_spaces(line);
        let rest = &line[indent..];
        let tail = if let Some(after_dash) = rest.strip_prefix("- ") {
            after_dash
        } else {
            rest
        };
        let candidate = if let Some((_, after_colon)) = split_mapping_line(tail) {
            after_colon.trim()
        } else if tail.trim_start().starts_with('|') || tail.trim_start().starts_with('>') {
            tail.trim()
        } else {
            return;
        };
        if let Some(first) = candidate.as_bytes().first() {
            if matches!(first, b'|' | b'>') {
                let after = &candidate[1..];
                if let Some(explicit_offset) = parse_block_indicator(after.as_bytes()) {
                    let parent = isize::try_from(indent).unwrap_or(isize::MAX);
                    self.block_parent_indent = Some(parent);
                    self.block_content_indent = explicit_offset.map(|n| indent + n);
                }
            }
        }
    }

    /// Tracks single/double quote openings and closings across a single line.
    fn scan_quotes_only(&mut self, line: &str) {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if self.in_single {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    self.in_single = false;
                }
                i += 1;
                continue;
            }
            if self.in_double {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    self.in_double = false;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
                break;
            }
            if bytes[i] == b'\'' {
                self.in_single = true;
            } else if bytes[i] == b'"' {
                self.in_double = true;
            }
            i += 1;
        }
    }
}

/// Collects regular model YAML files under `<kb_dir>/models`, rejecting symlinks.
///
/// When `include_yml` is `false`, only `*.yaml` files are returned.
///
/// # Errors
///
/// Returns an error if `<kb_dir>/models` does not exist, directory reading fails,
/// or any symlink is encountered inside `<kb_dir>/models`.
pub fn collect_model_yaml_files(kb_dir: &Path, include_yml: bool) -> Result<Vec<PathBuf>, String> {
    let models_dir = kb_dir.join("models");
    if !models_dir.is_dir() {
        return Err(format!(
            "models directory not found: {}",
            models_dir.display()
        ));
    }
    let mut out = Vec::new();
    collect_yaml_recursive(&models_dir, include_yml, &mut out)?;
    out.sort();
    Ok(out)
}

/// Recursively collects regular YAML files inside `dir`, rejecting symlinks.
fn collect_yaml_recursive(
    dir: &Path,
    include_yml: bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read directory {}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read directory entry in {}: {e}", dir.display()))?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "unexpected symlink in KB models: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_yaml_recursive(&path, include_yml, out)?;
        } else if meta.is_file() {
            let ext = path.extension().and_then(|e| e.to_str());
            if ext == Some("yaml") || (include_yml && ext == Some("yml")) {
                out.push(path);
            }
        }
    }
    Ok(())
}

/// Validates and formats a single KB model YAML document in memory.
///
/// Comments, scalar quoting, block scalars, and inner declaration ordering are
/// preserved verbatim. Only top-level list wrapping, entry dash normalization,
/// canonical top-level key ordering, line endings (LF), and trailing newline
/// are normalized. The output is re-parsed and checked for exact JSON equality
/// against the input.
///
/// # Errors
///
/// Returns a descriptive error containing `path` if the input fails strict YAML
/// validation, uses flow style at the top level, is not a model mapping or list
/// of model mappings, or fails the post-format semantic equivalence check.
pub fn format_model_yaml(path: &str, input: &str) -> Result<ModelFmtResult, String> {
    let original_value = parse_strict_yaml_json(path, input, false).map_err(|e| e.to_string())?;
    let mut reasons = Vec::new();

    let normalized_lf = if input.contains("\r\n") || input.contains('\r') {
        reasons.push("CRLF line endings".to_owned());
        input.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        input.to_owned()
    };

    if !normalized_lf.is_empty() && !normalized_lf.ends_with('\n') {
        reasons.push("missing trailing newline".to_owned());
    }

    let lines: Vec<String> = normalized_lf.lines().map(ToOwned::to_owned).collect();
    let (header, body) = split_header(&lines);

    let formatted_body = match &original_value {
        JsonValue::Object(_) => {
            reasons.push("top-level mapping must be a list".to_owned());
            let (blocks, trailing) = parse_key_blocks(path, &body, 0)?;
            format_entry_from_blocks(blocks, trailing, true, &mut reasons)
        }
        JsonValue::Array(_) => format_sequence_body(path, &body, &mut reasons)?,
        _ => {
            return Err(format!(
                "{path}: expected model mapping or list of model mappings"
            ));
        }
    };

    let mut out_lines = header;
    out_lines.extend(formatted_body);
    let mut formatted = out_lines.join("\n");
    formatted.push('\n');

    // Guarantee formatting preserves model semantics and introduces no strict violations.
    let expected_value = match &original_value {
        JsonValue::Object(_) => JsonValue::Array(vec![original_value.clone()]),
        other => other.clone(),
    };
    let reparsed = parse_strict_yaml_json(path, &formatted, false)
        .map_err(|e| format!("{path}: formatter emitted invalid YAML: {e}"))?;
    if reparsed != expected_value {
        return Err(format!(
            "{path}: formatter semantic mismatch between original and formatted YAML"
        ));
    }

    Ok(ModelFmtResult { formatted, reasons })
}

/// Splits leading comments, blank lines, and optional `---` marker from body lines.
fn split_header(lines: &[String]) -> (Vec<String>, Vec<String>) {
    let mut idx = 0usize;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" {
            idx += 1;
            continue;
        }
        break;
    }
    (lines[..idx].to_vec(), lines[idx..].to_vec())
}

/// Formats a sequence-shaped model YAML body into canonical 0-indent list entries.
fn format_sequence_body(
    path: &str,
    body: &[String],
    reasons: &mut Vec<String>,
) -> Result<Vec<String>, String> {
    let first_non_empty = body
        .iter()
        .find(|line| {
            let t = line.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .ok_or_else(|| format!("{path}: empty model list"))?;
    let item_indent = leading_spaces(first_non_empty);
    if item_indent > 0 {
        reasons.push("list entries must start at column 0".to_owned());
    }
    let trimmed_first = first_non_empty[item_indent..].trim_end();
    if !(trimmed_first == "-" || trimmed_first.starts_with("- ")) {
        return Err(format!("{path}: top-level list must use block `- ` syntax"));
    }

    let entries = split_sequence_entries(body, item_indent);
    let mut out = Vec::new();
    for (entry_leading, raw_entry) in entries {
        if raw_entry.is_empty() {
            continue;
        }
        let (entry_lines, field_indent, split_dash) =
            normalize_entry_lines(path, &raw_entry, item_indent)?;
        if split_dash {
            reasons.push("entry dash should share line with first key".to_owned());
        }
        let (blocks, trailing) = parse_key_blocks(path, &entry_lines, field_indent)?;
        let mut entry_out = Vec::new();
        entry_out.extend(
            entry_leading
                .into_iter()
                .map(|l| dedent_line(&l, item_indent)),
        );
        entry_out.extend(format_entry_from_blocks(blocks, trailing, false, reasons));
        out.extend(entry_out);
    }
    Ok(out)
}

/// Splits body lines into `(leading_comments_or_blanks, entry_lines)` tuples.
fn split_sequence_entries(body: &[String], item_indent: usize) -> Vec<(Vec<String>, Vec<String>)> {
    let mut entries: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    let mut pending_leading: Vec<String> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut state = ScanState::default();

    for line in body {
        let normal_ctx = state.step(line);
        let trimmed = line.trim();
        let is_new_entry = normal_ctx
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && leading_spaces(line) == item_indent
            && {
                let rest = &line[item_indent..];
                rest == "-" || rest.starts_with("- ")
            };

        if is_new_entry {
            if !current.is_empty() {
                entries.push((
                    std::mem::take(&mut pending_leading),
                    std::mem::take(&mut current),
                ));
            }
            current.push(line.clone());
        } else if current.is_empty() {
            pending_leading.push(line.clone());
        } else {
            current.push(line.clone());
        }
    }

    if !current.is_empty() {
        entries.push((pending_leading, current));
    }
    entries
}

/// Strips the leading `- ` from a sequence entry so its keys share `field_indent`.
fn normalize_entry_lines(
    path: &str,
    raw_entry: &[String],
    item_indent: usize,
) -> Result<(Vec<String>, usize, bool), String> {
    let first = &raw_entry[0];
    let rest = &first[item_indent..];
    if rest.trim_end() == "-" {
        let mut out = Vec::new();
        let first_body = raw_entry
            .iter()
            .skip(1)
            .find(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .ok_or_else(|| format!("{path}: empty list entry"))?;
        let field_indent = leading_spaces(first_body);
        if field_indent <= item_indent {
            return Err(format!("{path}: invalid indentation inside list entry"));
        }
        for line in &raw_entry[1..] {
            out.push(line.clone());
        }
        return Ok((out, field_indent, true));
    }

    let after_dash = rest
        .strip_prefix("- ")
        .ok_or_else(|| format!("{path}: expected `- ` at start of model entry"))?;
    let mut out = Vec::with_capacity(raw_entry.len());
    let field_indent = item_indent + 2;
    out.push(format!("{}{}", " ".repeat(field_indent), after_dash));
    out.extend(raw_entry.iter().skip(1).cloned());
    Ok((out, field_indent, false))
}

/// Splits a mapping's lines at `key_indent` into ordered `(blocks, trailing_lines)`.
fn parse_key_blocks(
    path: &str,
    lines: &[String],
    key_indent: usize,
) -> Result<(Vec<KeyBlock>, Vec<String>), String> {
    let mut blocks: Vec<KeyBlock> = Vec::new();
    let mut pending_leading: Vec<String> = Vec::new();
    let mut state = ScanState::default();

    for line in lines {
        let normal_ctx = state.step(line);
        let trimmed = line.trim();
        if trimmed.is_empty()
            || (normal_ctx && trimmed.starts_with('#') && leading_spaces(line) <= key_indent)
        {
            if let Some(last) = blocks.last_mut() {
                if !trimmed.is_empty() && leading_spaces(line) > key_indent {
                    last.lines.push(line.clone());
                } else {
                    pending_leading.push(line.clone());
                }
            } else {
                pending_leading.push(line.clone());
            }
            continue;
        }

        if normal_ctx && leading_spaces(line) == key_indent {
            if let Some((raw_field, _)) = split_mapping_line(&line[key_indent..]) {
                let field = unquote_yaml_scalar(raw_field);
                blocks.push(KeyBlock {
                    field,
                    leading: std::mem::take(&mut pending_leading),
                    lines: vec![line.clone()],
                });
                continue;
            }
        }

        let Some(last) = blocks.last_mut() else {
            return Err(format!(
                "{path}: expected block mapping key at line `{trimmed}`"
            ));
        };
        if !pending_leading.is_empty() {
            last.lines.append(&mut pending_leading);
        }
        last.lines.push(line.clone());
    }

    if blocks.is_empty() {
        return Err(format!("{path}: expected at least one model mapping key"));
    }

    // Re-attach trailing blank lines inside non-final blocks? They stay in pending_leading.
    Ok((blocks, pending_leading))
}

/// Reorders `blocks` canonically and emits a 0-indent `- key:` entry block.
fn format_entry_from_blocks(
    mut blocks: Vec<KeyBlock>,
    trailing: Vec<String>,
    shift_from_root: bool,
    reasons: &mut Vec<String>,
) -> Vec<String> {
    let identity_field = CANONICAL_MODEL_KEYS[0];
    let model_id = blocks
        .iter()
        .find(|b| b.field == identity_field)
        .and_then(|b| b.lines.first())
        .and_then(|line| split_mapping_line(line.trim()))
        .map(|(_, val)| unquote_yaml_scalar(val))
        .unwrap_or_else(|| "<unknown>".to_owned());

    let before_order: Vec<String> = blocks.iter().map(|b| b.field.clone()).collect();
    blocks.sort_by(compare_model_keys);
    let after_order: Vec<String> = blocks.iter().map(|b| b.field.clone()).collect();

    if before_order != after_order {
        reasons.push(format!(
            "model `{model_id}`: keys out of canonical order ([{}] -> [{}])",
            before_order.join(", "),
            after_order.join(", ")
        ));
    }

    let mut out = Vec::new();
    for (block_idx, block) in blocks.into_iter().enumerate() {
        if block_idx == 0 {
            for c in block.leading {
                out.push(if c.trim().is_empty() {
                    String::new()
                } else {
                    c.trim_start().to_owned()
                });
            }
            for (line_idx, line) in block.lines.into_iter().enumerate() {
                if line_idx == 0 {
                    let body = line.trim_start();
                    out.push(format!("- {body}"));
                } else {
                    out.push(normalize_body_line(&line, shift_from_root));
                }
            }
        } else {
            for c in block.leading {
                out.push(normalize_body_line(&c, shift_from_root));
            }
            for line in block.lines {
                out.push(normalize_body_line(&line, shift_from_root));
            }
        }
    }
    for line in trailing {
        if !line.trim().is_empty() {
            out.push(normalize_body_line(&line, shift_from_root));
        } else {
            out.push(String::new());
        }
    }
    out
}

/// Indents a root-level line by two spaces or preserves an entry-level line.
fn normalize_body_line(line: &str, shift_from_root: bool) -> String {
    if line.trim().is_empty() {
        return String::new();
    }
    if shift_from_root {
        format!("  {line}")
    } else {
        line.to_owned()
    }
}

/// Removes up to `spaces` leading ASCII spaces from `line`.
fn dedent_line(line: &str, spaces: usize) -> String {
    let strip = leading_spaces(line).min(spaces);
    line[strip..].to_owned()
}

/// Compares two model field blocks using [`CANONICAL_MODEL_KEYS`] ordering.
fn compare_model_keys(a: &KeyBlock, b: &KeyBlock) -> Ordering {
    field_sort_rank(&a.field)
        .cmp(&field_sort_rank(&b.field))
        .then_with(|| a.field.cmp(&b.field))
}

/// Assigns a deterministic sort rank placing unknown fields before the final `tests` section.
fn field_sort_rank(field: &str) -> (usize, usize) {
    if CANONICAL_MODEL_KEYS.last() == Some(&field) {
        return (2, 0);
    }
    if let Some(idx) = CANONICAL_MODEL_KEYS.iter().position(|&k| k == field) {
        (0, idx)
    } else {
        (1, 0)
    }
}

/// Counts leading ASCII spaces on `line`.
fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

/// Returns `true` when `line` contains only ASCII whitespace.
fn is_blank(line: &str) -> bool {
    line.bytes().all(|b| matches!(b, b' ' | b'\t'))
}

/// Splits a block mapping line into `(raw_key, raw_value)`.
fn split_mapping_line(rest: &str) -> Option<(&str, &str)> {
    if rest.is_empty() || rest.starts_with('#') || rest.starts_with("- ") {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if q == b'\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if i == 0 && (b == b'\'' || b == b'"') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b':' && bytes.get(i + 1).is_none_or(|&n| matches!(n, b' ' | b'\t')) {
            return Some((rest[..i].trim(), rest[i + 1..].trim()));
        }
        i += 1;
    }
    None
}

/// Strips matching surrounding single or double YAML quotes from a scalar token.
fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 {
        if let Some(inner) = trimmed
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
        {
            return inner.replace("''", "'");
        }
        if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return inner.replace("\\\"", "\"").replace("\\\\", "\\");
        }
    }
    trimmed.to_owned()
}

/// Parses optional block scalar chomping and indentation indicators after `|` or `>`.
fn parse_block_indicator(bytes: &[u8]) -> Option<Option<usize>> {
    let mut i = 0usize;
    let mut chomp = false;
    let mut indent_offset = None;
    for _ in 0..2 {
        match bytes.get(i) {
            Some(b'+' | b'-') if !chomp => {
                chomp = true;
                i += 1;
            }
            Some(d @ b'1'..=b'9') if indent_offset.is_none() => {
                indent_offset = Some(usize::from(d - b'0'));
                i += 1;
            }
            _ => break,
        }
    }
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i == bytes.len() || (bytes[i] == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t'))) {
        Some(indent_offset)
    } else {
        None
    }
}
