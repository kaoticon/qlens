// Breadcrumb: crates/qlens-frontend-common/src/annotations.rs — Shared qlens: source-comment directive parser and tree-sitter target binder.
//! Shared `qlens:` inline source-comment directive parser and tree-sitter target binder.

use qlens_core::{Purpose, Span, Symbol, Tier};
use qlens_ir::{IrDiagnosticCode, Module, SourceAnnotation, SourceAnnotationKind};
use tree_sitter::Node;

/// Parses all `qlens:` directives found in `comment_text`.
///
/// Scans each line of `comment_text` after stripping comment delimiters (`//`, `#`, `--`, `/*`, `*/`, `*`)
/// and validates directive syntax:
/// - `qlens:ignore <rule-id|*> -- <justification> [until=YYYY-MM-DD]`
/// - `qlens:data-lifetime <N>y`
/// - `qlens:purpose <purpose>`
/// - `qlens:wrapper`
///
/// Malformed directives are returned as [`SourceAnnotationKind::Invalid`] with code
/// [`IrDiagnosticCode::AnnotationInvalid`].
#[must_use]
pub fn parse_directives(comment_text: &str, _comment_span: Span) -> Vec<SourceAnnotationKind> {
    let mut out = Vec::new();
    for raw_line in comment_text.lines() {
        let cleaned = strip_comment_leaders(raw_line);
        let Some(directive_tail) = find_qlens_directive(cleaned) else {
            continue;
        };
        out.push(parse_single_directive(directive_tail));
    }
    out
}

/// Strips leading and trailing comment delimiters (`/*`, `*/`, `//`, `#`, `--`, `*`) from one line.
fn strip_comment_leaders(line: &str) -> &str {
    let mut s = line.trim();
    if let Some(without_close) = s.strip_suffix("*/") {
        s = without_close.trim();
    }
    if let Some(rest) = s.strip_prefix("/*") {
        s = rest.trim_start_matches(['*', '!', ' ', '\t']);
    } else if let Some(rest) = s.strip_prefix("//") {
        s = rest.trim_start_matches(['/', '!', ' ', '\t']);
    } else if let Some(rest) = s.strip_prefix('#') {
        s = rest.trim_start_matches(['#', ' ', '\t']);
    } else if let Some(rest) = s.strip_prefix("--") {
        s = rest.trim_start_matches(['-', ' ', '\t']);
    } else if let Some(rest) = s.strip_prefix('*') {
        s = rest.trim_start_matches(['*', ' ', '\t']);
    }
    s.trim()
}

/// Locates a word-boundary `qlens:` prefix in `line` and returns the slice immediately after `"qlens:"`.
fn find_qlens_directive(line: &str) -> Option<&str> {
    let prefix = "qlens:";
    let mut search_from = 0usize;
    while let Some(rel_idx) = line[search_from..].find(prefix) {
        let abs_idx = search_from + rel_idx;
        let at_word_start = abs_idx == 0 || line.as_bytes()[abs_idx - 1].is_ascii_whitespace();
        if at_word_start {
            return Some(line[abs_idx + prefix.len()..].trim());
        }
        search_from = abs_idx + prefix.len();
    }
    None
}

/// Parses and validates a single directive string starting immediately after `"qlens:"`.
fn parse_single_directive(tail: &str) -> SourceAnnotationKind {
    let (kind_token, rest) = match tail.find(char::is_whitespace) {
        Some(idx) => (&tail[..idx], tail[idx..].trim()),
        None => (tail, ""),
    };

    match kind_token {
        "ignore" => parse_ignore_directive(rest),
        "data-lifetime" => parse_data_lifetime_directive(rest),
        "purpose" => parse_purpose_directive(rest),
        "wrapper" => parse_wrapper_directive(rest),
        other => SourceAnnotationKind::Invalid {
            code: IrDiagnosticCode::AnnotationInvalid,
            message: format!("unknown qlens directive `qlens:{other}`"),
        },
    }
}

/// Parses `qlens:ignore <rule-id|*> -- <justification> [until=YYYY-MM-DD]`.
fn parse_ignore_directive(rest: &str) -> SourceAnnotationKind {
    let Some((rule_part, after_dashes)) = rest.split_once("--") else {
        return SourceAnnotationKind::Invalid {
            code: IrDiagnosticCode::AnnotationInvalid,
            message: "qlens:ignore requires `<rule-id|*> -- <justification>`".to_owned(),
        };
    };

    let rule = rule_part.trim();
    if rule.is_empty() || rule.chars().any(char::is_whitespace) {
        return SourceAnnotationKind::Invalid {
            code: IrDiagnosticCode::AnnotationInvalid,
            message: "qlens:ignore requires a single non-empty rule ID or `*` before `--`"
                .to_owned(),
        };
    }

    let rhs = after_dashes.trim();
    let (justification_raw, until) = extract_trailing_until(rhs);
    if let Some(ref date_str) = until {
        if !is_valid_yyyy_mm_dd(date_str) {
            return SourceAnnotationKind::Invalid {
                code: IrDiagnosticCode::AnnotationInvalid,
                message: format!(
                    "qlens:ignore has invalid `until={date_str}` date (expected valid YYYY-MM-DD)"
                ),
            };
        }
    }

    let justification = justification_raw.trim();
    let just_len = justification.chars().count();
    if just_len < 10 {
        return SourceAnnotationKind::Invalid {
            code: IrDiagnosticCode::AnnotationInvalid,
            message: format!(
                "qlens:ignore justification must be at least 10 characters (got {just_len})"
            ),
        };
    }

    SourceAnnotationKind::Ignore {
        rule: rule.to_owned(),
        justification: justification.to_owned(),
        until,
    }
}

/// Splits an optional trailing `until=YYYY-MM-DD` token off the justification string.
fn extract_trailing_until(rhs: &str) -> (&str, Option<String>) {
    let trimmed = rhs.trim_end();
    if let Some(without_prefix) = trimmed.strip_prefix("until=") {
        if !without_prefix.chars().any(char::is_whitespace) {
            return ("", Some(without_prefix.to_owned()));
        }
    }
    if let Some(last_ws) = trimmed.rfind(char::is_whitespace) {
        let last_token = &trimmed[last_ws + 1..];
        if let Some(date_val) = last_token.strip_prefix("until=") {
            return (trimmed[..last_ws].trim_end(), Some(date_val.to_owned()));
        }
    }
    (trimmed, None)
}

/// Validates an ISO-8601 calendar date string in `YYYY-MM-DD` format.
#[must_use]
pub fn is_valid_yyyy_mm_dd(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let Ok(year) = s[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    if year < 1970 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

/// Parses `qlens:data-lifetime <N>y`.
fn parse_data_lifetime_directive(rest: &str) -> SourceAnnotationKind {
    let token = rest.trim();
    if let Some(num_str) = token.strip_suffix('y') {
        if !num_str.is_empty() && num_str.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(years) = num_str.parse::<u32>() {
                return SourceAnnotationKind::DataLifetime { years };
            }
        }
    }
    SourceAnnotationKind::Invalid {
        code: IrDiagnosticCode::AnnotationInvalid,
        message: format!(
            "qlens:data-lifetime requires `<N>y` with a non-negative integer N (got `{token}`)"
        ),
    }
}

/// Parses `qlens:purpose <purpose>`.
fn parse_purpose_directive(rest: &str) -> SourceAnnotationKind {
    let token = rest.trim();
    if Purpose::ALL.iter().any(|p| p.as_str() == token) {
        SourceAnnotationKind::Purpose {
            purpose: token.to_owned(),
        }
    } else {
        SourceAnnotationKind::Invalid {
            code: IrDiagnosticCode::AnnotationInvalid,
            message: format!("unknown qlens:purpose value `{token}`"),
        }
    }
}

/// Parses `qlens:wrapper`.
fn parse_wrapper_directive(rest: &str) -> SourceAnnotationKind {
    let token = rest.trim();
    if token.is_empty() || token.starts_with("--") {
        SourceAnnotationKind::Wrapper
    } else {
        SourceAnnotationKind::Invalid {
            code: IrDiagnosticCode::AnnotationInvalid,
            message: format!("qlens:wrapper takes no arguments (got `{token}`)"),
        }
    }
}

/// Binds a tree-sitter comment node to its target statement or declaration node.
///
/// Set `indentation_sensitive` to `true` for grammars where an indented comment at the end of a
/// block may attach to an enclosing block before a dedented sibling.
///
/// Attachment rule:
/// 1. A comment trailing on a declaration's opening line, or placed inside a declaration's header
///    before its body block, targets that declaration.
/// 2. Otherwise, the comment targets its next non-comment named sibling (declaration or statement)
///    in the same block.
/// 3. A trailing comment at the end of a block with no following statement returns `None`.
#[must_use]
pub fn bind_target<'a>(
    comment: Node<'a>,
    decl_kinds: &[&str],
    indentation_sensitive: bool,
) -> Option<Node<'a>> {
    let comment_start_row = comment.start_position().row;
    let comment_end_row = comment.end_position().row;
    let comment_col = comment.start_position().column;

    // 1. Check if the comment is trailing on the opening line of an enclosing declaration,
    //    or is a direct header child of a declaration (outside its body block).
    let previous = std::iter::successors(comment.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .find(|node| !is_comment_node(*node));
    let mut seen_body_block = false;
    let mut opens_body = false;
    let mut anc_opt = comment.parent();
    while let Some(anc) = anc_opt {
        let kind = anc.kind();
        if is_body_container_kind(kind) {
            seen_body_block = true;
            opens_body = comment.parent() == Some(anc) && previous.is_none();
        }
        if decl_kinds.contains(&kind) {
            if !seen_body_block || (opens_body && anc.start_position().row == comment_start_row) {
                return Some(anc);
            }
            break;
        }
        anc_opt = anc.parent();
    }

    // 2. If the grammar attached the comment inside an enclosing statement node (whose parent is a
    //    block or file root), bind to that enclosing statement node.
    let mut stmt_anc_opt = comment.parent();
    while let Some(anc) = stmt_anc_opt {
        let kind = anc.kind();
        if is_body_container_kind(kind)
            || is_root_container_kind(kind)
            || decl_kinds.contains(&kind)
        {
            break;
        }
        if let Some(parent) = anc.parent() {
            if is_body_container_kind(parent.kind()) || is_root_container_kind(parent.kind()) {
                return Some(anc);
            }
        }
        stmt_anc_opt = anc.parent();
    }

    // 3. A trailing directive may bind to a sibling declaration on its opening line.
    if let Some(declaration) = previous.filter(|node| {
        decl_kinds.contains(&node.kind()) && node.start_position().row == comment_start_row
    }) {
        return Some(declaration);
    }

    // 4. Otherwise, bind to the next non-comment named sibling in the same block.
    let mut next_opt = comment.next_named_sibling();
    while let Some(sib) = next_opt {
        if !is_comment_node(sib) {
            // In indentation-sensitive grammars, an indented comment at the end of a block may be
            // attached to the parent module/block before a dedented sibling. If the following
            // sibling starts on a later line at a strictly smaller indentation column, the comment
            // had no following statement in its own indented block.
            let indentation = previous
                .filter(|node| {
                    !decl_kinds.contains(&node.kind())
                        && node.end_position().row == comment_start_row
                })
                .map_or(comment_col, |node| node.start_position().column);
            if indentation_sensitive
                && sib.start_position().row > comment_end_row
                && indentation > sib.start_position().column
            {
                return None;
            }
            return Some(sib);
        }
        next_opt = sib.next_named_sibling();
    }

    None
}

/// Returns `true` if a tree-sitter node kind represents a comment.
fn is_comment_node(node: Node<'_>) -> bool {
    node.kind().contains("comment")
}

/// Returns `true` if `kind` is a top-level file root container in tree-sitter.
fn is_root_container_kind(kind: &str) -> bool {
    matches!(
        kind,
        "program" | "module" | "source_file" | "compilation_unit" | "translation_unit"
    )
}

/// Returns `true` if `kind` is a block or body container inside a declaration.
fn is_body_container_kind(kind: &str) -> bool {
    matches!(
        kind,
        "block"
            | "class_body"
            | "interface_body"
            | "enum_body"
            | "enum_body_declarations"
            | "enum_class_body"
            | "enum_variant_list"
            | "enum_member_declaration_list"
            | "constructor_body"
            | "declaration_list"
            | "statement_block"
            | "function_body"
            | "compound_statement"
            | "field_declaration_list"
            | "enumerator_list"
            | "var_declaration"
            | "var_spec_list"
            | "const_declaration"
            | "type_declaration"
            | "switch_body"
            | "switch_block"
            | "match_block"
            | "statements"
            | "control_structure_body"
            | "preproc_if"
            | "preproc_ifdef"
            | "preproc_elif"
            | "preproc_elifdef"
            | "preproc_else"
    )
}

/// Extracts all [`SourceAnnotation`] directives from a tree-sitter syntax tree rooted at `root`
/// using [`Symbol::default()`] as the span file symbol.
#[must_use]
pub fn extract_tree_sitter_annotations(
    root: Node<'_>,
    src: &[u8],
    decl_kinds: &[&str],
    indentation_sensitive: bool,
) -> Vec<SourceAnnotation> {
    extract_tree_sitter_annotations_for_file(
        root,
        src,
        Symbol::default(),
        decl_kinds,
        indentation_sensitive,
    )
}

/// Extracts all [`SourceAnnotation`] directives from a tree-sitter syntax tree rooted at `root`,
/// tagging emitted [`Span`]s with `file_sym`.
#[must_use]
pub fn extract_tree_sitter_annotations_for_file(
    root: Node<'_>,
    src: &[u8],
    file_sym: Symbol,
    decl_kinds: &[&str],
    indentation_sensitive: bool,
) -> Vec<SourceAnnotation> {
    let mut annotations = Vec::new();
    visit(root, |node| {
        if is_comment_node(node) {
            collect_comment(
                node,
                src,
                file_sym,
                decl_kinds,
                indentation_sensitive,
                &mut annotations,
            );
        }
    });
    annotations
}

/// Walk deeply nested files without consuming one stack frame per node.
fn visit(root: Node<'_>, mut callback: impl FnMut(Node<'_>)) {
    let mut cursor = root.walk();
    loop {
        callback(cursor.node());
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return;
            }
        }
    }
}

/// Parses directives from a single comment node and appends bound annotations to `out`.
fn collect_comment(
    node: Node<'_>,
    src: &[u8],
    file_sym: Symbol,
    decl_kinds: &[&str],
    indentation_sensitive: bool,
    out: &mut Vec<SourceAnnotation>,
) {
    let comment_span = node_span(node, file_sym);
    if let Ok(comment_text) = std::str::from_utf8(
        src.get(node.start_byte()..node.end_byte())
            .unwrap_or_default(),
    ) {
        let kinds = parse_directives(comment_text, comment_span);
        if !kinds.is_empty() {
            let bound = bind_target(node, decl_kinds, indentation_sensitive);
            let (target_span, target_symbol) = match bound {
                Some(target_node) => {
                    let t_span = node_span(target_node, file_sym);
                    let sym = if decl_kinds.contains(&target_node.kind()) {
                        extract_tree_sitter_decl_name(target_node, src)
                    } else {
                        None
                    };
                    (Some(t_span), sym)
                }
                None => (None, None),
            };

            for kind in kinds {
                let final_kind = match (&kind, target_span) {
                    (SourceAnnotationKind::Invalid { .. }, _) => kind,
                    (_, Some(_)) => kind,
                    (_, None) => SourceAnnotationKind::Invalid {
                        code: IrDiagnosticCode::AnnotationUnbound,
                        message: "qlens: annotation at end of block has no following statement or declaration".to_owned(),
                    },
                };
                out.push(SourceAnnotation {
                    kind: final_kind,
                    comment: comment_span,
                    target: target_span,
                    target_symbol: target_symbol.clone(),
                });
            }
        }
    }
}

/// Converts a tree-sitter [`Node`] byte range into a [`Span`].
fn node_span(node: Node<'_>, file_sym: Symbol) -> Span {
    let byte_start = u32::try_from(node.start_byte()).unwrap_or(u32::MAX);
    let byte_end = u32::try_from(node.end_byte())
        .unwrap_or(u32::MAX)
        .max(byte_start);
    Span {
        file: file_sym,
        byte_start,
        byte_end,
    }
}

/// Extracts the identifier name of a tree-sitter declaration node, if available.
fn extract_tree_sitter_decl_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    if let Some(name_node) = node.child_by_field_name("name") {
        if let Ok(s) = std::str::from_utf8(src.get(name_node.start_byte()..name_node.end_byte())?) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    if node.kind() == "decorated_definition" {
        if let Some(def) = node.child_by_field_name("definition") {
            return extract_tree_sitter_decl_name(def, src);
        }
    }
    if node.kind() == "export_statement" {
        if let Some(decl) = node.child_by_field_name("declaration") {
            return extract_tree_sitter_decl_name(decl, src);
        }
    }
    if node.kind() == "impl_item" {
        if let Some(mut ty_node) = node.child_by_field_name("type") {
            while let Some(inner) = ty_node.child_by_field_name("type") {
                ty_node = inner;
            }
            if let Ok(s) = std::str::from_utf8(src.get(ty_node.start_byte()..ty_node.end_byte())?) {
                let trimmed = s.split('<').next().unwrap_or(s).trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    if let Some(mut decl_node) = node.child_by_field_name("declarator") {
        while let Some(inner) = decl_node.child_by_field_name("declarator") {
            decl_node = inner;
        }
        if let Some(name_child) = decl_node.child_by_field_name("name") {
            decl_node = name_child;
        }
        if let Ok(s) = std::str::from_utf8(src.get(decl_node.start_byte()..decl_node.end_byte())?) {
            let trimmed = s
                .split('(')
                .next()
                .unwrap_or(s)
                .trim()
                .trim_start_matches('*')
                .trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "identifier"
                | "field_identifier"
                | "type_identifier"
                | "property_identifier"
                | "simple_identifier"
        ) {
            if let Ok(s) = std::str::from_utf8(src.get(child.start_byte()..child.end_byte())?) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
        if matches!(
            child.kind(),
            "type_spec"
                | "function_declarator"
                | "function_definition"
                | "class_specifier"
                | "struct_specifier"
        ) {
            if let Some(found) = extract_tree_sitter_decl_name(child, src) {
                return Some(found);
            }
        }
    }
    None
}

/// Collects the byte [`Span`]s of all `ERROR` and `MISSING` nodes in a tree-sitter syntax tree.
#[must_use]
pub fn collect_parse_error_spans(root: Node<'_>, file_sym: Symbol) -> Vec<Span> {
    let mut out = Vec::new();
    visit(root, |node| {
        if node.is_error() || node.is_missing() {
            out.push(node_span(node, file_sym));
        }
    });
    out
}

/// Returns `true` if `span` contains or overlaps any `ERROR` or `MISSING` node in `error_spans`.
#[must_use]
pub fn span_has_parse_error(span: Span, error_spans: &[Span]) -> bool {
    error_spans.iter().any(|err| {
        if err.byte_start == err.byte_end {
            err.byte_start >= span.byte_start && err.byte_start <= span.byte_end
        } else {
            err.byte_start < span.byte_end && err.byte_end > span.byte_start
        }
    })
}

/// Sets `FuncAttrs.tier` on every function in `module.functions` to [`Tier::Tier0`] if and only if
/// `func.span` overlaps an `ERROR` or `MISSING` node in `root` (and [`Tier::Tier1`] otherwise).
pub fn assign_function_tiers_from_parse_tree(
    module: &mut Module,
    root: Node<'_>,
    file_sym: Symbol,
) {
    let error_spans = collect_parse_error_spans(root, file_sym);
    for func in &mut module.functions {
        func.attrs.tier = if span_has_parse_error(func.span, &error_spans) {
            Tier::Tier0
        } else {
            Tier::Tier1
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_span() -> Span {
        Span {
            file: Symbol::default(),
            byte_start: 0,
            byte_end: 10,
        }
    }

    #[test]
    fn parse_directives_validates_all_four_directive_kinds() {
        let span = dummy_span();
        assert_eq!(
            parse_directives(
                "// qlens:ignore ir8547.asym.shor_broken -- legacy partner API until=2027-06-30",
                span
            ),
            vec![SourceAnnotationKind::Ignore {
                rule: "ir8547.asym.shor_broken".to_owned(),
                justification: "legacy partner API".to_owned(),
                until: Some("2027-06-30".to_owned()),
            }]
        );
        assert_eq!(
            parse_directives("# qlens:ignore * -- migration tracked in SEC-1423", span),
            vec![SourceAnnotationKind::Ignore {
                rule: "*".to_owned(),
                justification: "migration tracked in SEC-1423".to_owned(),
                until: None,
            }]
        );
        assert_eq!(
            parse_directives("// qlens:data-lifetime 25y", span),
            vec![SourceAnnotationKind::DataLifetime { years: 25 }]
        );
        assert_eq!(
            parse_directives("/* qlens:purpose key_establishment */", span),
            vec![SourceAnnotationKind::Purpose {
                purpose: "key_establishment".to_owned(),
            }]
        );
        assert_eq!(
            parse_directives("// qlens:wrapper", span),
            vec![SourceAnnotationKind::Wrapper]
        );
    }

    #[test]
    fn parse_directives_rejects_short_justification_bad_date_and_unknown_purpose() {
        let span = dummy_span();
        let short = parse_directives("// qlens:ignore rule.id -- too short", span);
        assert!(matches!(
            short.as_slice(),
            [SourceAnnotationKind::Invalid { code, .. }] if *code == IrDiagnosticCode::AnnotationInvalid
        ));

        let bad_date = parse_directives(
            "// qlens:ignore rule.id -- valid justification text until=2027-02-30",
            span,
        );
        assert!(matches!(
            bad_date.as_slice(),
            [SourceAnnotationKind::Invalid { code, .. }] if *code == IrDiagnosticCode::AnnotationInvalid
        ));

        let bad_years = parse_directives("// qlens:data-lifetime -5y", span);
        assert!(matches!(
            bad_years.as_slice(),
            [SourceAnnotationKind::Invalid { code, .. }] if *code == IrDiagnosticCode::AnnotationInvalid
        ));

        let bad_purpose = parse_directives("// qlens:purpose made_up_purpose", span);
        assert!(matches!(
            bad_purpose.as_slice(),
            [SourceAnnotationKind::Invalid { code, .. }] if *code == IrDiagnosticCode::AnnotationInvalid
        ));
    }
}
