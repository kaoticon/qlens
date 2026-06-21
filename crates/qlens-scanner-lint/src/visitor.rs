// Breadcrumb: crates/qlens-scanner-lint/src/visitor.rs — syn AST visitor and embedded asset scanner enforcing scanner/KB boundary rules.
//! Rust syntax-tree and embedded asset scanner checking `calg_literal`, `library_literal`,
//! `check_name_literal`, `recipe_id_literal`, `model_id_comparison`, `name_comparison`,
//! `literal_table`, `ecosystem_table`, and `kb_term` while skipping test items, attributes,
//! and doc comments. See `docs/design/kb-boundary.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use serde::{Deserialize, Serialize};
use syn::parse::{ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, BinOp, Expr, Item, Lit, LitStr, Meta, Pat, Stmt, Token};

use crate::config::{CompiledConfig, CompiledRule};

/// Rule ID for `==`, `!=`, `match`, and `matches!` comparisons against `model_id`.
pub const RULE_MODEL_ID_COMPARISON: &str = "model_id_comparison";

/// Rule ID for string-literal comparisons against configured subject identifiers.
pub const RULE_NAME_COMPARISON: &str = "name_comparison";

/// Rule ID for `match`, `matches!`, or membership arrays holding many string literals.
pub const RULE_LITERAL_TABLE: &str = "literal_table";

/// Rule ID for arrays or match arms listing two or more configured enum variants.
pub const RULE_ECOSYSTEM_TABLE: &str = "ecosystem_table";

/// Rule ID for string literals matching terms loaded from a Knowledge Base directory.
pub const RULE_KB_TERM: &str = "kb_term";

/// Enclosing function placeholder when a finding sits outside any `fn` item.
pub const MODULE_SCOPE_FUNCTION: &str = "<module>";

/// Enclosing function placeholder for findings in `include_str!` / `include_bytes!` assets.
pub const ASSET_SCOPE_FUNCTION: &str = "<asset>";

/// String comparison / lookup methods inspected on subject expressions by `name_comparison`.
const SUBJECT_METHODS: &[&str] = &[
    "contains",
    "starts_with",
    "ends_with",
    "strip_prefix",
    "strip_suffix",
    "eq_ignore_ascii_case",
    "contains_key",
];

/// Zero-argument normalization methods unwrapped when identifying a subject expression.
const SUBJECT_UNWRAP_METHODS: &[&str] = &[
    "as_str",
    "as_ref",
    "as_deref",
    "to_ascii_lowercase",
    "to_lowercase",
    "to_ascii_uppercase",
    "to_uppercase",
    "trim",
    "trim_start",
    "trim_end",
    "clone",
];

/// Single lint finding recorded at a concrete source location.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Finding {
    /// Workspace-relative forward-slash path of the Rust source or embedded asset file.
    pub path: String,
    /// Enclosing function identifier, `"<module>"`, or `"<asset>"`.
    pub function: String,
    /// 1-based source line number of the finding.
    pub line: usize,
    /// Rule identifier (`calg_literal`, `library_literal`, `name_comparison`, etc.).
    pub rule: String,
    /// Unescaped literal text or compact table summary that triggered the finding.
    pub literal: String,
}

/// Output produced by scanning a single Rust source file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileScanResult {
    /// Raw findings before allowlist filtering.
    pub findings: Vec<Finding>,
    /// Workspace-relative paths of out-of-line `#[cfg(test)]` / `mod tests;` submodules.
    pub excluded_test_submodules: Vec<String>,
    /// Workspace-relative paths referenced via `include_str!` or `include_bytes!`.
    pub referenced_assets: Vec<String>,
}

/// Parses and scans a Rust source string for scanner/KB boundary lint findings.
///
/// Skips `#[cfg(test)]` items, `#[test]` functions, `mod tests` blocks, attributes, and doc
/// comments. Walks macro token streams to inspect literals inside `matches!`, `vec!`, `format!`,
/// and similar invocations, and records `include_str!` / `include_bytes!` asset paths.
///
/// # Errors
///
/// Returns an error if `syn::parse_file` fails to parse `source`, naming `rel_path` and the syntax error.
pub fn scan_rust_source(
    rel_path: &str,
    source: &str,
    config: &CompiledConfig,
) -> Result<FileScanResult> {
    let syntax_tree = syn::parse_file(source)
        .map_err(|err| anyhow::anyhow!("{rel_path}: failed to parse Rust source: {err}"))?;

    let mut visitor = LintVisitor {
        rel_path,
        config,
        fn_stack: Vec::new(),
        findings: Vec::new(),
        excluded_test_submodules: Vec::new(),
        referenced_assets: BTreeSet::new(),
        bound_string_arrays: BTreeMap::new(),
        membership_receivers: BTreeSet::new(),
    };
    visitor.visit_file(&syntax_tree);
    visitor.emit_bound_array_tables();

    Ok(FileScanResult {
        findings: visitor.findings,
        excluded_test_submodules: visitor.excluded_test_submodules,
        referenced_assets: visitor.referenced_assets.into_iter().collect(),
    })
}

/// Scans an embedded non-Rust text asset line by line using the configured regex rules.
///
/// Evaluates each rule against both the full line and any single- or double-quoted literal
/// substrings on the line (so start-anchored patterns match quoted directives), deduplicating
/// identical `(line, rule, matched_text)` entries.
#[must_use]
pub fn scan_asset_source(rel_path: &str, content: &str, rules: &[CompiledRule]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let quoted = extract_quoted_segments(line);
        for rule in rules {
            for re in &rule.patterns {
                for m in re.find_iter(line) {
                    let matched = m.as_str();
                    if seen.insert((line_no, rule.id.as_str(), matched.to_owned())) {
                        findings.push(Finding {
                            path: rel_path.to_owned(),
                            function: ASSET_SCOPE_FUNCTION.to_owned(),
                            line: line_no,
                            rule: rule.id.clone(),
                            literal: matched.to_owned(),
                        });
                    }
                }
                for seg in &quoted {
                    if let Some(m) = re.find(seg) {
                        let matched = m.as_str();
                        if seen.insert((line_no, rule.id.as_str(), matched.to_owned())) {
                            findings.push(Finding {
                                path: rel_path.to_owned(),
                                function: ASSET_SCOPE_FUNCTION.to_owned(),
                                line: line_no,
                                rule: rule.id.clone(),
                                literal: matched.to_owned(),
                            });
                        }
                    }
                }
            }
        }
    }

    findings
}

/// Extracts simple double- and single-quoted string segments from a line of non-Rust text.
fn extract_quoted_segments(line: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut chars = line.char_indices().peekable();
    while let Some((_, ch)) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut buf = String::new();
            let mut closed = false;
            while let Some((_, inner)) = chars.next() {
                if inner == '\\' {
                    if let Some((_, escaped)) = chars.next() {
                        buf.push(escaped);
                    }
                } else if inner == quote {
                    closed = true;
                    break;
                } else {
                    buf.push(inner);
                }
            }
            if closed && !buf.is_empty() {
                segments.push(buf);
            }
        }
    }
    segments
}

/// Recorded `const` / `static` / `let` array or slice literal candidate for `literal_table`.
struct BoundStringArray {
    function: String,
    line: usize,
    literals: Vec<String>,
}

/// `syn` AST visitor collecting findings and tracking enclosing function names.
struct LintVisitor<'a> {
    rel_path: &'a str,
    config: &'a CompiledConfig,
    fn_stack: Vec<String>,
    findings: Vec<Finding>,
    excluded_test_submodules: Vec<String>,
    referenced_assets: BTreeSet<String>,
    bound_string_arrays: BTreeMap<String, BoundStringArray>,
    membership_receivers: BTreeSet<String>,
}

impl<'a> LintVisitor<'a> {
    /// Returns the innermost enclosing function name or `"<module>"`.
    fn current_function(&self) -> String {
        self.fn_stack
            .last()
            .cloned()
            .unwrap_or_else(|| MODULE_SCOPE_FUNCTION.to_owned())
    }

    /// Records a finding for a specific rule and literal.
    fn push_finding(&mut self, line: usize, rule: &str, literal: &str) {
        self.findings.push(Finding {
            path: self.rel_path.to_owned(),
            function: self.current_function(),
            line,
            rule: rule.to_owned(),
            literal: literal.to_owned(),
        });
    }

    /// Evaluates all configured regex rules and optional KB terms against a single string literal.
    fn check_literal(&mut self, value: &str, line: usize) {
        for rule in &self.config.rules {
            if rule.patterns.iter().any(|re| re.is_match(value)) {
                self.push_finding(line, &rule.id, value);
            }
        }
        if let Some(ref kb_terms) = self.config.kb_terms {
            if !value.is_empty() && kb_terms.contains_ignore_case(value) {
                self.push_finding(line, RULE_KB_TERM, value);
            }
        }
    }

    /// Emits `literal_table` findings for named array/slice literals used in membership checks.
    fn emit_bound_array_tables(&mut self) {
        for (name, arr) in &self.bound_string_arrays {
            if self.membership_receivers.contains(name) {
                self.findings.push(Finding {
                    path: self.rel_path.to_owned(),
                    function: arr.function.clone(),
                    line: arr.line,
                    rule: RULE_LITERAL_TABLE.to_owned(),
                    literal: format_literal_table(&arr.literals),
                });
            }
        }
    }

    /// Recursively scans a macro `TokenStream` for string literals while skipping inner attributes.
    fn scan_token_stream(&mut self, stream: &TokenStream) {
        let mut iter = stream.clone().into_iter().peekable();
        while let Some(tree) = iter.next() {
            match tree {
                TokenTree::Punct(p) if p.as_char() == '#' => {
                    if matches!(iter.peek(), Some(TokenTree::Punct(bang)) if bang.as_char() == '!')
                    {
                        let _ = iter.next();
                    }
                    if matches!(iter.peek(), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Bracket)
                    {
                        let _ = iter.next();
                    }
                }
                TokenTree::Group(group) => {
                    self.scan_token_stream(&group.stream());
                }
                TokenTree::Literal(lit) => {
                    if let Ok(lit_str) =
                        syn::parse2::<LitStr>(TokenStream::from(TokenTree::Literal(lit)))
                    {
                        self.check_literal(&lit_str.value(), lit_str.span().start().line);
                    }
                }
                TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            }
        }
    }

    /// Checks `scrutinee` against `pat` and flags `model_id_comparison` or `name_comparison`.
    fn check_scrutinee_and_pat(&mut self, scrutinee: &Expr, pat: &Pat) {
        if is_model_id_expr(scrutinee) {
            let mut lits = Vec::new();
            collect_pat_lit_strs(pat, &mut lits);
            for lit in lits {
                self.push_finding(
                    lit.span().start().line,
                    RULE_MODEL_ID_COMPARISON,
                    &lit.value(),
                );
            }
            return;
        }

        if is_subject_expr(scrutinee, &self.config.subject_names) {
            let mut lits = Vec::new();
            collect_pat_lit_strs(pat, &mut lits);
            for lit in lits {
                self.push_finding(lit.span().start().line, RULE_NAME_COMPARISON, &lit.value());
            }
            return;
        }

        if let Expr::Tuple(tuple_expr) = unwrap_expr(scrutinee) {
            let model_indices: Vec<usize> = tuple_expr
                .elems
                .iter()
                .enumerate()
                .filter_map(|(idx, elem)| is_model_id_expr(elem).then_some(idx))
                .collect();
            if !model_indices.is_empty() {
                let mut lits = Vec::new();
                collect_tuple_pat_lit_strs(pat, &model_indices, &mut lits);
                for lit in lits {
                    self.push_finding(
                        lit.span().start().line,
                        RULE_MODEL_ID_COMPARISON,
                        &lit.value(),
                    );
                }
            }

            let subject_indices: Vec<usize> = tuple_expr
                .elems
                .iter()
                .enumerate()
                .filter_map(|(idx, elem)| {
                    (!is_model_id_expr(elem) && is_subject_expr(elem, &self.config.subject_names))
                        .then_some(idx)
                })
                .collect();
            if !subject_indices.is_empty() {
                let mut lits = Vec::new();
                collect_tuple_pat_lit_strs(pat, &subject_indices, &mut lits);
                for lit in lits {
                    self.push_finding(lit.span().start().line, RULE_NAME_COMPARISON, &lit.value());
                }
            }
        }
    }

    /// Parses `matches!(scrutinee, pat)` arguments and checks comparison and table rules.
    fn check_matches_macro(&mut self, line: usize, tokens: &TokenStream) {
        let Ok(args) = MatchesArgs::parse_tokens.parse2(tokens.clone()) else {
            return;
        };
        self.check_scrutinee_and_pat(&args.scrutinee, &args.pat);
        if let Some(threshold) = self.config.table_threshold {
            let mut lits = Vec::new();
            collect_pat_lit_strs(&args.pat, &mut lits);
            let unique = unique_literal_values(&lits);
            if unique.len() >= threshold {
                self.push_finding(line, RULE_LITERAL_TABLE, &format_literal_table(&unique));
            }
        }
    }

    /// Records a relative asset path from `include_str!("...")` or `include_bytes!("...")`.
    fn record_included_asset(&mut self, tokens: &TokenStream) {
        let Ok(lit) = syn::parse2::<LitStr>(tokens.clone()) else {
            return;
        };
        let parent_dir = Path::new(self.rel_path)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let joined = parent_dir.join(lit.value());
        if let Some(normalized) = normalize_rel_path_checked(&joined) {
            self.referenced_assets.insert(normalized);
        }
    }

    /// Checks a `vec![...]` invocation for two or more configured enum paths.
    fn check_vec_enum_table(&mut self, line: usize, tokens: &TokenStream) {
        if self.config.enum_table_paths.is_empty() {
            return;
        }
        let Ok(elems) = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone())
        else {
            return;
        };
        let matched = collect_enum_paths(elems.iter(), &self.config.enum_table_paths);
        if matched.len() >= 2 {
            self.push_finding(line, RULE_ECOSYSTEM_TABLE, &matched.join(", "));
        }
    }

    /// Records a named `const`, `static`, or `let` string-array binding meeting `table_threshold`.
    fn record_string_array_binding(&mut self, name: &str, init: &Expr, line: usize) {
        let Some(threshold) = self.config.table_threshold else {
            return;
        };
        let Some(literals) = extract_string_array_literals(init) else {
            return;
        };
        if literals.len() >= threshold {
            self.bound_string_arrays.insert(
                name.to_owned(),
                BoundStringArray {
                    function: self.current_function(),
                    line,
                    literals,
                },
            );
        }
    }
}

impl<'ast> Visit<'ast> for LintVisitor<'_> {
    /// Skips attributes and doc comments completely.
    fn visit_attribute(&mut self, _node: &'ast Attribute) {}

    /// Skips `#[cfg(test)]` items and `mod tests` blocks, recording out-of-line test modules.
    fn visit_item(&mut self, item: &'ast Item) {
        let is_test_mod = matches!(item, Item::Mod(m) if m.ident == "tests");
        let is_test_attr = item_attrs(item).is_some_and(has_test_attrs);
        if is_test_mod || is_test_attr {
            if let Item::Mod(m) = item {
                if m.content.is_none() {
                    self.excluded_test_submodules
                        .extend(resolve_out_of_line_module_paths(self.rel_path, m));
                }
            }
            return;
        }
        visit::visit_item(self, item);
    }

    /// Records `const NAME: &[&str] = &[...]` bindings for membership `literal_table` tracking.
    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if has_test_attrs(&node.attrs) {
            return;
        }
        self.record_string_array_binding(
            &node.ident.to_string(),
            &node.expr,
            node.ident.span().start().line,
        );
        visit::visit_item_const(self, node);
    }

    /// Records `static NAME: &[&str] = &[...]` bindings for membership `literal_table` tracking.
    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if has_test_attrs(&node.attrs) {
            return;
        }
        self.record_string_array_binding(
            &node.ident.to_string(),
            &node.expr,
            node.ident.span().start().line,
        );
        visit::visit_item_static(self, node);
    }

    /// Tracks enclosing top-level/module function names.
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_test_attrs(&node.attrs) {
            return;
        }
        self.fn_stack.push(node.sig.ident.to_string());
        visit::visit_item_fn(self, node);
        self.fn_stack.pop();
    }

    /// Skips test-annotated impl items.
    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if impl_item_attrs(item).is_some_and(has_test_attrs) {
            return;
        }
        visit::visit_impl_item(self, item);
    }

    /// Tracks enclosing `impl` method names.
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_test_attrs(&node.attrs) {
            return;
        }
        self.fn_stack.push(node.sig.ident.to_string());
        visit::visit_impl_item_fn(self, node);
        self.fn_stack.pop();
    }

    /// Skips test-annotated trait items.
    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        if trait_item_attrs(item).is_some_and(has_test_attrs) {
            return;
        }
        visit::visit_trait_item(self, item);
    }

    /// Tracks enclosing default trait method names.
    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if has_test_attrs(&node.attrs) {
            return;
        }
        self.fn_stack.push(node.sig.ident.to_string());
        visit::visit_trait_item_fn(self, node);
        self.fn_stack.pop();
    }

    /// Skips test-annotated extern items.
    fn visit_foreign_item(&mut self, item: &'ast syn::ForeignItem) {
        if foreign_item_attrs(item).is_some_and(has_test_attrs) {
            return;
        }
        visit::visit_foreign_item(self, item);
    }

    /// Skips `#[cfg(test)]`-annotated statements and records local string-array bindings.
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if stmt_attrs(stmt).is_some_and(has_test_attrs) {
            return;
        }
        if let Stmt::Local(local) = stmt {
            if let Some(ref init) = local.init {
                if let Pat::Ident(pat_ident) = &local.pat {
                    self.record_string_array_binding(
                        &pat_ident.ident.to_string(),
                        &init.expr,
                        pat_ident.ident.span().start().line,
                    );
                }
            }
        }
        visit::visit_stmt(self, stmt);
    }

    /// Skips `#[cfg(test)]`-annotated match arms.
    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if has_test_attrs(&arm.attrs) {
            return;
        }
        visit::visit_arm(self, arm);
    }

    /// Skips `#[cfg(test)]`-annotated expressions.
    fn visit_expr(&mut self, expr: &'ast Expr) {
        if expr_attrs(expr).is_some_and(has_test_attrs) {
            return;
        }
        visit::visit_expr(self, expr);
    }

    /// Skips `#[cfg(test)]`-annotated struct fields.
    fn visit_field(&mut self, field: &'ast syn::Field) {
        if has_test_attrs(&field.attrs) {
            return;
        }
        visit::visit_field(self, field);
    }

    /// Skips `#[cfg(test)]`-annotated enum variants.
    fn visit_variant(&mut self, variant: &'ast syn::Variant) {
        if has_test_attrs(&variant.attrs) {
            return;
        }
        visit::visit_variant(self, variant);
    }

    /// Skips `#[cfg(test)]`-annotated struct initializer fields.
    fn visit_field_value(&mut self, field_value: &'ast syn::FieldValue) {
        if has_test_attrs(&field_value.attrs) {
            return;
        }
        visit::visit_field_value(self, field_value);
    }

    /// Checks `==` and `!=` comparisons against `model_id` and configured subject expressions.
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_)) {
            let mut check_pair = |subject: &Expr, other: &Expr| {
                if let Some(lit) = extract_expr_lit_str(other) {
                    if is_model_id_expr(subject) {
                        self.push_finding(
                            lit.span().start().line,
                            RULE_MODEL_ID_COMPARISON,
                            &lit.value(),
                        );
                    } else if is_subject_expr(subject, &self.config.subject_names) {
                        self.push_finding(
                            lit.span().start().line,
                            RULE_NAME_COMPARISON,
                            &lit.value(),
                        );
                    }
                }
            };
            check_pair(&node.left, &node.right);
            check_pair(&node.right, &node.left);
        }
        visit::visit_expr_binary(self, node);
    }

    /// Checks `contains`/`starts_with`/etc. on subject expressions and inline membership arrays.
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if SUBJECT_METHODS.contains(&method.as_str()) {
            if let Some(first_arg) = node.args.first() {
                if let Some(lit) = extract_expr_lit_str(first_arg) {
                    if is_subject_expr(&node.receiver, &self.config.subject_names)
                        || is_model_id_expr(&node.receiver)
                    {
                        self.push_finding(
                            lit.span().start().line,
                            RULE_NAME_COMPARISON,
                            &lit.value(),
                        );
                    }
                }
            }
        }

        if matches!(method.as_str(), "contains" | "binary_search") {
            if let Some(threshold) = self.config.table_threshold {
                if let Some(literals) = extract_string_array_literals(&node.receiver) {
                    if literals.len() >= threshold {
                        self.push_finding(
                            node.method.span().start().line,
                            RULE_LITERAL_TABLE,
                            &format_literal_table(&literals),
                        );
                    }
                } else if let Some(ident) = extract_last_ident(&node.receiver) {
                    self.membership_receivers.insert(ident);
                }
            }
        } else if method == "any" {
            if let Some(threshold) = self.config.table_threshold {
                if let Expr::MethodCall(inner) = unwrap_expr(&node.receiver) {
                    if inner.method == "iter" {
                        if let Some(literals) = extract_string_array_literals(&inner.receiver) {
                            if literals.len() >= threshold {
                                self.push_finding(
                                    node.method.span().start().line,
                                    RULE_LITERAL_TABLE,
                                    &format_literal_table(&literals),
                                );
                            }
                        }
                    }
                }
            }
        }

        visit::visit_expr_method_call(self, node);
    }

    /// Checks `match` expressions for `model_id_comparison`, `name_comparison`, `literal_table`,
    /// and non-array `ecosystem_table` arm bodies.
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        let mut match_lits = Vec::new();
        for arm in &node.arms {
            if has_test_attrs(&arm.attrs) {
                continue;
            }
            self.check_scrutinee_and_pat(&node.expr, &arm.pat);
            collect_pat_lit_strs(&arm.pat, &mut match_lits);
            if !self.config.enum_table_paths.is_empty() {
                if let Expr::Tuple(tuple) = unwrap_single_expr(&arm.body) {
                    let matched =
                        collect_enum_paths(tuple.elems.iter(), &self.config.enum_table_paths);
                    if matched.len() >= 2 {
                        self.push_finding(
                            arm.fat_arrow_token.spans[0].start().line,
                            RULE_ECOSYSTEM_TABLE,
                            &matched.join(", "),
                        );
                    }
                }
            }
        }
        if let Some(threshold) = self.config.table_threshold {
            let unique = unique_literal_values(&match_lits);
            if unique.len() >= threshold {
                self.push_finding(
                    node.match_token.span.start().line,
                    RULE_LITERAL_TABLE,
                    &format_literal_table(&unique),
                );
            }
        }
        visit::visit_expr_match(self, node);
    }

    /// Checks array literals containing two or more configured enum variant paths.
    fn visit_expr_array(&mut self, node: &'ast syn::ExprArray) {
        if !self.config.enum_table_paths.is_empty() {
            let matched = collect_enum_paths(node.elems.iter(), &self.config.enum_table_paths);
            if matched.len() >= 2 {
                self.push_finding(
                    node.bracket_token.span.open().start().line,
                    RULE_ECOSYSTEM_TABLE,
                    &matched.join(", "),
                );
            }
        }
        visit::visit_expr_array(self, node);
    }

    /// Evaluates literal rules for every expression/pattern string literal.
    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        self.check_literal(&node.value(), node.span().start().line);
    }

    /// Inspects `matches!`, `include_str!`, `include_bytes!`, `vec!`, and all macro literals.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let Some(last) = mac.path.segments.last() else {
            self.scan_token_stream(&mac.tokens);
            return;
        };
        let name = last.ident.to_string();
        let line = last.ident.span().start().line;
        match name.as_str() {
            "matches" => self.check_matches_macro(line, &mac.tokens),
            "include_str" | "include_bytes" => self.record_included_asset(&mac.tokens),
            "vec" => self.check_vec_enum_table(line, &mac.tokens),
            _ => {}
        }
        self.scan_token_stream(&mac.tokens);
    }
}

/// Parsed `(scrutinee, pattern)` inputs of a `matches!` invocation.
struct MatchesArgs {
    scrutinee: Expr,
    pat: Pat,
}

impl MatchesArgs {
    /// Parses `<expr>, <pat> [if <expr>] [,]` from a `matches!` token stream.
    fn parse_tokens(input: ParseStream<'_>) -> syn::Result<Self> {
        let scrutinee: Expr = input.parse()?;
        let _comma: Token![,] = input.parse()?;
        let pat = Pat::parse_multi_with_leading_vert(input)?;
        if input.peek(Token![if]) {
            let _if_tok: Token![if] = input.parse()?;
            let _guard: Expr = input.parse()?;
        }
        if input.peek(Token![,]) {
            let _trailing: Token![,] = input.parse()?;
        }
        Ok(Self { scrutinee, pat })
    }
}

/// Returns `true` when `attrs` contains `#[test]`, `#[*::test]`, or `#[cfg(test)]`.
fn has_test_attrs(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr
            .path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "test")
        {
            return true;
        }
        if attr.path().is_ident("cfg") {
            if let Ok(meta) = attr.parse_args::<Meta>() {
                return cfg_meta_requires_test(&meta);
            }
        }
        false
    })
}

/// Evaluates whether a `#[cfg(...)]` predicate requires `test` configuration.
fn cfg_meta_requires_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) if list.path.is_ident("all") => {
            let Ok(items) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            items.iter().any(cfg_meta_requires_test)
        }
        Meta::List(list) if list.path.is_ident("any") => {
            let Ok(items) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            !items.is_empty() && items.iter().all(cfg_meta_requires_test)
        }
        _ => false,
    }
}

/// Resolves workspace-relative candidate file paths for an out-of-line `mod name;` declaration.
fn resolve_out_of_line_module_paths(parent_rel_path: &str, item_mod: &syn::ItemMod) -> Vec<String> {
    let parent = Path::new(parent_rel_path);
    let parent_dir = parent.parent().unwrap_or_else(|| Path::new(""));

    if let Some(custom_path) = extract_mod_path_attr(&item_mod.attrs) {
        return normalize_rel_path_checked(&parent_dir.join(custom_path))
            .into_iter()
            .collect();
    }

    let mod_name = item_mod.ident.to_string();
    let file_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let base_dir = if matches!(file_name, "mod.rs" | "lib.rs" | "main.rs") {
        parent_dir.to_path_buf()
    } else {
        let stem = parent.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        parent_dir.join(stem)
    };

    [
        base_dir.join(format!("{mod_name}.rs")),
        base_dir.join(&mod_name).join("mod.rs"),
    ]
    .into_iter()
    .filter_map(|p| normalize_rel_path_checked(&p))
    .collect()
}

/// Extracts `#[path = "..."]` string value from attributes if present.
fn extract_mod_path_attr(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("path") {
            if let Meta::NameValue(nv) = &attr.meta {
                if let Expr::Lit(expr_lit) = &nv.value {
                    if let Lit::Str(lit_str) = &expr_lit.lit {
                        return Some(lit_str.value());
                    }
                }
            }
        }
    }
    None
}

/// Normalizes a relative path into forward-slash separated components, returning `None` if it
/// escapes above the repository root via `..` or is absolute.
fn normalize_rel_path_checked(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            std::path::Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().into_owned());
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Strips outer parentheses, invisible delimiter groups, and references from an expression.
fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}

/// Unwraps parentheses, groups, references, and single-expression blocks.
fn unwrap_single_expr(mut expr: &Expr) -> &Expr {
    loop {
        expr = unwrap_expr(expr);
        if let Expr::Block(b) = expr {
            if b.block.stmts.len() == 1 {
                if let Stmt::Expr(inner, None) = &b.block.stmts[0] {
                    expr = inner;
                    continue;
                }
            }
        }
        return expr;
    }
}

/// Strips outer wrappers and zero-argument normalization calls to reach the underlying subject expression.
fn unwrap_subject_expr(mut expr: &Expr) -> &Expr {
    loop {
        expr = unwrap_expr(expr);
        if let Expr::MethodCall(call) = expr {
            let name = call.method.to_string();
            if call.args.is_empty() && SUBJECT_UNWRAP_METHODS.contains(&name.as_str()) {
                expr = &call.receiver;
                continue;
            }
        }
        return expr;
    }
}

/// Returns the final identifier segment of a path or named field access expression.
fn extract_last_ident(expr: &Expr) -> Option<String> {
    match unwrap_subject_expr(expr) {
        Expr::Path(path_expr) => path_expr
            .path
            .segments
            .last()
            .map(|seg| seg.ident.to_string()),
        Expr::Field(field_expr) => match &field_expr.member {
            syn::Member::Named(ident) => Some(ident.to_string()),
            syn::Member::Unnamed(_) => None,
        },
        _ => None,
    }
}

/// Returns `true` when `expr` is a path ending in `model_id` or a `.model_id` field access.
fn is_model_id_target(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(path_expr) => path_expr
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "model_id"),
        Expr::Field(field_expr) => matches!(
            &field_expr.member,
            syn::Member::Named(ident) if ident == "model_id"
        ),
        _ => false,
    }
}

/// Returns `true` when `expr` ends in a `model_id` field/path or `model_id.as_str()` call.
fn is_model_id_expr(expr: &Expr) -> bool {
    let inner = unwrap_expr(expr);
    if is_model_id_target(inner) {
        return true;
    }
    if let Expr::MethodCall(call) = inner {
        if call.method == "as_str" && call.args.is_empty() && is_model_id_target(&call.receiver) {
            return true;
        }
    }
    false
}

/// Returns `true` when `expr`'s final field, binding, or method-receiver identifier is in `subjects`.
fn is_subject_expr(expr: &Expr, subjects: &BTreeSet<String>) -> bool {
    if subjects.is_empty() {
        return false;
    }
    extract_last_ident(expr).is_some_and(|ident| subjects.contains(&ident))
}

/// Extracts an inner `&LitStr` if `expr` (after unwrapping parens/groups) is a string literal.
fn extract_expr_lit_str(expr: &Expr) -> Option<&LitStr> {
    let mut current = expr;
    loop {
        match current {
            Expr::Paren(p) => current = &p.expr,
            Expr::Group(g) => current = &g.expr,
            Expr::Lit(expr_lit) => {
                if let Lit::Str(lit_str) = &expr_lit.lit {
                    return Some(lit_str);
                }
                return None;
            }
            _ => return None,
        }
    }
}

/// Extracts string literals when `expr` is a slice/array literal composed solely of string literals.
fn extract_string_array_literals(expr: &Expr) -> Option<Vec<String>> {
    let Expr::Array(arr) = unwrap_expr(expr) else {
        return None;
    };
    let mut out = Vec::with_capacity(arr.elems.len());
    for elem in &arr.elems {
        let lit = extract_expr_lit_str(elem)?;
        out.push(lit.value());
    }
    Some(out)
}

/// Collects matching `Enum::Variant` paths from an iterator of expressions.
fn collect_enum_paths<'a>(
    exprs: impl Iterator<Item = &'a Expr>,
    enum_names: &BTreeSet<String>,
) -> Vec<String> {
    let mut matched = Vec::new();
    for elem in exprs {
        if let Expr::Path(path_expr) = unwrap_expr(elem) {
            let segments: Vec<String> = path_expr
                .path
                .segments
                .iter()
                .map(|seg| seg.ident.to_string())
                .collect();
            if segments.len() >= 2 && enum_names.contains(&segments[segments.len() - 2]) {
                matched.push(format!(
                    "{}::{}",
                    segments[segments.len() - 2],
                    segments[segments.len() - 1]
                ));
            }
        }
    }
    matched
}

/// Deduplicates string literal values in first-seen order.
fn unique_literal_values(lits: &[&LitStr]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for lit in lits {
        let val = lit.value();
        if seen.insert(val.clone()) {
            out.push(val);
        }
    }
    out
}

/// Formats a `literal_table` finding summary deterministically.
fn format_literal_table(literals: &[String]) -> String {
    literals.join(" | ")
}

/// Collects all string literal patterns inside a `Pat` tree.
fn collect_pat_lit_strs<'a>(pat: &'a Pat, out: &mut Vec<&'a LitStr>) {
    match pat {
        Pat::Lit(expr_lit) => {
            if let Lit::Str(lit_str) = &expr_lit.lit {
                out.push(lit_str);
            }
        }
        Pat::Or(pat_or) => {
            for case in &pat_or.cases {
                collect_pat_lit_strs(case, out);
            }
        }
        Pat::Paren(p) => collect_pat_lit_strs(&p.pat, out),
        Pat::Reference(r) => collect_pat_lit_strs(&r.pat, out),
        Pat::Ident(ident) => {
            if let Some((_, subpat)) = &ident.subpat {
                collect_pat_lit_strs(subpat, out);
            }
        }
        Pat::TupleStruct(ts)
            if ts
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "Some") =>
        {
            for elem in &ts.elems {
                collect_pat_lit_strs(elem, out);
            }
        }
        _ => {}
    }
}

/// Collects string literal patterns from tuple positions matching tracked subject elements.
fn collect_tuple_pat_lit_strs<'a>(pat: &'a Pat, indices: &[usize], out: &mut Vec<&'a LitStr>) {
    match pat {
        Pat::Or(pat_or) => {
            for case in &pat_or.cases {
                collect_tuple_pat_lit_strs(case, indices, out);
            }
        }
        Pat::Paren(p) => collect_tuple_pat_lit_strs(&p.pat, indices, out),
        Pat::Tuple(pat_tuple) => {
            for &idx in indices {
                if let Some(elem) = pat_tuple.elems.iter().nth(idx) {
                    collect_pat_lit_strs(elem, out);
                }
            }
        }
        _ => {}
    }
}

/// Returns the attribute slice attached to an [`Item`].
fn item_attrs(item: &Item) -> Option<&[Attribute]> {
    match item {
        Item::Const(i) => Some(&i.attrs),
        Item::Enum(i) => Some(&i.attrs),
        Item::ExternCrate(i) => Some(&i.attrs),
        Item::Fn(i) => Some(&i.attrs),
        Item::ForeignMod(i) => Some(&i.attrs),
        Item::Impl(i) => Some(&i.attrs),
        Item::Macro(i) => Some(&i.attrs),
        Item::Mod(i) => Some(&i.attrs),
        Item::Static(i) => Some(&i.attrs),
        Item::Struct(i) => Some(&i.attrs),
        Item::Trait(i) => Some(&i.attrs),
        Item::TraitAlias(i) => Some(&i.attrs),
        Item::Type(i) => Some(&i.attrs),
        Item::Union(i) => Some(&i.attrs),
        Item::Use(i) => Some(&i.attrs),
        _ => None,
    }
}

/// Returns the attribute slice attached to an [`syn::ImplItem`].
fn impl_item_attrs(item: &syn::ImplItem) -> Option<&[Attribute]> {
    match item {
        syn::ImplItem::Const(i) => Some(&i.attrs),
        syn::ImplItem::Fn(i) => Some(&i.attrs),
        syn::ImplItem::Type(i) => Some(&i.attrs),
        syn::ImplItem::Macro(i) => Some(&i.attrs),
        _ => None,
    }
}

/// Returns the attribute slice attached to a [`syn::TraitItem`].
fn trait_item_attrs(item: &syn::TraitItem) -> Option<&[Attribute]> {
    match item {
        syn::TraitItem::Const(i) => Some(&i.attrs),
        syn::TraitItem::Fn(i) => Some(&i.attrs),
        syn::TraitItem::Type(i) => Some(&i.attrs),
        syn::TraitItem::Macro(i) => Some(&i.attrs),
        _ => None,
    }
}

/// Returns the attribute slice attached to a [`syn::ForeignItem`].
fn foreign_item_attrs(item: &syn::ForeignItem) -> Option<&[Attribute]> {
    match item {
        syn::ForeignItem::Fn(i) => Some(&i.attrs),
        syn::ForeignItem::Static(i) => Some(&i.attrs),
        syn::ForeignItem::Type(i) => Some(&i.attrs),
        syn::ForeignItem::Macro(i) => Some(&i.attrs),
        _ => None,
    }
}

/// Returns the attribute slice attached to a [`Stmt`] (for non-item statements).
fn stmt_attrs(stmt: &Stmt) -> Option<&[Attribute]> {
    match stmt {
        Stmt::Local(local) => Some(&local.attrs),
        Stmt::Expr(expr, _) => expr_attrs(expr),
        Stmt::Macro(mac) => Some(&mac.attrs),
        Stmt::Item(_) => None,
    }
}

/// Returns the attribute slice attached to an [`Expr`].
fn expr_attrs(expr: &Expr) -> Option<&[Attribute]> {
    match expr {
        Expr::Array(e) => Some(&e.attrs),
        Expr::Assign(e) => Some(&e.attrs),
        Expr::Async(e) => Some(&e.attrs),
        Expr::Await(e) => Some(&e.attrs),
        Expr::Binary(e) => Some(&e.attrs),
        Expr::Block(e) => Some(&e.attrs),
        Expr::Break(e) => Some(&e.attrs),
        Expr::Call(e) => Some(&e.attrs),
        Expr::Cast(e) => Some(&e.attrs),
        Expr::Closure(e) => Some(&e.attrs),
        Expr::Const(e) => Some(&e.attrs),
        Expr::Continue(e) => Some(&e.attrs),
        Expr::Field(e) => Some(&e.attrs),
        Expr::ForLoop(e) => Some(&e.attrs),
        Expr::Group(e) => Some(&e.attrs),
        Expr::If(e) => Some(&e.attrs),
        Expr::Index(e) => Some(&e.attrs),
        Expr::Infer(e) => Some(&e.attrs),
        Expr::Let(e) => Some(&e.attrs),
        Expr::Lit(e) => Some(&e.attrs),
        Expr::Loop(e) => Some(&e.attrs),
        Expr::Macro(e) => Some(&e.attrs),
        Expr::Match(e) => Some(&e.attrs),
        Expr::MethodCall(e) => Some(&e.attrs),
        Expr::Paren(e) => Some(&e.attrs),
        Expr::Path(e) => Some(&e.attrs),
        Expr::Range(e) => Some(&e.attrs),
        Expr::RawAddr(e) => Some(&e.attrs),
        Expr::Reference(e) => Some(&e.attrs),
        Expr::Repeat(e) => Some(&e.attrs),
        Expr::Return(e) => Some(&e.attrs),
        Expr::Struct(e) => Some(&e.attrs),
        Expr::Try(e) => Some(&e.attrs),
        Expr::TryBlock(e) => Some(&e.attrs),
        Expr::Tuple(e) => Some(&e.attrs),
        Expr::Unary(e) => Some(&e.attrs),
        Expr::Unsafe(e) => Some(&e.attrs),
        Expr::While(e) => Some(&e.attrs),
        Expr::Yield(e) => Some(&e.attrs),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        scan_asset_source, scan_rust_source, RULE_ECOSYSTEM_TABLE, RULE_KB_TERM,
        RULE_LITERAL_TABLE, RULE_NAME_COMPARISON,
    };
    use crate::config::CompiledConfig;
    use std::path::Path;

    fn test_config() -> CompiledConfig {
        CompiledConfig::from_toml_str(
            r#"
            table_threshold = 4

            [scope]
            crates = ["crates/**"]

            [subjects]
            names = ["methods", "method_name", "key", "name", "method", "id"]

            [enum_tables]
            paths = ["Ecosystem"]

            [kb_terms]
            min_method_len = 4
            min_type_len = 3
            ignore = ["update", "init", "name", "mode", "hash"]

            [rules]
            library_literal = ['cryptography\.hazmat', 'openssl', '^ssl_']
            "#,
        )
        .unwrap()
    }

    #[test]
    fn name_comparison_catches_kb_index_type_model_excerpt() {
        // Excerpt from crates/qlens-kb/src/kb.rs (index_type_model, lines 3248-3249 and 3322)
        let src = r#"
            fn index_type_model(type_model: &TypeModel, method_name: &String, has_opmode_kind_from: bool) {
                let has_dual_init_ops = type_model.methods.contains_key("initSign")
                    && type_model.methods.contains_key("initVerify");
                let suppress_entry_op = has_opmode_kind_from
                    && matches!(method_name.as_str(), "init" | "update" | "doFinal");
                let _ = (has_dual_init_ops, suppress_entry_op);
            }
        "#;
        let config = test_config();
        let findings = scan_rust_source("crates/qlens-kb/src/kb.rs", src, &config)
            .unwrap()
            .findings;
        let names: Vec<&str> = findings
            .iter()
            .filter(|f| f.rule == RULE_NAME_COMPARISON)
            .map(|f| f.literal.as_str())
            .collect();
        assert_eq!(
            names,
            ["initSign", "initVerify", "init", "update", "doFinal"]
        );
    }

    #[test]
    fn name_comparison_and_literal_table_catch_js_option_keys_excerpt() {
        // Excerpt from crates/qlens-frontend-js/src/lower.rs (is_js_crypto_option_key, lines 6005-6030)
        let src = r#"
            fn is_js_crypto_option_key(key: &str) -> bool {
                matches!(
                    key,
                    "algorithm"
                        | "algorithms"
                        | "alg"
                        | "name"
                        | "enc"
                        | "contentEncryptionAlgorithms"
                        | "hash"
                        | "iterations"
                        | "namedCurve"
                        | "curve"
                        | "crv"
                        | "modulusLength"
                        | "length"
                        | "tagLength"
                        | "iv"
                        | "key"
                        | "public"
                        | "minVersion"
                        | "maxVersion"
                        | "ciphers"
                        | "ecdhCurve"
                        | "header"
                )
            }
        "#;
        let config = test_config();
        let findings = scan_rust_source("crates/qlens-frontend-js/src/lower.rs", src, &config)
            .unwrap()
            .findings;
        let name_hits = findings
            .iter()
            .filter(|f| f.rule == RULE_NAME_COMPARISON)
            .count();
        let table_hits = findings
            .iter()
            .filter(|f| f.rule == RULE_LITERAL_TABLE)
            .count();
        assert_eq!(name_hits, 22);
        assert_eq!(table_hits, 1);
    }

    #[test]
    fn literal_table_catches_type_suffix_match_excerpt() {
        // Real type-suffix match excerpt (private repository path omitted).
        let src = r#"
            fn check_type(t: &str) -> bool {
                let ts = t.rsplit('.').next().unwrap_or(t);
                matches!(ts, "Cipher" | "Mac" | "Signature" | "MessageDigest")
            }
        "#;
        let config = test_config();
        let findings = scan_rust_source("crates/sample-analysis/src/escapes.rs", src, &config)
            .unwrap()
            .findings;
        let tables: Vec<&str> = findings
            .iter()
            .filter(|f| f.rule == RULE_LITERAL_TABLE)
            .map(|f| f.literal.as_str())
            .collect();
        assert_eq!(tables, ["Cipher | Mac | Signature | MessageDigest"]);
    }

    #[test]
    fn ecosystem_table_catches_alias_fallback_excerpt() {
        // Excerpt from crates/qlens-kb/src/kb.rs (resolve_alias, lines 651-670)
        let src = r#"
            fn resolve_alias(ecosystem: Ecosystem) -> &'static [Ecosystem] {
                match ecosystem {
                    Ecosystem::Kotlin => &[
                        Ecosystem::Jca,
                        Ecosystem::Jose,
                        Ecosystem::Tls,
                        Ecosystem::OpenSsl,
                    ],
                    Ecosystem::Python => &[
                        Ecosystem::OpenSsl,
                        Ecosystem::Jose,
                        Ecosystem::Tls,
                        Ecosystem::Node,
                        Ecosystem::Jca,
                    ],
                    _ => &[],
                }
            }
        "#;
        let config = test_config();
        let findings = scan_rust_source("crates/qlens-kb/src/kb.rs", src, &config)
            .unwrap()
            .findings;
        let tables: Vec<&str> = findings
            .iter()
            .filter(|f| f.rule == RULE_ECOSYSTEM_TABLE)
            .map(|f| f.literal.as_str())
            .collect();
        assert_eq!(tables.len(), 2);
        assert!(tables[0].contains("Ecosystem::Jca"));
        assert!(tables[1].contains("Ecosystem::Node"));
    }

    #[test]
    fn literal_table_catches_membership_array_bindings_and_ignores_tests() {
        let src = r#"
            const MODES: &[&str] = &["EncryptEcb", "DecryptEcb", "EncryptCbc", "DecryptCbc"];
            fn check(method: &str) -> bool {
                MODES.contains(&method)
            }
            #[cfg(test)]
            mod tests {
                fn ignored(method: &str) -> bool {
                    matches!(method, "a" | "b" | "c" | "d")
                }
            }
        "#;
        let config = test_config();
        let findings = scan_rust_source("crates/a/src/lib.rs", src, &config)
            .unwrap()
            .findings;
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule == RULE_LITERAL_TABLE)
                .count(),
            1
        );
    }

    #[test]
    fn include_assets_are_recorded_and_scanned_line_by_line() {
        let src = r#"
            fn emit() {
                let _ = include_bytes!("jwt_probe.py");
                let _ = include_str!("tls_listener/negotiate.py");
            }
            #[cfg(test)]
            fn ignored_test() {
                let _ = include_str!("test_fixture.py");
            }
        "#;
        let config = test_config();
        let res = scan_rust_source("crates/sample-assets/src/issuer.rs", src, &config).unwrap();
        assert_eq!(
            res.referenced_assets,
            vec![
                "crates/sample-assets/src/jwt_probe.py".to_owned(),
                "crates/sample-assets/src/tls_listener/negotiate.py".to_owned(),
            ]
        );

        let asset_text = "from cryptography.hazmat.primitives import hashes\n\
                          cmd = [\"openssl\", \"version\"]\n\
                          cfg = \"ssl_ciphers DEFAULT\"\n";
        let asset_hits = scan_asset_source(
            "crates/sample-assets/src/probe.py",
            asset_text,
            &config.rules,
        );
        let hits: Vec<(usize, &str)> = asset_hits
            .iter()
            .map(|f| (f.line, f.literal.as_str()))
            .collect();
        assert!(hits.contains(&(1, "cryptography.hazmat")));
        assert!(hits.contains(&(2, "openssl")));
        assert!(hits.contains(&(3, "ssl_")));
    }

    #[test]
    fn kb_term_loads_from_bundled_fixture() {
        let kb_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb");
        let mut config = test_config();
        let loaded = config.load_kb(&kb_path).expect("load bundled KB");
        assert!(loaded > 0);

        let src = r#"
            fn check() {
                let _ = "Cipher";
                let _ = "digest";
                let _ = "sha-256";
                let _ = "update";
            }
        "#;
        let findings = scan_rust_source("crates/a/src/lib.rs", src, &config)
            .unwrap()
            .findings;
        let terms: Vec<&str> = findings
            .iter()
            .filter(|f| f.rule == RULE_KB_TERM)
            .map(|f| f.literal.as_str())
            .collect();
        assert!(terms.contains(&"Cipher"));
        assert!(terms.contains(&"digest"));
        assert!(terms.contains(&"sha-256"));
        assert!(!terms.contains(&"update"));
    }
}
