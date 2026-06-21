// Breadcrumb: crates/qlens-frontend-js/src/lower/file_ctx.rs — Per-file JavaScript/TypeScript import, require, export, and top-level program lowering.
//! Per-file JavaScript/TypeScript import, require, export, and top-level program lowering.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{RepoPath, Span, Symbol, Symbols, Tier};
use qlens_frontend_common::lowering::{get_or_alloc_var, make_span, ts_node_span, BlockCursor};
use qlens_frontend_common::FrontendError;
use qlens_ir::{
    CallTarget, FuncAttrs, FuncIdx, Function, FunctionBuilder, Global, Import, Literal, SymbolPath,
    TypeDecl, TypeMethod, TypeRef,
};
use qlens_kb::Kb;
use tree_sitter::Node;

use super::*;
use crate::package::is_relative_module_specifier;
use crate::{JsKbData, JsResolution};

/// Per-file lowering context for JavaScript/TypeScript.
pub(super) struct JsFileCtx<'a> {
    pub(super) lexical: &'a lexical::Evidence,
    /// Repository-relative file path.
    pub(super) file: &'a RepoPath,
    /// Interned file symbol.
    pub(super) file_sym: Symbol,
    /// Raw UTF-8 source bytes.
    pub(super) src: &'a [u8],
    /// Source text slice.
    pub(super) text: &'a str,
    /// Shared symbol interner.
    pub(super) symbols: &'a Symbols,
    /// Whether this file is a test file.
    pub(super) is_test: bool,
    /// Optional module and type lookup services.
    pub(super) resolver: Option<&'a dyn JsResolution>,
    /// Optional Knowledge Base handle used for global module aliases and hash normalization.
    pub(super) kb: Option<&'a Kb>,
    /// Optional precomputed Knowledge Base indices for JS module/alias/return lookups.
    pub(super) kb_data: Option<&'a JsKbData>,
    /// Collected module imports.
    pub(super) imports: Vec<Import>,
    /// Collected module-level constant globals.
    pub(super) globals: Vec<Global>,
    /// Lowered `qIR` functions.
    pub(super) functions: Vec<Function>,
    /// Extracted type declarations (`class` and `interface`).
    pub(super) types: Vec<TypeDecl>,
    /// Local identifier -> canonical symbol prefix map.
    pub(super) aliases: BTreeMap<String, String>,
    /// Imported class aliases the catalog explicitly accepts as method owners.
    pub(super) constructor_types: BTreeMap<String, String>,
    /// Names bound by a direct module load, excluding destructured imports.
    pub(super) commonjs_namespaces: BTreeSet<String>,
    /// ES namespaces resolved from relative entry points by the package index.
    pub(super) resolved_namespaces: BTreeMap<String, String>,
    /// File-level TypeScript interface/class/type-alias -> base type names map.
    pub(super) ts_type_supertypes: BTreeMap<String, Vec<String>>,
    pub(super) shadows: lexical::Shadows,
    /// File-level constant literal bindings (`const ALGO = "AES-GCM"`).
    pub(super) const_literals: BTreeMap<String, Literal>,
}

impl<'a> JsFileCtx<'a> {
    /// Resolves a dotted callee path via KB prefix/symbol aliases and the file's import/require table.
    pub(super) fn resolve_js_callee_symbol(&self, dotted: &str) -> String {
        if self.is_external(dotted) || is_relative_module_specifier(dotted) {
            return dotted.to_owned();
        }
        // A known global path has an exact identity. A trailing property
        // shared with another global object does not establish an alias.
        if dotted.starts_with("globalThis.")
            && self
                .kb_data
                .is_some_and(|data| !data.callable_symbols.contains(dotted))
        {
            return dotted.to_owned();
        }
        let resolve_kb_chain = |d: &JsKbData, input: &str| -> Option<String> {
            if is_relative_module_specifier(input) {
                return None;
            }
            if let Some(mapped) = d.exact_symbol_aliases_fast.get(input) {
                return Some(mapped.clone());
            }
            if !input.contains('.') {
                return None;
            }
            let mut cur = std::borrow::Cow::Borrowed(input);
            for _ in 0..3 {
                if let Some(mapped) = d.exact_symbol_aliases_fast.get(cur.as_ref()) {
                    return Some(mapped.clone());
                }
                for (sfx, target) in &d.wildcard_symbol_suffixes {
                    if cur.ends_with(sfx) {
                        return Some(target.clone());
                    }
                }
                let mut replaced = None;
                let mut search_prefix = cur.as_ref();
                while let Some((prefix, _)) = search_prefix.rsplit_once('.') {
                    if let Some(canon_owner) = d.dotted_prefix_aliases_fast.get(prefix) {
                        let tail = &cur[prefix.len() + 1..];
                        let next = format!("{canon_owner}.{tail}");
                        if next != cur.as_ref() {
                            replaced = Some(next);
                            break;
                        }
                    }
                    search_prefix = prefix;
                }
                if let Some(next) = replaced {
                    cur = std::borrow::Cow::Owned(next);
                    continue;
                }
                let mut best_mid: Option<(&str, &str, &str)> = None;
                for (mid, target_dot) in &d.wildcard_prefix_suffixes {
                    if let Some((_, rest)) = cur.rsplit_once(mid.as_str()) {
                        if best_mid.is_none_or(|(prev_mid, _, _)| mid.len() > prev_mid.len()) {
                            best_mid = Some((mid.as_str(), target_dot.as_str(), rest));
                        }
                    }
                }
                if let Some((_, target_dot, rest)) = best_mid {
                    let next = format!("{target_dot}{rest}");
                    if next != cur.as_ref() {
                        cur = std::borrow::Cow::Owned(next);
                        continue;
                    }
                }
                break;
            }
            (cur.as_ref() != input).then(|| cur.into_owned())
        };

        // Exact, catalogued namespace-method pairs remain usable for a
        // directly loaded namespace. Never classify a relative path by suffix.
        let (root, member) = dotted.split_once('.').unwrap_or((dotted, ""));
        if let Some(path) = self.resolved_namespaces.get(root) {
            return if member.is_empty() {
                path.clone()
            } else {
                self.resolve_js_module_member(path, None, member)
            };
        }
        if let Some(local) = self
            .aliases
            .get(root)
            .filter(|s| is_relative_module_specifier(s))
        {
            if !member.is_empty() && self.commonjs_namespaces.contains(root) {
                if let Some(data) = self.kb_data {
                    if data.callable_symbols.contains(dotted) {
                        return resolve_kb_chain(data, dotted).unwrap_or_else(|| dotted.to_owned());
                    }
                    // Keep the written namespace for an unmodeled member.
                    // Its relative import remains in the module as evidence.
                    if data.root_module_namespaces.contains(root) {
                        return dotted.to_owned();
                    }
                }
            }
            return if member.is_empty() {
                local.clone()
            } else {
                format!("{local}.{member}")
            };
        }
        if let Some(d) = self.kb_data {
            if let Some(resolved) = resolve_kb_chain(d, dotted) {
                return resolved;
            }
        }

        if let Some(mapped) = self.aliases.get(dotted) {
            return mapped.clone();
        }

        if let Some((prefix, method)) = dotted.rsplit_once('.') {
            if let Some(mapped_prefix) = self.aliases.get(prefix) {
                let candidate = format!("{mapped_prefix}.{method}");
                if let Some(d) = self.kb_data {
                    if let Some(resolved) = resolve_kb_chain(d, &candidate) {
                        return resolved;
                    }
                }
                return candidate;
            }
        }

        if let Some((head, tail)) = dotted.split_once('.') {
            if let Some(mapped_head) = self.aliases.get(head) {
                let candidate = format!("{mapped_head}.{tail}");
                if let Some(d) = self.kb_data {
                    if let Some(resolved) = resolve_kb_chain(d, &candidate) {
                        return resolved;
                    }
                }
                return candidate;
            }
        }

        dotted.to_owned()
    }

    pub(super) fn is_external(&self, symbol: &str) -> bool {
        self.resolver
            .and_then(|r| r.foreign_target(symbol))
            .is_some()
    }

    pub(super) fn call_target(&self, symbol: &str) -> CallTarget {
        self.resolver
            .and_then(|r| r.foreign_target(symbol))
            .unwrap_or_else(|| CallTarget::Static(SymbolPath::new(symbol)))
    }

    pub(super) fn shadowed(&self, name: &str, at: usize) -> bool {
        self.shadows.get(name).is_some_and(|ranges| {
            ranges.iter().any(|(scope, pos)| {
                scope.contains(&at)
                    && !self.imports.iter().any(|import| {
                        let local = import.alias.as_deref().unwrap_or_else(|| {
                            import.path.0.rsplit('.').next().unwrap_or_default()
                        });
                        local == name
                            && (*pos >= import.span.byte_start as usize
                                && *pos < import.span.byte_end as usize)
                    })
            })
        })
    }

    // A file-level constant can bind a short name to the very namespace
    // declared for it in the catalog. Keep the temporal dead zone and any
    // inner shadows, but allow that alias once the initializer has run.
    pub(super) fn retain_namespace_alias(&mut self, name: Node<'_>, value: Node<'_>) {
        let local = self.node_text(name);
        let Some(target) = self.aliases.get(local) else {
            return;
        };
        let Some(path) = extract_dotted_path(value, self.src) else {
            return;
        };
        let root = path.split('.').next().unwrap_or(&path);
        if root == local
            || self.aliases.get(&path) != Some(target)
            || self.shadowed(root, value.start_byte())
        {
            return;
        }
        if let Some(scopes) = self.shadows.get_mut(local) {
            for (scope, pos) in scopes {
                if *pos == name.start_byte() {
                    scope.end = value.end_byte();
                }
            }
        }
    }

    pub(super) fn preserve_catalog_namespace(&self, name: &str) -> bool {
        self.kb_data.is_some_and(|d| {
            d.dotted_prefix_aliases
                .keys()
                .any(|k| k.split_once('.').is_some_and(|(head, _)| head == name))
                && !d.module_specifier_aliases.contains_key(name)
        })
    }

    /// Returns the trimmed source text slice of `node`.
    pub(super) fn node_text(&self, node: Node<'_>) -> &'a str {
        self.text
            .get(node.byte_range())
            .map(str::trim)
            .unwrap_or("")
    }

    /// Resolves and normalizes a JS/TS module specifier using `resolver` and KB when available.
    pub(super) fn resolve_js_module_specifier(&self, raw: &str) -> String {
        normalize_js_module_specifier_with_index(raw, Some(self.file), self.resolver, self.kb_data)
    }

    /// Resolves a member/submodule import or destructured property binding using KB alias tables.
    pub(super) fn resolve_js_module_member(
        &self,
        base_spec: &str,
        sub_prop: Option<&str>,
        member: &str,
    ) -> String {
        let raw = match sub_prop {
            Some(sp) => format!("{base_spec}.{sp}.{member}"),
            None => format!("{base_spec}.{member}"),
        };
        if is_relative_module_specifier(base_spec) {
            return raw;
        }
        if let Some(d) = self.kb_data {
            if let Some(canon) = d.dotted_prefix_aliases.get(&raw) {
                return canon.clone();
            }
            if let Some(canon) = d.exact_symbol_aliases.get(&raw) {
                return canon.clone();
            }
            let dot_member_dot = format!(".{member}.");
            if let Some(target_dot) = d.wildcard_prefix_suffixes.get(&dot_member_dot) {
                let is_camel = member.chars().any(char::is_uppercase);
                let base_is_kb_ns = d.root_module_namespaces.contains(base_spec)
                    || d.dotted_prefix_aliases.values().any(|v| v == base_spec);
                if is_camel || base_is_kb_ns {
                    return target_dot.trim_end_matches('.').to_owned();
                }
            }
        }
        raw
    }

    /// Extracts a literal string from a CST `string` node or substitution-free `template_string` node.
    pub(super) fn extract_static_js_string(&self, node: Node<'_>) -> Option<String> {
        let node = unwrap_js_expr_node(node);
        match node.kind() {
            "string" => Some(unquote_js_string(self.node_text(node))),
            "template_string" => {
                let mut cur = node.walk();
                let has_sub = node
                    .named_children(&mut cur)
                    .any(|c| c.kind() == "template_substitution");
                (!has_sub).then(|| unquote_js_string(self.node_text(node)))
            }
            _ => None,
        }
    }

    pub(super) fn native_require(&self, at: usize) -> bool {
        (self.file.as_str().ends_with(".cjs") || self.file.as_str().ends_with(".cts"))
            && !self.aliases.contains_key("require")
            && !self.shadowed("require", at)
    }

    /// Walks the tree-sitter CST to collect ES module `import_statement`s, CommonJS `require(...)` bindings,
    /// module export calls, and top-level constant globals.
    pub(super) fn collect_cst_imports_requires_and_globals(
        &mut self,
        node: Node<'_>,
        is_top_level: bool,
    ) {
        match node.kind() {
            "import_statement" => {
                self.collect_cst_esm_import(node);
                return;
            }
            "lexical_declaration" | "variable_declaration" => {
                self.collect_cst_var_decl_imports_and_globals(node, is_top_level);
            }
            "call_expression" => {
                self.collect_cst_exports_call(node);
            }
            _ => {}
        }

        let child_top_level = is_top_level && matches!(node.kind(), "program" | "export_statement");
        let mut cur = node.walk();
        for child in node.children(&mut cur) {
            self.collect_cst_imports_requires_and_globals(child, child_top_level);
        }
    }

    /// Extracts an ES module `import_statement` from the CST into `self.imports` and `self.aliases`.
    pub(super) fn collect_cst_esm_import(&mut self, node: Node<'_>) {
        if node
            .children(&mut node.walk())
            .any(|child| child.kind() == "type")
        {
            return;
        }
        let span = ts_node_span(node, self.file_sym);
        let Some(source_node) = node.child_by_field_name("source").or_else(|| {
            let mut c = node.walk();
            let found = node.named_children(&mut c).find(|ch| ch.kind() == "string");
            found
        }) else {
            return;
        };
        let Some(raw_spec) = self.extract_static_js_string(source_node) else {
            return;
        };
        let module_spec = self.resolve_js_module_specifier(&raw_spec);

        let mut default_alias: Option<String> = None;
        let mut namespace_alias: Option<String> = None;
        let mut named_imports: Vec<(String, Option<String>)> = Vec::new();

        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if child.kind() == "import_clause" {
                let mut icur = child.walk();
                for ic in child.named_children(&mut icur) {
                    match ic.kind() {
                        "identifier" => {
                            let id = self.node_text(ic);
                            if !id.is_empty() {
                                default_alias = Some(id.to_owned());
                            }
                        }
                        "namespace_import" => {
                            let mut ncur = ic.walk();
                            let found_id = ic
                                .named_children(&mut ncur)
                                .find(|n| n.kind() == "identifier");
                            if let Some(id_node) = found_id {
                                let id = self.node_text(id_node);
                                if !id.is_empty() {
                                    namespace_alias = Some(id.to_owned());
                                }
                            }
                        }
                        "named_imports" => {
                            let mut ncur = ic.walk();
                            for spec in ic.named_children(&mut ncur) {
                                if spec.kind() == "import_specifier"
                                    && !spec
                                        .children(&mut spec.walk())
                                        .any(|child| child.kind() == "type")
                                {
                                    let orig_opt = spec
                                        .child_by_field_name("name")
                                        .map(|n| unquote_js_string(self.node_text(n)))
                                        .filter(|s| !s.is_empty());
                                    let alias_opt = spec
                                        .child_by_field_name("alias")
                                        .map(|n| unquote_js_string(self.node_text(n)))
                                        .filter(|s| !s.is_empty());
                                    if let Some(orig) = orig_opt {
                                        named_imports.push((orig, alias_opt));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if default_alias.is_none() && namespace_alias.is_none() && named_imports.is_empty() {
            self.imports.push(Import {
                path: SymbolPath::new(module_spec),
                alias: None,
                is_wildcard: false,
                span,
            });
            return;
        }

        let resolved_entry = is_relative_module_specifier(&raw_spec)
            && !is_relative_module_specifier(&module_spec)
            && !self.is_external(&module_spec);
        if let Some(def_al) = default_alias {
            let mapped_spec = self
                .kb_data
                .and_then(|d| d.default_export_targets.get(&module_spec))
                .cloned()
                .unwrap_or_else(|| module_spec.clone());
            self.imports.push(Import {
                path: SymbolPath::new(&mapped_spec),
                alias: Some(def_al.clone()),
                is_wildcard: false,
                span,
            });
            if resolved_entry {
                self.resolved_namespaces
                    .insert(def_al.clone(), mapped_spec.clone());
            }
            if is_relative_module_specifier(&module_spec)
                || !self.preserve_catalog_namespace(&def_al)
            {
                self.aliases.insert(def_al, mapped_spec);
            }
        }

        if let Some(ns_al) = namespace_alias {
            self.imports.push(Import {
                path: SymbolPath::new(&module_spec),
                alias: Some(ns_al.clone()),
                is_wildcard: true,
                span,
            });
            if resolved_entry {
                self.resolved_namespaces
                    .insert(ns_al.clone(), module_spec.clone());
            }
            if is_relative_module_specifier(&module_spec)
                || !self.preserve_catalog_namespace(&ns_al)
            {
                self.aliases.insert(ns_al, module_spec.clone());
            }
        }

        for (orig, alias_opt) in named_imports {
            let local = alias_opt.clone().unwrap_or_else(|| orig.clone());
            let target_path = self.resolve_js_module_member(&module_spec, None, &orig);
            // A named class import followed by construction can establish a
            // catalogued receiver type without asserting package ownership.
            // Never infer this from the basename, local rename or a standalone call.
            if is_relative_module_specifier(&module_spec) {
                if let Some(data) = self.kb_data.filter(|d| d.callable_owners.contains(&orig)) {
                    if let Some(ty) = infer_js_return_type(&orig, Some(data), None)
                        .or_else(|| data.dotted_prefix_aliases.get(&orig).cloned())
                    {
                        self.constructor_types.insert(local.clone(), ty);
                    }
                }
            }
            self.imports.push(Import {
                path: SymbolPath::new(&target_path),
                alias: alias_opt,
                is_wildcard: false,
                span,
            });
            if is_relative_module_specifier(&module_spec)
                || !self.preserve_catalog_namespace(&local)
            {
                self.aliases.insert(local, target_path);
            }
        }
    }

    /// Records the export namespace defined by a loader.
    pub(super) fn collect_cst_exports_call(&mut self, node: Node<'_>) {
        let Some(resolver) = self.resolver else {
            return;
        };
        let Some(fn_node) = node.child_by_field_name("function") else {
            return;
        };
        let Some(callee) = extract_dotted_path(fn_node, self.src) else {
            return;
        };
        if !resolver.defines_exports(&callee) {
            return;
        }
        let Some(args_node) = node.child_by_field_name("arguments") else {
            return;
        };
        let mut cur = args_node.walk();
        let args: Vec<Node<'_>> = args_node
            .named_children(&mut cur)
            .filter(|c| c.kind() != "comment")
            .collect();
        let first_ident = args
            .first()
            .filter(|n| n.kind() == "identifier")
            .map(|n| self.node_text(*n).to_owned())
            .filter(|s| !s.is_empty());
        let str_arg = args
            .iter()
            .find(|n| n.kind() == "string")
            .map(|n| unquote_js_string(self.node_text(*n)));
        if let Some(addon_ty) = str_arg
            .as_deref()
            .and_then(|arg| resolver.exports_target(&callee, arg))
        {
            self.aliases
                .insert("module.exports".to_owned(), addon_ty.clone());
            self.aliases.insert("exports".to_owned(), addon_ty.clone());
            if let Some(m_var) = first_ident {
                self.aliases.insert(format!("{m_var}.exports"), addon_ty);
            }
        }
    }

    /// Inspects a `lexical_declaration` or `variable_declaration` CST node for CommonJS `require(...)` bindings
    /// and top-level `const` literal globals.
    pub(super) fn collect_cst_var_decl_imports_and_globals(
        &mut self,
        node: Node<'_>,
        is_top_level: bool,
    ) {
        let is_const = self.node_text(node).starts_with("const");
        let decl_start = node.start_byte();
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if child.kind() != "variable_declarator" {
                continue;
            }
            let Some(name_node) = child.child_by_field_name("name") else {
                continue;
            };
            let Some(value_node) = child.child_by_field_name("value") else {
                continue;
            };
            let type_hint = child.child_by_field_name("type").map(|t| self.node_text(t));
            let span = make_span(self.file_sym, decl_start, child.end_byte());

            if name_node.kind() == "object_pattern" {
                let bindings = self.extract_cst_object_pattern_bindings(name_node);
                if let Some((mod_spec, sub_prop)) = self.match_cst_require_call(value_node) {
                    self.register_destructured_bindings(
                        &mod_spec,
                        sub_prop.as_deref(),
                        bindings,
                        span,
                    );
                } else if value_node.kind() == "identifier" {
                    let rhs_id = self.node_text(value_node);
                    if let Some(mapped_mod) = self.aliases.get(rhs_id).cloned() {
                        self.register_destructured_bindings(&mapped_mod, None, bindings, span);
                    }
                }
            } else if name_node.kind() == "identifier" {
                let var_name = self.node_text(name_node).to_owned();
                if var_name.is_empty() {
                    continue;
                }
                if let Some((mod_spec, sub_prop)) = self.match_cst_require_call(value_node) {
                    if sub_prop.is_none() {
                        self.commonjs_namespaces.insert(var_name.clone());
                    }
                    let target_path = match sub_prop.as_deref() {
                        Some(sp) => self.resolve_js_module_member(&mod_spec, None, sp),
                        None => self
                            .kb_data
                            .and_then(|d| d.default_export_targets.get(&mod_spec))
                            .cloned()
                            .unwrap_or(mod_spec),
                    };
                    self.imports.push(Import {
                        path: SymbolPath::new(&target_path),
                        alias: Some(var_name.clone()),
                        is_wildcard: false,
                        span,
                    });
                    if !self.preserve_catalog_namespace(&var_name) {
                        self.aliases.insert(var_name, target_path);
                    }
                } else if is_const && is_top_level {
                    self.retain_namespace_alias(name_node, value_node);
                    if let Some((lit, ty_name)) =
                        self.eval_top_level_const_literal(value_node, type_hint)
                    {
                        self.const_literals.insert(var_name.clone(), lit.clone());
                        self.globals.push(Global {
                            name: SymbolPath::new(var_name),
                            ty: Some(TypeRef::new(ty_name)),
                            value: Some(lit),
                            span,
                            is_const: true,
                        });
                    }
                }
            }
        }
    }

    /// Evaluates a top-level `const` initializer CST node into a `(Literal, type_name)` pair, including
    /// constant numeric arrays and TypedArrays.
    pub(super) fn eval_top_level_const_literal(
        &self,
        node: Node<'_>,
        declared_ty: Option<&str>,
    ) -> Option<(Literal, &'static str)> {
        let node = unwrap_js_expr_node(node);
        if let Some((bytes, ty_name)) = eval_const_bytes_initializer(node, self.src, declared_ty) {
            return Some((Literal::Bytes(bytes), ty_name));
        }
        match node.kind() {
            "string" => Some((
                Literal::Str(unquote_js_string(self.node_text(node))),
                "string",
            )),
            "template_string" => {
                let mut cur = node.walk();
                let has_sub = node
                    .named_children(&mut cur)
                    .any(|c| c.kind() == "template_substitution");
                if !has_sub {
                    Some((
                        Literal::Str(unquote_js_string(self.node_text(node))),
                        "string",
                    ))
                } else {
                    None
                }
            }
            "number" => parse_js_int(self.node_text(node)).map(|n| (Literal::Int(n), "number")),
            "true" => Some((Literal::Bool(true), "boolean")),
            "false" => Some((Literal::Bool(false), "boolean")),
            "unary_expression" => {
                eval_const_int_from_js_node(node, self.src).map(|n| (Literal::Int(n), "number"))
            }
            _ => None,
        }
    }

    /// Extracts `(orig_prop, optional_alias)` bindings from a CST `object_pattern` node.
    pub(super) fn extract_cst_object_pattern_bindings(
        &self,
        pat_node: Node<'_>,
    ) -> Vec<(String, Option<String>)> {
        let mut out = Vec::new();
        let mut cur = pat_node.walk();
        for child in pat_node.named_children(&mut cur) {
            match child.kind() {
                "shorthand_property_identifier_pattern"
                | "shorthand_property_identifier"
                | "identifier" => {
                    let prop = self.node_text(child);
                    if !prop.is_empty() {
                        out.push((prop.to_owned(), None));
                    }
                }
                "object_assignment_pattern" => {
                    if let Some(left) = child.child_by_field_name("left") {
                        let prop = self.node_text(left);
                        if !prop.is_empty() {
                            out.push((prop.to_owned(), None));
                        }
                    }
                }
                "pair_pattern" | "pair" => {
                    let key_opt = child
                        .child_by_field_name("key")
                        .map(|k| unquote_js_string(self.node_text(k)))
                        .filter(|s| !s.is_empty());
                    let val_opt = child.child_by_field_name("value").and_then(|v| {
                        if v.kind() == "assignment_pattern" {
                            v.child_by_field_name("left")
                                .map(|l| self.node_text(l).to_owned())
                        } else if matches!(
                            v.kind(),
                            "identifier"
                                | "shorthand_property_identifier_pattern"
                                | "shorthand_property_identifier"
                        ) {
                            Some(self.node_text(v).to_owned())
                        } else {
                            None
                        }
                    });
                    if let Some(orig) = key_opt {
                        out.push((orig, val_opt.filter(|s| !s.is_empty())));
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Match a statically resolvable module loader or a property of its result.
    pub(super) fn match_cst_require_call(
        &self,
        mut node: Node<'_>,
    ) -> Option<(String, Option<String>)> {
        node = unwrap_js_expr_node(node);
        if node.kind() == "await_expression" {
            let mut cur = node.walk();
            node = unwrap_js_expr_node(
                node.named_children(&mut cur)
                    .find(|c| c.kind() != "comment")?,
            );
        }

        // Case A: `require("spec").prop` or `(await import("spec")).prop`
        if node.kind() == "member_expression" {
            let obj = unwrap_js_expr_node(node.child_by_field_name("object")?);
            let prop = node.child_by_field_name("property")?;
            let prop_name = self.node_text(prop);
            if !prop_name.is_empty() {
                if let Some((mod_spec, None)) = self.match_cst_require_call(obj) {
                    return Some((mod_spec, Some(prop_name.to_owned())));
                }
            }
            return None;
        }

        if node.kind() != "call_expression" {
            return None;
        }

        let fn_node = unwrap_js_expr_node(node.child_by_field_name("function")?);
        let args_node = node.child_by_field_name("arguments")?;
        let mut acur = args_node.walk();
        let args: Vec<Node<'_>> = args_node
            .named_children(&mut acur)
            .filter(|c| c.kind() != "comment")
            .collect();

        if let Some(resolver) = self.resolver {
            if matches!(fn_node.kind(), "call_expression" | "member_expression") {
                if let Some((base_spec, sub_prop)) = self.match_cst_require_call(fn_node) {
                    let target = match sub_prop {
                        Some(p) => format!("{base_spec}.{p}"),
                        None => base_spec,
                    };
                    if let Some(module) = resolver.load_target(
                        self.file,
                        &target,
                        self.extract_first_string_from_args(&args).as_deref(),
                        &|_| None,
                    ) {
                        return Some((module, None));
                    }
                }
            }
        }

        let callee_dotted = extract_dotted_path(fn_node, self.src).unwrap_or_else(|| {
            if fn_node.kind() == "import" {
                "import".to_owned()
            } else {
                String::new()
            }
        });

        if callee_dotted == "require"
            && (self.shadowed("require", node.start_byte()) || self.aliases.contains_key("require"))
        {
            return None;
        }
        if let Some(resolver) = self.resolver {
            let target = match callee_dotted.split_once('.') {
                Some((head, property)) => self
                    .aliases
                    .get(head)
                    .map(|owner| format!("{owner}.{property}")),
                None => self.aliases.get(&callee_dotted).cloned(),
            };
            if let Some(module) = resolver.load_target(
                self.file,
                target.as_deref().unwrap_or(&callee_dotted),
                self.extract_first_string_from_args(&args).as_deref(),
                &|_| None,
            ) {
                return Some((module, None));
            }
        }
        if callee_dotted != "require" && callee_dotted != "import" {
            return None;
        }

        let first_arg = unwrap_js_expr_node(*args.first()?);

        // Resolve paths previously returned by loaders.
        if first_arg.kind() == "identifier" {
            let path_var = self.node_text(first_arg);
            if let Some(mod_id) = self
                .aliases
                .get(path_var)
                .and_then(|a| self.resolver?.path_target(a))
            {
                return Some((mod_id, None));
            }
        }

        if let Some(raw_spec) = self.extract_static_js_string(first_arg) {
            let mod_spec = self.resolve_js_module_specifier(&raw_spec);
            return Some((mod_spec, None));
        }

        None
    }

    /// Finds the first string literal in an argument or options object.
    pub(super) fn extract_first_string_from_args(&self, args: &[Node<'_>]) -> Option<String> {
        for &arg in args {
            let arg = unwrap_js_expr_node(arg);
            if arg.kind() == "string" {
                return Some(unquote_js_string(self.node_text(arg)));
            }
            if arg.kind() == "object" {
                let mut cur = arg.walk();
                for child in arg.named_children(&mut cur) {
                    if child.kind() == "pair" {
                        if let Some(v) = child.child_by_field_name("value") {
                            if v.kind() == "string" {
                                return Some(unquote_js_string(self.node_text(v)));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Registers destructured module bindings into `self.imports` and `self.aliases`.
    pub(super) fn register_destructured_bindings(
        &mut self,
        mod_spec: &str,
        sub_prop: Option<&str>,
        bindings: Vec<(String, Option<String>)>,
        span: Span,
    ) {
        for (orig, alias_opt) in bindings {
            let local = alias_opt.clone().unwrap_or_else(|| orig.clone());
            let target_path = self.resolve_js_module_member(mod_spec, sub_prop, &orig);
            self.imports.push(Import {
                path: SymbolPath::new(&target_path),
                alias: alias_opt,
                is_wildcard: false,
                span,
            });
            if !self.preserve_catalog_namespace(&local) {
                self.aliases.insert(local, target_path);
            }
        }
    }

    /// Lowers all statements, named functions, and class methods in the file from the CST into `qIR` [`Function`]s
    /// and populates `self.types`.
    pub(super) fn lower_program(
        &mut self,
        root: Node<'_>,
        file_len: usize,
    ) -> Result<(), FrontendError> {
        let mut raw_types = Vec::new();
        let mut top_fns = Vec::new();
        collect_js_ts_cst_items(root, self.src, None, &mut raw_types, &mut top_fns);
        for raw_ty in &raw_types {
            if !raw_ty.supertypes.is_empty() {
                self.ts_type_supertypes
                    .entry(raw_ty.name.clone())
                    .or_default()
                    .extend(raw_ty.supertypes.iter().cloned());
            }
        }

        let mut named_functions = Vec::new();
        let mut excluded_byte_ranges: Vec<(usize, usize)> = Vec::new();

        // 1. Lower top-level named function declarations from the CST.
        for top_fn in top_fns {
            excluded_byte_ranges.push((top_fn.decl_start_byte, top_fn.decl_end_byte));
            if let Some(body_node) = top_fn.body_node {
                let params = top_fn
                    .params_node
                    .map(|p| self.extract_cst_params(p))
                    .unwrap_or_default();
                let span = make_span(self.file_sym, top_fn.fn_start_byte, top_fn.fn_end_byte);
                let func = self.lower_cst_function(
                    &top_fn.name,
                    span,
                    top_fn.params_node,
                    &params,
                    body_node,
                    &[],
                )?;
                named_functions.push(func);
            }
        }

        // 2. Lower class `method_definition` bodies into dedicated functions and build `TypeDecl`s.
        let declared_type_names: BTreeSet<String> =
            raw_types.iter().map(|t| t.name.clone()).collect();
        let mut pending_types: Vec<PendingJsTypeDecl> = Vec::new();

        for raw_ty in raw_types {
            let declared_field_types = self.resolve_class_field_types(&raw_ty.fields);
            let mut class_field_types = declared_field_types.clone();
            let mut method_slots: Vec<Option<(String, Function)>> =
                vec![None; raw_ty.methods.len()];
            let ctor_idx = raw_ty.methods.iter().position(|m| m.name == "constructor");
            let order: Vec<usize> = ctor_idx
                .into_iter()
                .chain((0..raw_ty.methods.len()).filter(|&idx| Some(idx) != ctor_idx))
                .collect();
            for idx in order {
                let m = &raw_ty.methods[idx];
                excluded_byte_ranges.push((m.node.start_byte(), m.node.end_byte()));
                let params = m
                    .params_node
                    .map(|p| self.extract_cst_params(p))
                    .unwrap_or_default();
                let span = ts_node_span(m.node, self.file_sym);
                let qualified_name = format!("{}.{}", raw_ty.name, m.name);
                let mut ctor_this_fields = BTreeMap::new();
                let collect_ctor = (m.name == "constructor").then_some(&mut ctor_this_fields);
                let mut func = self.lower_cst_function_with_fields(
                    &qualified_name,
                    span,
                    m.params_node,
                    &params,
                    m.body_node,
                    &[],
                    &class_field_types,
                    collect_ctor,
                )?;
                for (fname, fcands) in ctor_this_fields {
                    class_field_types.entry(fname).or_insert(fcands);
                }
                func.attrs.is_method = true;
                method_slots[idx] = Some((m.name.clone(), func));
            }
            let mut method_indices = Vec::new();
            for (m_name, func) in method_slots.into_iter().flatten() {
                let named_idx = named_functions.len();
                named_functions.push(func);
                method_indices.push((m_name, named_idx));
            }

            let fields =
                self.build_type_fields(&raw_ty.fields, &declared_field_types, &class_field_types);

            if raw_ty.supertypes.is_empty() && method_indices.is_empty() && fields.is_empty() {
                continue;
            }
            let mut supertypes_resolved = true;
            let mut supertypes = Vec::with_capacity(raw_ty.supertypes.len());
            for st in raw_ty.supertypes {
                if declared_type_names.contains(&st) {
                    supertypes.push(TypeRef::new(st));
                } else if let Some(mapped) = self.aliases.get(&st) {
                    if is_relative_module_specifier(mapped) {
                        supertypes_resolved = false;
                        supertypes.push(TypeRef::new(st));
                    } else {
                        supertypes.push(TypeRef::new(mapped.clone()));
                    }
                } else {
                    supertypes_resolved = false;
                    supertypes.push(TypeRef::new(st));
                }
            }
            let ty_span = make_span(self.file_sym, raw_ty.start_byte, raw_ty.end_byte);
            pending_types.push(PendingJsTypeDecl {
                name: raw_ty.name,
                supertypes,
                supertypes_resolved,
                method_indices,
                fields,
                span: ty_span,
            });
        }

        // 3. Lower the file-level `<module>` function (excluding top-level named function and class method ranges).
        let module_span = if named_functions.is_empty() {
            make_span(self.file_sym, 0, file_len)
        } else {
            make_span(self.file_sym, 0, 0)
        };
        let module_fn = self.lower_cst_function(
            "<module>",
            module_span,
            None,
            &[],
            root,
            &excluded_byte_ranges,
        )?;
        self.functions.push(module_fn);
        let base_fn_offset = self.functions.len();
        self.functions.extend(named_functions);

        for pending in pending_types {
            let methods = pending
                .method_indices
                .into_iter()
                .map(|(m_name, idx)| TypeMethod {
                    name: m_name,
                    func: FuncIdx::new(base_fn_offset + idx),
                })
                .collect();
            self.types.push(TypeDecl {
                name: TypeRef::new(pending.name),
                supertypes: pending.supertypes,
                supertypes_resolved: pending.supertypes_resolved,
                methods,
                fields: pending.fields,
                span: pending.span,
            });
        }

        Ok(())
    }

    /// Extracts formal parameter `(name, span)` pairs from a CST `formal_parameters` or `identifier` node.
    pub(super) fn extract_cst_params(&self, params_node: Node<'_>) -> Vec<(String, Span)> {
        let mut out = Vec::new();
        if params_node.kind() == "identifier" {
            let name = self.node_text(params_node);
            if !name.is_empty() {
                out.push((name.to_owned(), ts_node_span(params_node, self.file_sym)));
            }
            return out;
        }
        let mut cur = params_node.walk();
        for child in params_node.named_children(&mut cur) {
            if let Some((name, span)) = self.extract_single_param_ident(child) {
                out.push((name, span));
            }
        }
        out
    }

    /// Extracts the parameter identifier and span from a single formal parameter CST child node.
    pub(super) fn extract_single_param_ident(
        &self,
        param_node: Node<'_>,
    ) -> Option<(String, Span)> {
        match param_node.kind() {
            "identifier" => {
                let name = self.node_text(param_node);
                (!name.is_empty())
                    .then(|| (name.to_owned(), ts_node_span(param_node, self.file_sym)))
            }
            "rest_pattern" => {
                let mut cur = param_node.walk();
                let id = param_node
                    .named_children(&mut cur)
                    .find(|c| c.kind() == "identifier")?;
                let name = self.node_text(id);
                (!name.is_empty()).then(|| (name.to_owned(), ts_node_span(id, self.file_sym)))
            }
            "assignment_pattern" => {
                let left = param_node.child_by_field_name("left")?;
                self.extract_single_param_ident(left)
            }
            "required_parameter" | "optional_parameter" => {
                if let Some(pat) = param_node.child_by_field_name("pattern") {
                    return self.extract_single_param_ident(pat);
                }
                let mut cur = param_node.walk();
                for child in param_node.named_children(&mut cur) {
                    if matches!(
                        child.kind(),
                        "identifier" | "rest_pattern" | "assignment_pattern"
                    ) {
                        if let Some(res) = self.extract_single_param_ident(child) {
                            return Some(res);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Lowers a CST function body node `body_node` into a validated multi-block SSA `qIR` [`Function`].
    pub(super) fn lower_cst_function(
        &self,
        fn_name: &str,
        span: Span,
        params_node: Option<Node<'_>>,
        params: &[(String, Span)],
        body_node: Node<'_>,
        excluded_byte_ranges: &[(usize, usize)],
    ) -> Result<Function, FrontendError> {
        self.lower_cst_function_with_fields(
            fn_name,
            span,
            params_node,
            params,
            body_node,
            excluded_byte_ranges,
            &BTreeMap::new(),
            None,
        )
    }

    /// Lowers a CST function or class method body with enclosing class-field types and optional
    /// `this.<field>` extraction for constructors.
    #[expect(
        clippy::too_many_arguments,
        reason = "function lowering threads AST nodes, byte exclusions, class-field types, and optional constructor output directly"
    )]
    pub(super) fn lower_cst_function_with_fields(
        &self,
        fn_name: &str,
        span: Span,
        params_node: Option<Node<'_>>,
        params: &[(String, Span)],
        body_node: Node<'_>,
        excluded_byte_ranges: &[(usize, usize)],
        class_field_types: &BTreeMap<String, Vec<String>>,
        out_this_fields: Option<&mut BTreeMap<String, Vec<String>>>,
    ) -> Result<Function, FrontendError> {
        let mut fn_ctx = JsFnLowerCtx {
            file_ctx: self,
            cursor: BlockCursor::with_entry(FunctionBuilder::with_symbols(
                fn_name,
                span,
                self.symbols,
            )),
            vars: BTreeMap::new(),
            local_declared_vars: BTreeSet::new(),
            var_types: BTreeMap::new(),
            var_union_types: BTreeMap::new(),
            var_objects: BTreeMap::new(),
            var_type_undo: Vec::new(),
            var_union_type_undo: Vec::new(),
            var_object_undo: Vec::new(),
            branch_scope_depth: 0,
            const_strs: BTreeMap::new(),
            const_ints: BTreeMap::new(),
            array_strs: BTreeMap::new(),
            val_types: BTreeMap::new(),
            val_union_types: BTreeMap::new(),
            loaded_modules: BTreeMap::new(),
            val_objects: BTreeMap::new(),
            recent_expr_tracked: Vec::new(),
            factory_options: BTreeMap::new(),
            next_var_id: 1,
            depth: 0,
            loops: Vec::new(),
            switch_breaks: Vec::new(),
            break_hits: BTreeSet::new(),
            closure_exits: Vec::new(),
            excluded_byte_ranges,
            class_field_types: class_field_types.clone(),
        };

        for (p_name, p_span) in params {
            let p_val = fn_ctx
                .cursor
                .builder
                .add_param(p_name.as_str(), None, *p_span);
            fn_ctx.local_declared_vars.insert(p_name.clone());
            let vk = get_or_alloc_var(&mut fn_ctx.vars, &mut fn_ctx.next_var_id, p_name);
            fn_ctx.cursor.write_var(vk, p_val);
        }

        if let Some(p_node) = params_node {
            fn_ctx.bind_param_ts_types(p_node);
            fn_ctx.lower_param_defaults(p_node)?;
        }

        fn_ctx.lower_stmt(body_node)?;
        fn_ctx.cursor.finalize();
        if let Some(out_fields) = out_this_fields {
            fn_ctx.collect_this_field_types(out_fields);
        }

        let mut func = fn_ctx
            .cursor
            .finish()
            .map_err(|err| FrontendError::InvalidIr {
                file: self.file.as_str().to_owned(),
                reason: format!("function `{fn_name}` failed qIR finish: {err}"),
            })?;
        func.attrs = FuncAttrs {
            is_test: self.is_test,
            tier: Tier::Tier1,
            ..FuncAttrs::default()
        };

        Ok(func)
    }
}
