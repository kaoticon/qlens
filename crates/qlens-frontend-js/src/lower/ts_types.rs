// Breadcrumb: crates/qlens-frontend-js/src/lower/ts_types.rs — TypeScript declaration, heritage, alias, and union-disambiguation lowering helpers.
//! TypeScript declaration, heritage, alias, and union-disambiguation lowering helpers.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::Span;
use qlens_ir::{TypeField, TypeRef};
use qlens_kb::Kb;
use tree_sitter::Node;

use super::*;

/// Intermediate type declaration awaiting final `FuncIdx` offset assignment.
pub(super) struct PendingJsTypeDecl {
    /// Declared type name.
    pub(super) name: String,
    /// Direct supertypes.
    pub(super) supertypes: Vec<TypeRef>,
    /// True if all supertypes resolved to same-file declarations or non-relative imports.
    pub(super) supertypes_resolved: bool,
    /// `(method_name, index_in_named_functions)` pairs.
    pub(super) method_indices: Vec<(String, usize)>,
    /// Declared and constructor-inferred class/interface fields.
    pub(super) fields: Vec<TypeField>,
    /// Span of the type declaration.
    pub(super) span: Span,
}

/// Extracted top-level function declaration from the tree-sitter JS/TS CST.
pub(super) struct RawJsTopFn<'a> {
    /// Declared function name.
    pub(super) name: String,
    /// Start byte of the outer declaration (including `export` wrapper if exported).
    pub(super) decl_start_byte: usize,
    /// End byte of the outer declaration.
    pub(super) decl_end_byte: usize,
    /// Start byte of the function node itself.
    pub(super) fn_start_byte: usize,
    /// End byte of the function node itself.
    pub(super) fn_end_byte: usize,
    /// Optional `formal_parameters` node.
    pub(super) params_node: Option<Node<'a>>,
    /// Optional `statement_block` body node (`None` for TypeScript overload signatures).
    pub(super) body_node: Option<Node<'a>>,
}

/// Extracted class or interface field declaration from the tree-sitter JS/TS CST.
pub(super) struct RawJsFieldDecl<'a> {
    /// Field name as written (`bodyHash`, `#parent`, etc.).
    pub(super) name: String,
    /// Optional TypeScript type annotation CST node.
    pub(super) type_node: Option<Node<'a>>,
    /// Whether the field is declared `private` (TS `private` modifier or ES `#` private name).
    pub(super) is_private: bool,
}

/// Extracted class or interface declaration from the tree-sitter JS/TS CST.
pub(super) struct RawJsTypeDecl<'a> {
    /// Declared class or interface name.
    pub(super) name: String,
    /// Direct supertype names from `extends` and `implements` clauses.
    pub(super) supertypes: Vec<String>,
    /// Concrete method definitions with a body inside this class.
    pub(super) methods: Vec<RawJsMethodDecl<'a>>,
    /// Declared class/interface field declarations.
    pub(super) fields: Vec<RawJsFieldDecl<'a>>,
    /// Start byte of the declaration.
    pub(super) start_byte: usize,
    /// End byte of the declaration.
    pub(super) end_byte: usize,
}

/// Extracted concrete class method definition from the tree-sitter JS/TS CST.
pub(super) struct RawJsMethodDecl<'a> {
    /// Method name.
    pub(super) name: String,
    /// The `method_definition` CST node.
    pub(super) node: Node<'a>,
    /// Optional `formal_parameters` CST node.
    pub(super) params_node: Option<Node<'a>>,
    /// The `statement_block` body CST node.
    pub(super) body_node: Node<'a>,
}

/// Recursively walks the tree-sitter JS/TS CST `node` to collect class/interface declarations
/// and top-level function definitions (including error-recovered functions).
pub(super) fn collect_js_ts_cst_items<'a>(
    node: Node<'a>,
    src: &[u8],
    enclosing_fn_depth: Option<usize>,
    types_out: &mut Vec<RawJsTypeDecl<'a>>,
    top_fns_out: &mut Vec<RawJsTopFn<'a>>,
) {
    match node.kind() {
        "class_declaration" | "abstract_class_declaration" | "class" | "interface_declaration" => {
            if let Some(raw_ty) = extract_js_ts_type_decl(node, src) {
                types_out.push(raw_ty);
            }
            return;
        }
        "function_declaration" | "generator_function_declaration" | "function_signature"
            if enclosing_fn_depth.is_none() =>
        {
            let name_opt = node
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            if let Some(fn_name) = name_opt {
                let (decl_start, decl_end) = match node.parent() {
                    Some(p) if p.kind() == "export_statement" => (p.start_byte(), p.end_byte()),
                    _ => (node.start_byte(), node.end_byte()),
                };
                let params_node = node.child_by_field_name("parameters").or_else(|| {
                    let mut c = node.walk();
                    let found = node
                        .children(&mut c)
                        .find(|ch| ch.kind() == "formal_parameters");
                    found
                });
                let body_node = node.child_by_field_name("body").or_else(|| {
                    let mut c = node.walk();
                    let found = node
                        .children(&mut c)
                        .find(|ch| ch.kind() == "statement_block");
                    found
                });
                top_fns_out.push(RawJsTopFn {
                    name: fn_name,
                    decl_start_byte: decl_start,
                    decl_end_byte: decl_end,
                    fn_start_byte: node.start_byte(),
                    fn_end_byte: node.end_byte(),
                    params_node,
                    body_node,
                });
            }
            return;
        }
        "ERROR" if enclosing_fn_depth.is_none() => {
            if let Some(raw_fn) = extract_js_error_fn(node, src) {
                top_fns_out.push(raw_fn);
                return;
            }
        }
        _ => {}
    }

    let next_depth = if matches!(
        node.kind(),
        "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
    ) {
        Some(enclosing_fn_depth.map_or(1, |d| d + 1))
    } else {
        enclosing_fn_depth
    };

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_js_ts_cst_items(child, src, next_depth, types_out, top_fns_out);
    }
}

/// Extracts a [`RawJsTopFn`] from a top-level `ERROR` CST node representing a malformed JS/TS `function`.
pub(super) fn extract_js_error_fn<'a>(node: Node<'a>, src: &[u8]) -> Option<RawJsTopFn<'a>> {
    let mut saw_fn_kw = false;
    let mut fn_name = None;
    let mut params_node = None;
    let mut has_body = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "function" {
            saw_fn_kw = true;
        } else if saw_fn_kw && fn_name.is_none() && child.kind() == "identifier" {
            if let Ok(t) = child.utf8_text(src) {
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    fn_name = Some(trimmed.to_owned());
                }
            }
        } else if saw_fn_kw && params_node.is_none() && child.kind() == "formal_parameters" {
            params_node = Some(child);
        } else if matches!(child.kind(), "statement_block" | "{") {
            has_body = true;
            break;
        }
    }
    let name = fn_name?;
    if !has_body {
        return None;
    }
    Some(RawJsTopFn {
        name,
        decl_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        fn_start_byte: node.start_byte(),
        fn_end_byte: node.end_byte(),
        params_node,
        body_node: Some(node),
    })
}

/// Extracts a [`RawJsTypeDecl`] from a tree-sitter `class_declaration`, `abstract_class_declaration`,
/// `class`, or `interface_declaration` node.
pub(super) fn extract_js_ts_type_decl<'a>(node: Node<'a>, src: &[u8]) -> Option<RawJsTypeDecl<'a>> {
    let name_node = node.child_by_field_name("name").or_else(|| {
        let mut c = node.walk();
        let found = node
            .children(&mut c)
            .find(|ch| matches!(ch.kind(), "identifier" | "type_identifier"));
        found
    })?;
    let name = name_node.utf8_text(src).ok()?.trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let mut supertypes = Vec::new();
    let mut methods = Vec::new();
    let mut fields = Vec::new();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "class_heritage" | "extends_clause" | "implements_clause" | "extends_type_clause" => {
                collect_js_ts_heritage_types(child, src, &mut supertypes);
            }
            "class_body" | "interface_body" | "object_type" => {
                collect_js_ts_class_methods(child, src, &mut methods);
                collect_js_ts_class_fields(child, src, &mut fields);
            }
            _ => {}
        }
    }

    Some(RawJsTypeDecl {
        name,
        supertypes,
        methods,
        fields,
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
    })
}

/// Collects supertype names from a `class_heritage`, `extends_clause`, `implements_clause`, or `extends_type_clause` node.
pub(super) fn collect_js_ts_heritage_types(node: Node<'_>, src: &[u8], out: &mut Vec<String>) {
    match node.kind() {
        "extends_clause" | "implements_clause" | "extends_type_clause" | "class_heritage" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_js_ts_heritage_types(child, src, out);
            }
        }
        "generic_type" => {
            let base = node.child_by_field_name("name").or_else(|| {
                let mut c = node.walk();
                let next = node.named_children(&mut c).next();
                next
            });
            if let Some(b) = base {
                if let Ok(text) = b.utf8_text(src) {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() && !out.contains(&trimmed.to_owned()) {
                        out.push(trimmed.to_owned());
                    }
                }
            }
        }
        "identifier" | "type_identifier" | "nested_type_identifier" | "member_expression" => {
            if let Ok(text) = node.utf8_text(src) {
                let trimmed = text.trim();
                if !trimmed.is_empty()
                    && !matches!(trimmed, "extends" | "implements")
                    && !out.contains(&trimmed.to_owned())
                {
                    out.push(trimmed.to_owned());
                }
            }
        }
        _ => {}
    }
}

/// Collects concrete `method_definition` nodes with a body from a `class_body` node.
pub(super) fn collect_js_ts_class_methods<'a>(
    body_node: Node<'a>,
    src: &[u8],
    out: &mut Vec<RawJsMethodDecl<'a>>,
) {
    let mut cursor = body_node.walk();
    for child in body_node.children(&mut cursor) {
        if child.kind() == "method_definition" {
            let name_opt = child
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok())
                .map(|s| unquote_js_string(s.trim()))
                .filter(|s| !s.is_empty());
            let body_opt = child.child_by_field_name("body").or_else(|| {
                let mut c = child.walk();
                let found = child
                    .children(&mut c)
                    .find(|ch| ch.kind() == "statement_block");
                found
            });
            let params_opt = child.child_by_field_name("parameters").or_else(|| {
                let mut c = child.walk();
                let found = child
                    .children(&mut c)
                    .find(|ch| ch.kind() == "formal_parameters");
                found
            });
            if let (Some(name), Some(body)) = (name_opt, body_opt) {
                out.push(RawJsMethodDecl {
                    name,
                    node: child,
                    params_node: params_opt,
                    body_node: body,
                });
            }
        } else if child.kind() == "ERROR" {
            collect_js_ts_class_methods(child, src, out);
        }
    }
}

/// Collects class/interface field declarations from a `class_body`, `interface_body`,
/// or `object_type` CST node.
pub(super) fn collect_js_ts_class_fields<'a>(
    body_node: Node<'a>,
    src: &[u8],
    out: &mut Vec<RawJsFieldDecl<'a>>,
) {
    let mut cursor = body_node.walk();
    for child in body_node.children(&mut cursor) {
        match child.kind() {
            "field_definition" | "public_field_definition" | "property_signature" => {
                let name_node = child
                    .child_by_field_name("name")
                    .or_else(|| child.child_by_field_name("property"))
                    .or_else(|| {
                        let mut c = child.walk();
                        let found = child.named_children(&mut c).find(|ch| {
                            matches!(
                                ch.kind(),
                                "property_identifier"
                                    | "private_property_identifier"
                                    | "identifier"
                            )
                        });
                        found
                    });
                let name_opt = name_node
                    .and_then(|n| n.utf8_text(src).ok())
                    .map(|s| unquote_js_string(s.trim()))
                    .filter(|s| !s.is_empty());
                if let Some(name) = name_opt {
                    let mut is_private = name.starts_with('#');
                    if !is_private {
                        let mut mcur = child.walk();
                        is_private = child.children(&mut mcur).any(|ch| {
                            ch.kind() == "accessibility_modifier"
                                && ch
                                    .utf8_text(src)
                                    .ok()
                                    .is_some_and(|t| t.trim() == "private")
                        });
                    }
                    out.push(RawJsFieldDecl {
                        name,
                        type_node: child.child_by_field_name("type"),
                        is_private,
                    });
                }
            }
            "ERROR" => {
                collect_js_ts_class_fields(child, src, out);
            }
            _ => {}
        }
    }
}

/// Locate the explicit TypeScript cast on a receiver, if present.
pub(super) fn member_obj_ts_cast(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "member_expression" {
        return None;
    }
    let mut obj = node.child_by_field_name("object")?;
    loop {
        match obj.kind() {
            "parenthesized_expression" | "non_null_expression" => {
                let mut cur = obj.walk();
                obj = obj
                    .named_children(&mut cur)
                    .find(|c| c.kind() != "comment")?;
            }
            "as_expression" | "satisfies_expression" | "type_assertion" => return Some(obj),
            _ => return None,
        }
    }
}

/// Recursively extracts named type references from a TypeScript type CST node.
pub(super) fn collect_ts_type_node_refs(node: Node<'_>, src: &[u8], out: &mut Vec<String>) {
    match node.kind() {
        "type_annotation" | "parenthesized_type" | "union_type" | "intersection_type"
        | "type_arguments" => {
            let mut cur = node.walk();
            for child in node.named_children(&mut cur) {
                collect_ts_type_node_refs(child, src, out);
            }
        }
        "generic_type" => {
            let base = node.child_by_field_name("name").or_else(|| {
                let mut c = node.walk();
                let next = node.named_children(&mut c).next();
                next
            });
            if let Some(b) = base {
                collect_ts_type_node_refs(b, src, out);
            }
        }
        "identifier" | "type_identifier" | "nested_type_identifier" | "member_expression" => {
            if let Ok(text) = node.utf8_text(src) {
                let trimmed = text.trim();
                if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                    out.push(trimmed.to_owned());
                }
            }
        }
        _ => {}
    }
}

impl<'a> JsFileCtx<'a> {
    /// Collects file-level TypeScript `type` alias declarations into `ts_type_supertypes`.
    pub(super) fn collect_ts_type_aliases(&mut self, node: Node<'_>) {
        if node.kind() == "type_alias_declaration" {
            let name_opt = node
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(self.src).ok())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let (Some(name), Some(val)) = (name_opt, node.child_by_field_name("value")) {
                let mut refs = Vec::new();
                collect_ts_type_node_refs(val, self.src, &mut refs);
                if !refs.is_empty() {
                    self.ts_type_supertypes
                        .entry(name.to_owned())
                        .or_default()
                        .extend(refs);
                }
            }
            return;
        }
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if !matches!(
                child.kind(),
                "function_declaration"
                    | "generator_function_declaration"
                    | "class_declaration"
                    | "abstract_class_declaration"
                    | "statement_block"
            ) {
                self.collect_ts_type_aliases(child);
            }
        }
    }

    /// Resolves all constituent KB JS types referenced inside a TypeScript type CST node.
    pub(super) fn resolve_ts_type_node_candidates(&self, node: Node<'_>) -> Vec<String> {
        let mut refs = Vec::new();
        collect_ts_type_node_refs(node, self.src, &mut refs);
        let (Some(resolver), Some(kb)) = (self.resolver, self.kb) else {
            return Vec::new();
        };
        resolver.resolve_types(&refs, &self.ts_type_supertypes, &self.aliases, kb)
    }

    /// Resolves extracted class/interface field declarations into canonical KB field types.
    pub(super) fn resolve_class_field_types(
        &self,
        fields: &[RawJsFieldDecl<'_>],
    ) -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        for field in fields {
            if let Some(ty_node) = field.type_node {
                let cands = self.resolve_ts_type_node_candidates(ty_node);
                if !cands.is_empty() {
                    out.insert(field.name.clone(), cands);
                }
            }
        }
        out
    }

    /// Builds deduplicated [`TypeField`] entries from declared class/interface fields and
    /// constructor-inferred `this.<field>` types.
    pub(super) fn build_type_fields(
        &self,
        raw_fields: &[RawJsFieldDecl<'_>],
        declared_field_types: &BTreeMap<String, Vec<String>>,
        class_field_types: &BTreeMap<String, Vec<String>>,
    ) -> Vec<TypeField> {
        let mut fields = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in raw_fields {
            if !seen.insert(raw.name.clone()) {
                continue;
            }
            let ty_str = if let Some(tn) = raw.type_node {
                let raw_txt = self
                    .node_text(tn)
                    .trim()
                    .trim_start_matches(':')
                    .trim()
                    .to_owned();
                if let Some([only]) = declared_field_types.get(&raw.name).map(Vec::as_slice) {
                    if !only.is_empty() {
                        only.clone()
                    } else {
                        raw_txt
                    }
                } else if matches!(raw_txt.as_str(), "any" | "unknown" | "object") {
                    match class_field_types.get(&raw.name).map(Vec::as_slice) {
                        Some([only]) if self.kb.is_some_and(|kb| kb.has_type(only)) => only.clone(),
                        _ => raw_txt,
                    }
                } else {
                    raw_txt
                }
            } else {
                match class_field_types.get(&raw.name).map(Vec::as_slice) {
                    Some([only]) if !only.is_empty() => only.clone(),
                    _ => String::new(),
                }
            };
            if ty_str.is_empty() {
                continue;
            }
            fields.push(TypeField {
                name: raw.name.clone(),
                ty: TypeRef::new(ty_str),
                is_private: raw.is_private,
            });
        }
        for (fname, cands) in class_field_types {
            if !seen.insert(fname.clone()) {
                continue;
            }
            if let [only] = cands.as_slice() {
                if !only.is_empty() {
                    fields.push(TypeField {
                        name: fname.clone(),
                        ty: TypeRef::new(only.clone()),
                        is_private: fname.starts_with('#'),
                    });
                }
            }
        }
        fields
    }
}

impl<'a> JsFnLowerCtx<'a> {
    /// Applies a resolved TypeScript type CST node onto variable `var_name` when unambiguous or union-typed.
    pub(super) fn apply_ts_type_node_to_var(&mut self, var_name: &str, ty_node: Option<Node<'_>>) {
        let Some(tn) = ty_node else {
            return;
        };
        let cands = self.file_ctx.resolve_ts_type_node_candidates(tn);
        match cands.as_slice() {
            [only] => {
                self.set_var_type(var_name, Some(only.clone()));
                self.set_var_union_type(var_name, None);
            }
            many if many.len() > 1 => {
                self.set_var_type(var_name, None);
                self.set_var_union_type(var_name, Some(cands));
            }
            _ => {}
        }
    }

    /// Binds TypeScript parameter type annotations from a `formal_parameters` node into `var_types` / `var_union_types`.
    pub(super) fn bind_param_ts_types(&mut self, params_node: Node<'_>) {
        let mut cur = params_node.walk();
        for child in params_node.named_children(&mut cur) {
            if matches!(child.kind(), "required_parameter" | "optional_parameter") {
                if let Some((name, _)) = self.file_ctx.extract_single_param_ident(child) {
                    let ty_node = child.child_by_field_name("type");
                    self.apply_ts_type_node_to_var(&name, ty_node);
                }
            }
        }
    }

    /// Returns whether `sym` resolves to a modeled JS KB function, factory, or foreign external target.
    pub(super) fn is_js_kb_callable(&self, sym: &str) -> bool {
        if self.file_ctx.is_external(sym) {
            return true;
        }
        self.file_ctx
            .kb_data
            .is_some_and(|d| d.callable_symbols.contains(sym))
    }

    /// Disambiguates `method_name` across a list of candidate KB types when exactly one type defines that method.
    pub(super) fn disambiguate_union_method(
        &self,
        cands: &[String],
        method_name: &str,
    ) -> Option<String> {
        let kb = self.file_ctx.kb?;
        let is_callable = |s: &str| self.is_js_kb_callable(s);
        if let Some(resolver) = self.file_ctx.resolver {
            return resolver.choose_method(cands, method_name, kb, &is_callable);
        }
        choose_unique_method(cands, method_name, kb, &is_callable)
    }

    /// Disambiguates a direct callable variable's candidate targets when exactly one resolves to a JS KB callable.
    pub(super) fn disambiguate_union_callable(&self, cands: &[String]) -> Option<String> {
        let resolve = |s: &str| self.resolve_js_callee_symbol(s);
        let is_callable = |s: &str| self.is_js_kb_callable(s);
        if let Some(resolver) = self.file_ctx.resolver {
            return resolver.choose_callable(cands, &resolve, &is_callable);
        }
        choose_unique_callable(cands, &resolve, &is_callable)
    }
}

/// Selects the unique candidate type whose KB type model or callable set provides `method_name`.
pub(super) fn choose_unique_method(
    cands: &[String],
    method_name: &str,
    kb: &Kb,
    is_callable: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let mut matched: Option<&str> = None;
    for cand in cands {
        let qualified = format!("{cand}.{method_name}");
        let has_method = kb
            .type_models(cand)
            .iter()
            .any(|(_, tm)| tm.methods.contains_key(method_name))
            || is_callable(&qualified);
        if has_method {
            match matched {
                Some(prev) if prev != cand => return None,
                _ => matched = Some(cand.as_str()),
            }
        }
    }
    matched.map(str::to_owned)
}

/// Selects the unique resolved symbol among `cands` that is a modeled JS KB callable.
pub(super) fn choose_unique_callable(
    cands: &[String],
    resolve: &dyn Fn(&str) -> String,
    is_callable: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let mut matched: Option<String> = None;
    for cand in cands {
        let resolved = resolve(cand);
        if is_callable(&resolved) {
            match &matched {
                Some(prev) if prev != &resolved => return None,
                _ => matched = Some(resolved),
            }
        }
    }
    matched
}
