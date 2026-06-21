// Breadcrumb: crates/qlens-frontend-go/src/signatures.rs — File-local declarations and type resolution.
//! Go imports, declarations, field types and return signatures from a single syntax tree.

use std::collections::HashMap;

use qlens_core::Symbols;
use qlens_ir::{Import, SymbolPath};
use qlens_kb::kb::strip_go_vendor_prefix;
use tree_sitter::Node;

use crate::lower::{
    extract_go_field_type, go_import_matches_local_pkg, is_go_builtin_or_composite_type,
    normalize_go_callee,
};

/// Extracted per-file Go type, field, callable return, and global variable signatures.
#[derive(Debug, Default, Clone)]
pub struct GoFileSignatures {
    /// Directory-qualified package prefix for this file (e.g. `internal/test`).
    pub pkg_dir: Option<String>,
    /// Declared `package <name>` identifier in this file.
    pub package_name: Option<String>,
    /// File imports collected from `import_declaration` clauses.
    pub imports: Vec<Import>,
    /// Struct fields `(qual_struct_type, field_name) -> resolved_field_type`.
    pub struct_fields: HashMap<(String, String), String>,
    /// Embedded struct/interface supertypes `qual_struct_type -> Vec<resolved_supertype>`.
    pub struct_embeds: HashMap<String, Vec<String>>,
    /// Named type aliases/definitions `qual_type -> resolved_underlying_type`.
    pub type_aliases: HashMap<String, String>,
    /// Function and method return slot types `qual_callable -> Vec<Option<String>>`.
    pub fn_returns: HashMap<String, Vec<Option<String>>>,
    /// Package-level variable types `qual_var -> resolved_type`.
    pub global_types: HashMap<String, String>,
}

/// Computes the package directory prefix for a Go file path (falling back to `package_name` for
/// root-level Go files).
pub fn go_pkg_dir_for_file(file_path: &str, package_name: Option<&str>) -> Option<String> {
    let dir = file_path
        .rsplit_once('/')
        .map(|(d, _)| d)
        .or(package_name)?;
    if dir.is_empty() || dir == "." {
        package_name
            .filter(|p| !p.is_empty())
            .map(ToOwned::to_owned)
    } else {
        Some(dir.to_owned())
    }
}

/// Qualifies a bare Go type/function/global name with its file's directory or package identifier.
pub(crate) fn qualify_go_name(
    raw_name: &str,
    file_path: &str,
    package_name: Option<&str>,
) -> String {
    let clean = raw_name.trim().trim_start_matches('*').trim();
    if clean.is_empty() || clean.contains('.') || is_go_builtin_or_composite_type(clean) {
        return clean.to_owned();
    }
    if let Some(dir) = go_pkg_dir_for_file(file_path, package_name) {
        return format!("{dir}.{clean}");
    }
    clean.to_owned()
}

/// Normalizes a Go type expression (`*a.Type` -> `pkg/a.Type`, local `Type` -> `pkg.Type`)
/// against `imports` and package location, stripping pointer prefixes and generic type arguments.
pub(crate) fn resolve_go_type_with_imports(
    raw: &str,
    imports: &[Import],
    file_path: &str,
    package_name: Option<&str>,
) -> String {
    let trimmed = raw.trim().trim_start_matches('*').trim();
    if trimmed.is_empty() || is_go_builtin_or_composite_type(trimmed) {
        return trimmed.to_owned();
    }
    let clean = trimmed.split('[').next().unwrap_or(trimmed).trim();
    if clean.is_empty() || is_go_builtin_or_composite_type(clean) {
        return clean.to_owned();
    }
    if let Some((pkg, member)) = clean.split_once('.') {
        if !member.contains('.') {
            if let Some(imp) = imports.iter().find(|i| go_import_matches_local_pkg(i, pkg)) {
                return format!("{}.{member}", strip_go_vendor_prefix(imp.path.as_str()));
            }
        }
        return clean.to_owned();
    }
    qualify_go_name(clean, file_path, package_name)
}

/// Resolves the element type of a Go slice/array expression (`[]*a.Type` ->
/// `pkg/a.Type`) when the element is a non-builtin named type.
pub(crate) fn resolve_go_slice_elem_type(
    raw: &str,
    imports: &[Import],
    file_path: &str,
    package_name: Option<&str>,
) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('*').trim();
    let rest = trimmed.strip_prefix("[]")?;
    let resolved = resolve_go_type_with_imports(rest, imports, file_path, package_name);
    (!resolved.is_empty() && resolved != "error" && !is_go_builtin_or_composite_type(&resolved))
        .then_some(resolved)
}

/// Extracts package name, imports, type declarations, function/method return types, and package
/// globals from a parsed Go CST root in a single pass.
pub(crate) fn extract_go_file_signatures(
    root: Node<'_>,
    src: &str,
    file_path: &str,
    symbols: &Symbols,
) -> GoFileSignatures {
    let file_sym = symbols.intern(file_path);
    let mut sigs = GoFileSignatures::default();
    let mut cursor = root.walk();

    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "package_clause" => {
                let mut pcur = child.walk();
                for pc in child.named_children(&mut pcur) {
                    if pc.kind() == "package_identifier" {
                        let pkg = src[pc.byte_range()].trim();
                        if !pkg.is_empty() {
                            sigs.package_name = Some(pkg.to_owned());
                        }
                        break;
                    }
                }
            }
            "import_declaration" => {
                collect_imports_from_decl(child, src, file_sym, &mut sigs.imports);
            }
            _ => {}
        }
    }
    sigs.pkg_dir = go_pkg_dir_for_file(file_path, sigs.package_name.as_deref());

    let mut decl_cur = root.walk();
    for child in root.named_children(&mut decl_cur) {
        match child.kind() {
            "type_declaration" => {
                let mut tcur = child.walk();
                for spec in child.named_children(&mut tcur) {
                    if matches!(spec.kind(), "type_spec" | "type_alias") {
                        extract_type_spec_signatures(spec, src, file_path, &mut sigs);
                    }
                }
            }
            "function_declaration" => {
                let Some(name_node) = child.child_by_field_name("name") else {
                    continue;
                };
                let name = src[name_node.byte_range()].trim();
                if name.is_empty() {
                    continue;
                }
                let qual_fn = qualify_go_name(name, file_path, sigs.package_name.as_deref());
                let slots = expand_go_return_types(
                    child.child_by_field_name("result"),
                    &sigs.imports,
                    file_path,
                    sigs.package_name.as_deref(),
                    src,
                );
                sigs.fn_returns.insert(qual_fn, slots);
            }
            "method_declaration" => {
                let Some(name_node) = child.child_by_field_name("name") else {
                    continue;
                };
                let bare_name = src[name_node.byte_range()].trim();
                if bare_name.is_empty() {
                    continue;
                }
                let mut rcur = child.walk();
                let recv_node = child
                    .named_children(&mut rcur)
                    .take_while(|c| c.end_byte() <= name_node.start_byte())
                    .find(|c| c.kind() == "parameter_list");
                if let Some(recv_ty) = recv_node.and_then(|rn| extract_receiver_base_type(rn, src))
                {
                    let qual_recv = resolve_go_type_with_imports(
                        &recv_ty,
                        &sigs.imports,
                        file_path,
                        sigs.package_name.as_deref(),
                    );
                    let slots = expand_go_return_types(
                        child.child_by_field_name("result"),
                        &sigs.imports,
                        file_path,
                        sigs.package_name.as_deref(),
                        src,
                    );
                    sigs.fn_returns
                        .insert(format!("{qual_recv}.{bare_name}"), slots);
                }
            }
            "var_declaration" => {
                let mut vcur = child.walk();
                for spec in child.named_children(&mut vcur) {
                    if spec.kind() == "var_spec" {
                        extract_var_spec_type(spec, src, file_path, &mut sigs);
                    }
                }
            }
            _ => {}
        }
    }

    sigs
}

/// Collects [`Import`] entries from a Go `import_declaration` node.
fn collect_imports_from_decl(
    node: Node<'_>,
    src: &str,
    file_sym: qlens_core::Symbol,
    out: &mut Vec<Import>,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "import_spec" => push_import_spec_to(child, src, file_sym, out),
            "import_spec_list" => {
                let mut lcur = child.walk();
                for spec in child.named_children(&mut lcur) {
                    if spec.kind() == "import_spec" {
                        push_import_spec_to(spec, src, file_sym, out);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Parses one `import_spec` node and appends it to `out`.
pub(crate) fn push_import_spec_to(
    spec: Node<'_>,
    src: &str,
    file_sym: qlens_core::Symbol,
    out: &mut Vec<Import>,
) {
    let Some(path_node) = spec.child_by_field_name("path") else {
        return;
    };
    let clean_path = src[path_node.byte_range()].trim().trim_matches(['"', '`']);
    if clean_path.is_empty() {
        return;
    }
    let alias = spec
        .child_by_field_name("name")
        .map(|n| src[n.byte_range()].trim().to_owned())
        .filter(|a| !a.is_empty());
    let is_wildcard = alias.as_deref() == Some(".");
    let byte_start = u32::try_from(spec.start_byte()).unwrap_or(u32::MAX);
    let byte_end = u32::try_from(spec.end_byte())
        .unwrap_or(u32::MAX)
        .max(byte_start);
    out.push(Import {
        path: SymbolPath::new(clean_path),
        alias: if is_wildcard { None } else { alias },
        is_wildcard,
        span: qlens_core::Span {
            file: file_sym,
            byte_start,
            byte_end,
        },
    });
}

/// Extracts struct fields, embedded supertypes, and type aliases from a `type_spec` or `type_alias` node.
fn extract_type_spec_signatures(
    spec: Node<'_>,
    src: &str,
    file_path: &str,
    sigs: &mut GoFileSignatures,
) {
    let Some(name_node) = spec.child_by_field_name("name") else {
        return;
    };
    let type_name = src[name_node.byte_range()].trim();
    if type_name.is_empty() {
        return;
    }
    let qual_type = qualify_go_name(type_name, file_path, sigs.package_name.as_deref());
    let Some(ty_node) = spec.child_by_field_name("type") else {
        return;
    };
    match ty_node.kind() {
        "struct_type" => {
            let mut scur = ty_node.walk();
            for child in ty_node.named_children(&mut scur) {
                if child.kind() != "field_declaration_list" {
                    continue;
                }
                let mut fcur = child.walk();
                for field in child.named_children(&mut fcur) {
                    if field.kind() != "field_declaration" {
                        continue;
                    }
                    let Some(ty_n) = field.child_by_field_name("type") else {
                        continue;
                    };
                    let raw_ftype = extract_go_field_type(ty_n, src);
                    let ftype = resolve_go_type_with_imports(
                        &raw_ftype,
                        &sigs.imports,
                        file_path,
                        sigs.package_name.as_deref(),
                    );
                    if ftype.is_empty() {
                        continue;
                    }
                    if field.child_by_field_name("name").is_none() {
                        sigs.struct_embeds
                            .entry(qual_type.clone())
                            .or_default()
                            .push(ftype);
                    } else {
                        let mut ncur = field.walk();
                        for nchild in field.named_children(&mut ncur) {
                            if nchild.kind() == "field_identifier" {
                                let fname = src[nchild.byte_range()].trim();
                                if !fname.is_empty() && fname != "_" {
                                    sigs.struct_fields
                                        .entry((qual_type.clone(), fname.to_owned()))
                                        .or_insert_with(|| ftype.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        "interface_type" => {
            let mut icur = ty_node.walk();
            for child in ty_node.named_children(&mut icur) {
                if matches!(
                    child.kind(),
                    "type_elem" | "type_identifier" | "qualified_type"
                ) {
                    let raw = src[child.byte_range()].trim();
                    let resolved = resolve_go_type_with_imports(
                        raw,
                        &sigs.imports,
                        file_path,
                        sigs.package_name.as_deref(),
                    );
                    if !resolved.is_empty() {
                        sigs.struct_embeds
                            .entry(qual_type.clone())
                            .or_default()
                            .push(resolved);
                    }
                }
            }
        }
        _ => {
            let raw = extract_go_field_type(ty_node, src);
            let resolved = resolve_go_type_with_imports(
                &raw,
                &sigs.imports,
                file_path,
                sigs.package_name.as_deref(),
            );
            if !resolved.is_empty()
                && resolved != qual_type
                && !is_go_builtin_or_composite_type(&resolved)
            {
                sigs.type_aliases.insert(qual_type, resolved);
            }
        }
    }
}

/// Extracts the base receiver type name from a `method_declaration`'s receiver `parameter_list`.
fn extract_receiver_base_type(recv_list: Node<'_>, src: &str) -> Option<String> {
    let mut cur = recv_list.walk();
    let param = recv_list
        .named_children(&mut cur)
        .find(|c| c.kind() == "parameter_declaration")?;
    let ty_node = param.child_by_field_name("type")?;
    let raw_ty = src[ty_node.byte_range()].trim();
    let base_ty = raw_ty
        .trim_start_matches('*')
        .split('[')
        .next()
        .unwrap_or(raw_ty)
        .trim();
    (!base_ty.is_empty()).then(|| base_ty.to_owned())
}

/// Expands a Go function/method `result` syntax node into resolved per-slot return types.
pub(crate) fn expand_go_return_types(
    result: Option<Node<'_>>,
    imports: &[Import],
    file_path: &str,
    package_name: Option<&str>,
    src: &str,
) -> Vec<Option<String>> {
    let Some(res) = result else {
        return Vec::new();
    };
    if res.kind() == "parameter_list" {
        let mut slots = Vec::new();
        let mut cur = res.walk();
        for child in res.named_children(&mut cur) {
            if child.kind() != "parameter_declaration" {
                continue;
            }
            let ty_node = child.child_by_field_name("type");
            let ty_range = ty_node.map(|t| t.byte_range());
            let mut id_count = 0usize;
            let mut pcur = child.walk();
            for pc in child.named_children(&mut pcur) {
                if pc.kind() == "identifier"
                    && ty_range
                        .as_ref()
                        .is_none_or(|tr| pc.start_byte() < tr.start)
                {
                    id_count += 1;
                }
            }
            let resolved = ty_node
                .map(|tn| {
                    let raw = extract_go_field_type(tn, src);
                    resolve_go_type_with_imports(&raw, imports, file_path, package_name)
                })
                .filter(|s| !s.is_empty());
            for _ in 0..id_count.max(1) {
                slots.push(resolved.clone());
            }
        }
        return slots;
    }

    let mut inner = res;
    while inner.kind() == "parenthesized_type" {
        let mut cur = inner.walk();
        let Some(next) = inner
            .named_children(&mut cur)
            .find(|c| c.kind() != "comment")
        else {
            break;
        };
        inner = next;
    }
    let raw = extract_go_field_type(inner, src);
    let resolved = resolve_go_type_with_imports(&raw, imports, file_path, package_name);
    vec![(!resolved.is_empty()).then_some(resolved)]
}

/// Extracts explicit or composite-literal types for package-level `var_spec` bindings.
fn extract_var_spec_type(spec: Node<'_>, src: &str, file_path: &str, sigs: &mut GoFileSignatures) {
    let resolved_ty = if let Some(ty_node) = spec.child_by_field_name("type") {
        let raw = extract_go_field_type(ty_node, src);
        let r = resolve_go_type_with_imports(
            &raw,
            &sigs.imports,
            file_path,
            sigs.package_name.as_deref(),
        );
        (!r.is_empty()).then_some(r)
    } else if let Some(val_node) = spec.child_by_field_name("value") {
        extract_composite_expr_type(val_node, src, file_path, sigs)
    } else {
        None
    };
    let Some(ty) = resolved_ty else {
        return;
    };
    let ty_start = spec.child_by_field_name("type").map(|t| t.start_byte());
    let val_start = spec.child_by_field_name("value").map(|v| v.start_byte());
    let limit = ty_start.or(val_start);
    let mut cur = spec.walk();
    for child in spec.named_children(&mut cur) {
        if child.kind() == "identifier" && limit.is_none_or(|b| child.start_byte() < b) {
            let name = src[child.byte_range()].trim();
            if !name.is_empty() && name != "_" {
                let qual_var = qualify_go_name(name, file_path, sigs.package_name.as_deref());
                sigs.global_types.insert(qual_var, ty.clone());
            }
        }
    }
}

/// Resolves the type of a direct `Type{...}` or `&Type{...}` package-level initializer expression.
fn extract_composite_expr_type(
    mut expr: Node<'_>,
    src: &str,
    file_path: &str,
    sigs: &GoFileSignatures,
) -> Option<String> {
    if expr.kind() == "expression_list" {
        let mut cur = expr.walk();
        expr = expr
            .named_children(&mut cur)
            .find(|c| c.kind() != "comment")?;
    }
    while matches!(expr.kind(), "unary_expression" | "parenthesized_expression") {
        expr = expr.child_by_field_name("operand")?;
    }
    if expr.kind() == "composite_literal" {
        let ty_node = expr.child_by_field_name("type")?;
        let raw = normalize_go_callee(&src[ty_node.byte_range()]);
        let r = resolve_go_type_with_imports(
            &raw,
            &sigs.imports,
            file_path,
            sigs.package_name.as_deref(),
        );
        return (!r.is_empty()).then_some(r);
    }
    None
}
