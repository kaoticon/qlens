// Breadcrumb: crates/qlens-frontend-go/src/lower/helpers.rs — Standalone Go constant, type, AST, and import helpers.
//! Standalone Go constant evaluation, type classification, and import matching helpers.

use super::*;

/// Materializes a package constant using its KB-declared [`MacroValueKind`] or cipher-suite table membership.
pub(super) fn selector_literal(
    kb: &Kb,
    text: &str,
    resolved: &str,
    has_import: bool,
) -> Option<Literal> {
    let (pkg, member) = resolved.rsplit_once('.')?;
    if let Some((kind, value)) = kb.constant_entry_typed("go", pkg, has_import, member) {
        match kind {
            MacroValueKind::Integer => {
                if let Ok(size) = value.parse::<i128>() {
                    return Some(Literal::Int(size));
                }
            }
            MacroValueKind::Symbol => return Some(Literal::Str(resolved.to_owned())),
            MacroValueKind::Text => return Some(Literal::Str(text.to_owned())),
        }
    }
    (kb.is_tls_ciphersuite_name(member)
        && kb.package_owns_field_meaning(
            ModelLanguage::Go,
            strip_go_vendor_prefix(pkg),
            has_import,
            ParamMeaning::CipherSuites,
        ))
    .then(|| Literal::Str(resolved.to_owned()))
}

/// Flattens a left/right-associative `+` `binary_expression` tree into its leaf operand nodes in source order.
pub(super) fn collect_go_add_operands<'t>(node: Node<'t>, src: &str, out: &mut Vec<Node<'t>>) {
    if node.kind() == "binary_expression" {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            if src[left.end_byte()..right.start_byte()].trim() == "+" {
                collect_go_add_operands(left, src, out);
                collect_go_add_operands(right, src, out);
                return;
            }
        }
    }
    out.push(node);
}

/// Evaluates a constant numeric slice or array `composite_literal` (`[]byte{0x63, ...}`,
/// `[256]byte{...}`, `[64]uint32{...}`, `[80]uint64{...}`) into `(raw_type, big_endian_bytes)`
pub(super) fn eval_go_const_numeric_composite(
    node: Node<'_>,
    src: &str,
) -> Option<(String, Vec<u8>)> {
    let ty_node = node.child_by_field_name("type")?;
    let raw_type = normalize_go_callee(&src[ty_node.byte_range()]);
    let elem_width = go_numeric_slice_or_array_elem_width(&raw_type)?;
    let body = node.child_by_field_name("body")?;
    let mut ints = Vec::new();
    collect_go_const_composite_ints(body, src, &mut ints)?;
    if ints.is_empty() && !raw_type.starts_with("[]") {
        return None;
    }
    let mut bytes = Vec::with_capacity(ints.len() * elem_width);
    for val in ints {
        if !push_go_const_int(&mut bytes, elem_width, val) {
            return None;
        }
    }
    Some((raw_type, bytes))
}

/// Appends the big-endian two's-complement representation of `val` for a Go integer element width
/// (`1`, `2`, `4`, or `8` bytes), returning `false` if `val` falls outside the signed or unsigned
/// range of that width.
fn push_go_const_int(bytes: &mut Vec<u8>, elem_width: usize, val: i128) -> bool {
    match elem_width {
        1 => {
            if let Ok(v) = u8::try_from(val) {
                bytes.push(v);
            } else if let Ok(v) = i8::try_from(val) {
                bytes.extend_from_slice(&v.to_be_bytes());
            } else {
                return false;
            }
        }
        2 => {
            if let Ok(v) = u16::try_from(val) {
                bytes.extend_from_slice(&v.to_be_bytes());
            } else if let Ok(v) = i16::try_from(val) {
                bytes.extend_from_slice(&v.to_be_bytes());
            } else {
                return false;
            }
        }
        4 => {
            if let Ok(v) = u32::try_from(val) {
                bytes.extend_from_slice(&v.to_be_bytes());
            } else if let Ok(v) = i32::try_from(val) {
                bytes.extend_from_slice(&v.to_be_bytes());
            } else {
                return false;
            }
        }
        8 => {
            if let Ok(v) = u64::try_from(val) {
                bytes.extend_from_slice(&v.to_be_bytes());
            } else if let Ok(v) = i64::try_from(val) {
                bytes.extend_from_slice(&v.to_be_bytes());
            } else {
                return false;
            }
        }
        _ => return false,
    }
    true
}

/// Returns the byte width (`1`, `2`, `4`, or `8`) for a Go numeric slice or array type (`[]byte`, `[64]uint32`, etc.).
pub(super) fn go_numeric_slice_or_array_elem_width(raw_type: &str) -> Option<usize> {
    let mut rest = raw_type.trim();
    let mut saw_bracket = false;
    while rest.starts_with('[') {
        let close = rest.find(']')?;
        rest = rest[close + 1..].trim();
        saw_bracket = true;
    }
    if !saw_bracket {
        return None;
    }
    match rest {
        "byte" | "uint8" | "int8" => Some(1),
        "uint16" | "int16" => Some(2),
        "uint32" | "int32" => Some(4),
        "uint64" | "int64" | "uint" | "int" | "uintptr" => Some(8),
        _ => None,
    }
}

/// Recursively collects integer literal values from a Go `literal_value` composite initializer body.
pub(super) fn collect_go_const_composite_ints(
    node: Node<'_>,
    src: &str,
    out: &mut Vec<i128>,
) -> Option<()> {
    let mut cur = node.walk();
    for child in node.named_children(&mut cur) {
        if child.kind() == "comment" {
            continue;
        }
        if child.kind() == "keyed_element" {
            return None;
        }
        let inner = if child.kind() == "literal_element" {
            child.named_child(0).unwrap_or(child)
        } else {
            child
        };
        if inner.kind() == "literal_value" {
            collect_go_const_composite_ints(inner, src, out)?;
        } else {
            let n = eval_go_const_int_node(inner, src)?;
            out.push(n);
        }
    }
    Some(())
}

/// Returns `true` when `ident` names an auxiliary Go error or status return slot (`err`, `ok`,
/// `tmpErr`, `found`, etc.) rather than a data handle returned in a secondary tuple position.
pub(super) fn is_go_secondary_status_ident(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    matches!(lower.as_str(), "err" | "ok" | "found" | "valid")
        || lower.starts_with("err_")
        || lower.ends_with("_err")
        || ident.ends_with("Err")
        || (ident.starts_with("err")
            && ident
                .as_bytes()
                .get(3)
                .is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
}

/// Evaluates a constant integer AST node (`int_literal`, signed `unary_expression`, or `parenthesized_expression`).
pub(super) fn eval_go_const_int_node(node: Node<'_>, src: &str) -> Option<i128> {
    match node.kind() {
        "int_literal" => {
            let raw = src[node.byte_range()].trim();
            parse_int_literal(raw, IntSyntax::Go)
        }
        "unary_expression" => {
            let raw = src[node.byte_range()].trim();
            let op_node = node.child_by_field_name("operand")?;
            let val = eval_go_const_int_node(op_node, src)?;
            if raw.starts_with('-') {
                val.checked_neg()
            } else if raw.starts_with('+') {
                Some(val)
            } else {
                None
            }
        }
        "parenthesized_expression" => {
            let inner = node.named_child(0)?;
            eval_go_const_int_node(inner, src)
        }
        _ => None,
    }
}

/// Returns `true` when `ty` is a predeclared Go builtin or composite type expression.
pub(crate) fn is_go_builtin_or_composite_type(ty: &str) -> bool {
    matches!(
        ty,
        "bool"
            | "string"
            | "byte"
            | "rune"
            | "any"
            | "error"
            | "comparable"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "float32"
            | "float64"
            | "complex64"
            | "complex128"
    ) || ty.starts_with('[')
        || ty.starts_with("map[")
        || ty.starts_with("func(")
        || ty.starts_with("chan ")
        || ty.starts_with("<-")
        || ty.strip_prefix("interface").is_some_and(|r| {
            r.is_empty() || r.starts_with('{') || r.starts_with(char::is_whitespace)
        })
        || ty.strip_prefix("struct").is_some_and(|r| {
            r.is_empty() || r.starts_with('{') || r.starts_with(char::is_whitespace)
        })
}

/// Returns `true` when `ty` is a non-trivial typed Go slice `[]pkg.Type` worth preserving for
/// `range` and index-element resolution.
pub(super) fn is_go_typed_slice(ty: &str) -> bool {
    ty.strip_prefix("[]").is_some_and(is_non_trivial_go_type)
}

/// Extracts the element type `pkg.Type` from a typed slice `[]pkg.Type`.
pub(super) fn slice_elem_from_typed_name(ty: &str) -> Option<String> {
    ty.strip_prefix("[]")
        .filter(|elem| is_non_trivial_go_type(elem))
        .map(ToOwned::to_owned)
}

/// Returns `true` when an elided nested `literal_value` inside a map or named struct field can
/// receive a concrete element/field type.
pub(super) fn inner_has_map_or_struct_elided_type(
    resolved_type: &str,
    elided_elem_type: &Option<String>,
) -> bool {
    elided_elem_type.is_some() || is_non_trivial_go_type(resolved_type)
}

/// Returns `true` when `ty` is a Go named type worth tracking across variables and return slots
/// (excluding empty names, builtin primitives, `error`, and composite syntax types).
pub(super) fn is_non_trivial_go_type(ty: &str) -> bool {
    !ty.is_empty() && ty != "error" && !is_go_builtin_or_composite_type(ty)
}

/// Returns `true` when a Go return slot type denotes an error or boolean status flag rather than
/// a returned value handle.
pub(super) fn is_go_status_return_type(ty: &str) -> bool {
    matches!(ty, "error" | "bool")
}

/// Extracts and normalizes the declared type string of a Go struct `field_declaration`.
pub(crate) fn extract_go_field_type(ty_node: Node<'_>, src: &str) -> String {
    let mut cur = ty_node;
    while cur.kind() == "pointer_type" {
        let mut cursor = cur.walk();
        let next = cur
            .named_children(&mut cursor)
            .find(|c| c.kind() != "comment");
        let Some(inner) = next else {
            break;
        };
        cur = inner;
    }
    if cur.kind() == "generic_type" {
        if let Some(base) = cur.child_by_field_name("type") {
            cur = base;
        }
    }
    let raw = src[cur.byte_range()].trim().trim_start_matches('*').trim();
    if matches!(
        cur.kind(),
        "interface_type" | "struct_type" | "function_type"
    ) {
        return raw.split_whitespace().collect::<Vec<_>>().join(" ");
    }
    raw.to_owned()
}

/// Normalizes a raw Go callee expression into a compact symbol path.
pub(crate) fn normalize_go_callee(raw: &str) -> String {
    let collapsed: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some((before_paren, _)) = collapsed.split_once('(') {
        if !before_paren.is_empty() {
            return before_paren.to_owned();
        }
    }
    if collapsed.is_empty() {
        "<anonymous>".to_owned()
    } else {
        collapsed
    }
}

pub(super) fn without_parentheses(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let inner = node
            .named_children(&mut cursor)
            .find(|n| n.kind() != "comment");
        let Some(inner) = inner else { break };
        node = inner;
    }
    node
}

/// A callback captures a variable's storage. A second declaration with the same spelling may
/// redeclare it, so treating shadowed names as mutable here is a conservative approximation.
pub(super) fn potentially_mutated_go_names<'s>(
    mut node: Node<'_>,
    source: &'s str,
) -> BTreeSet<&'s str> {
    while !matches!(
        node.kind(),
        "function_declaration" | "method_declaration" | "source_file"
    ) {
        let Some(parent) = node.parent() else { break };
        node = parent;
    }
    let mut declared = BTreeSet::new();
    let mut mutable = BTreeSet::new();
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        let mut children = node.walk();
        match node.kind() {
            "short_var_declaration"
            | "assignment_statement"
            | "range_clause"
            | "receive_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let mut cursor = left.walk();
                    for id in left
                        .named_children(&mut cursor)
                        .filter(|n| n.kind() == "identifier")
                    {
                        let name = &source[id.byte_range()];
                        if node.kind() != "short_var_declaration" || !declared.insert(name) {
                            mutable.insert(name);
                        }
                    }
                }
            }
            "var_spec" | "parameter_declaration" | "variadic_parameter_declaration" => {
                for id in node.children_by_field_name("name", &mut children) {
                    let name = &source[id.byte_range()];
                    if !declared.insert(name) {
                        mutable.insert(name);
                    }
                }
            }
            "inc_statement" | "dec_statement" => {
                if let Some(id) = node.named_child(0).filter(|n| n.kind() == "identifier") {
                    mutable.insert(&source[id.byte_range()]);
                }
            }
            "unary_expression" if node.child(0).is_some_and(|n| n.kind() == "&") => {
                if let Some(id) = node
                    .child_by_field_name("operand")
                    .map(without_parentheses)
                    .filter(|n| n.kind() == "identifier")
                {
                    mutable.insert(&source[id.byte_range()]);
                }
            }
            _ => {}
        }
        pending.extend(node.named_children(&mut children));
    }
    mutable
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LiteralExecution {
    Immediate,
    Delayed,
    Unknown,
}

/// A deferred call and a discarded function value cannot assign captured variables before
/// the enclosing function continues. Other function values may be passed to arbitrary callers.
pub(super) fn literal_execution(mut literal: Node<'_>, source: &str) -> LiteralExecution {
    while let Some(parent) = literal
        .parent()
        .filter(|p| p.kind() == "parenthesized_expression")
    {
        literal = parent;
    }
    let Some(parent) = literal.parent() else {
        return LiteralExecution::Unknown;
    };
    if parent.kind() == "call_expression" && parent.child_by_field_name("function") == Some(literal)
    {
        return match parent.parent().map(|p| p.kind()) {
            Some("defer_statement") => LiteralExecution::Delayed,
            Some("go_statement") => LiteralExecution::Unknown,
            _ => LiteralExecution::Immediate,
        };
    }
    if parent.kind() == "expression_list" {
        let mut cursor = parent.walk();
        let index = parent
            .named_children(&mut cursor)
            .filter(|n| n.kind() != "comment")
            .position(|n| n == literal);
        let left = parent
            .parent()
            .filter(|p| p.child_by_field_name("right") == Some(parent))
            .and_then(|p| p.child_by_field_name("left"));
        if let (Some(index), Some(left)) = (index, left) {
            let mut cursor = left.walk();
            if left
                .named_children(&mut cursor)
                .filter(|n| n.kind() != "comment")
                .nth(index)
                .is_some_and(|n| n.kind() == "identifier" && &source[n.byte_range()] == "_")
            {
                return LiteralExecution::Delayed;
            }
        }
    }
    LiteralExecution::Unknown
}

/// The declaration token belongs to the statement or range clause itself, outside its expressions.
pub(super) fn has_short_declaration(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let declares = node.children(&mut cursor).any(|child| child.kind() == ":=");
    declares
}

/// Returns `true` when the last path segment of a Go import is a major-version suffix (`v2`, `v5`, etc.).
pub(super) fn go_import_has_major_version_suffix(path: &str) -> bool {
    let tail = path.rsplit('/').next().unwrap_or(path);
    tail.strip_prefix('v')
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Strips a trailing `.v<digits>` version suffix (such as `module.v2` in `example.org/team/module.v2`).
pub(super) fn strip_go_dot_version_tail(tail: &str) -> Option<&str> {
    let (prefix, ver) = tail.rsplit_once(".v")?;
    (!prefix.is_empty() && !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()))
        .then_some(prefix)
}

/// Returns `true` when `import` binds local package identifier `pkg` in Go source.
pub fn go_import_matches_local_pkg(import: &Import, pkg: &str) -> bool {
    if import.is_wildcard || import.alias.as_deref() == Some("_") {
        return false;
    }
    if let Some(alias) = import.alias.as_deref() {
        return alias == pkg;
    }
    let path = import.path.as_str();
    let tail = path.rsplit('/').next().unwrap_or(path);
    if tail == pkg || tail.strip_prefix("go-") == Some(pkg) || tail.strip_suffix("-go") == Some(pkg)
    {
        return true;
    }
    if let Some(dot_base) = strip_go_dot_version_tail(tail) {
        return dot_base == pkg
            || dot_base.strip_prefix("go-") == Some(pkg)
            || dot_base.strip_suffix("-go") == Some(pkg);
    }
    if go_import_has_major_version_suffix(path) {
        if let Some((prefix, _)) = path.rsplit_once('/') {
            let base = prefix.rsplit('/').next().unwrap_or(prefix);
            return base == pkg
                || base.strip_prefix("go-") == Some(pkg)
                || base.strip_suffix("-go") == Some(pkg);
        }
    }
    false
}
