// Breadcrumb: crates/qlens-frontend-js/src/lower/helpers.rs — JavaScript/TypeScript constant evaluation, AST unwrapping, and property-merge helpers.
//! JavaScript/TypeScript constant evaluation, AST unwrapping, and property-merge helpers.

use std::cell::Cell;
use std::rc::Rc;

use qlens_ir::{BlockIdx, ValueIdx};
use qlens_kb::{ModelLanguage, ParamMeaning};
use tree_sitter::Node;

use super::*;
use crate::JsKbData;

/// Parses a JavaScript/TypeScript integer literal (decimal, hex, octal, binary, or float truncated).
pub(super) fn parse_js_int(raw: &str) -> Option<i128> {
    let cleaned = raw.trim().trim_end_matches('n').replace('_', "");
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        i128::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = cleaned
        .strip_prefix("0o")
        .or_else(|| cleaned.strip_prefix("0O"))
    {
        i128::from_str_radix(oct, 8).ok()
    } else if let Some(bin) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        i128::from_str_radix(bin, 2).ok()
    } else if let Some((int_part, _)) = cleaned.split_once('.') {
        int_part.parse::<i128>().ok()
    } else {
        cleaned.parse::<i128>().ok()
    }
}

/// Parses a strict integer literal (without floating-point decimal/exponent components) for constant byte array evaluation.
pub(super) fn parse_js_exact_int(raw: &str) -> Option<i128> {
    let trimmed = raw.trim();
    if trimmed.contains('.') {
        return None;
    }
    let cleaned = trimmed.trim_end_matches('n').replace('_', "");
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        i128::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = cleaned
        .strip_prefix("0o")
        .or_else(|| cleaned.strip_prefix("0O"))
    {
        i128::from_str_radix(oct, 8).ok()
    } else if let Some(bin) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        i128::from_str_radix(bin, 2).ok()
    } else {
        cleaned.parse::<i128>().ok()
    }
}

/// Unquotes and unescapes a JavaScript/TypeScript string literal (`'...'`, `"..."`, or `` `...` ``).
pub(super) fn unquote_js_string(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = if (trimmed.starts_with('\'') && trimmed.ends_with('\''))
        || (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('`') && trimmed.ends_with('`'))
    {
        if trimmed.len() >= 2 {
            &trimmed[1..trimmed.len() - 1]
        } else {
            ""
        }
    } else {
        trimmed
    };
    qlens_frontend_common::lowering::unescape_fragment(inner)
}

/// Unwraps transparent TypeScript type cast, non-null, and parenthesized wrapper CST nodes.
pub(super) fn unwrap_js_expr_node<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        match node.kind() {
            "parenthesized_expression" | "non_null_expression" => {
                let mut cur = node.walk();
                let inner = node
                    .named_children(&mut cur)
                    .find(|c| c.kind() != "comment");
                if let Some(child) = inner {
                    node = child;
                } else {
                    return node;
                }
            }
            "as_expression" | "satisfies_expression" => {
                let mut cur = node.walk();
                let inner = node
                    .named_children(&mut cur)
                    .find(|c| c.kind() != "comment");
                if let Some(child) = inner {
                    node = child;
                } else {
                    return node;
                }
            }
            "type_assertion" => {
                let mut cur = node.walk();
                let inner = node
                    .named_children(&mut cur)
                    .filter(|c| !matches!(c.kind(), "comment" | "type_arguments"))
                    .last();
                if let Some(child) = inner {
                    node = child;
                } else {
                    return node;
                }
            }
            _ => return node,
        }
    }
}

/// Extracts a dotted identifier path (`a.b.c`, `this.a.b`, `globalThis.crypto.subtle.encrypt`) from a CST node if it consists purely of identifiers and member accesses.
pub(super) fn extract_dotted_path(node: Node<'_>, src: &[u8]) -> Option<String> {
    let node = unwrap_js_expr_node(node);
    match node.kind() {
        "identifier"
        | "property_identifier"
        | "private_property_identifier"
        | "shorthand_property_identifier"
        | "this"
        | "super" => {
            let text = node.utf8_text(src).ok()?.trim();
            if text.is_empty() {
                None
            } else {
                Some(text.to_owned())
            }
        }
        "member_expression" => {
            let obj = node.child_by_field_name("object")?;
            let prop = node.child_by_field_name("property")?;
            if !matches!(
                prop.kind(),
                "property_identifier" | "private_property_identifier" | "identifier"
            ) {
                return None;
            }
            let obj_path = extract_dotted_path(obj, src)?;
            let prop_name = prop.utf8_text(src).ok()?.trim();
            if prop_name.is_empty() {
                None
            } else {
                Some(format!("{obj_path}.{prop_name}"))
            }
        }
        _ => None,
    }
}

/// Evaluates a constant integer expression CST node into an `i128` for constant byte array evaluation.
pub(super) fn eval_const_int_from_js_node(node: Node<'_>, src: &[u8]) -> Option<i128> {
    let node = unwrap_js_expr_node(node);
    match node.kind() {
        "number" => parse_js_exact_int(node.utf8_text(src).ok()?),
        "unary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .and_then(|n| n.utf8_text(src).ok())
                .map(str::trim)
                .unwrap_or_else(|| {
                    let raw = node.utf8_text(src).unwrap_or("");
                    if raw.starts_with('-') {
                        "-"
                    } else if raw.starts_with('~') {
                        "~"
                    } else {
                        "+"
                    }
                });
            let arg = node
                .child_by_field_name("argument")
                .or_else(|| node.named_child(0))?;
            let val = eval_const_int_from_js_node(arg, src)?;
            match op {
                "-" => Some(-val),
                "~" => Some(!val),
                "+" => Some(val),
                _ => None,
            }
        }
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .and_then(|n| n.utf8_text(src).ok())
                .map(str::trim)?;
            let left = node.child_by_field_name("left")?;
            let right = node.child_by_field_name("right")?;
            let l = eval_const_int_from_js_node(left, src)?;
            let r = eval_const_int_from_js_node(right, src)?;
            eval_js_int_binop(op, l, r)
        }
        _ => None,
    }
}

/// Evaluates a binary integer operator `op` on `l` and `r`.
pub(super) fn eval_js_int_binop(op: &str, l: i128, r: i128) -> Option<i128> {
    match op {
        ">>>" => u32::try_from(r).ok().map(|sh| {
            let u = u64::try_from(l & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0);
            i128::from(u >> (sh & 63))
        }),
        _ => qlens_frontend_common::lowering::eval_const_int_binop(op, l, r),
    }
}

/// Maps a TypedArray or Buffer type/constructor name to its element bit width (`8`, `16`, `32`, or `64`).
pub(super) fn typed_array_elem_bits(ty_name: &str) -> Option<(u32, &'static str)> {
    let cleaned = ty_name
        .trim()
        .trim_start_matches(':')
        .trim()
        .strip_suffix(".from")
        .unwrap_or_else(|| ty_name.trim().trim_start_matches(':').trim());
    match cleaned {
        "Uint8Array" | "Int8Array" | "Uint8ClampedArray" => Some((8, "Uint8Array")),
        "Buffer" => Some((8, "Buffer")),
        "Uint16Array" | "Int16Array" => Some((16, "Uint16Array")),
        "Uint32Array" | "Int32Array" => Some((32, "Uint32Array")),
        "BigUint64Array" | "BigInt64Array" => Some((64, "BigUint64Array")),
        _ => None,
    }
}

/// Evaluates a constant numeric `array` CST node into big-endian bytes (`8`, `16`, `32`, or `64` bits per element).
pub(super) fn eval_const_numeric_array_node(
    array_node: Node<'_>,
    src: &[u8],
    explicit_elem_bits: Option<u32>,
) -> Option<Vec<u8>> {
    if array_node.kind() != "array" {
        return None;
    }
    let mut vals = Vec::new();
    let mut has_bigint = false;
    let mut cur = array_node.walk();
    for child in array_node.named_children(&mut cur) {
        if child.kind() == "comment" {
            continue;
        }
        let val = eval_const_int_from_js_node(child, src)?;
        if let Ok(raw) = child.utf8_text(src) {
            if raw.trim().ends_with('n') {
                has_bigint = true;
            }
        }
        vals.push(val);
    }
    if vals.is_empty() {
        return None;
    }

    let bits = explicit_elem_bits.unwrap_or_else(|| {
        if has_bigint
            || vals
                .iter()
                .any(|&v| v > 0xFFFF_FFFF || v < i128::from(i32::MIN))
        {
            64
        } else if vals.iter().any(|&v| v > 0xFFFF || v < i128::from(i16::MIN)) {
            32
        } else if vals.iter().any(|&v| v > 0xFF || v < i128::from(i8::MIN)) {
            16
        } else {
            8
        }
    });

    let mut out = Vec::with_capacity(vals.len() * (bits as usize / 8));
    for v in vals {
        match bits {
            8 => {
                let b = u8::try_from(v & 0xFF).ok()?;
                out.push(b);
            }
            16 => {
                let w = u16::try_from(v & 0xFFFF).ok()?;
                out.extend_from_slice(&w.to_be_bytes());
            }
            32 => {
                let w = u32::try_from(v & 0xFFFF_FFFF).ok()?;
                out.extend_from_slice(&w.to_be_bytes());
            }
            64 => {
                let w = u64::try_from(v & 0xFFFF_FFFF_FFFF_FFFF).ok()?;
                out.extend_from_slice(&w.to_be_bytes());
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Evaluates a constant numeric array or TypedArray/Buffer initializer CST node into `(Vec<u8>, inferred_type_name)`.
pub(super) fn eval_const_bytes_initializer(
    node: Node<'_>,
    src: &[u8],
    declared_ty: Option<&str>,
) -> Option<(Vec<u8>, &'static str)> {
    let node = unwrap_js_expr_node(node);
    let decl_bits = declared_ty.and_then(typed_array_elem_bits);

    match node.kind() {
        "array" => {
            let bytes = eval_const_numeric_array_node(node, src, decl_bits.map(|(b, _)| b))?;
            let ty = decl_bits.map_or("Array", |(_, t)| t);
            Some((bytes, ty))
        }
        "new_expression" => {
            let ctor = node.child_by_field_name("constructor")?;
            let ctor_path = extract_dotted_path(ctor, src)?;
            let (bits, ty) = typed_array_elem_bits(&ctor_path)?;
            let args = node.child_by_field_name("arguments")?;
            let mut cur = args.walk();
            let mut non_comment = args
                .named_children(&mut cur)
                .filter(|c| c.kind() != "comment");
            let first_arg = unwrap_js_expr_node(non_comment.next()?);
            if non_comment.next().is_some() {
                return None;
            }
            let bytes = eval_const_numeric_array_node(first_arg, src, Some(bits))?;
            Some((bytes, ty))
        }
        "call_expression" => {
            let fn_node = node.child_by_field_name("function")?;
            let callee_path = extract_dotted_path(fn_node, src)?;
            if !callee_path.ends_with(".from") {
                return None;
            }
            let (bits, ty) = typed_array_elem_bits(&callee_path)?;
            let args = node.child_by_field_name("arguments")?;
            let mut cur = args.walk();
            let mut non_comment = args
                .named_children(&mut cur)
                .filter(|c| c.kind() != "comment");
            let first_arg = unwrap_js_expr_node(non_comment.next()?);
            if non_comment.next().is_some() {
                return None;
            }
            let bytes = eval_const_numeric_array_node(first_arg, src, Some(bits))?;
            Some((bytes, ty))
        }
        _ => None,
    }
}

/// Extracts a plain literal pattern from a simple JS regex literal like `/-/g` -> `Some("-")`.
pub(super) fn extract_literal_regex_pattern(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix('/')?;
    let (pat, _flags) = trimmed.rsplit_once('/')?;
    if !pat.is_empty()
        && pat
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        Some(pat.to_owned())
    } else {
        None
    }
}

/// Appends an object property and any flattened dotted descendant properties (bounded depth 4).
pub(super) fn push_object_prop(
    props: &mut Vec<(String, ValueIdx)>,
    key: &str,
    val: ValueIdx,
    nested: &[(String, ValueIdx)],
) {
    let prefix = format!("{key}.");
    props.retain(|(existing, _)| existing != key && !existing.starts_with(&prefix));
    props.push((key.to_owned(), val));
    if key.bytes().filter(|&b| b == b'.').count() < 3 {
        for (nk, nv) in nested {
            let full = format!("{key}.{nk}");
            if full.bytes().filter(|&b| b == b'.').count() < 4 {
                props.retain(|(existing, _)| existing != &full);
                props.push((full, *nv));
            }
        }
    }
}

/// Priority rank for closed [`ParamMeaning`] variants when selecting an option object's primary value.
pub(super) const fn param_meaning_priority(meaning: ParamMeaning) -> Option<u8> {
    match meaning {
        ParamMeaning::Algorithm => Some(0),
        ParamMeaning::Curve => Some(1),
        ParamMeaning::Hash => Some(2),
        ParamMeaning::KeySize => Some(3),
        ParamMeaning::MinProtocolVersion
        | ParamMeaning::MaxProtocolVersion
        | ParamMeaning::ProtocolVersion => Some(4),
        ParamMeaning::CipherSuites => Some(5),
        _ => None,
    }
}

/// Selects an option object's primary property value using KB-declared field meanings.
///
/// When no KB field meanings are loaded (for example a minimal catalog),
/// falls back to the sole property value of a single-field object literal.
pub(super) fn select_kb_object_prop(
    props: &[(String, ValueIdx)],
    kb_data: Option<&JsKbData>,
) -> Option<ValueIdx> {
    if let Some(data) = kb_data {
        let best = props
            .iter()
            .filter_map(|(key, val)| {
                let meaning = data.field_meanings.get(key)?;
                let rank = param_meaning_priority(*meaning)?;
                Some((rank, *val))
            })
            .min_by_key(|(rank, _)| *rank);
        if let Some((_, val)) = best {
            return Some(val);
        }
        if !data.field_meanings.is_empty() {
            return None;
        }
    }
    if let [(_, only_val)] = props {
        return Some(*only_val);
    }
    None
}

/// Merges two tracked property bindings from joined control-flow paths while bounding `BranchDefs` growth.
pub(super) fn merge_tracked_prop_defs(
    _key: &str,
    a: &TrackedPropDef,
    b: &TrackedPropDef,
) -> Option<TrackedPropDef> {
    if let (
        TrackedPropDef::Single { block: ba, val: va },
        TrackedPropDef::Single { block: bb, val: vb },
    ) = (a, b)
    {
        if ba == bb && va == vb {
            return Some(TrackedPropDef::Single {
                block: *ba,
                val: *va,
            });
        }
    }

    let mut merged: Vec<(BlockIdx, ValueIdx)> = Vec::new();
    let mut push_def = |block: BlockIdx, val: ValueIdx| {
        if merged.iter().all(|(eb, _)| *eb != block) {
            merged.push((block, val));
        }
    };
    for def in [a, b] {
        match def {
            TrackedPropDef::Single { block, val } => push_def(*block, *val),
            TrackedPropDef::BranchDefs(defs) => {
                for &(block, val) in defs.iter() {
                    push_def(block, val);
                }
            }
        }
    }

    const TRACKED_PROP_DEF_CAP: usize = 64;
    if merged.len() > TRACKED_PROP_DEF_CAP {
        return None;
    }
    if merged.len() == 1 {
        let (block, val) = merged[0];
        Some(TrackedPropDef::Single { block, val })
    } else {
        Some(TrackedPropDef::BranchDefs(Rc::new(merged)))
    }
}

/// Intersects and merges two tracked object-property maps at a control-flow join.
pub(super) fn merge_tracked_prop_maps(
    a: &TrackedPropList,
    b: &TrackedPropList,
) -> Option<TrackedPropList> {
    if Rc::ptr_eq(a, b) {
        return Some(Rc::clone(a));
    }
    let mut out = Vec::new();
    for (k, ap) in a.iter() {
        let Some((_, bp)) = b.iter().find(|(bk, _)| bk == k) else {
            continue;
        };
        if let Some(def) = merge_tracked_prop_defs(k, &ap.def, &bp.def) {
            out.push((
                k.clone(),
                TrackedObjectProp {
                    def,
                    lazy_var: Cell::new(None),
                },
            ));
        }
    }
    (!out.is_empty()).then(|| Rc::new(out))
}

/// Infers the canonical receiver return type of a modeled JS/TS factory or builder call from the KB.
pub(super) fn infer_js_return_type(
    canonical_callee: &str,
    kb_data: Option<&JsKbData>,
    arg_values: Option<&[Option<&str>]>,
) -> Option<String> {
    let data = kb_data?;
    let raw = canonical_callee.trim();
    let stem = raw.split('(').next().unwrap_or(raw).trim();
    if stem.is_empty()
        || (!data.return_candidate_stems.contains(stem)
            && !data.return_candidate_stems.contains(raw))
    {
        return None;
    }
    data.kb
        .return_type_for_symbol(ModelLanguage::Js, canonical_callee, arg_values)
}
