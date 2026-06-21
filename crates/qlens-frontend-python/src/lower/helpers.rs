// Breadcrumb: crates/qlens-frontend-python/src/lower/helpers.rs — Stateless Python constant evaluation, type-expression, and state-merge helpers.
//! Stateless Python constant evaluation, type-expression, and state-merge helpers.

use qlens_frontend_common::{parse_int_literal, IntSyntax};
use std::collections::{BTreeMap, BTreeSet};

use qlens_ir::VarKey;
use tree_sitter::Node;

use super::*;

/// Evaluates a constant integer expression node (integer literal, unary `+/-/~`, or parenthesized expression) into an `i128`.
pub(super) fn eval_const_python_int(node: Node<'_>, src: &str) -> Option<i128> {
    match node.kind() {
        "integer" => {
            let raw = src[node.byte_range()].trim();
            parse_int_literal(raw, IntSyntax::Python)
        }
        "unary_operator" => {
            let op_node = node.child_by_field_name("operator")?;
            let arg_node = node.child_by_field_name("argument")?;
            let val = eval_const_python_int(arg_node, src)?;
            match src[op_node.byte_range()].trim() {
                "+" => Some(val),
                "-" => val.checked_neg(),
                "~" => Some(!val),
                _ => None,
            }
        }
        "parenthesized_expression" => {
            let mut cur = node.walk();
            let mut children = node
                .named_children(&mut cur)
                .filter(|c| c.kind() != "comment");
            let first = children.next()?;
            if children.next().is_some() {
                return None;
            }
            eval_const_python_int(first, src)
        }
        _ => None,
    }
}

/// Evaluates a `list` or `tuple` node whose elements are all constant integers into a `Vec<i128>`.
pub(super) fn eval_const_int_sequence(node: Node<'_>, src: &str) -> Option<Vec<i128>> {
    if !matches!(node.kind(), "list" | "tuple") {
        return None;
    }
    let mut cur = node.walk();
    let mut vals = Vec::new();
    for child in node.named_children(&mut cur) {
        if child.kind() == "comment" {
            continue;
        }
        vals.push(eval_const_python_int(child, src)?);
    }
    if vals.is_empty() {
        return None;
    }
    Some(vals)
}

/// Evaluates a `bytes([...])` or `bytearray([...])` call with a constant `list` or `tuple` of `0..=255` integer literals into raw bytes.
pub(super) fn eval_const_bytes_call(node: Node<'_>, src: &str) -> Option<Vec<u8>> {
    if node.kind() != "call" {
        return None;
    }
    let fn_node = node.child_by_field_name("function")?;
    let fn_name = normalize_callee_name(&src[fn_node.byte_range()]);
    if !matches!(fn_name.as_str(), "bytes" | "bytearray") {
        return None;
    }
    let args_node = node.child_by_field_name("arguments")?;
    let mut cur = args_node.walk();
    let args: Vec<Node<'_>> = args_node
        .named_children(&mut cur)
        .filter(|c| c.kind() != "comment")
        .collect();
    if args.len() != 1 {
        return None;
    }
    let seq = eval_const_int_sequence(args[0], src)?;
    let mut out = Vec::with_capacity(seq.len());
    for v in seq {
        out.push(u8::try_from(v).ok()?);
    }
    Some(out)
}

/// Evaluates a constant `list` or `tuple` of `>= 8` integer literals into big-endian bytes using the element width inferred from the maximum element value (`1`, `2`, `4`, or `8` bytes).
pub(super) fn eval_const_numeric_array_bytes(node: Node<'_>, src: &str) -> Option<Vec<u8>> {
    let seq = eval_const_int_sequence(node, src)?;
    if seq.len() < 8 {
        return None;
    }
    let mut uvals = Vec::with_capacity(seq.len());
    for v in seq {
        uvals.push(u64::try_from(v).ok()?);
    }
    let max_val = uvals.iter().copied().max().unwrap_or(0);
    if max_val <= 0xFF {
        let mut out = Vec::with_capacity(uvals.len());
        for v in uvals {
            out.push(u8::try_from(v).ok()?);
        }
        Some(out)
    } else if max_val <= 0xFFFF {
        let mut out = Vec::with_capacity(uvals.len() * 2);
        for v in uvals {
            let word = u16::try_from(v).ok()?;
            out.extend_from_slice(&word.to_be_bytes());
        }
        Some(out)
    } else if max_val <= 0xFFFF_FFFF {
        let mut out = Vec::with_capacity(uvals.len() * 4);
        for v in uvals {
            let word = u32::try_from(v).ok()?;
            out.extend_from_slice(&word.to_be_bytes());
        }
        Some(out)
    } else {
        let mut out = Vec::with_capacity(uvals.len() * 8);
        for v in uvals {
            out.extend_from_slice(&v.to_be_bytes());
        }
        Some(out)
    }
}

/// Evaluates a module-level constant bytes or numeric array initializer into a `Vec<u8>`.
pub(super) fn eval_const_bytes_initializer(node: Node<'_>, src: &str) -> Option<Vec<u8>> {
    eval_const_bytes_call(node, src).or_else(|| eval_const_numeric_array_bytes(node, src))
}

/// Normalizes a raw callee expression slice by removing whitespace and stripping trailing parenthesized arguments.
pub fn normalize_callee_name(raw: &str) -> String {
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

/// Returns `true` when `node` is an identifier or a chain of attributes rooted at an identifier.
pub(super) fn is_python_ident_or_attr_chain(mut node: Node<'_>) -> bool {
    loop {
        match node.kind() {
            "identifier" => return true,
            "attribute" => {
                let Some(obj) = node.child_by_field_name("object") else {
                    return false;
                };
                node = obj;
            }
            _ => return false,
        }
    }
}

/// Extracts the root identifier name from an identifier/attribute chain, if present.
pub(super) fn leftmost_python_ident<'s>(mut node: Node<'_>, src: &'s str) -> Option<&'s str> {
    loop {
        match node.kind() {
            "identifier" => return Some(src[node.byte_range()].trim()),
            "attribute" => {
                node = node.child_by_field_name("object")?;
            }
            _ => return None,
        }
    }
}

/// Strips Python string prefixes (`r`, `b`, `u`, `f`) and single, double, or triple quote delimiters.
/// Returns `true` when a raw Python string token carries a bytes prefix (`b`, `B`, `rb`, `br`, etc.).
pub(super) fn is_python_bytes_literal(raw: &str) -> bool {
    let Some(quote_pos) = raw.find(['"', '\'']) else {
        return false;
    };
    let prefix = &raw[..quote_pos];
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|b| matches!(b, b'r' | b'R' | b'b' | b'B' | b'u' | b'U' | b'f' | b'F'))
        && prefix.bytes().any(|b| matches!(b, b'b' | b'B'))
}

/// Strips optional Python string prefixes and matching single, double, or triple quotes.
pub fn strip_python_quotes(raw: &str) -> &str {
    let s = raw.trim_start_matches(['r', 'R', 'b', 'B', 'u', 'U', 'f', 'F']);
    if let Some(inner) = s
        .strip_prefix("\"\"\"")
        .and_then(|x| x.strip_suffix("\"\"\""))
    {
        return inner;
    }
    if let Some(inner) = s.strip_prefix("'''").and_then(|x| x.strip_suffix("'''")) {
        return inner;
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return inner;
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        return inner;
    }
    s
}

/// Returns `true` when `node` represents a static Python type annotation expression rather than a runtime value.
pub(super) fn is_type_expr_node(node: Node<'_>, src: &str) -> bool {
    match node.kind() {
        "identifier" | "attribute" | "generic_type" | "type" | "none" | "string" | "subscript"
        | "union_type" => true,
        "parenthesized_expression" => {
            let mut cur = node.walk();
            let inner = node
                .named_children(&mut cur)
                .find(|c| c.kind() != "comment");
            inner.is_some_and(|n| is_type_expr_node(n, src))
        }
        "binary_operator" => {
            let is_pipe = node
                .child_by_field_name("operator")
                .is_some_and(|op| src[op.byte_range()].trim() == "|");
            is_pipe
                && node
                    .child_by_field_name("left")
                    .is_some_and(|l| is_type_expr_node(l, src))
                && node
                    .child_by_field_name("right")
                    .is_some_and(|r| is_type_expr_node(r, src))
        }
        _ => false,
    }
}

/// Collapses ASCII whitespace sequences in a type expression into single spaces.
pub(super) fn normalize_type_expr(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Iteratively removes balanced outermost parentheses only when they wrap the entire expression.
pub(super) fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if !(trimmed.starts_with('(') && trimmed.ends_with(')')) || trimmed.len() < 2 {
            return trimmed;
        }
        let mut depth_paren = 0usize;
        let mut depth_bracket = 0usize;
        let mut quote: Option<char> = None;
        let mut escaped = false;
        let mut closes_at_end = false;
        for (idx, ch) in trimmed.char_indices() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '\'' | '"' => quote = Some(ch),
                '(' => depth_paren += 1,
                ')' => {
                    depth_paren = depth_paren.saturating_sub(1);
                    if depth_paren == 0 && depth_bracket == 0 {
                        closes_at_end = idx + ch.len_utf8() == trimmed.len();
                        break;
                    }
                }
                '[' => depth_bracket += 1,
                ']' => depth_bracket = depth_bracket.saturating_sub(1),
                _ => {}
            }
        }
        if closes_at_end {
            s = &trimmed[1..trimmed.len() - 1];
        } else {
            return trimmed;
        }
    }
}

/// Strips a single outer `'...'` or `"..."` pair when the entire slice is one quoted forward-reference string.
pub(super) fn strip_matching_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    let Some(quote) = trimmed.chars().next() else {
        return trimmed;
    };
    if !matches!(quote, '\'' | '"') || !trimmed.ends_with(quote) || trimmed.len() < 2 {
        return trimmed;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return trimmed;
        }
    }
    inner.trim()
}

/// Splits `s` at occurrences of `delim` outside nested `()`, `[]`, `{}` and string quotes.
pub(super) fn split_top_level_delim(s: &str, delim: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            c if c == delim && paren == 0 && bracket == 0 && brace == 0 => {
                let part = s[start..idx].trim();
                if !part.is_empty() {
                    out.push(part);
                }
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Splits a generic wrapper `Head[Inner]` into `Some((head, inner))` when `[` balances at the trailing `]`.
pub(super) fn split_generic_wrapper(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim();
    if !trimmed.ends_with(']') {
        return None;
    }
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut open_idx = None;
    for (idx, ch) in trimmed.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            '[' => {
                if paren == 0 && bracket == 0 && brace == 0 && open_idx.is_none() {
                    open_idx = Some(idx);
                }
                bracket += 1;
            }
            ']' => {
                bracket = bracket.saturating_sub(1);
                if paren == 0 && bracket == 0 && brace == 0 {
                    if idx + ch.len_utf8() != trimmed.len() {
                        return None;
                    }
                    let open = open_idx?;
                    let head = trimmed[..open].trim();
                    let inner = trimmed[open + 1..idx].trim();
                    return (!head.is_empty()).then_some((head, inner));
                }
            }
            _ => {}
        }
    }
    None
}

/// Filters primitive and top-type Python annotations out of candidate domain type unions.
pub(super) fn filter_non_primitive_types(types: &[String]) -> Vec<String> {
    types
        .iter()
        .filter(|ty| {
            let short = ty.rsplit('.').next().unwrap_or(ty.as_str());
            !matches!(
                short,
                "str"
                    | "bytes"
                    | "bytearray"
                    | "memoryview"
                    | "int"
                    | "float"
                    | "bool"
                    | "None"
                    | "NoneType"
                    | "Any"
                    | "object"
                    | "dict"
                    | "list"
                    | "tuple"
                    | "set"
                    | "frozenset"
                    | "Sequence"
                    | "Iterable"
                    | "Mapping"
                    | "MutableMapping"
                    | "Callable"
                    | "Hashable"
            )
        })
        .cloned()
        .collect()
}

/// Intersects `existing` candidate types with `narrowed`, falling back to `narrowed` when intersection is empty.
pub(super) fn intersect_or_set_types(
    existing: Option<&[String]>,
    narrowed: &[String],
) -> Vec<String> {
    if narrowed.is_empty() {
        return existing.map(<[String]>::to_vec).unwrap_or_default();
    }
    if let Some(cur) = existing.filter(|s| !s.is_empty()) {
        let intersection: Vec<String> = cur
            .iter()
            .filter(|ty| narrowed.contains(*ty))
            .cloned()
            .collect();
        if !intersection.is_empty() {
            return intersection;
        }
    }
    narrowed.to_vec()
}

/// Subtracts `excluded` types from `existing` while preserving declaration order.
pub(super) fn subtract_types(existing: &[String], excluded: &[String]) -> Vec<String> {
    existing
        .iter()
        .filter(|ty| !excluded.contains(*ty))
        .cloned()
        .collect()
}

/// Merges flow-sensitive nested callable dict slot maps across reachable branch-exit states.
pub(super) fn merge_var_dict_slots(
    branches: &[&BTreeMap<VarKey, BTreeMap<String, Vec<String>>>],
) -> BTreeMap<VarKey, BTreeMap<String, Vec<String>>> {
    let mut merged = BTreeMap::new();
    let Some(first) = branches.first() else {
        return merged;
    };
    for (&vk, first_slots) in *first {
        if first_slots.is_empty() {
            continue;
        }
        let mut combined: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut present_in_all = true;
        for branch in branches {
            let Some(bslots) = branch.get(&vk).filter(|m| !m.is_empty()) else {
                present_in_all = false;
                break;
            };
            for (subkey, syms) in bslots {
                let slot = combined.entry(subkey.clone()).or_default();
                for sym in syms {
                    if !slot.contains(sym) {
                        slot.push(sym.clone());
                    }
                }
            }
        }
        if present_in_all && !combined.is_empty() {
            merged.insert(vk, combined);
        }
    }
    merged
}

/// Merges flow-sensitive candidate type sets across reachable branch-exit states,
/// skipping branches on which a previously unbound local variable was never assigned
/// and promoting polymorphic key loader types when paired with concrete key branches.
pub(super) fn merge_branch_var_type_sets(
    branches: &[BranchFlowState],
    kb_hints: Option<&PythonKbHints>,
) -> BTreeMap<VarKey, Vec<String>> {
    let mut merged = BTreeMap::new();
    let mut candidate_vars = BTreeSet::new();
    for s in branches {
        candidate_vars.extend(s.var_type_sets.keys().copied());
    }
    for vk in candidate_vars {
        let mut combined = Vec::new();
        let mut valid_all = true;
        for s in branches {
            if let Some(btys) = s.var_type_sets.get(&vk).filter(|v| !v.is_empty()) {
                for ty in btys {
                    if !combined.contains(ty) {
                        combined.push(ty.clone());
                    }
                }
            } else if let Some(loader_ret) = s
                .polymorphic_loader_vars
                .get(&vk)
                .and_then(|kind| kb_hints.and_then(|h| h.polymorphic_loader_returns.get(kind)))
            {
                if !combined.contains(loader_ret) {
                    combined.push(loader_ret.clone());
                }
            } else if !s.assigned_vars.contains(&vk) && !s.none_literal_vars.contains(&vk) {
                continue;
            } else {
                valid_all = false;
                break;
            }
        }
        if valid_all && !combined.is_empty() {
            merged.insert(vk, combined);
        }
    }
    merged
}

/// Merges flow-sensitive candidate type sets across all reachable branch-exit states.
pub(super) fn merge_var_type_sets(
    branches: &[&BTreeMap<VarKey, Vec<String>>],
) -> BTreeMap<VarKey, Vec<String>> {
    let mut merged = BTreeMap::new();
    let Some(first) = branches.first() else {
        return merged;
    };
    for (&vk, first_tys) in *first {
        if first_tys.is_empty() {
            continue;
        }
        let mut combined = Vec::new();
        let mut present_in_all = true;
        for branch in branches {
            let Some(btys) = branch.get(&vk).filter(|v| !v.is_empty()) else {
                present_in_all = false;
                break;
            };
            for ty in btys {
                if !combined.contains(ty) {
                    combined.push(ty.clone());
                }
            }
        }
        if present_in_all && !combined.is_empty() {
            merged.insert(vk, combined);
        }
    }
    merged
}

/// Merges `none_literal_vars` and `nullable_var_types` across surviving branches so `x is not None`
/// recovers candidate domain types when non-null branches were paired with `x = None`.
pub(super) fn merge_nullable_var_types(
    surviving: &[BranchFlowState],
) -> (BTreeSet<VarKey>, BTreeMap<VarKey, Vec<String>>) {
    let mut merged_none = BTreeSet::new();
    let mut merged_nullable = BTreeMap::new();
    let Some(first) = surviving.first() else {
        return (merged_none, merged_nullable);
    };
    for &vk in &first.none_literal_vars {
        if surviving.iter().all(|s| s.none_literal_vars.contains(&vk)) {
            merged_none.insert(vk);
        }
    }
    let mut candidate_vars = BTreeSet::new();
    for s in surviving {
        candidate_vars.extend(s.var_type_sets.keys().copied());
        candidate_vars.extend(s.nullable_var_types.keys().copied());
    }
    for vk in candidate_vars {
        let mut combined = Vec::new();
        let mut has_none = false;
        let mut valid_all = true;
        for s in surviving {
            if let Some(tys) = s.var_type_sets.get(&vk).filter(|v| !v.is_empty()) {
                for ty in tys {
                    if !combined.contains(ty) {
                        combined.push(ty.clone());
                    }
                }
            } else if let Some(tys) = s.nullable_var_types.get(&vk).filter(|v| !v.is_empty()) {
                has_none = true;
                for ty in tys {
                    if !combined.contains(ty) {
                        combined.push(ty.clone());
                    }
                }
            } else if s.none_literal_vars.contains(&vk) {
                has_none = true;
            } else {
                valid_all = false;
                break;
            }
        }
        if valid_all && has_none && !combined.is_empty() {
            merged_nullable.insert(vk, combined);
        }
    }
    (merged_none, merged_nullable)
}

/// Merges polymorphic key loader variable origins across all reachable branch-exit states.
pub(super) fn merge_polymorphic_loader_vars(
    branches: &[&BTreeMap<VarKey, PolymorphicKeyKind>],
) -> BTreeMap<VarKey, PolymorphicKeyKind> {
    let mut merged = BTreeMap::new();
    let Some(first) = branches.first() else {
        return merged;
    };
    for (&vk, &kind) in *first {
        if branches.iter().all(|b| b.get(&vk) == Some(&kind)) {
            merged.insert(vk, kind);
        }
    }
    merged
}

/// Merges `getattr(<selector_mod>, name)` variable selectors across all reachable branch-exit states.
pub(super) fn merge_selector_arg_vars(branches: &[&BTreeSet<VarKey>]) -> BTreeSet<VarKey> {
    let mut merged = BTreeSet::new();
    let Some(first) = branches.first() else {
        return merged;
    };
    for &vk in *first {
        if branches.iter().all(|b| b.contains(&vk)) {
            merged.insert(vk);
        }
    }
    merged
}

/// Builds a canonical sorted `A|B` union key when `types` contains at least two distinct entries.
pub(super) fn canonical_union_key(types: &[String]) -> Option<String> {
    if types.len() < 2 {
        return None;
    }
    let mut sorted = types.to_vec();
    sorted.sort();
    sorted.dedup();
    (sorted.len() >= 2).then(|| sorted.join("|"))
}

/// Identifies polymorphic PEM/DER/SSH key deserializers that return union key types via KB hints.
pub(super) fn detect_polymorphic_loader_kind(
    hints: &PythonKbHints,
    resolved_callee: &str,
) -> Option<PolymorphicKeyKind> {
    hints.polymorphic_loaders.get(resolved_callee).copied()
}

/// Unwraps surrounding `parenthesized_expression` nodes around a Python CST expression.
pub fn unwrap_python_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut cur = node.walk();
        let Some(inner) = node
            .named_children(&mut cur)
            .find(|c| c.kind() != "comment")
        else {
            break;
        };
        node = inner;
    }
    node
}

/// Collapses a slice of `(raw_callee, canonical)` factory entries into `Exact` or `Union`.
pub(super) fn merge_factory_refs(entries: &[(String, String)]) -> Option<FactoryRef> {
    if entries.is_empty() {
        return None;
    }
    let first_canon = &entries[0].1;
    if entries.iter().all(|(_, canon)| canon == first_canon) {
        return Some(FactoryRef::Exact {
            raw_callee: entries[0].0.clone(),
            canonical: first_canon.clone(),
        });
    }
    let union: BTreeSet<String> = entries.iter().map(|(_, canon)| canon.clone()).collect();
    Some(FactoryRef::Union(union))
}

/// Combines non-empty [`FactoryRef`] candidates across branches or writes.
pub(super) fn combine_factory_refs(kinds: &[&FactoryRef]) -> FactoryRef {
    if let Some(first @ FactoryRef::Exact { canonical: c0, .. }) = kinds.first() {
        if kinds
            .iter()
            .all(|k| matches!(k, FactoryRef::Exact { canonical, .. } if canonical == c0))
        {
            return (*first).clone();
        }
    }
    let mut union = BTreeSet::new();
    for kind in kinds {
        match kind {
            FactoryRef::Exact { canonical, .. } => {
                union.insert(canonical.clone());
            }
            FactoryRef::Union(set) => {
                union.extend(set.iter().cloned());
            }
            FactoryRef::Dynamic => return FactoryRef::Dynamic,
        }
    }
    if union.is_empty() {
        FactoryRef::Dynamic
    } else {
        FactoryRef::Union(union)
    }
}

/// Merges `factory_vars` across surviving branch-exit states, keeping only variables bound on every branch.
pub(super) fn merge_factory_vars(branches: &[BranchFlowState]) -> BTreeMap<VarKey, FactoryRef> {
    let mut merged_factories = BTreeMap::new();
    let Some(first) = branches.first() else {
        return merged_factories;
    };
    for &vk in first.factory_vars.keys() {
        let mut collected = Vec::with_capacity(branches.len());
        let mut present_in_all = true;
        for b in branches {
            if let Some(kind) = b.factory_vars.get(&vk) {
                collected.push(kind);
            } else {
                present_in_all = false;
                break;
            }
        }
        if present_in_all {
            merged_factories.insert(vk, combine_factory_refs(&collected));
        }
    }
    merged_factories
}

/// Returns `true` when `node` or any descendant has CST kind `target_kind`.
pub(super) fn python_node_contains_kind(node: Node<'_>, target_kind: &str) -> bool {
    if node.kind() == target_kind {
        return true;
    }
    let mut cursor = node.walk();
    let found = node
        .named_children(&mut cursor)
        .any(|child| python_node_contains_kind(child, target_kind));
    found
}

/// Scans a function's statements (without crossing nested function/class scopes) to identify
/// local variables on which a KB-declared terminal method is called.
pub(super) fn collect_fn_hash_var_usage(
    stmts: &[Node<'_>],
    src: &str,
    hints: Option<&PythonKbHints>,
) -> BTreeSet<String> {
    fn walk(node: Node<'_>, src: &str, hints: &PythonKbHints, digest_vars: &mut BTreeSet<String>) {
        if matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        ) {
            return;
        }
        if node.kind() == "call" {
            if let (Some(fn_node), Some(args_node)) = (
                node.child_by_field_name("function"),
                node.child_by_field_name("arguments"),
            ) {
                if fn_node.kind() == "attribute" {
                    if let (Some(obj), Some(attr)) = (
                        fn_node
                            .child_by_field_name("object")
                            .filter(|n| n.kind() == "identifier"),
                        fn_node.child_by_field_name("attribute"),
                    ) {
                        let var_name = src[obj.byte_range()].trim();
                        let method = src[attr.byte_range()].trim();
                        let mut cur = args_node.walk();
                        let arg_count = args_node
                            .named_children(&mut cur)
                            .filter(|c| c.kind() != "comment")
                            .count();
                        if hints.selector_terminal_method(method).is_some() && arg_count == 0 {
                            digest_vars.insert(var_name.to_owned());
                        }
                    }
                }
            }
        }
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            walk(child, src, hints, digest_vars);
        }
    }
    let mut digest_vars = BTreeSet::new();
    let Some(hints) = hints else {
        return digest_vars;
    };
    for &stmt in stmts {
        walk(stmt, src, hints, &mut digest_vars);
    }
    digest_vars
}
