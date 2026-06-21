// Breadcrumb: crates > qlens-frontend-js > src > overlay.rs
//! Apply additional resolver evidence without re-parsing, re-lowering, or
//! overwriting the direct instruction stream.

use super::{
    collect_js_ts_cst_items, infer_js_return_type, member_obj_ts_cast, JsFileCtx, JsResolution,
};
use crate::package::is_relative_module_specifier;
use qlens_ir::{CallTarget, Inst, JsCallBinding, Literal, Module, TypeRef, ValueIdx};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

/// Complex expression calls have a span beginning at the method. Consult
/// the original syntax when the receiver carries an explicit type assertion.
/// The hint only affects the workspace target, never a direct receiver proof.
fn cast_method(ctx: &JsFileCtx<'_>, root: Node<'_>, (start, end): (u32, u32)) -> Option<String> {
    let call = root.descendant_for_byte_range(start as usize, end as usize)?;
    if call.kind() != "call_expression"
        || ctx
            .lexical
            .local
            .contains(&(call.start_byte(), call.end_byte()))
    {
        return None;
    }
    let member = call.child_by_field_name("function")?;
    let property = member.child_by_field_name("property")?;
    if property.start_byte() != start as usize {
        return None;
    }
    let cast = member_obj_ts_cast(member)?;
    let mut cur = cast.walk();
    let annotation = cast.child_by_field_name("type").or_else(|| {
        cast.named_children(&mut cur)
            .filter(|child| child.kind() != "comment")
            .nth(usize::from(cast.kind() != "type_assertion"))
    })?;
    annotated(ctx, annotation, Some(ctx.node_text(property)))
}

fn annotated(ctx: &JsFileCtx<'_>, annotation: Node<'_>, method: Option<&str>) -> Option<String> {
    let candidates = ctx.resolve_ts_type_node_candidates(annotation);
    let kb = ctx.kb?;
    let resolver = ctx.resolver?;
    let callable = |symbol: &str| {
        ctx.kb_data
            .is_some_and(|d| d.callable_symbols.contains(symbol))
    };
    if let Some(tail) = method {
        let owner = match candidates.as_slice() {
            [only] => only.clone(),
            _ => resolver.choose_method(&candidates, tail.split('.').next()?, kb, &callable)?,
        };
        Some(format!("{owner}.{tail}"))
    } else {
        resolver.choose_callable(&candidates, &|s| ctx.resolve_js_callee_symbol(s), &callable)
    }
}

/// Resolves an imported callee symbol for a bound call, preferring a resolved entry point import
/// over a catalog shortcut for the same local spelling.
fn resolve_imported_symbol(
    direct: &Module,
    ctx: &JsFileCtx<'_>,
    binding: &JsCallBinding,
    call_byte_start: usize,
    imports_changed: bool,
) -> Option<String> {
    let (head, tail) = binding.name.split_once('.').unwrap_or((&binding.name, ""));
    if ctx.shadowed(head, call_byte_start) {
        return None;
    }
    // A resolved entry point outranks a catalog shortcut for the
    // local spelling. Match the same import and declaration in
    // both views so a shadow or unrelated alias cannot supply it.
    if imports_changed {
        if let Some(old) = direct.imports.iter().find(|item| {
            item.alias.as_deref() == Some(head)
                && item.span.byte_start <= binding.declaration.byte_start
                && item.span.byte_end >= binding.declaration.byte_end
                && is_relative_module_specifier(item.path.as_str())
        }) {
            if let Some(new) = ctx.imports.iter().find(|item| {
                item.span == old.span
                    && item.alias == old.alias
                    && !is_relative_module_specifier(item.path.as_str())
            }) {
                let path = new.path.as_str();
                return Some(if tail.is_empty() {
                    path.to_owned()
                } else {
                    ctx.resolve_js_module_member(path, None, tail)
                });
            }
        }
    }
    if !(ctx.aliases.contains_key(head) || ctx.preserve_catalog_namespace(head)) {
        return None;
    }
    Some(ctx.resolve_js_callee_symbol(&binding.name))
}

/// Resolves a callee symbol from a declaration type annotation or receiver cast assertion.
fn resolve_annotation_symbol(
    ctx: &JsFileCtx<'_>,
    root: Node<'_>,
    binding: Option<&JsCallBinding>,
    key: (u32, u32),
    has_recv: bool,
) -> Option<String> {
    let Some(b) = binding else {
        return if has_recv {
            cast_method(ctx, root, key)
        } else {
            None
        };
    };
    let id = root.descendant_for_byte_range(
        b.declaration.byte_start as usize,
        b.declaration.byte_end as usize,
    )?;
    let annotation = id.parent()?.child_by_field_name("type")?;
    annotated(
        ctx,
        annotation,
        b.name.split_once('.').map(|(_, tail)| tail),
    )
}

/// Projects single-candidate resolved TypeScript class/interface field types onto `projected`.
fn project_ts_field_types(
    direct: &Module,
    ctx: &JsFileCtx<'_>,
    root: Node<'_>,
    projected: &mut Option<Module>,
) {
    if direct.types.is_empty() || ctx.resolver.is_none() || ctx.kb.is_none() {
        return;
    }
    let type_index: BTreeMap<(u32, u32), usize> = direct
        .types
        .iter()
        .enumerate()
        .map(|(i, ty)| ((ty.span.byte_start, ty.span.byte_end), i))
        .collect();
    let mut raw_types = Vec::new();
    let mut unused_fns = Vec::new();
    collect_js_ts_cst_items(root, ctx.src, None, &mut raw_types, &mut unused_fns);
    for raw_ty in &raw_types {
        let Some(&ti) = type_index.get(&(raw_ty.start_byte as u32, raw_ty.end_byte as u32)) else {
            continue;
        };
        let field_index: BTreeMap<&str, usize> = direct.types[ti]
            .fields
            .iter()
            .enumerate()
            .map(|(i, f)| (f.name.as_str(), i))
            .collect();
        // Match `build_type_fields`, which keeps the first declaration when names repeat.
        let mut seen_fields = BTreeSet::new();
        for raw_field in &raw_ty.fields {
            if !seen_fields.insert(raw_field.name.as_str()) {
                continue;
            }
            let Some(ty_node) = raw_field.type_node else {
                continue;
            };
            let cands = ctx.resolve_ts_type_node_candidates(ty_node);
            let [only] = cands.as_slice() else {
                continue;
            };
            if only.is_empty() {
                continue;
            }
            let Some(&fi) = field_index.get(raw_field.name.as_str()) else {
                continue;
            };
            if direct.types[ti].fields[fi].ty.as_str() != only {
                let module = projected.get_or_insert_with(|| direct.clone());
                module.types[ti].fields[fi].ty = TypeRef::new(only.clone());
            }
        }
    }
}

/// Projects resolved lexical bindings and exports from the direct JS module into an overlay module.
pub(super) fn project(
    direct: &Module,
    ctx: &JsFileCtx<'_>,
    root: Node<'_>,
    resolver: &dyn JsResolution,
) -> Option<Module> {
    let mut projected = None;
    let imports_changed = direct.imports != ctx.imports;
    if imports_changed {
        let mut changed = direct.clone();
        changed.imports.clone_from(&ctx.imports);
        projected = Some(changed);
    }
    project_ts_field_types(direct, ctx, root, &mut projected);
    let bound: BTreeMap<_, _> = direct
        .ext
        .js
        .as_ref()
        .map(|js| js.calls.as_slice())
        .unwrap_or_default()
        .iter()
        .map(|call| ((call.call.byte_start, call.call.byte_end), call))
        .collect();
    for (func, function) in direct.functions.iter_enumerated() {
        let constant = |arg: &ValueIdx| match &function.values[*arg].inst {
            Inst::Const(Literal::Str(v)) => Some(v.as_str()),
            _ => None,
        };
        let mut owners: BTreeMap<ValueIdx, String> = BTreeMap::new();
        let mut options: BTreeMap<ValueIdx, String> = BTreeMap::new();
        for (id, data) in function.values.iter_enumerated() {
            let Inst::Call {
                target,
                recv,
                args,
                kwargs,
            } = &data.inst
            else {
                continue;
            };
            let key = (data.span.byte_start, data.span.byte_end);
            if ctx
                .lexical
                .local
                .contains(&(key.0 as usize, key.1 as usize))
            {
                continue;
            }
            let binding = bound.get(&key).copied();
            let original = match target {
                CallTarget::Static(path) => Some(path.as_str()),
                CallTarget::Unknown { name, .. } => Some(name.as_str()),
                _ => None,
            };
            let spelling = binding.map(|b| b.name.as_str()).or(original);
            let typed = recv.and_then(|v| owners.get(&v)).and_then(|owner| {
                let method = spelling?.rsplit('.').next()?;
                Some(format!("{owner}.{method}"))
            });
            let imported = binding.and_then(|b| {
                resolve_imported_symbol(
                    direct,
                    ctx,
                    b,
                    data.span.byte_start as usize,
                    imports_changed,
                )
            });
            let Some(mut symbol) = typed
                .or(imported)
                .or_else(|| resolve_annotation_symbol(ctx, root, binding, key, recv.is_some()))
                .or_else(|| match target {
                    CallTarget::Static(path) => Some(ctx.resolve_js_callee_symbol(path.as_str())),
                    CallTarget::Dynamic(v) => owners.get(v).cloned(),
                    _ => None,
                })
            else {
                continue;
            };
            let factory = args.first().and_then(|v| options.get(v)).cloned();
            if let Some(owner) = resolver.factory_option(&symbol) {
                options.insert(id, owner);
            }
            if !ctx.is_external(&symbol) {
                let method = symbol.rsplit('.').next().unwrap_or(&symbol);
                if let Some(replacement) = resolver.operation_target(
                    method,
                    args.get(1).and_then(constant),
                    factory.as_deref(),
                ) {
                    symbol = replacement.to_owned();
                }
            }
            let arg = args.first().and_then(constant);
            let loader = if matches!(symbol.as_str(), "require" | "import") {
                arg.map(|s| ctx.resolve_js_module_specifier(s))
                    .filter(|s| ctx.is_external(s))
                    .or_else(|| resolver.path_target(owners.get(args.first()?)?))
            } else {
                resolver.load_target(ctx.file, &symbol, arg, &|name| {
                    kwargs
                        .iter()
                        .find(|(k, _)| k == name)
                        .and_then(|(_, v)| constant(v))
                        .map(str::to_owned)
                })
            };
            if let Some(owner) = loader.or_else(|| infer_js_return_type(&symbol, ctx.kb_data, None))
            {
                owners.insert(id, owner);
            }
            let proposed = ctx.call_target(&symbol);
            if proposed != *target {
                let module = projected.get_or_insert_with(|| direct.clone());
                if let Inst::Call { target, .. } = &mut module.functions[func].values[id].inst {
                    *target = proposed;
                }
            }
        }
    }
    projected
}
