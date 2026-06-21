// Breadcrumb: crates/qlens-frontend-python/src/lower/fn_ctx.rs — Function-scoped SSA state, type narrowing, and statement lowering for Python.
//! Function-scoped SSA state, type narrowing, and statement lowering for Python.

use qlens_frontend_common::{
    lowering::{get_or_alloc_var, ts_node_span, BlockCursor, LoopTargets},
    FrontendError,
};
use std::collections::{BTreeMap, BTreeSet};

use qlens_core::Span;
use qlens_ir::{
    BlockIdx, CallableMethodKind, FieldName, Inst, Literal, OpaqueKind, ParamKind, SwitchCase,
    TypeRef, ValueIdx, VarKey,
};
use tree_sitter::Node;

use super::*;

/// Control-flow and flow-state inputs for completing a Python loop `else:` and exit block.
pub(super) struct LoopExit<'a, 't> {
    alt: Option<Node<'t>>,
    else_b: Option<BlockIdx>,
    after_b: BlockIdx,
    entry_state: &'a BranchFlowState,
    header_exit_state: &'a BranchFlowState,
    popped_loop: Option<LoopState>,
}

/// Summary of `self.<field>` stores observed while lowering a method or class body.
pub(super) struct LoweredClassFieldSummary {
    /// Single unambiguous field types (`None` if conflicting or untyped).
    pub(super) field_stores: BTreeMap<String, Option<String>>,
    /// Accumulated non-primitive candidate types per field.
    pub(super) field_type_sets: BTreeMap<String, Vec<String>>,
    /// Fields assigned polymorphic loaders or untyped formal parameters.
    pub(super) untyped_fields: BTreeSet<String>,
}

/// Extracted Python formal parameter metadata prior to `qIR` emission.
pub(super) struct ExtractedPythonParam<'a> {
    /// Formal parameter name in source.
    pub(super) name: String,
    /// Optional parameter type annotation.
    pub(super) ty: Option<TypeRef>,
    /// Expanded canonical member types resolved from type annotations and aliases.
    pub(super) type_union: Vec<String>,
    /// Optional default expression node containing a call to evaluate at function entry.
    pub(super) default_expr: Option<Node<'a>>,
    /// Source span of the parameter declaration.
    pub(super) span: Span,
    /// Python 3 binding mode (`PositionalOnly`, `PositionalOrKeyword`, or `KeywordOnly`).
    pub(super) kind: ParamKind,
    /// Zero-based positional slot among non-keyword-only parameters, or `None` for `KeywordOnly`.
    pub(super) pos_slot: Option<usize>,
}

/// Active loop targets (`targets` for CFG jumps and exit flow states at `break`).
#[derive(Clone)]
pub(super) struct LoopState {
    pub(super) targets: LoopTargets,
    pub(super) break_states: Vec<BranchFlowState>,
}

/// Function-scoped multi-block SSA statement and expression lowering context.
pub(super) struct FnLowerCtx<'a, 'b> {
    pub(super) file_ctx: &'b mut FileLowerCtx<'a>,
    pub(super) cursor: BlockCursor<'a>,
    pub(super) fn_sym: String,
    pub(super) class_prefix: Option<String>,
    /// Stripped leading receiver parameter name (`"self"` or `"cls"`) for class/instance methods.
    pub(super) implicit_receiver: Option<String>,
    pub(super) vars: BTreeMap<String, VarKey>,
    pub(super) next_var_id: u32,
    pub(super) loops: Vec<LoopState>,
    pub(super) string_values: BTreeSet<ValueIdx>,
    /// Only dictionary entries currently being unpacked into a call, keyed by syntax node.
    pub(super) keyword_values: BTreeMap<usize, Option<ValueIdx>>,
    /// SSA identities supplied by the caller rather than a module import.
    pub(super) parameter_values: BTreeSet<ValueIdx>,
    /// Untyped call results whose original expression cannot name a static receiver.
    pub(super) runtime_dispatch_results: BTreeSet<ValueIdx>,
    /// Local variables originally bound to formal parameters at function entry.
    pub(super) parameter_vars: BTreeSet<VarKey>,
    /// Parameter-derived variables that received a conditional fallback write across branches.
    pub(super) conditional_param_fallbacks: BTreeSet<VarKey>,
    /// Flow-sensitive finite candidate types tracked per variable in the active block.
    pub(super) var_type_sets: BTreeMap<VarKey, Vec<String>>,
    /// Local variables written on the current branch or bound as parameters at entry.
    pub(super) assigned_vars: BTreeSet<VarKey>,
    /// SSA values created directly from Python `None` literals.
    pub(super) none_literal_values: BTreeSet<ValueIdx>,
    /// Active block variables whose current SSA value was assigned `None`.
    pub(super) none_literal_vars: BTreeSet<VarKey>,
    /// Candidate types retained for variables assigned a domain type in some branches and `None` in others.
    pub(super) nullable_var_types: BTreeMap<VarKey, Vec<String>>,
    /// Finite candidate types tracked per lowered SSA value.
    pub(super) val_type_sets: BTreeMap<ValueIdx, Vec<String>>,
    /// Deserializer result values (`load_pem_private_key`, etc.) eligible for argument-guided narrowing.
    pub(super) polymorphic_loader_vals: BTreeMap<ValueIdx, PolymorphicKeyKind>,
    /// Active variable loader origin tracked across blocks.
    pub(super) polymorphic_loader_vars: BTreeMap<VarKey, PolymorphicKeyKind>,
    /// `getattr(<selector_mod>, name)` wrapper values carrying the selector argument.
    pub(super) selector_arg_values: BTreeSet<ValueIdx>,
    /// Active variable `getattr(<selector_mod>, name)` origins tracked across CFG blocks.
    pub(super) selector_arg_vars: BTreeSet<VarKey>,
    /// Conservative non-null `self.<field>` assignment types observed in this function.
    pub(super) class_field_stores: BTreeMap<String, Option<String>>,
    /// Union of non-empty `self.<field>` candidate API types observed in this function.
    pub(super) class_field_type_sets: BTreeMap<String, Vec<String>>,
    /// Field names written with polymorphic loaders or untyped formal parameters in this function.
    pub(super) class_field_untyped_writes: BTreeSet<String>,
    /// Class-level `self.<field>` factory references resolved for the enclosing class hierarchy.
    pub(super) class_hash_fields: BTreeMap<String, FactoryRef>,
    /// Class-level `self.<dict>` hash factory dict names resolved for the enclosing class hierarchy.
    pub(super) class_hash_dicts: BTreeSet<String>,
    /// Class-level `self.<dict>` safe descriptor/non-op callable dict slots across ancestors.
    pub(super) class_callable_dicts: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    /// Unambiguous `self.<field>` streaming cipher roles (`Encryptor`/`Decryptor`) on the enclosing class.
    pub(super) class_stream_fields: BTreeMap<String, String>,
    /// Class-level non-primitive `self.<field>` candidate types resolved for the enclosing class.
    pub(super) class_type_fields: BTreeMap<String, Vec<String>>,
    /// Class-level `self.<field>` names written with polymorphic loaders or untyped parameters.
    pub(super) class_untyped_fields: BTreeSet<String>,
    /// Flow-sensitive `self.<field>` candidate type overrides narrowed by `isinstance`.
    pub(super) self_field_overrides: BTreeMap<String, Vec<String>>,
    /// Local variable names in this function that invoke 0-arg `.digest()` or `.hexdigest()`.
    pub(super) vars_with_digest_call: BTreeSet<String>,
    /// Active block factory variable origins (`alg = factory`, `_factory_map[x]`, etc.).
    pub(super) factory_vars: BTreeMap<VarKey, FactoryRef>,
    /// Function-wide monotonic summary of factory writes per variable (`None` if overwritten with non-factory).
    pub(super) fn_factory_writes: BTreeMap<VarKey, Option<FactoryRef>>,
    /// Flow-sensitive safe KB descriptor/non-op callable candidates bound to local variables.
    pub(super) var_kb_callables: BTreeMap<VarKey, Vec<String>>,
    /// Flow-sensitive nested callable dict slots (`info = self._cipher_info[name]`) bound to locals.
    pub(super) var_dict_slots: BTreeMap<VarKey, BTreeMap<String, Vec<String>>>,
    /// Candidate non-primitive types observed at each `return` statement in this function.
    pub(super) returned_val_types: Vec<Option<Vec<String>>>,
}

impl<'a, 'b> FnLowerCtx<'a, 'b> {
    /// Looks up the [`VarKey`] of an already-defined local variable.
    pub(super) fn lookup_var(&self, name: &str) -> Option<VarKey> {
        self.vars.get(name).copied()
    }

    /// Captures the active block's flow-sensitive variable type and loader origin maps.
    pub(super) fn capture_flow_state(&self) -> BranchFlowState {
        BranchFlowState {
            var_type_sets: self.var_type_sets.clone(),
            assigned_vars: self.assigned_vars.clone(),
            none_literal_vars: self.none_literal_vars.clone(),
            nullable_var_types: self.nullable_var_types.clone(),
            polymorphic_loader_vars: self.polymorphic_loader_vars.clone(),
            selector_arg_vars: self.selector_arg_vars.clone(),
            conditional_param_fallbacks: self.conditional_param_fallbacks.clone(),
            factory_vars: self.factory_vars.clone(),
            var_kb_callables: self.var_kb_callables.clone(),
            var_dict_slots: self.var_dict_slots.clone(),
            self_field_overrides: self.self_field_overrides.clone(),
        }
    }

    /// Restores flow-sensitive variable type and loader origin maps from a branch snapshot.
    pub(super) fn restore_flow_state(&mut self, state: &BranchFlowState) {
        self.var_type_sets.clone_from(&state.var_type_sets);
        self.assigned_vars.clone_from(&state.assigned_vars);
        self.none_literal_vars.clone_from(&state.none_literal_vars);
        self.nullable_var_types
            .clone_from(&state.nullable_var_types);
        self.polymorphic_loader_vars
            .clone_from(&state.polymorphic_loader_vars);
        self.selector_arg_vars.clone_from(&state.selector_arg_vars);
        self.conditional_param_fallbacks
            .clone_from(&state.conditional_param_fallbacks);
        self.factory_vars.clone_from(&state.factory_vars);
        self.var_kb_callables.clone_from(&state.var_kb_callables);
        self.var_dict_slots.clone_from(&state.var_dict_slots);
        self.self_field_overrides
            .clone_from(&state.self_field_overrides);
    }

    /// Resolves candidate non-primitive types for a CST expression without lowering it.
    pub(super) fn resolve_expr_types_readonly(&self, mut node: Node<'a>) -> Vec<String> {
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
        match node.kind() {
            "identifier" => {
                let ident = self.file_ctx.src[node.byte_range()].trim();
                self.lookup_var(ident)
                    .and_then(|vk| self.var_type_sets.get(&vk))
                    .cloned()
                    .unwrap_or_default()
            }
            "attribute" => self.resolve_attribute_field_types(node),
            _ => Vec::new(),
        }
    }

    /// Resolves candidate KB types for an attribute read (`self.field`, `@property`, or `obj.field`).
    pub(super) fn resolve_attribute_field_types(&self, node: Node<'a>) -> Vec<String> {
        let (Some(obj), Some(attr)) = (
            node.child_by_field_name("object"),
            node.child_by_field_name("attribute"),
        ) else {
            return Vec::new();
        };
        let field_name = self.file_ctx.src[attr.byte_range()].trim();
        if field_name.is_empty() {
            return Vec::new();
        }
        if obj.kind() == "identifier" {
            let obj_ident = self.file_ctx.src[obj.byte_range()].trim();
            if self.implicit_receiver.as_deref() == Some(obj_ident) {
                if let Some(narrowed) = self.self_field_overrides.get(field_name) {
                    return narrowed.clone();
                }
                if self.class_untyped_fields.contains(field_name) {
                    return Vec::new();
                }
                let mut out = self
                    .class_type_fields
                    .get(field_name)
                    .cloned()
                    .unwrap_or_default();
                if let Some(cls) = self.class_prefix.as_deref() {
                    let stem = format!("{cls}.{field_name}");
                    if let Some(prop_tys) = self.file_ctx.fn_return_types.get(&stem) {
                        for ty in prop_tys {
                            if !out.contains(ty) {
                                out.push(ty.clone());
                            }
                        }
                    }
                }
                return out;
            }
        }
        let obj_tys = self.resolve_expr_types_readonly(obj);
        if obj_tys.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(hints) = self.file_ctx.kb_hints {
            for oty in &obj_tys {
                if let Some(ft) = hints
                    .type_field_types
                    .get(&(oty.clone(), field_name.to_owned()))
                {
                    if !out.contains(ft) {
                        out.push(ft.clone());
                    }
                }
                let short_owner = oty.rsplit('.').next().unwrap_or(oty.as_str());
                let stem = format!("{short_owner}.{field_name}");
                if let Some(prop_tys) = self.file_ctx.fn_return_types.get(&stem) {
                    for ty in prop_tys {
                        if !out.contains(ty) {
                            out.push(ty.clone());
                        }
                    }
                }
            }
        }
        out
    }

    /// Emits an `Inst::Cast` narrowing `vk` to `ty_name` in `self.cursor.cur_block`, preserving SSA properties.
    pub(super) fn emit_var_cast(&mut self, vk: VarKey, ty_name: &str, span: Span) {
        let cur_val = self.cursor.read_var(vk);
        let cast_val = self.cursor.builder.emit(
            Inst::Cast {
                value: cur_val,
                ty: TypeRef::new(ty_name),
            },
            span,
        );
        if self.parameter_values.contains(&cur_val) {
            self.parameter_values.insert(cast_val);
        }
        if let Some(&loader_kind) = self.polymorphic_loader_vals.get(&cur_val) {
            self.polymorphic_loader_vals.insert(cast_val, loader_kind);
        }
        self.val_type_sets
            .insert(cast_val, vec![ty_name.to_owned()]);
        self.cursor.write_var(vk, cast_val);
    }

    /// Resolves candidate non-primitive types for a CST expression and its lowered SSA value.
    pub(super) fn node_type_set(&self, mut node: Node<'a>, val: ValueIdx) -> Vec<String> {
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
        if node.kind() == "identifier" {
            let ident = self.file_ctx.src[node.byte_range()].trim();
            if let Some(vk) = self.lookup_var(ident) {
                if let Some(tys) = self.var_type_sets.get(&vk) {
                    return tys.clone();
                }
            }
        }
        if let Some(tys) = self.val_type_sets.get(&val) {
            return tys.clone();
        }
        if node.kind() == "attribute" {
            return self.resolve_attribute_field_types(node);
        }
        Vec::new()
    }

    /// Merges surviving branch-exit flow states into `self.cursor.cur_block` and casts multi-branch singletons.
    pub(super) fn merge_surviving_flow_states(
        &mut self,
        entry: &BranchFlowState,
        surviving: &[BranchFlowState],
        span: Span,
    ) {
        if surviving.is_empty() {
            self.restore_flow_state(entry);
            return;
        }
        if surviving.len() == 1 {
            self.restore_flow_state(&surviving[0]);
            return;
        }
        let loader_refs: Vec<&BTreeMap<VarKey, PolymorphicKeyKind>> = surviving
            .iter()
            .map(|s| &s.polymorphic_loader_vars)
            .collect();
        let selector_refs: Vec<&BTreeSet<VarKey>> =
            surviving.iter().map(|s| &s.selector_arg_vars).collect();
        let merged_types = merge_branch_var_type_sets(surviving, self.file_ctx.kb_hints);
        let (merged_none_vars, merged_nullable_types) = merge_nullable_var_types(surviving);
        self.polymorphic_loader_vars = merge_polymorphic_loader_vars(&loader_refs);
        self.selector_arg_vars = merge_selector_arg_vars(&selector_refs);
        self.conditional_param_fallbacks = surviving
            .iter()
            .flat_map(|s| s.conditional_param_fallbacks.iter().copied())
            .collect();
        self.factory_vars = merge_factory_vars(surviving);
        self.var_type_sets = merged_types.clone();
        self.assigned_vars = surviving
            .first()
            .map(|first| {
                first
                    .assigned_vars
                    .iter()
                    .copied()
                    .filter(|vk| surviving.iter().all(|s| s.assigned_vars.contains(vk)))
                    .collect::<BTreeSet<VarKey>>()
            })
            .unwrap_or_default();
        self.assigned_vars.extend(merged_types.keys().copied());
        self.none_literal_vars = merged_none_vars;
        self.nullable_var_types = merged_nullable_types;
        self.self_field_overrides = surviving
            .first()
            .map(|first| {
                first
                    .self_field_overrides
                    .iter()
                    .filter_map(|(k, v)| {
                        let mut union = v.clone();
                        for other in &surviving[1..] {
                            let otys = other.self_field_overrides.get(k)?;
                            for ty in otys {
                                if !union.contains(ty) {
                                    union.push(ty.clone());
                                }
                            }
                        }
                        Some((k.clone(), union))
                    })
                    .collect()
            })
            .unwrap_or_default();
        self.var_kb_callables = merge_var_type_sets(
            &surviving
                .iter()
                .map(|s| &s.var_kb_callables)
                .collect::<Vec<_>>(),
        );
        self.var_dict_slots = merge_var_dict_slots(
            &surviving
                .iter()
                .map(|s| &s.var_dict_slots)
                .collect::<Vec<_>>(),
        );

        for (vk, tys) in merged_types {
            if tys.len() == 1 && entry.var_type_sets.get(&vk) != Some(&tys) {
                self.emit_var_cast(vk, &tys[0], span);
            }
        }
    }

    /// Captures SSA values for all formal parameter variables prior to entering a multi-branch statement.
    pub(super) fn capture_param_vals(&mut self) -> Vec<(VarKey, ValueIdx)> {
        let keys: Vec<VarKey> = self.parameter_vars.iter().copied().collect();
        keys.into_iter()
            .filter_map(|vk| {
                let val = self.cursor.read_var(vk);
                self.parameter_values.contains(&val).then_some((vk, val))
            })
            .collect()
    }

    /// Marks formal parameter variables that merged a caller parameter with a conditional fallback write.
    pub(super) fn record_conditional_param_fallbacks(
        &mut self,
        pre_vals: &[(VarKey, ValueIdx)],
        surviving_count: usize,
    ) {
        if surviving_count <= 1 {
            return;
        }
        for &(vk, pre_val) in pre_vals {
            let post_val = self.cursor.read_var(vk);
            if post_val != pre_val {
                self.conditional_param_fallbacks.insert(vk);
            }
        }
    }

    /// Parses `(not) isinstance(var_ident, Type | (T1, T2))` into canonical candidate types for narrowing.
    pub(super) fn extract_isinstance_narrowing(
        &self,
        mut cond_node: Node<'a>,
    ) -> Option<IsinstanceCondition> {
        let mut negated = false;
        loop {
            match cond_node.kind() {
                "parenthesized_expression" => {
                    let mut cur = cond_node.walk();
                    cond_node = cond_node
                        .named_children(&mut cur)
                        .find(|c| c.kind() != "comment")?;
                }
                "not_operator" => {
                    negated = !negated;
                    cond_node = cond_node.child_by_field_name("argument")?;
                }
                _ => break,
            }
        }
        if cond_node.kind() != "call" {
            return None;
        }
        let fn_node = cond_node.child_by_field_name("function")?;
        if self.file_ctx.src[fn_node.byte_range()].trim() != "isinstance" {
            return None;
        }
        let args_node = cond_node.child_by_field_name("arguments")?;
        let mut cur = args_node.walk();
        let args: Vec<Node<'a>> = args_node
            .named_children(&mut cur)
            .filter(|c| c.kind() != "comment")
            .collect();
        if args.len() < 2 {
            return None;
        }
        let (var_name, self_field) = match args[0].kind() {
            "identifier" => {
                let name = self.file_ctx.src[args[0].byte_range()].trim().to_owned();
                if name.is_empty() || name == "_" {
                    return None;
                }
                (name, None)
            }
            "attribute" => {
                let obj = args[0]
                    .child_by_field_name("object")
                    .filter(|n| n.kind() == "identifier")?;
                let attr = args[0].child_by_field_name("attribute")?;
                let obj_ident = self.file_ctx.src[obj.byte_range()].trim();
                let field_name = self.file_ctx.src[attr.byte_range()].trim();
                if self.implicit_receiver.as_deref() != Some(obj_ident) || field_name.is_empty() {
                    return None;
                }
                (String::new(), Some(field_name.to_owned()))
            }
            _ => return None,
        };
        let mut spec = args[1];
        while spec.kind() == "parenthesized_expression" {
            let mut scur = spec.walk();
            let Some(inner) = spec
                .named_children(&mut scur)
                .find(|c| c.kind() != "comment")
            else {
                break;
            };
            spec = inner;
        }
        let mut types = Vec::new();
        if spec.kind() == "tuple" {
            let mut tcur = spec.walk();
            for elem in spec
                .named_children(&mut tcur)
                .filter(|c| c.kind() != "comment")
            {
                let norm = normalize_type_expr(&self.file_ctx.src[elem.byte_range()]);
                for resolved in self.file_ctx.resolve_type_union(&norm) {
                    if !types.contains(&resolved) {
                        types.push(resolved);
                    }
                }
            }
        } else {
            let norm = normalize_type_expr(&self.file_ctx.src[spec.byte_range()]);
            for resolved in self.file_ctx.resolve_type_union(&norm) {
                if !types.contains(&resolved) {
                    types.push(resolved);
                }
            }
        }
        if types.is_empty() {
            return None;
        }
        Some(IsinstanceCondition {
            var_name,
            self_field,
            types,
            negated,
        })
    }

    /// Applies positive or complement `isinstance` narrowing on `cond.var_name` or `self.<field>` inside the current branch.
    pub(super) fn apply_branch_narrowing(
        &mut self,
        cond: &IsinstanceCondition,
        take_true_branch: bool,
        span: Span,
    ) {
        let is_positive = take_true_branch ^ cond.negated;
        if let Some(ref field) = cond.self_field {
            let existing = self
                .self_field_overrides
                .get(field)
                .or_else(|| self.class_type_fields.get(field))
                .cloned();
            if is_positive {
                let candidate = intersect_or_set_types(existing.as_deref(), &cond.types);
                let filtered = filter_non_primitive_types(&candidate);
                if !filtered.is_empty() {
                    self.self_field_overrides.insert(field.clone(), filtered);
                }
            } else if let Some(prev) = existing {
                let remaining = subtract_types(&prev, &cond.types);
                let filtered = filter_non_primitive_types(&remaining);
                if !filtered.is_empty() {
                    self.self_field_overrides.insert(field.clone(), filtered);
                }
            }
            return;
        }
        let Some(vk) = self.lookup_var(&cond.var_name) else {
            return;
        };
        let existing = self.var_type_sets.get(&vk).cloned();
        if is_positive {
            let candidate = intersect_or_set_types(existing.as_deref(), &cond.types);
            let filtered = filter_non_primitive_types(&candidate);
            if filtered.is_empty() {
                self.var_type_sets.remove(&vk);
                self.polymorphic_loader_vars.remove(&vk);
                return;
            }
            self.var_type_sets.insert(vk, filtered.clone());
            if filtered.len() == 1 {
                self.emit_var_cast(vk, &filtered[0], span);
            }
        } else if let Some(prev) = existing {
            let remaining = subtract_types(&prev, &cond.types);
            let filtered = filter_non_primitive_types(&remaining);
            if filtered.is_empty() {
                self.var_type_sets.remove(&vk);
                self.polymorphic_loader_vars.remove(&vk);
                return;
            }
            self.var_type_sets.insert(vk, filtered.clone());
            if filtered.len() == 1 {
                self.emit_var_cast(vk, &filtered[0], span);
            }
        }
    }

    /// Parses `(not) var is (not) None`, `var ==/!= None`, or truthy `var` guards on nullable variables.
    pub(super) fn extract_non_null_var_narrowing(
        &self,
        mut cond_node: Node<'a>,
    ) -> Option<(String, bool)> {
        let mut negated = false;
        loop {
            match cond_node.kind() {
                "parenthesized_expression" => {
                    let mut cur = cond_node.walk();
                    cond_node = cond_node
                        .named_children(&mut cur)
                        .find(|c| c.kind() != "comment")?;
                }
                "not_operator" => {
                    negated = !negated;
                    cond_node = cond_node.child_by_field_name("argument")?;
                }
                _ => break,
            }
        }
        if cond_node.kind() == "identifier" {
            let var_name = self.file_ctx.src[cond_node.byte_range()].trim();
            if !var_name.is_empty()
                && self
                    .lookup_var(var_name)
                    .is_some_and(|vk| self.nullable_var_types.contains_key(&vk))
            {
                return Some((var_name.to_owned(), !negated));
            }
            return None;
        }
        if cond_node.kind() != "comparison_operator" || cond_node.named_child_count() != 2 {
            return None;
        }
        let left = cond_node.named_child(0)?;
        let right = cond_node.named_child(1)?;
        let ident_node = if left.kind() == "identifier" && right.kind() == "none" {
            left
        } else if right.kind() == "identifier" && left.kind() == "none" {
            right
        } else {
            return None;
        };
        let var_name = self.file_ctx.src[ident_node.byte_range()].trim();
        if var_name.is_empty() || var_name == "_" {
            return None;
        }
        let op = cond_node
            .child_by_field_name("operators")
            .map(|n| n.kind())
            .or_else(|| {
                let text = &self.file_ctx.src[cond_node.byte_range()];
                if text.contains("is not") {
                    Some("is not")
                } else if text.contains("is") {
                    Some("is")
                } else if text.contains("!=") {
                    Some("!=")
                } else if text.contains("==") {
                    Some("==")
                } else {
                    None
                }
            })?;
        let is_non_null = match op {
            "is not" | "!=" => true,
            "is" | "==" => false,
            _ => return None,
        };
        Some((var_name.to_owned(), is_non_null ^ negated))
    }

    /// Promotes nullable branch types into `var_type_sets` when guarded by `is not None`, or clears them on `is None`.
    pub(super) fn apply_non_null_narrowing(
        &mut self,
        var_name: &str,
        keep_non_null: bool,
        span: Span,
    ) {
        let Some(vk) = self.lookup_var(var_name) else {
            return;
        };
        if keep_non_null {
            self.none_literal_vars.remove(&vk);
            if self.var_type_sets.get(&vk).is_none_or(Vec::is_empty) {
                if let Some(tys) = self.nullable_var_types.remove(&vk) {
                    if !tys.is_empty() {
                        self.var_type_sets.insert(vk, tys.clone());
                        if tys.len() == 1 {
                            self.emit_var_cast(vk, &tys[0], span);
                        }
                    }
                }
            }
        } else {
            self.var_type_sets.remove(&vk);
            self.nullable_var_types.remove(&vk);
            self.none_literal_vars.insert(vk);
        }
    }

    /// Lowers a single Python statement or compound control-flow clause.
    pub(super) fn lower_stmt(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        if self.cursor.terminated
            && !matches!(
                node.kind(),
                "function_definition" | "class_definition" | "decorated_definition"
            )
        {
            return Ok(());
        }

        match node.kind() {
            "import_statement"
            | "import_from_statement"
            | "future_import_statement"
            | "comment"
            | "pass_statement"
            | "global_statement"
            | "nonlocal_statement"
            | "type_alias_statement" => {}
            "break_statement" => {
                let flow_state = self.capture_flow_state();
                if let Some(loop_t) = self.loops.last_mut() {
                    let target = loop_t.targets.break_block;
                    loop_t.break_states.push(flow_state);
                    self.cursor.terminate_jump(target);
                }
            }
            "continue_statement" => {
                if let Some(target) = self.loops.last().map(|l| l.targets.continue_block) {
                    self.cursor.terminate_jump(target);
                }
            }
            "function_definition" => {
                let prefix = self.fn_sym.clone();
                let _ = self.file_ctx.lower_function(
                    node,
                    Some(&prefix),
                    CallableMethodKind::FreeFunction,
                )?;
            }
            "class_definition" => {
                let cls_prefix = self.class_prefix.clone();
                self.file_ctx.lower_class(node, cls_prefix.as_deref())?;
            }
            "decorated_definition" => {
                if let Some(def) = node.child_by_field_name("definition") {
                    self.lower_stmt(def)?;
                }
            }
            "return_statement" => {
                let mut cur = node.walk();
                let mut last_val = None;
                let mut last_node = None;
                for child in node.named_children(&mut cur) {
                    if child.kind() != "comment" {
                        last_val = Some(self.lower_expr(child)?);
                        last_node = Some(child);
                    }
                }
                let ret_tys = match (last_node, last_val) {
                    (Some(rn), Some(rv)) => {
                        if unwrap_python_parens(rn).kind() == "none"
                            || self.none_literal_values.contains(&rv)
                        {
                            Some(Vec::new())
                        } else {
                            let tys = filter_non_primitive_types(&self.node_type_set(rn, rv));
                            (!tys.is_empty()).then_some(tys)
                        }
                    }
                    _ => None,
                };
                self.returned_val_types.push(ret_tys);
                self.cursor.terminate_return(last_val);
            }
            "raise_statement" => {
                let span = ts_node_span(node, self.file_ctx.file_sym);
                let mut cur = node.walk();
                let mut exc_val = None;
                for child in node.named_children(&mut cur) {
                    if child.kind() != "comment" {
                        let v = self.lower_expr(child)?;
                        if exc_val.is_none() {
                            exc_val = Some(v);
                        }
                    }
                }
                let thrown = exc_val
                    .unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span));
                self.cursor.terminate_throw(thrown);
            }
            "assert_statement" => {
                let span = ts_node_span(node, self.file_ctx.file_sym);
                let mut cur = node.walk();
                let children: Vec<Node<'a>> = node
                    .named_children(&mut cur)
                    .filter(|c| c.kind() != "comment")
                    .collect();
                for &child in &children {
                    let _ = self.lower_expr(child)?;
                }
                if let Some(&first) = children.first() {
                    if let Some(cond) = self.extract_isinstance_narrowing(first) {
                        self.apply_branch_narrowing(&cond, true, span);
                    }
                    if let Some((var_name, keep_non_null)) =
                        self.extract_non_null_var_narrowing(first)
                    {
                        self.apply_non_null_narrowing(&var_name, keep_non_null, span);
                    }
                }
            }
            "yield" | "expression_statement" | "delete_statement" => {
                let mut cur = node.walk();
                for child in node.named_children(&mut cur) {
                    let _ = self.lower_expr(child)?;
                }
            }
            "assignment" | "augmented_assignment" => {
                let _ = self.lower_assignment(node)?;
            }
            "if_statement" => {
                self.lower_if_stmt(node)?;
            }
            "match_statement" => {
                self.lower_match_stmt(node)?;
            }
            "while_statement" => {
                self.lower_while_stmt(node)?;
            }
            "for_statement" => {
                self.lower_for_stmt(node)?;
            }
            "try_statement" => {
                self.lower_try_stmt(node)?;
            }
            "with_statement" => {
                self.lower_with_stmt(node)?;
            }
            "block" => {
                let mut cur = node.walk();
                for child in node.named_children(&mut cur) {
                    self.lower_stmt(child)?;
                }
            }
            _ => {
                let _ = self.lower_expr(node)?;
            }
        }
        Ok(())
    }

    /// Lowers a Python `if_statement` (including `elif_clause`s and `else_clause`) into multi-block SSA CFG.
    pub(super) fn lower_if_stmt(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let cond_node = node.child_by_field_name("condition");
        let cond_val = match cond_node {
            Some(c) => self.lower_expr(c)?,
            None => self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bool(true)), span),
        };
        let narrowing = cond_node.and_then(|c| self.extract_isinstance_narrowing(c));
        let non_null_narrowing = cond_node.and_then(|c| self.extract_non_null_var_narrowing(c));
        let pre_if_param_vals = self.capture_param_vals();
        let entry_state = self.capture_flow_state();
        let mut neg_state = entry_state.clone();
        let mut prev_narrowing = narrowing.clone();
        let mut prev_non_null = non_null_narrowing.clone();
        let mut surviving_states = Vec::new();

        let mut elif_clauses = Vec::new();
        let mut else_clause = None;
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "elif_clause" => elif_clauses.push(child),
                "else_clause" => else_clause = Some(child),
                _ => {}
            }
        }

        let then_b = self.cursor.builder.new_block();
        let mut next_b = self.cursor.builder.new_block();
        let merge_b = self.cursor.builder.new_block();
        let mut merge_has_pred = false;

        let cond_span = cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
        self.cursor
            .terminate_branch(cond_val, cond_span, then_b, next_b);

        self.cursor.switch_to(then_b);
        self.cursor.builder.seal_block(then_b);
        self.restore_flow_state(&entry_state);
        if let Some(ref cond) = narrowing {
            self.apply_branch_narrowing(cond, true, span);
        }
        if let Some((ref var_name, keep_non_null)) = non_null_narrowing {
            self.apply_non_null_narrowing(var_name, keep_non_null, span);
        }
        if let Some(conseq) = node.child_by_field_name("consequence") {
            self.lower_stmt(conseq)?;
        }
        if !self.cursor.terminated {
            surviving_states.push(self.capture_flow_state());
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }

        for elif in elif_clauses {
            self.cursor.switch_to(next_b);
            self.cursor.builder.seal_block(next_b);
            let elif_span = ts_node_span(elif, self.file_ctx.file_sym);
            self.restore_flow_state(&neg_state);
            if let Some(ref prev_cond) = prev_narrowing {
                self.apply_branch_narrowing(prev_cond, false, elif_span);
            }
            if let Some((ref var_name, keep_non_null)) = prev_non_null {
                self.apply_non_null_narrowing(var_name, !keep_non_null, elif_span);
            }
            let elif_cond_node = elif.child_by_field_name("condition");
            let elif_cond = match elif_cond_node {
                Some(c) => self.lower_expr(c)?,
                None => self
                    .cursor
                    .builder
                    .emit(Inst::Const(Literal::Bool(true)), elif_span),
            };
            let elif_narrowing = elif_cond_node.and_then(|c| self.extract_isinstance_narrowing(c));
            let elif_non_null = elif_cond_node.and_then(|c| self.extract_non_null_var_narrowing(c));
            let elif_entry = self.capture_flow_state();
            let elif_then_b = self.cursor.builder.new_block();
            let after_elif_b = self.cursor.builder.new_block();
            let elif_cond_span = elif_cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
            self.cursor
                .terminate_branch(elif_cond, elif_cond_span, elif_then_b, after_elif_b);

            self.cursor.switch_to(elif_then_b);
            self.cursor.builder.seal_block(elif_then_b);
            self.restore_flow_state(&elif_entry);
            if let Some(ref cond) = elif_narrowing {
                self.apply_branch_narrowing(cond, true, elif_span);
            }
            if let Some((ref var_name, keep_non_null)) = elif_non_null {
                self.apply_non_null_narrowing(var_name, keep_non_null, elif_span);
            }
            if let Some(conseq) = elif.child_by_field_name("consequence") {
                self.lower_stmt(conseq)?;
            }
            if !self.cursor.terminated {
                surviving_states.push(self.capture_flow_state());
                self.cursor.terminate_jump(merge_b);
                merge_has_pred = true;
            }
            neg_state = elif_entry;
            prev_narrowing = elif_narrowing;
            prev_non_null = elif_non_null;
            next_b = after_elif_b;
        }

        self.cursor.switch_to(next_b);
        self.cursor.builder.seal_block(next_b);
        self.restore_flow_state(&neg_state);
        if let Some(ref prev_cond) = prev_narrowing {
            self.apply_branch_narrowing(prev_cond, false, span);
        }
        if let Some((ref var_name, keep_non_null)) = prev_non_null {
            self.apply_non_null_narrowing(var_name, !keep_non_null, span);
        }
        if let Some(els) = else_clause {
            if let Some(body) = els.child_by_field_name("body") {
                self.lower_stmt(body)?;
            }
        }
        if !self.cursor.terminated {
            surviving_states.push(self.capture_flow_state());
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }

        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        self.merge_surviving_flow_states(&entry_state, &surviving_states, span);
        self.record_conditional_param_fallbacks(&pre_if_param_vals, surviving_states.len());
        if !merge_has_pred {
            let cont_b = self.cursor.builder.new_block();
            self.cursor.terminate_jump(cont_b);
            self.cursor.builder.seal_block(cont_b);
            self.cursor.switch_to(cont_b);
            self.cursor.mark_terminated();
        }
        Ok(())
    }

    /// Lowers a Python `match_statement` (`match subject: case ...:`) into multi-block SSA CFG.
    pub(super) fn lower_match_stmt(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let subject_node = node.child_by_field_name("subject");
        let subject_span = subject_node.map(|s| ts_node_span(s, self.file_ctx.file_sym));
        let subject_val = match subject_node {
            Some(s) => self.lower_expr(s)?,
            None => self.cursor.builder.emit(Inst::Const(Literal::Null), span),
        };

        let mut cases = Vec::new();
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if child.kind() == "case_clause" {
                cases.push(child);
            } else if child.kind() == "block" {
                let mut bcur = child.walk();
                for bchild in child.named_children(&mut bcur) {
                    if bchild.kind() == "case_clause" {
                        cases.push(bchild);
                    }
                }
            }
        }

        if cases.is_empty() {
            return Ok(());
        }

        let has_guards = cases.iter().any(|case_node| {
            let mut ccur = case_node.walk();
            case_node.child_by_field_name("guard").is_some()
                || case_node
                    .named_children(&mut ccur)
                    .any(|c| c.kind() == "if_clause")
        });

        let merge_b = self.cursor.builder.new_block();
        let mut merge_has_pred = false;

        if !has_guards {
            let mut switch_cases = Vec::new();
            let mut case_bodies = Vec::new();
            let mut default_node = None;
            for case_node in &cases {
                let mut patterns = Vec::new();
                let mut ccur = case_node.walk();
                for cchild in case_node.named_children(&mut ccur) {
                    if cchild.kind() == "case_pattern" {
                        patterns.push(cchild);
                    }
                }
                let is_wildcard = default_node.is_none()
                    && patterns.len() == 1
                    && self.file_ctx.src[patterns[0].byte_range()].trim() == "_";
                if is_wildcard {
                    default_node = Some(*case_node);
                    continue;
                }
                let mut pat_vals = Vec::with_capacity(patterns.len());
                for pat in patterns {
                    pat_vals.push(self.lower_expr(pat)?);
                }
                let case_b = self.cursor.builder.new_block();
                switch_cases.push(SwitchCase {
                    values: pat_vals,
                    target: case_b,
                });
                case_bodies.push((case_b, *case_node));
            }
            let default_b = self.cursor.builder.new_block();
            self.cursor
                .terminate_switch(subject_val, subject_span, switch_cases, default_b);

            for (case_b, case_node) in case_bodies {
                self.cursor.switch_to(case_b);
                self.cursor.builder.seal_block(case_b);
                if let Some(conseq) = case_node.child_by_field_name("consequence") {
                    self.lower_stmt(conseq)?;
                }
                if !self.cursor.terminated {
                    self.cursor.terminate_jump(merge_b);
                    merge_has_pred = true;
                }
            }

            self.cursor.switch_to(default_b);
            self.cursor.builder.seal_block(default_b);
            if let Some(def_node) = default_node {
                if let Some(conseq) = def_node.child_by_field_name("consequence") {
                    self.lower_stmt(conseq)?;
                }
            }
            if !self.cursor.terminated {
                self.cursor.terminate_jump(merge_b);
                merge_has_pred = true;
            }
        } else {
            for (idx, case_node) in cases.iter().enumerate() {
                let case_span = ts_node_span(*case_node, self.file_ctx.file_sym);
                let is_last = idx + 1 == cases.len();
                let mut pat_span = case_span;
                let mut pat_vals = vec![subject_val];
                let mut ccur = case_node.walk();
                for cchild in case_node.named_children(&mut ccur) {
                    if cchild.kind() == "case_pattern" {
                        pat_span = ts_node_span(cchild, self.file_ctx.file_sym);
                        pat_vals.push(self.lower_expr(cchild)?);
                    }
                }
                let cond_val = self.cursor.builder.emit(
                    Inst::Opaque {
                        kind: OpaqueKind::MatchArm,
                        label: Some("match_case".to_owned()),
                        args: pat_vals,
                    },
                    pat_span,
                );
                let case_b = self.cursor.builder.new_block();
                let next_b = self.cursor.builder.new_block();
                self.cursor
                    .terminate_branch(cond_val, Some(pat_span), case_b, next_b);

                self.cursor.switch_to(case_b);
                self.cursor.builder.seal_block(case_b);
                if let Some(conseq) = case_node.child_by_field_name("consequence") {
                    self.lower_stmt(conseq)?;
                }
                if !self.cursor.terminated {
                    self.cursor.terminate_jump(merge_b);
                    merge_has_pred = true;
                }

                self.cursor.switch_to(next_b);
                self.cursor.builder.seal_block(next_b);
                if is_last && !self.cursor.terminated {
                    self.cursor.terminate_jump(merge_b);
                    merge_has_pred = true;
                }
            }
        }

        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        if !merge_has_pred {
            self.cursor.mark_terminated();
        }
        Ok(())
    }

    /// Lowers a Python `while_statement` into a multi-block SSA loop CFG.
    pub(super) fn lower_while_stmt(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let alt = node.child_by_field_name("alternative");
        let entry_state = self.capture_flow_state();
        let header_b = self.cursor.builder.new_block();
        let body_b = self.cursor.builder.new_block();
        let else_b = alt.map(|_| self.cursor.builder.new_block());
        let after_b = self.cursor.builder.new_block();

        self.cursor.terminate_jump(header_b);
        self.cursor.switch_to(header_b);

        let cond_node = node.child_by_field_name("condition");
        let cond_span = cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
        let cond_val = match cond_node {
            Some(c) => self.lower_expr(c)?,
            None => self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bool(true)), span),
        };
        let header_exit_state = self.capture_flow_state();
        self.cursor
            .terminate_branch(cond_val, cond_span, body_b, else_b.unwrap_or(after_b));

        self.loops.push(LoopState {
            targets: LoopTargets::new(header_b, after_b),
            break_states: Vec::new(),
        });

        self.cursor.switch_to(body_b);
        self.cursor.builder.seal_block(body_b);
        self.restore_flow_state(&header_exit_state);
        if let Some(body) = node.child_by_field_name("body") {
            self.lower_stmt(body)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(header_b);
        }

        let popped_loop = self.loops.pop();
        self.cursor.builder.seal_block(header_b);
        self.finish_loop_cfg(
            LoopExit {
                alt,
                else_b,
                after_b,
                entry_state: &entry_state,
                header_exit_state: &header_exit_state,
                popped_loop,
            },
            span,
        )
    }

    /// Lowers a Python `for_statement` into a multi-block SSA loop CFG.
    pub(super) fn lower_for_stmt(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let alt = node.child_by_field_name("alternative");
        let iter_val = match node.child_by_field_name("right") {
            Some(r) => self.lower_expr(r)?,
            None => self.cursor.builder.emit(Inst::Const(Literal::Null), span),
        };

        let entry_state = self.capture_flow_state();
        let header_b = self.cursor.builder.new_block();
        let body_b = self.cursor.builder.new_block();
        let else_b = alt.map(|_| self.cursor.builder.new_block());
        let after_b = self.cursor.builder.new_block();

        self.cursor.terminate_jump(header_b);
        self.cursor.switch_to(header_b);

        let item_val = self
            .cursor
            .builder
            .emit(Inst::IterNext { iter: iter_val }, span);
        if let Some(left) = node.child_by_field_name("left") {
            self.bind_target_pattern(left, item_val);
        }
        let header_exit_state = self.capture_flow_state();
        self.cursor
            .terminate_branch(item_val, Some(span), body_b, else_b.unwrap_or(after_b));

        self.loops.push(LoopState {
            targets: LoopTargets::new(header_b, after_b),
            break_states: Vec::new(),
        });

        self.cursor.switch_to(body_b);
        self.cursor.builder.seal_block(body_b);
        self.restore_flow_state(&header_exit_state);
        if let Some(body) = node.child_by_field_name("body") {
            self.lower_stmt(body)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(header_b);
        }

        let popped_loop = self.loops.pop();
        self.cursor.builder.seal_block(header_b);
        self.finish_loop_cfg(
            LoopExit {
                alt,
                else_b,
                after_b,
                entry_state: &entry_state,
                header_exit_state: &header_exit_state,
                popped_loop,
            },
            span,
        )
    }

    /// Completes loop `else:` handling and post-loop flow state merging shared by `while` and `for`.
    pub(super) fn finish_loop_cfg(
        &mut self,
        exit: LoopExit<'_, 'a>,
        span: Span,
    ) -> Result<(), FrontendError> {
        let LoopExit {
            alt,
            else_b,
            after_b,
            entry_state,
            header_exit_state,
            popped_loop,
        } = exit;
        if let (Some(alt_node), Some(else_blk)) = (alt, else_b) {
            self.cursor.switch_to(else_blk);
            self.cursor.builder.seal_block(else_blk);
            self.restore_flow_state(header_exit_state);
            self.lower_stmt(alt_node)?;
            let mut surviving = popped_loop.map(|l| l.break_states).unwrap_or_default();
            let mut after_has_pred = !surviving.is_empty();
            if !self.cursor.terminated {
                surviving.push(self.capture_flow_state());
                self.cursor.terminate_jump(after_b);
                after_has_pred = true;
            }
            self.cursor.builder.seal_block(after_b);
            self.cursor.switch_to(after_b);
            if after_has_pred {
                self.merge_surviving_flow_states(entry_state, &surviving, span);
            } else {
                self.cursor.terminate_return(None);
            }
        } else {
            self.cursor.builder.seal_block(after_b);
            self.cursor.switch_to(after_b);
            let mut surviving = vec![header_exit_state.clone()];
            if let Some(l) = popped_loop {
                surviving.extend(l.break_states);
            }
            self.merge_surviving_flow_states(entry_state, &surviving, span);
        }
        Ok(())
    }

    /// Lowers a Python `try_statement` (`try`, `except`, `else`, `finally`) into multi-block SSA CFG.
    pub(super) fn lower_try_stmt(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let pre_try_param_vals = self.capture_param_vals();
        let entry_state = self.capture_flow_state();
        let mut surviving_states = Vec::new();
        let try_b = self.cursor.builder.new_block();
        let handlers_b = self.cursor.builder.new_block();
        let merge_b = self.cursor.builder.new_block();
        let mut merge_has_pred = false;

        let cond_val = self.cursor.builder.emit(
            Inst::TryEdge {
                handler: handlers_b,
            },
            span,
        );
        self.cursor
            .terminate_branch(cond_val, Some(span), try_b, handlers_b);

        let mut except_clauses = Vec::new();
        let mut else_clause = None;
        let mut finally_clause = None;
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "except_clause" | "except_group_clause" => except_clauses.push(child),
                "else_clause" => else_clause = Some(child),
                "finally_clause" => finally_clause = Some(child),
                _ => {}
            }
        }

        self.cursor.switch_to(try_b);
        self.cursor.builder.seal_block(try_b);
        self.restore_flow_state(&entry_state);
        if let Some(body) = node.child_by_field_name("body") {
            self.lower_stmt(body)?;
        }
        if !self.cursor.terminated {
            if let Some(els) = else_clause {
                if let Some(ebody) = els.child_by_field_name("body") {
                    self.lower_stmt(ebody)?;
                }
            }
        }
        if !self.cursor.terminated {
            surviving_states.push(self.capture_flow_state());
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }

        self.cursor.switch_to(handlers_b);
        self.cursor.builder.seal_block(handlers_b);
        if except_clauses.is_empty() {
            surviving_states.push(entry_state.clone());
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        } else {
            for (idx, exc) in except_clauses.iter().enumerate() {
                let exc_span = ts_node_span(*exc, self.file_ctx.file_sym);
                let is_last = idx + 1 == except_clauses.len();
                let exc_b = self.cursor.builder.new_block();
                let next_exc_b = self.cursor.builder.new_block();
                let exc_val = self.cursor.builder.emit(Inst::ExceptionValue, exc_span);
                let exc_ty = {
                    let mut tcur = exc.walk();
                    let found = exc.named_children(&mut tcur).find_map(|c| match c.kind() {
                        "block" | "comment" => None,
                        "as_pattern" => c.named_child(0).map(|t| {
                            TypeRef::new(normalize_callee_name(&self.file_ctx.src[t.byte_range()]))
                        }),
                        _ => Some(TypeRef::new(normalize_callee_name(
                            &self.file_ctx.src[c.byte_range()],
                        ))),
                    });
                    found
                };
                let exc_cond = self.cursor.builder.emit(
                    Inst::CatchMatch {
                        exc: exc_val,
                        ty: exc_ty,
                    },
                    exc_span,
                );
                self.cursor
                    .terminate_branch(exc_cond, Some(exc_span), exc_b, next_exc_b);

                self.cursor.switch_to(exc_b);
                self.cursor.builder.seal_block(exc_b);
                self.restore_flow_state(&entry_state);
                let mut ecur = exc.walk();
                for echild in exc.named_children(&mut ecur) {
                    if echild.kind() == "block" {
                        self.lower_stmt(echild)?;
                    } else if echild.kind() == "as_pattern" {
                        let _ = self.lower_expr(echild)?;
                    }
                }
                if !self.cursor.terminated {
                    surviving_states.push(self.capture_flow_state());
                    self.cursor.terminate_jump(merge_b);
                    merge_has_pred = true;
                }

                self.cursor.switch_to(next_exc_b);
                self.cursor.builder.seal_block(next_exc_b);
                if is_last && !self.cursor.terminated {
                    self.cursor.terminate_jump(merge_b);
                    merge_has_pred = true;
                }
            }
        }

        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        self.merge_surviving_flow_states(&entry_state, &surviving_states, span);
        self.record_conditional_param_fallbacks(&pre_try_param_vals, surviving_states.len());
        if !merge_has_pred {
            if let Some(fin) = finally_clause {
                let fin_b = self.cursor.builder.new_block();
                self.cursor.terminate_jump(fin_b);
                self.cursor.builder.seal_block(fin_b);
                self.cursor.switch_to(fin_b);
                if let Some(fbody) = fin.child_by_field_name("body") {
                    self.lower_stmt(fbody)?;
                }
            }
            self.cursor.mark_terminated();
            return Ok(());
        }

        if let Some(fin) = finally_clause {
            if let Some(fbody) = fin.child_by_field_name("body") {
                self.lower_stmt(fbody)?;
            }
        }
        Ok(())
    }

    /// Lowers a Python `with_statement`, binding `as` targets and lowering its body.
    pub(super) fn lower_with_stmt(&mut self, node: Node<'a>) -> Result<(), FrontendError> {
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "with_clause" => {
                    let mut wcur = child.walk();
                    for item in child.named_children(&mut wcur) {
                        if item.kind() == "with_item" {
                            self.lower_with_item(item)?;
                        }
                    }
                }
                "with_item" => {
                    self.lower_with_item(child)?;
                }
                "block" => {
                    self.lower_stmt(child)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Lowers a single `with_item` inside a `with_statement`.
    pub(super) fn lower_with_item(&mut self, item: Node<'a>) -> Result<(), FrontendError> {
        if let Some(val_node) = item.child_by_field_name("value") {
            if val_node.kind() == "as_pattern" {
                let _ = self.lower_as_pattern(val_node)?;
            } else {
                let v = self.lower_expr(val_node)?;
                if let Some(alias) = item.child_by_field_name("alias") {
                    self.bind_target_pattern(alias, v);
                }
            }
        } else {
            let mut icur = item.walk();
            for ichild in item.named_children(&mut icur) {
                let _ = self.lower_expr(ichild)?;
            }
        }
        Ok(())
    }

    /// Resolves any polymorphic loader origin attached to a CST expression or its lowered SSA value.
    pub(super) fn node_polymorphic_loader(
        &self,
        mut node: Node<'a>,
        val: ValueIdx,
    ) -> Option<PolymorphicKeyKind> {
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
        if node.kind() == "identifier" {
            let ident = self.file_ctx.src[node.byte_range()].trim();
            if let Some(vk) = self.lookup_var(ident) {
                if let Some(&kind) = self.polymorphic_loader_vars.get(&vk) {
                    return Some(kind);
                }
            }
        }
        self.polymorphic_loader_vals.get(&val).copied()
    }

    /// Binds an assignment target pattern (`identifier`, `pattern_list`, `tuple_pattern`, `list_pattern`)
    /// to `val` in the current basic block via [`FunctionBuilder::write_var`].
    pub(super) fn bind_target_pattern(&mut self, pattern: Node<'a>, val: ValueIdx) {
        self.bind_target_pattern_inner(pattern, val, true);
    }

    /// Binds `pattern` to `val` and propagates direct type/loader/selector-module flow metadata onto SSA locals.
    pub(super) fn bind_target_pattern_inner(
        &mut self,
        pattern: Node<'a>,
        val: ValueIdx,
        direct: bool,
    ) {
        match pattern.kind() {
            "identifier" => {
                let name = self.file_ctx.src[pattern.byte_range()].trim();
                if !name.is_empty() && name != "_" {
                    let vk = get_or_alloc_var(&mut self.vars, &mut self.next_var_id, name);
                    self.cursor.write_var(vk, val);
                    self.assigned_vars.insert(vk);
                    if direct {
                        self.nullable_var_types.remove(&vk);
                        if self.none_literal_values.contains(&val) {
                            self.none_literal_vars.insert(vk);
                        } else {
                            self.none_literal_vars.remove(&vk);
                        }
                        if let Some(tys) = self
                            .val_type_sets
                            .get(&val)
                            .filter(|v| !v.is_empty())
                            .cloned()
                        {
                            self.var_type_sets.insert(vk, tys);
                        } else {
                            self.var_type_sets.remove(&vk);
                        }
                        if let Some(&loader_kind) = self.polymorphic_loader_vals.get(&val) {
                            self.polymorphic_loader_vars.insert(vk, loader_kind);
                        } else {
                            self.polymorphic_loader_vars.remove(&vk);
                        }
                        if self.selector_arg_values.contains(&val) {
                            self.selector_arg_vars.insert(vk);
                        } else {
                            self.selector_arg_vars.remove(&vk);
                        }
                        self.factory_vars.remove(&vk);
                        self.var_kb_callables.remove(&vk);
                        self.var_dict_slots.remove(&vk);
                        self.conditional_param_fallbacks.remove(&vk);
                    } else {
                        self.var_type_sets.remove(&vk);
                        self.none_literal_vars.remove(&vk);
                        self.nullable_var_types.remove(&vk);
                        self.polymorphic_loader_vars.remove(&vk);
                        self.selector_arg_vars.remove(&vk);
                        self.factory_vars.remove(&vk);
                        self.var_kb_callables.remove(&vk);
                        self.var_dict_slots.remove(&vk);
                        self.fn_factory_writes.insert(vk, None);
                        self.conditional_param_fallbacks.remove(&vk);
                    }
                }
            }
            "as_pattern_target" => {
                let mut cur = pattern.walk();
                for child in pattern.named_children(&mut cur) {
                    self.bind_target_pattern_inner(child, val, direct);
                }
            }
            "pattern_list" | "tuple_pattern" | "list_pattern" => {
                let mut cur = pattern.walk();
                for child in pattern.named_children(&mut cur) {
                    self.bind_target_pattern_inner(child, val, false);
                }
            }
            _ => {}
        }
    }

    /// Lowers an `as_pattern` (`expr as target`) node.
    pub(super) fn lower_as_pattern(&mut self, node: Node<'a>) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut cur = node.walk();
        let children: Vec<Node<'a>> = node
            .named_children(&mut cur)
            .filter(|c| c.kind() != "comment")
            .collect();
        let val = if let Some(&first) = children.first() {
            self.lower_expr(first)?
        } else {
            self.cursor.builder.emit(Inst::Const(Literal::Null), span)
        };
        if let Some(alias) = node
            .child_by_field_name("alias")
            .or_else(|| children.get(1).copied())
        {
            self.bind_target_pattern(alias, val);
        }
        Ok(val)
    }

    /// Lowers an assignment or augmented assignment node into SSA `write_var` or field/index stores.
    pub(super) fn lower_assignment(&mut self, node: Node<'a>) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            if node.kind() == "assignment" && left.kind() == "identifier" {
                if let Some(rhs_val) = self.try_lower_deferred_hash_ctor_assignment(left, right)? {
                    return Ok(rhs_val);
                }
            }
            let rhs_val = self.lower_expr(right)?;
            let rhs_tys = self.node_type_set(right, rhs_val);
            if right.kind() != "identifier" && !rhs_tys.is_empty() {
                self.val_type_sets
                    .entry(rhs_val)
                    .or_insert_with(|| rhs_tys.clone());
            } else if left.kind() == "identifier"
                && right.kind() == "identifier"
                && !rhs_tys.is_empty()
            {
                self.val_type_sets.insert(rhs_val, rhs_tys.clone());
            }
            if right.kind() == "identifier" {
                if let Some(loader_kind) = self.node_polymorphic_loader(right, rhs_val) {
                    self.polymorphic_loader_vals.insert(rhs_val, loader_kind);
                }
                let rident = self.file_ctx.src[right.byte_range()].trim();
                if let Some(rvk) = self.lookup_var(rident) {
                    if self.selector_arg_vars.contains(&rvk) {
                        self.selector_arg_values.insert(rhs_val);
                    }
                }
            }
            match left.kind() {
                "identifier" | "pattern_list" | "tuple_pattern" | "list_pattern" => {
                    self.bind_target_pattern(left, rhs_val);
                    if left.kind() == "identifier" {
                        self.record_identifier_assignment_origins(
                            left,
                            right,
                            node.kind() == "assignment",
                        );
                    }
                }
                "attribute" => {
                    self.lower_attribute_assignment(left, right, rhs_val, &rhs_tys, span)?;
                }
                "subscript" => {
                    self.lower_subscript_assignment(left, rhs_val, span)?;
                }
                _ => {}
            }
            return Ok(rhs_val);
        }

        let mut cur = node.walk();
        let mut last = None;
        for child in node.named_children(&mut cur) {
            last = Some(self.lower_expr(child)?);
        }
        Ok(last.unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span)))
    }

    /// Lowers a deferred hash constructor assignment when the target variable later calls `.digest()`.
    fn try_lower_deferred_hash_ctor_assignment(
        &mut self,
        left: Node<'a>,
        right: Node<'a>,
    ) -> Result<Option<ValueIdx>, FrontendError> {
        let lhs_name = self.file_ctx.src[left.byte_range()].trim();
        if lhs_name.is_empty() || lhs_name == "_" || !self.vars_with_digest_call.contains(lhs_name)
        {
            return Ok(None);
        }
        let Some((deferred_kind, call_node)) =
            self.resolve_deferred_hash_ctor_call(right, lhs_name)
        else {
            return Ok(None);
        };
        let Some(target) = deferred_kind.to_factory_call_target() else {
            return Ok(None);
        };
        let rhs_args = self.lower_call_args_only(call_node)?;
        let call_span = ts_node_span(call_node, self.file_ctx.file_sym);
        let mut rhs_val = self.cursor.builder.emit(
            Inst::Call {
                target,
                recv: None,
                args: rhs_args,
                kwargs: Vec::new(),
            },
            call_span,
        );
        if let Some(ret_ty) = self
            .file_ctx
            .kb_hints
            .and_then(PythonKbHints::selector_return_ty)
        {
            rhs_val = self.emit_recv_cast(rhs_val, ret_ty, call_span);
        }
        self.bind_target_pattern(left, rhs_val);
        let vk = get_or_alloc_var(&mut self.vars, &mut self.next_var_id, lhs_name);
        self.fn_factory_writes.insert(vk, None);
        Ok(Some(rhs_val))
    }

    /// Tracks factory, dynamic `getattr`, KB descriptor callable, and dict-slot origins on an identifier target.
    fn record_identifier_assignment_origins(
        &mut self,
        left: Node<'a>,
        right: Node<'a>,
        is_plain_assignment: bool,
    ) {
        let lhs_name = self.file_ctx.src[left.byte_range()].trim();
        if lhs_name.is_empty() || lhs_name == "_" {
            return;
        }
        let vk = get_or_alloc_var(&mut self.vars, &mut self.next_var_id, lhs_name);
        if is_plain_assignment && !self.selector_arg_vars.contains(&vk) {
            if let Some(kind) = self.resolve_hash_factory_rhs(right) {
                self.factory_vars.insert(vk, kind.clone());
                self.record_fn_hash_factory_write(vk, Some(kind));
            } else {
                self.record_fn_hash_factory_write(vk, None);
            }
            if let Some(cands) = self.resolve_kb_descriptor_callable_expr(right) {
                self.var_kb_callables.insert(vk, cands);
            }
            if let Some(slots) = self.resolve_callable_dict_slots(right) {
                self.var_dict_slots.insert(vk, slots);
            }
        } else {
            self.record_fn_hash_factory_write(vk, None);
        }
    }

    /// Lowers an attribute store assignment and updates implicit-receiver class field summaries.
    fn lower_attribute_assignment(
        &mut self,
        left: Node<'a>,
        right: Node<'a>,
        rhs_val: ValueIdx,
        rhs_tys: &[String],
        span: Span,
    ) -> Result<(), FrontendError> {
        let (Some(obj), Some(attr)) = (
            left.child_by_field_name("object"),
            left.child_by_field_name("attribute"),
        ) else {
            return Ok(());
        };
        let base_val = self.lower_expr(obj)?;
        let field_name = self.file_ctx.src[attr.byte_range()].trim();
        if field_name.is_empty() {
            return Ok(());
        }
        if obj.kind() == "identifier"
            && self.implicit_receiver.as_deref() == Some(self.file_ctx.src[obj.byte_range()].trim())
            && right.kind() != "none"
        {
            if !rhs_tys.is_empty() {
                let slot = self
                    .class_field_type_sets
                    .entry(field_name.to_owned())
                    .or_default();
                for ty in rhs_tys {
                    if !slot.contains(ty) {
                        slot.push(ty.clone());
                    }
                }
            } else if self.polymorphic_loader_vals.contains_key(&rhs_val)
                || (right.kind() == "identifier"
                    && self
                        .lookup_var(self.file_ctx.src[right.byte_range()].trim())
                        .is_some_and(|rvk| self.parameter_vars.contains(&rvk)))
            {
                self.class_field_untyped_writes
                    .insert(field_name.to_owned());
            }
            let single_ty = (rhs_tys.len() == 1).then(|| rhs_tys[0].clone());
            match (self.class_field_stores.get_mut(field_name), single_ty) {
                (Some(Some(prev)), Some(ref new_ty)) if prev == new_ty => {}
                (Some(slot), _) => {
                    *slot = None;
                }
                (None, Some(new_ty)) => {
                    self.class_field_stores
                        .insert(field_name.to_owned(), Some(new_ty));
                }
                (None, None) => {
                    self.class_field_stores.insert(field_name.to_owned(), None);
                }
            }
        }
        let _ = self.cursor.builder.emit(
            Inst::Store {
                base: base_val,
                field: FieldName::new(field_name),
                value: rhs_val,
            },
            span,
        );
        Ok(())
    }

    /// Lowers a subscript store assignment (`base[idx] = value`).
    fn lower_subscript_assignment(
        &mut self,
        left: Node<'a>,
        rhs_val: ValueIdx,
        span: Span,
    ) -> Result<(), FrontendError> {
        if let (Some(base_n), Some(idx_n)) = (
            left.child_by_field_name("value"),
            left.child_by_field_name("subscript"),
        ) {
            let base_val = self.lower_expr(base_n)?;
            let idx_val = self.lower_expr(idx_n)?;
            let _ = self.cursor.builder.emit(
                Inst::IndexStore {
                    base: base_val,
                    idx: idx_val,
                    value: rhs_val,
                },
                span,
            );
        }
        Ok(())
    }
}
