// Breadcrumb: crates/qlens-frontend-js/src/lower/fn_ctx.rs — Function-scoped SSA state, branch merging, and statement lowering for JavaScript/TypeScript.
//! Function-scoped SSA state, branch merging, and statement lowering for JavaScript/TypeScript.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use qlens_core::Span;
use qlens_frontend_common::lowering::{
    fresh_var, get_or_alloc_var, ts_node_span, BlockCursor, LoopTargets,
};
use qlens_frontend_common::FrontendError;
use qlens_ir::{BlockIdx, FieldName, Inst, Literal, ValueIdx, VarKey};
use tree_sitter::Node;

use super::*;

/// Underlying SSA definition site(s) for a tracked object property before lazy `VarKey` allocation.
#[derive(Clone)]
pub(super) enum TrackedPropDef {
    /// Single defining block and SSA value.
    Single { block: BlockIdx, val: ValueIdx },
    /// Multiple predecessor branch definitions `(block, val)` joined at a CFG merge.
    BranchDefs(Rc<Vec<(BlockIdx, ValueIdx)>>),
}

/// Lazy object property binding that allocates a [`VarKey`] only when read across basic blocks.
#[derive(Clone)]
pub(super) struct TrackedObjectProp {
    /// Defining block(s) and SSA value(s) of this property.
    pub(super) def: TrackedPropDef,
    /// Lazily materialized SSA [`VarKey`] for cross-block resolution.
    pub(super) lazy_var: Cell<Option<VarKey>>,
}

/// Shared reference-counted slice of tracked `(property_name, binding)` pairs.
pub(super) type TrackedPropList = Rc<Vec<(String, TrackedObjectProp)>>;

/// Checkpoint recording undo-log lengths prior to lowering a control-flow branch.
pub(super) struct BranchCheckpoint {
    /// Length of `var_type_undo` at branch entry.
    pub(super) var_types_len: usize,
    /// Length of `var_union_type_undo` at branch entry.
    pub(super) var_union_types_len: usize,
    /// Length of `var_object_undo` at branch entry.
    pub(super) var_objects_len: usize,
}

/// Net changes applied to `var_types`, `var_union_types`, and `var_objects` during a single branch execution.
pub(super) struct BranchExitDiff {
    /// Exit values (or `None` if removed) for variables whose `var_types` changed in the branch.
    pub(super) var_types: BTreeMap<String, Option<String>>,
    /// Exit candidate lists (or `None` if removed) for variables whose `var_union_types` changed in the branch.
    pub(super) var_union_types: BTreeMap<String, Option<Vec<String>>>,
    /// Exit bindings (or `None` if removed) for variables whose `var_objects` changed in the branch.
    pub(super) var_objects: BTreeMap<String, Option<TrackedPropList>>,
}

/// Lowered representation of an expression inside a JavaScript/TypeScript function.
#[derive(Debug, Clone)]
pub(super) struct LoweredJsExpr {
    /// Primary SSA value index of the expression.
    pub(super) val: ValueIdx,
    /// Optional inferred canonical receiver type or symbol path.
    pub(super) inferred_type: Option<String>,
    /// Optional structured object-literal properties (`key -> ValueIdx`) if this expression was an object literal or variable bound to one.
    pub(super) object_props: Vec<(String, ValueIdx)>,
}

/// Per-function multi-block SSA lowering context for JavaScript/TypeScript.
pub(super) struct JsFnLowerCtx<'a> {
    /// Enclosing file context.
    pub(super) file_ctx: &'a JsFileCtx<'a>,
    /// Active block cursor and SSA function builder.
    pub(super) cursor: BlockCursor<'a>,
    /// Local variable name -> `VarKey`.
    pub(super) vars: BTreeMap<String, VarKey>,
    /// Variables declared directly inside the current function/closure body (`var`/`let`/`const`/params).
    pub(super) local_declared_vars: BTreeSet<String>,
    /// Local variable name -> inferred canonical type/module prefix.
    pub(super) var_types: BTreeMap<String, String>,
    /// Local variable name -> candidate canonical KB types from a TypeScript union annotation.
    pub(super) var_union_types: BTreeMap<String, Vec<String>>,
    /// Local variable name -> tracked object property map (`prop -> TrackedObjectProp`).
    pub(super) var_objects: BTreeMap<String, TrackedPropList>,
    /// Undo log of `var_types` prior values inside active branch scopes.
    pub(super) var_type_undo: Vec<(String, Option<String>)>,
    /// Undo log of `var_union_types` prior values inside active branch scopes.
    pub(super) var_union_type_undo: Vec<(String, Option<Vec<String>>)>,
    /// Undo log of `var_objects` prior bindings inside active branch scopes.
    pub(super) var_object_undo: Vec<(String, Option<TrackedPropList>)>,
    /// Nesting depth of active control-flow branch scopes recording undo entries.
    pub(super) branch_scope_depth: usize,
    /// SSA value -> constant string literal value.
    pub(super) const_strs: BTreeMap<ValueIdx, String>,
    /// SSA value -> constant integer literal value.
    pub(super) const_ints: BTreeMap<ValueIdx, i128>,
    /// SSA value -> constant string elements of an array literal.
    pub(super) array_strs: BTreeMap<ValueIdx, Vec<String>>,
    /// SSA value -> inferred canonical JS type string when resolved on expressions.
    pub(super) val_types: BTreeMap<ValueIdx, String>,
    /// SSA value -> candidate canonical KB types from a TypeScript union expression/variable.
    pub(super) val_union_types: BTreeMap<ValueIdx, Vec<String>>,
    /// SSA values returned by a proven loader with a static package specifier.
    pub(super) loaded_modules: BTreeMap<ValueIdx, String>,
    /// SSA value -> tracked object property map (`prop -> TrackedObjectProp`).
    pub(super) val_objects: BTreeMap<ValueIdx, TrackedPropList>,
    /// Bounded recent `(ValueIdx, tracked_props)` ring bridging lazy identifier reads to enclosing consumers.
    pub(super) recent_expr_tracked: Vec<(ValueIdx, TrackedPropList)>,
    /// Catalog options produced by factory calls, indexed by SSA value.
    pub(super) factory_options: BTreeMap<ValueIdx, String>,
    /// Next variable key counter.
    pub(super) next_var_id: u32,
    /// Current recursion depth for stack-overflow protection.
    pub(super) depth: usize,
    /// Active loop targets stack for `break` and `continue`.
    pub(super) loops: Vec<LoopTargets>,
    /// Active switch merge targets stack for `break`.
    pub(super) switch_breaks: Vec<BlockIdx>,
    /// Set of merge blocks reached by at least one `break` statement.
    pub(super) break_hits: BTreeSet<BlockIdx>,
    /// Active inline closure exit blocks so `return` inside a callback exits the callback rather than the enclosing function.
    pub(super) closure_exits: Vec<BlockIdx>,
    /// Byte ranges of top-level function and class method declarations excluded from `<module>`.
    pub(super) excluded_byte_ranges: &'a [(usize, usize)],
    /// Enclosing class field name -> candidate canonical KB/symbol types (from TS annotations or constructor).
    pub(super) class_field_types: BTreeMap<String, Vec<String>>,
}

/// Maximum recursive expression/statement nesting depth in `JsFnLowerCtx`.
pub(super) const MAX_JS_LOWER_DEPTH: usize = 96;

impl<'a> JsFnLowerCtx<'a> {
    /// Declares a binding local to the enclosing function/closure, allocating a fresh `VarKey`
    /// the first time `name` is declared inside this closure instead of aliasing an outer closure's binding.
    pub(super) fn declare_local_var(&mut self, name: &str) -> VarKey {
        if self.local_declared_vars.insert(name.to_owned()) {
            let vk = fresh_var(&mut self.next_var_id);
            self.vars.insert(name.to_owned(), vk);
            self.set_var_type(name, None);
            self.set_var_union_type(name, None);
            self.set_var_object(name, None);
            vk
        } else {
            get_or_alloc_var(&mut self.vars, &mut self.next_var_id, name)
        }
    }

    /// Resolves `name` as either a closure-local declaration or an existing outer/reassigned binding.
    pub(super) fn resolve_binding_var(&mut self, name: &str, declare_local: bool) -> VarKey {
        if declare_local {
            self.declare_local_var(name)
        } else {
            get_or_alloc_var(&mut self.vars, &mut self.next_var_id, name)
        }
    }

    /// Records object literal properties `(key, ValueIdx)` lazily in `self.cursor.cur_block` without eager `VarKey` allocation.
    pub(super) fn record_object_props(&self, props: &[(String, ValueIdx)]) -> TrackedPropList {
        let mut out = Vec::with_capacity(props.len());
        for (k, v) in props {
            out.push((
                k.clone(),
                TrackedObjectProp {
                    def: TrackedPropDef::Single {
                        block: self.cursor.cur_block,
                        val: *v,
                    },
                    lazy_var: Cell::new(None),
                },
            ));
        }
        Rc::new(out)
    }

    /// Resolves a single [`TrackedObjectProp`] to a valid SSA [`ValueIdx`] in `self.cursor.cur_block`.
    pub(super) fn resolve_tracked_prop_val(&mut self, prop: &TrackedObjectProp) -> ValueIdx {
        if let TrackedPropDef::Single { block, val } = &prop.def {
            if *block == self.cursor.cur_block {
                return *val;
            }
        }
        let vk = match prop.lazy_var.get() {
            Some(existing) => existing,
            None => {
                let fresh = fresh_var(&mut self.next_var_id);
                match &prop.def {
                    TrackedPropDef::Single { block, val } => {
                        self.cursor.builder.write_var(fresh, *block, *val);
                    }
                    TrackedPropDef::BranchDefs(defs) => {
                        for &(block, val) in defs.iter() {
                            self.cursor.builder.write_var(fresh, block, val);
                        }
                    }
                }
                prop.lazy_var.set(Some(fresh));
                fresh
            }
        };
        self.cursor.read_var(vk)
    }

    /// Materializes tracked object properties `(key, TrackedObjectProp)` in `self.cursor.cur_block`.
    pub(super) fn read_tracked_props(
        &mut self,
        prop_vars: &[(String, TrackedObjectProp)],
    ) -> Vec<(String, ValueIdx)> {
        let mut out = Vec::with_capacity(prop_vars.len());
        for (k, prop) in prop_vars {
            let v = self.resolve_tracked_prop_val(prop);
            out.push((k.clone(), v));
        }
        out
    }

    /// Records a bounded recent `(ValueIdx, tracked_props)` association for enclosing AST consumers.
    pub(super) fn push_recent_expr_tracked(&mut self, val: ValueIdx, props: TrackedPropList) {
        const RECENT_CAP: usize = 64;
        if self.recent_expr_tracked.len() >= RECENT_CAP {
            self.recent_expr_tracked.drain(..RECENT_CAP / 2);
        }
        self.recent_expr_tracked.push((val, props));
    }

    /// Returns lazily tracked object properties associated with `expr`, if any.
    pub(super) fn expr_tracked_props(&self, expr: &LoweredJsExpr) -> Option<TrackedPropList> {
        self.recent_expr_tracked
            .iter()
            .rev()
            .find(|(v, _)| *v == expr.val)
            .map(|(_, tp)| Rc::clone(tp))
            .or_else(|| self.val_objects.get(&expr.val).cloned())
    }

    /// Materializes `object_props` for an expression whose caller consumes property values.
    pub(super) fn materialize_expr_props(
        &mut self,
        expr: &LoweredJsExpr,
    ) -> Vec<(String, ValueIdx)> {
        if !expr.object_props.is_empty() {
            return expr.object_props.clone();
        }
        if let Some(tp) = self.expr_tracked_props(expr) {
            return self.read_tracked_props(&tp);
        }
        Vec::new()
    }

    /// Updates or removes `var_types[name]` while recording an undo entry if inside a branch scope.
    pub(super) fn set_var_type(&mut self, name: &str, val: Option<String>) {
        let prev = match val {
            Some(v) => self.var_types.insert(name.to_owned(), v),
            None => self.var_types.remove(name),
        };
        if self.branch_scope_depth > 0 {
            self.var_type_undo.push((name.to_owned(), prev));
        }
    }

    /// Updates or removes `var_union_types[name]` while recording an undo entry if inside a branch scope.
    pub(super) fn set_var_union_type(&mut self, name: &str, val: Option<Vec<String>>) {
        let prev = match val {
            Some(v) => self.var_union_types.insert(name.to_owned(), v),
            None => self.var_union_types.remove(name),
        };
        if self.branch_scope_depth > 0 {
            self.var_union_type_undo.push((name.to_owned(), prev));
        }
    }

    /// Updates or removes `var_objects[name]` while recording an undo entry if inside a branch scope.
    pub(super) fn set_var_object(&mut self, name: &str, val: Option<TrackedPropList>) {
        let prev = match val {
            Some(v) => self.var_objects.insert(name.to_owned(), v),
            None => self.var_objects.remove(name),
        };
        if self.branch_scope_depth > 0 {
            self.var_object_undo.push((name.to_owned(), prev));
        }
    }

    /// Begins an undo-tracked branch scope for `var_types`, `var_union_types`, and `var_objects`.
    pub(super) fn enter_branch_scope(&mut self) -> BranchCheckpoint {
        self.branch_scope_depth += 1;
        BranchCheckpoint {
            var_types_len: self.var_type_undo.len(),
            var_union_types_len: self.var_union_type_undo.len(),
            var_objects_len: self.var_object_undo.len(),
        }
    }

    /// Restores `var_types`, `var_union_types`, and `var_objects` back to `cp`, returning the net branch exit diff.
    pub(super) fn finish_branch_and_restore(&mut self, cp: &BranchCheckpoint) -> BranchExitDiff {
        let mut exit_types: BTreeMap<String, Option<String>> = BTreeMap::new();
        while self.var_type_undo.len() > cp.var_types_len {
            let (key, prev) = self.var_type_undo.pop().expect("len checked");
            exit_types
                .entry(key.clone())
                .or_insert_with(|| self.var_types.get(&key).cloned());
            match prev {
                Some(v) => {
                    self.var_types.insert(key, v);
                }
                None => {
                    self.var_types.remove(&key);
                }
            }
        }

        let mut exit_union_types: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();
        while self.var_union_type_undo.len() > cp.var_union_types_len {
            let (key, prev) = self.var_union_type_undo.pop().expect("len checked");
            exit_union_types
                .entry(key.clone())
                .or_insert_with(|| self.var_union_types.get(&key).cloned());
            match prev {
                Some(v) => {
                    self.var_union_types.insert(key, v);
                }
                None => {
                    self.var_union_types.remove(&key);
                }
            }
        }

        let mut exit_objects: BTreeMap<String, Option<TrackedPropList>> = BTreeMap::new();
        while self.var_object_undo.len() > cp.var_objects_len {
            let (key, prev) = self.var_object_undo.pop().expect("len checked");
            exit_objects
                .entry(key.clone())
                .or_insert_with(|| self.var_objects.get(&key).cloned());
            match prev {
                Some(v) => {
                    self.var_objects.insert(key, v);
                }
                None => {
                    self.var_objects.remove(&key);
                }
            }
        }

        self.branch_scope_depth -= 1;
        BranchExitDiff {
            var_types: exit_types,
            var_union_types: exit_union_types,
            var_objects: exit_objects,
        }
    }

    /// Applies a single surviving branch's exit diff onto the current scope.
    pub(super) fn apply_branch_diff(&mut self, diff: BranchExitDiff) {
        for (k, v) in diff.var_types {
            self.set_var_type(&k, v);
        }
        for (k, v) in diff.var_union_types {
            self.set_var_union_type(&k, v);
        }
        for (k, v) in diff.var_objects {
            self.set_var_object(&k, v);
        }
    }

    /// Merges candidate types from two control-flow branches into `(single_type, union_types)`.
    pub(super) fn merge_branch_type_candidates(
        a_single: Option<&str>,
        a_union: Option<&[String]>,
        b_single: Option<&str>,
        b_union: Option<&[String]>,
        require_both_non_empty: bool,
    ) -> (Option<String>, Option<Vec<String>>) {
        if a_union.is_none() && b_union.is_none() {
            if a_single == b_single {
                return (a_single.map(str::to_owned), None);
            }
            if require_both_non_empty && (a_single.is_none() || b_single.is_none()) {
                return (None, None);
            }
        }
        let collect = |single: Option<&str>, union: Option<&[String]>| -> Vec<String> {
            if let Some(u) = union {
                u.to_vec()
            } else if let Some(s) = single {
                vec![s.to_owned()]
            } else {
                Vec::new()
            }
        };
        let a_cands = collect(a_single, a_union);
        let b_cands = collect(b_single, b_union);
        if a_cands.is_empty() && b_cands.is_empty() {
            return (None, None);
        }
        if require_both_non_empty && (a_cands.is_empty() || b_cands.is_empty()) {
            return (None, None);
        }
        let mut merged = Vec::new();
        for cand in a_cands.into_iter().chain(b_cands) {
            if !merged.contains(&cand) {
                merged.push(cand);
            }
        }
        if merged.len() == 1 {
            (merged.into_iter().next(), None)
        } else {
            (None, Some(merged))
        }
    }

    /// Combines two branch exit diffs relative to the pre-branch state into one combined exit diff.
    pub(super) fn combine_branch_diffs_against_pre(
        &self,
        first: &BranchExitDiff,
        second: &BranchExitDiff,
    ) -> BranchExitDiff {
        let mut var_types = BTreeMap::new();
        let mut var_union_types = BTreeMap::new();
        let all_type_keys: BTreeSet<String> = first
            .var_types
            .keys()
            .chain(second.var_types.keys())
            .chain(first.var_union_types.keys())
            .chain(second.var_union_types.keys())
            .cloned()
            .collect();
        for key in all_type_keys {
            let a_single = first
                .var_types
                .get(&key)
                .cloned()
                .unwrap_or_else(|| self.var_types.get(&key).cloned());
            let b_single = second
                .var_types
                .get(&key)
                .cloned()
                .unwrap_or_else(|| self.var_types.get(&key).cloned());
            let a_union = first
                .var_union_types
                .get(&key)
                .cloned()
                .unwrap_or_else(|| self.var_union_types.get(&key).cloned());
            let b_union = second
                .var_union_types
                .get(&key)
                .cloned()
                .unwrap_or_else(|| self.var_union_types.get(&key).cloned());
            let (merged_single, merged_union) = Self::merge_branch_type_candidates(
                a_single.as_deref(),
                a_union.as_deref(),
                b_single.as_deref(),
                b_union.as_deref(),
                true,
            );
            var_types.insert(key.clone(), merged_single);
            var_union_types.insert(key, merged_union);
        }

        let mut var_objects = BTreeMap::new();
        let obj_keys: BTreeSet<String> = first
            .var_objects
            .keys()
            .chain(second.var_objects.keys())
            .cloned()
            .collect();
        for key in obj_keys {
            let a_opt = first
                .var_objects
                .get(&key)
                .cloned()
                .unwrap_or_else(|| self.var_objects.get(&key).cloned());
            let b_opt = second
                .var_objects
                .get(&key)
                .cloned()
                .unwrap_or_else(|| self.var_objects.get(&key).cloned());
            let merged = match (a_opt, b_opt) {
                (Some(arc), Some(brc)) => merge_tracked_prop_maps(&arc, &brc),
                _ => None,
            };
            var_objects.insert(key, merged);
        }

        BranchExitDiff {
            var_types,
            var_union_types,
            var_objects,
        }
    }

    /// Merges two mutually-exclusive branch diffs reaching a common join block into the current scope.
    pub(super) fn merge_two_branch_diffs(
        &mut self,
        then_diff: &BranchExitDiff,
        else_diff: &BranchExitDiff,
    ) {
        let combined = self.combine_branch_diffs_against_pre(then_diff, else_diff);
        self.apply_branch_diff(combined);
    }

    /// Merges the pre-scope state with a loop/handler exit diff so branch-only variables never leak.
    pub(super) fn merge_pre_with_exit_diff(&mut self, exit_diff: BranchExitDiff) {
        for (key, exit_ty) in exit_diff.var_types {
            if self.var_types.get(&key).cloned() != exit_ty {
                self.set_var_type(&key, None);
            }
        }
        for (key, exit_union) in exit_diff.var_union_types {
            if self.var_union_types.get(&key).cloned() != exit_union {
                self.set_var_union_type(&key, None);
            }
        }
        for (key, exit_obj) in exit_diff.var_objects {
            let pre_obj = self.var_objects.get(&key).cloned();
            let merged = match (pre_obj, exit_obj) {
                (Some(prc), Some(erc)) => merge_tracked_prop_maps(&prc, &erc),
                _ => None,
            };
            self.set_var_object(&key, merged);
        }
    }

    /// Binds a variable `var_name` to `rhs` in the current basic block.
    pub(super) fn bind_var_value(&mut self, var_name: &str, rhs: &LoweredJsExpr) {
        let vk = get_or_alloc_var(&mut self.vars, &mut self.next_var_id, var_name);
        self.cursor.write_var(vk, rhs.val);
        self.set_var_type(var_name, rhs.inferred_type.clone());
        let union_cands = if rhs.inferred_type.is_none() {
            self.val_union_types.get(&rhs.val).cloned()
        } else {
            None
        };
        self.set_var_union_type(var_name, union_cands);
        let prop_vars = if let Some(tp) = self.expr_tracked_props(rhs) {
            Some(tp)
        } else if !rhs.object_props.is_empty() {
            Some(self.record_object_props(&rhs.object_props))
        } else {
            None
        };
        self.set_var_object(var_name, prop_vars);
    }

    /// Returns whether `node` falls inside an excluded top-level function or class method declaration byte range.
    pub(super) fn is_excluded_node(&self, node: Node<'_>) -> bool {
        let s = node.start_byte();
        let e = node.end_byte();
        self.excluded_byte_ranges
            .iter()
            .any(|&(ex_s, ex_e)| s >= ex_s && e <= ex_e)
    }

    /// Lowers default-value expressions inside a formal parameter list or destructuring pattern CST node.
    pub(super) fn lower_param_defaults(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        if node.kind() == "assignment_pattern" || node.kind() == "object_assignment_pattern" {
            if let Some(right) = node.child_by_field_name("right") {
                let _ = self.lower_expr(right)?;
            }
            return Ok(());
        }
        if matches!(node.kind(), "required_parameter" | "optional_parameter") {
            if let Some(val) = node.child_by_field_name("value") {
                let _ = self.lower_expr(val)?;
            }
            if let Some(pat) = node.child_by_field_name("pattern") {
                self.lower_param_defaults(pat)?;
            }
            return Ok(());
        }
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            self.lower_param_defaults(child)?;
        }
        Ok(())
    }

    /// Lowers a statement or control-flow block CST node within a JS/TS function.
    pub(super) fn lower_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        if self.cursor.terminated || self.depth >= MAX_JS_LOWER_DEPTH || self.is_excluded_node(node)
        {
            return Ok(());
        }
        self.depth += 1;
        let res = self.lower_stmt_inner(node);
        self.depth -= 1;
        res
    }

    /// Inner CST statement dispatcher.
    pub(super) fn lower_stmt_inner(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        match node.kind() {
            "comment"
            | "html_comment"
            | "empty_statement"
            | "debugger_statement"
            | "import_statement"
            | "interface_declaration"
            | "type_alias_declaration"
            | "ambient_declaration"
            | "import_alias"
            | "function_signature"
            | "abstract_method_signature"
            | "method_signature"
            | "index_signature"
            | "call_signature"
            | "construct_signature" => {}
            "program" | "statement_block" | "module" | "internal_module" => {
                let mut cur = node.walk();
                for child in node.named_children(&mut cur) {
                    self.lower_stmt(child)?;
                }
            }
            "export_statement" => {
                self.lower_export_stmt(node)?;
            }
            "expression_statement" => {
                let mut cur = node.walk();
                for child in node.named_children(&mut cur) {
                    if child.kind() != "comment" {
                        let _ = self.lower_expr(child)?;
                    }
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                self.lower_var_decl_stmt(node)?;
            }
            "return_statement" => {
                self.lower_return_stmt(node)?;
            }
            "throw_statement" => {
                self.lower_throw_stmt(node)?;
            }
            "break_statement" => {
                if let Some(&brk) = self
                    .switch_breaks
                    .last()
                    .or_else(|| self.loops.last().map(|l| &l.break_block))
                {
                    if !self.cursor.terminated {
                        self.break_hits.insert(brk);
                    }
                    self.cursor.terminate_jump(brk);
                }
            }
            "continue_statement" => {
                if let Some(loop_t) = self.loops.last().copied() {
                    self.cursor.terminate_jump(loop_t.continue_block);
                }
            }
            "if_statement" => {
                self.lower_if_stmt(node)?;
            }
            "else_clause" => {
                let mut cur = node.walk();
                for child in node.named_children(&mut cur) {
                    self.lower_stmt(child)?;
                }
            }
            "switch_statement" => {
                self.lower_switch_stmt(node)?;
            }
            "for_statement" => {
                self.lower_for_stmt(node)?;
            }
            "for_in_statement" => {
                self.lower_for_in_stmt(node)?;
            }
            "while_statement" => {
                self.lower_while_stmt(node)?;
            }
            "do_statement" => {
                self.lower_do_stmt(node)?;
            }
            "try_statement" => {
                self.lower_try_stmt(node)?;
            }
            "with_statement" => {
                if let Some(obj) = node.child_by_field_name("object") {
                    let _ = self.lower_expr(obj)?;
                }
                if let Some(body) = node.child_by_field_name("body") {
                    self.lower_stmt(body)?;
                }
            }
            "labeled_statement" => {
                if let Some(body) = node.child_by_field_name("body") {
                    self.lower_stmt(body)?;
                }
            }
            "function_declaration" | "generator_function_declaration" => {
                let _ = self.lower_closure_node(node)?;
            }
            "class_declaration" | "abstract_class_declaration" | "class" => {
                let _ = self.lower_class_node(node)?;
            }
            "enum_declaration" => {
                self.lower_enum_decl_stmt(node)?;
            }
            "ERROR" => {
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

    /// Lowers an `export_statement` declaration, default expression value, or child statements.
    fn lower_export_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        if let Some(decl) = node.child_by_field_name("declaration") {
            self.lower_stmt(decl)?;
        } else if let Some(val) = node.child_by_field_name("value") {
            let _ = self.lower_expr(val)?;
        } else {
            let mut cur = node.walk();
            for child in node.named_children(&mut cur) {
                if !matches!(child.kind(), "export_clause" | "string" | "comment") {
                    self.lower_stmt(child)?;
                }
            }
        }
        Ok(())
    }

    /// Lowers a `return_statement` into a closure exit jump or function return terminator.
    fn lower_return_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let mut cur = node.walk();
        let mut ret_val = None;
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" {
                let expr = self.lower_expr(child)?;
                if ret_val.is_none() {
                    ret_val = Some(expr.val);
                }
            }
        }
        if let Some(&closure_exit) = self.closure_exits.last() {
            self.cursor.terminate_jump(closure_exit);
        } else {
            self.cursor.terminate_return(ret_val);
        }
        Ok(())
    }

    /// Lowers a `throw_statement` into a closure exit jump or throw terminator.
    fn lower_throw_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut cur = node.walk();
        let mut err_val = None;
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" {
                let expr = self.lower_expr(child)?;
                if err_val.is_none() {
                    err_val = Some(expr.val);
                }
            }
        }
        let val =
            err_val.unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span));
        if let Some(&closure_exit) = self.closure_exits.last() {
            self.cursor.terminate_jump(closure_exit);
        } else {
            self.cursor.terminate_throw(val);
        }
        Ok(())
    }

    /// Lowers initializer expressions inside an `enum_declaration` body.
    fn lower_enum_decl_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        if let Some(body) = node.child_by_field_name("body") {
            let mut cur = body.walk();
            for child in body.named_children(&mut cur) {
                if let Some(val) = child.child_by_field_name("value") {
                    let _ = self.lower_expr(val)?;
                }
            }
        }
        Ok(())
    }

    /// Lowers a `lexical_declaration` or `variable_declaration` statement in the CST.
    pub(super) fn lower_var_decl_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if child.kind() != "variable_declarator" {
                continue;
            }
            let Some(name_node) = child.child_by_field_name("name") else {
                continue;
            };
            let type_node = child.child_by_field_name("type");
            let type_hint = type_node.map(|t| self.file_ctx.node_text(t));
            let val_node = child.child_by_field_name("value");

            match name_node.kind() {
                "identifier" => {
                    let var_name = self.file_ctx.node_text(name_node);
                    if let Some(vn) = val_node {
                        let rhs = self.lower_expr_with_type_hint(vn, type_hint)?;
                        if !var_name.is_empty() {
                            let _ = self.declare_local_var(var_name);
                            self.bind_var_value(var_name, &rhs);
                            if rhs.inferred_type.is_none()
                                && !self.val_union_types.contains_key(&rhs.val)
                            {
                                self.apply_ts_type_node_to_var(var_name, type_node);
                            }
                        }
                    } else if !var_name.is_empty() {
                        let _ = self.declare_local_var(var_name);
                        self.apply_ts_type_node_to_var(var_name, type_node);
                    }
                }
                "object_pattern" => {
                    self.lower_param_defaults(name_node)?;
                    let bindings = self.file_ctx.extract_cst_object_pattern_bindings(name_node);
                    if let Some(vn) = val_node {
                        let rhs = self.lower_expr_with_type_hint(vn, type_hint)?;
                        self.bind_destructured_object_pattern(
                            &bindings,
                            &rhs,
                            ts_node_span(child, self.file_ctx.file_sym),
                            true,
                        );
                    }
                }
                "array_pattern" => {
                    self.lower_param_defaults(name_node)?;
                    if let Some(vn) = val_node {
                        let rhs = self.lower_expr_with_type_hint(vn, type_hint)?;
                        self.bind_pattern_identifiers(name_node, rhs.val, true);
                    }
                }
                _ => {
                    if let Some(vn) = val_node {
                        let _ = self.lower_expr_with_type_hint(vn, type_hint)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Binds destructured object pattern bindings `const { a, b: c } = rhs` in the current block.
    pub(super) fn bind_destructured_object_pattern(
        &mut self,
        bindings: &[(String, Option<String>)],
        rhs: &LoweredJsExpr,
        span: Span,
        declare_local: bool,
    ) {
        if let Some(ref ty) = rhs.inferred_type {
            if self.file_ctx.is_external(ty) {
                for (orig, alias_opt) in bindings {
                    let local = alias_opt.clone().unwrap_or_else(|| orig.clone());
                    let vk = self.resolve_binding_var(&local, declare_local);
                    self.cursor.write_var(vk, rhs.val);
                    self.set_var_type(&local, Some(format!("{ty}.{orig}")));
                    self.set_var_object(&local, None);
                }
                return;
            }
        }
        for (orig, alias_opt) in bindings {
            let local = alias_opt.clone().unwrap_or_else(|| orig.clone());
            let direct_prop = rhs
                .object_props
                .iter()
                .find(|(k, _)| k == orig)
                .map(|(_, v)| *v)
                .or_else(|| {
                    let prop = self.expr_tracked_props(rhs).and_then(|tp| {
                        tp.iter().find(|(k, _)| k == orig).map(|(_, p)| p.clone())
                    })?;
                    Some(self.resolve_tracked_prop_val(&prop))
                });
            if let Some(prop_val) = direct_prop {
                let vk = self.resolve_binding_var(&local, declare_local);
                self.cursor.write_var(vk, prop_val);
                self.set_var_type(&local, None);
                let sub_props = self.val_objects.get(&prop_val).cloned();
                self.set_var_object(&local, sub_props);
            } else {
                let load_val = self.cursor.builder.emit(
                    Inst::Load {
                        base: rhs.val,
                        field: FieldName::new(orig.clone()),
                    },
                    span,
                );
                let vk = self.resolve_binding_var(&local, declare_local);
                self.cursor.write_var(vk, load_val);
                if let Some(ref ty) = rhs.inferred_type {
                    let prop_ty = self.file_ctx.resolve_js_module_member(ty, None, orig);
                    self.set_var_type(&local, Some(prop_ty));
                } else {
                    self.set_var_type(&local, None);
                }
                self.set_var_object(&local, None);
            }
        }
    }

    /// Binds all identifiers inside a destructuring pattern CST node to `val` in `self.cursor.cur_block`.
    pub(super) fn bind_pattern_identifiers(
        &mut self,
        pattern: Node<'_>,
        val: ValueIdx,
        declare_local: bool,
    ) {
        match pattern.kind() {
            "identifier"
            | "shorthand_property_identifier_pattern"
            | "shorthand_property_identifier" => {
                let name = self.file_ctx.node_text(pattern);
                if !name.is_empty() {
                    let vk = self.resolve_binding_var(name, declare_local);
                    self.cursor.write_var(vk, val);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = pattern.child_by_field_name("left") {
                    self.bind_pattern_identifiers(left, val, declare_local);
                }
            }
            "pair_pattern" => {
                if let Some(v) = pattern.child_by_field_name("value") {
                    self.bind_pattern_identifiers(v, val, declare_local);
                }
            }
            "array_pattern" | "object_pattern" | "rest_pattern" => {
                let mut cur = pattern.walk();
                for child in pattern.named_children(&mut cur) {
                    self.bind_pattern_identifiers(child, val, declare_local);
                }
            }
            _ => {}
        }
    }

    /// Lowers a JS/TS `if_statement` into a multi-block SSA CFG.
    pub(super) fn lower_if_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let cond_node = node.child_by_field_name("condition");
        let cond_span = cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
        let cond_val = match cond_node {
            Some(c) => self.lower_expr(c)?.val,
            None => self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bool(true)), span),
        };

        let then_b = self.cursor.builder.new_block();
        let else_b = self.cursor.builder.new_block();
        let merge_b = self.cursor.builder.new_block();
        let mut merge_has_pred = false;

        self.cursor
            .terminate_branch(cond_val, cond_span, then_b, else_b);

        self.cursor.switch_to(then_b);
        self.cursor.builder.seal_block(then_b);
        let then_cp = self.enter_branch_scope();
        if let Some(conseq) = node.child_by_field_name("consequence") {
            self.lower_stmt(conseq)?;
        }
        let then_reaches = !self.cursor.terminated;
        if then_reaches {
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }
        let then_diff = self.finish_branch_and_restore(&then_cp);

        self.cursor.switch_to(else_b);
        self.cursor.builder.seal_block(else_b);
        let else_cp = self.enter_branch_scope();
        if let Some(alt) = node.child_by_field_name("alternative") {
            self.lower_stmt(alt)?;
        }
        let else_reaches = !self.cursor.terminated;
        if else_reaches {
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }
        let else_diff = self.finish_branch_and_restore(&else_cp);

        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        match (then_reaches, else_reaches) {
            (true, false) => self.apply_branch_diff(then_diff),
            (false, true) => self.apply_branch_diff(else_diff),
            (true, true) => self.merge_two_branch_diffs(&then_diff, &else_diff),
            (false, false) => {}
        }
        if !merge_has_pred && !self.break_hits.contains(&merge_b) {
            self.cursor.mark_terminated();
        }
        Ok(())
    }

    /// Lowers a JS/TS `switch_statement` into a multi-block SSA CFG using `Terminator::Switch`.
    pub(super) fn lower_switch_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let scrutinee_node = node.child_by_field_name("value");
        let scrutinee_span = scrutinee_node.map(|v| ts_node_span(v, self.file_ctx.file_sym));
        let scrutinee = match scrutinee_node {
            Some(v) => self.lower_expr(v)?.val,
            None => self.cursor.builder.emit(Inst::Const(Literal::Null), span),
        };

        let mut switch_cases = Vec::new();
        let mut default_case = None;
        if let Some(body) = node.child_by_field_name("body") {
            let mut cur = body.walk();
            for child in body.named_children(&mut cur) {
                match child.kind() {
                    "switch_case" => switch_cases.push(child),
                    "switch_default" => default_case = Some(child),
                    _ => {}
                }
            }
        }

        let merge_b = self.cursor.builder.new_block();
        let mut merge_has_pred = false;
        let mut exit_diffs: Vec<BranchExitDiff> = Vec::new();
        self.switch_breaks.push(merge_b);

        let mut ir_cases = Vec::new();
        let mut case_bodies = Vec::new();
        let mut pending_values: Vec<ValueIdx> = Vec::new();
        for case_node in switch_cases {
            let val_node = case_node.child_by_field_name("value");
            if let Some(vn) = val_node {
                pending_values.push(self.lower_expr(vn)?.val);
            }

            let mut body_stmts = Vec::new();
            let mut ccur = case_node.walk();
            for cchild in case_node.named_children(&mut ccur) {
                if Some(cchild) != val_node && cchild.kind() != "comment" {
                    body_stmts.push(cchild);
                }
            }

            // Group consecutive empty fallthrough cases (`case 'A': case 'B': ...`) with the next case body.
            if body_stmts.is_empty() {
                continue;
            }

            let case_b = self.cursor.builder.new_block();
            ir_cases.push(qlens_ir::SwitchCase {
                values: std::mem::take(&mut pending_values),
                target: case_b,
            });
            case_bodies.push((case_b, body_stmts));
        }
        if !pending_values.is_empty() {
            ir_cases.push(qlens_ir::SwitchCase {
                values: pending_values,
                target: merge_b,
            });
            merge_has_pred = true;
        }

        let default_b = self.cursor.builder.new_block();
        self.cursor
            .terminate_switch(scrutinee, scrutinee_span, ir_cases, default_b);

        for (case_b, body_stmts) in case_bodies {
            self.cursor.switch_to(case_b);
            self.cursor.builder.seal_block(case_b);
            let prev_brk = self.break_hits.remove(&merge_b);
            let case_cp = self.enter_branch_scope();
            for stmt in body_stmts {
                self.lower_stmt(stmt)?;
            }
            let case_broke = self.break_hits.contains(&merge_b);
            if prev_brk {
                self.break_hits.insert(merge_b);
            }
            let case_reaches = !self.cursor.terminated;
            if case_reaches {
                self.cursor.terminate_jump(merge_b);
                merge_has_pred = true;
            }
            let case_diff = self.finish_branch_and_restore(&case_cp);
            if case_reaches {
                exit_diffs.push(case_diff);
            } else if case_broke {
                // Early `break` inside this case may bypass later writes or occur inside a sub-branch,
                // so intersect its exit diff against pre-switch state to keep only dominating bindings.
                let empty_diff = BranchExitDiff {
                    var_types: BTreeMap::new(),
                    var_union_types: BTreeMap::new(),
                    var_objects: BTreeMap::new(),
                };
                exit_diffs.push(self.combine_branch_diffs_against_pre(&case_diff, &empty_diff));
            }
        }

        self.cursor.switch_to(default_b);
        self.cursor.builder.seal_block(default_b);

        let prev_brk_def = self.break_hits.remove(&merge_b);
        let def_cp = self.enter_branch_scope();
        if let Some(def_node) = default_case {
            let mut dcur = def_node.walk();
            for dchild in def_node.named_children(&mut dcur) {
                if dchild.kind() != "comment" {
                    self.lower_stmt(dchild)?;
                }
            }
        }
        let def_broke = self.break_hits.contains(&merge_b);
        if prev_brk_def {
            self.break_hits.insert(merge_b);
        }
        let def_reaches = !self.cursor.terminated;
        if def_reaches {
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }
        let def_diff = self.finish_branch_and_restore(&def_cp);
        if def_reaches {
            exit_diffs.push(def_diff);
        } else if def_broke {
            let empty_diff = BranchExitDiff {
                var_types: BTreeMap::new(),
                var_union_types: BTreeMap::new(),
                var_objects: BTreeMap::new(),
            };
            exit_diffs.push(self.combine_branch_diffs_against_pre(&def_diff, &empty_diff));
        }

        self.switch_breaks.pop();
        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        let mut iter = exit_diffs.into_iter();
        if let Some(first) = iter.next() {
            let mut combined = first;
            for next in iter {
                combined = self.combine_branch_diffs_against_pre(&combined, &next);
            }
            self.apply_branch_diff(combined);
        }
        if !merge_has_pred && !self.break_hits.contains(&merge_b) {
            self.cursor.mark_terminated();
        }
        Ok(())
    }

    /// Lowers a JS/TS `for_statement` (`for (init; cond; inc) body`) into a multi-block SSA loop CFG.
    pub(super) fn lower_for_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if let Some(init) = node.child_by_field_name("initializer") {
            if init.kind() != "empty_statement" {
                self.lower_stmt(init)?;
            }
        }

        let header_b = self.cursor.builder.new_block();
        let body_b = self.cursor.builder.new_block();
        let step_b = self.cursor.builder.new_block();
        let exit_b = self.cursor.builder.new_block();

        self.cursor.terminate_jump(header_b);
        self.cursor.switch_to(header_b);
        let loop_cp = self.enter_branch_scope();

        let cond_node = node.child_by_field_name("condition");
        let cond_span = cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
        let cond_val = match cond_node {
            Some(c) if c.kind() != "empty_statement" => {
                if c.kind() == "expression_statement" {
                    let mut cur = c.walk();
                    let inner = c.named_children(&mut cur).find(|n| n.kind() != "comment");
                    match inner {
                        Some(expr) => self.lower_expr(expr)?.val,
                        None => self
                            .cursor
                            .builder
                            .emit(Inst::Const(Literal::Bool(true)), span),
                    }
                } else {
                    self.lower_expr(c)?.val
                }
            }
            _ => self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bool(true)), span),
        };
        self.cursor
            .terminate_branch(cond_val, cond_span, body_b, exit_b);

        self.loops.push(LoopTargets {
            continue_block: step_b,
            break_block: exit_b,
        });

        self.cursor.switch_to(body_b);
        self.cursor.builder.seal_block(body_b);
        if let Some(body) = node.child_by_field_name("body") {
            self.lower_stmt(body)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(step_b);
        }

        self.loops.pop();
        self.cursor.switch_to(step_b);
        self.cursor.builder.seal_block(step_b);
        if let Some(inc) = node.child_by_field_name("increment") {
            let _ = self.lower_expr(inc)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(header_b);
        }

        self.cursor.builder.seal_block(header_b);
        self.cursor.builder.seal_block(exit_b);
        self.cursor.switch_to(exit_b);
        let loop_diff = self.finish_branch_and_restore(&loop_cp);
        self.merge_pre_with_exit_diff(loop_diff);
        Ok(())
    }

    /// Lowers a JS/TS `for_in_statement` (`for (const x of iter) body` / `for (const k in obj) body`) into a multi-block SSA loop CFG.
    pub(super) fn lower_for_in_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let iter_val = match node.child_by_field_name("right") {
            Some(r) => self.lower_expr(r)?.val,
            None => self.cursor.builder.emit(Inst::Const(Literal::Null), span),
        };

        let header_b = self.cursor.builder.new_block();
        let body_b = self.cursor.builder.new_block();
        let exit_b = self.cursor.builder.new_block();

        self.cursor.terminate_jump(header_b);
        self.cursor.switch_to(header_b);
        let loop_cp = self.enter_branch_scope();

        let item_val = self
            .cursor
            .builder
            .emit(Inst::IterNext { iter: iter_val }, span);
        if let Some(left) = node.child_by_field_name("left") {
            let mut ncur = node.walk();
            let has_decl = node
                .children(&mut ncur)
                .any(|c| matches!(c.kind(), "var" | "let" | "const"));
            self.bind_pattern_identifiers(left, item_val, has_decl);
        }
        self.cursor
            .terminate_branch(item_val, Some(span), body_b, exit_b);

        self.loops.push(LoopTargets {
            continue_block: header_b,
            break_block: exit_b,
        });

        self.cursor.switch_to(body_b);
        self.cursor.builder.seal_block(body_b);
        if let Some(body) = node.child_by_field_name("body") {
            self.lower_stmt(body)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(header_b);
        }

        self.loops.pop();
        self.cursor.builder.seal_block(header_b);
        self.cursor.builder.seal_block(exit_b);
        self.cursor.switch_to(exit_b);
        let loop_diff = self.finish_branch_and_restore(&loop_cp);
        self.merge_pre_with_exit_diff(loop_diff);
        Ok(())
    }

    /// Lowers a JS/TS `while_statement` (`while (cond) body`) into a multi-block SSA loop CFG.
    pub(super) fn lower_while_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let header_b = self.cursor.builder.new_block();
        let body_b = self.cursor.builder.new_block();
        let exit_b = self.cursor.builder.new_block();

        self.cursor.terminate_jump(header_b);
        self.cursor.switch_to(header_b);
        let loop_cp = self.enter_branch_scope();

        let cond_node = node.child_by_field_name("condition");
        let cond_span = cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
        let cond_val = match cond_node {
            Some(c) => self.lower_expr(c)?.val,
            None => self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bool(true)), span),
        };
        self.cursor
            .terminate_branch(cond_val, cond_span, body_b, exit_b);

        self.loops.push(LoopTargets {
            continue_block: header_b,
            break_block: exit_b,
        });

        self.cursor.switch_to(body_b);
        self.cursor.builder.seal_block(body_b);
        if let Some(body) = node.child_by_field_name("body") {
            self.lower_stmt(body)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(header_b);
        }

        self.loops.pop();
        self.cursor.builder.seal_block(header_b);
        self.cursor.builder.seal_block(exit_b);
        self.cursor.switch_to(exit_b);
        let loop_diff = self.finish_branch_and_restore(&loop_cp);
        self.merge_pre_with_exit_diff(loop_diff);
        Ok(())
    }

    /// Lowers a JS/TS `do_statement` (`do body while (cond)`) into a multi-block SSA loop CFG.
    pub(super) fn lower_do_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let body_b = self.cursor.builder.new_block();
        let cond_b = self.cursor.builder.new_block();
        let exit_b = self.cursor.builder.new_block();

        self.cursor.terminate_jump(body_b);
        self.cursor.switch_to(body_b);
        let do_cp = self.enter_branch_scope();

        self.loops.push(LoopTargets {
            continue_block: cond_b,
            break_block: exit_b,
        });

        if let Some(body) = node.child_by_field_name("body") {
            self.lower_stmt(body)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(cond_b);
        }

        self.loops.pop();
        self.cursor.switch_to(cond_b);
        self.cursor.builder.seal_block(cond_b);

        let cond_node = node.child_by_field_name("condition");
        let cond_span = cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
        let cond_val = match cond_node {
            Some(c) => self.lower_expr(c)?.val,
            None => self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bool(true)), span),
        };
        self.cursor
            .terminate_branch(cond_val, cond_span, body_b, exit_b);

        self.cursor.builder.seal_block(body_b);
        self.cursor.builder.seal_block(exit_b);
        self.cursor.switch_to(exit_b);
        let do_diff = self.finish_branch_and_restore(&do_cp);
        if self.break_hits.contains(&exit_b) {
            self.merge_pre_with_exit_diff(do_diff);
        } else {
            self.apply_branch_diff(do_diff);
        }
        Ok(())
    }

    /// Lowers a JS/TS `try_statement` (`try { ... } catch (e) { ... } finally { ... }`) into a multi-block SSA CFG.
    pub(super) fn lower_try_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let try_b = self.cursor.builder.new_block();
        let handlers_b = self.cursor.builder.new_block();
        let merge_b = self.cursor.builder.new_block();

        let cond_val = self.cursor.builder.emit(
            Inst::TryEdge {
                handler: handlers_b,
            },
            span,
        );
        self.cursor
            .terminate_branch(cond_val, Some(span), try_b, handlers_b);

        let handler = node.child_by_field_name("handler");
        let finalizer = node.child_by_field_name("finalizer");

        self.cursor.switch_to(try_b);
        self.cursor.builder.seal_block(try_b);
        let try_cp = self.enter_branch_scope();
        if let Some(body) = node.child_by_field_name("body") {
            self.lower_stmt(body)?;
        }
        let try_reaches = !self.cursor.terminated;
        if try_reaches {
            self.cursor.terminate_jump(merge_b);
        }
        let try_diff = self.finish_branch_and_restore(&try_cp);

        self.cursor.switch_to(handlers_b);
        self.cursor.builder.seal_block(handlers_b);
        if let Some(catch_node) = handler {
            let catch_span = ts_node_span(catch_node, self.file_ctx.file_sym);
            let catch_b = self.cursor.builder.new_block();
            let no_catch_b = self.cursor.builder.new_block();
            let exc_val = self.cursor.builder.emit(Inst::ExceptionValue, catch_span);
            let catch_cond = self.cursor.builder.emit(
                Inst::CatchMatch {
                    exc: exc_val,
                    ty: None,
                },
                catch_span,
            );
            self.cursor
                .terminate_branch(catch_cond, Some(catch_span), catch_b, no_catch_b);

            self.cursor.switch_to(catch_b);
            self.cursor.builder.seal_block(catch_b);
            let catch_cp = self.enter_branch_scope();
            if let Some(param) = catch_node.child_by_field_name("parameter") {
                self.bind_pattern_identifiers(param, exc_val, true);
            }
            if let Some(cbody) = catch_node.child_by_field_name("body") {
                self.lower_stmt(cbody)?;
            }
            let catch_reaches = !self.cursor.terminated;
            if catch_reaches {
                self.cursor.terminate_jump(merge_b);
            }
            let catch_diff = self.finish_branch_and_restore(&catch_cp);

            self.cursor.switch_to(no_catch_b);
            self.cursor.builder.seal_block(no_catch_b);
            self.cursor.terminate_jump(merge_b);

            self.cursor.builder.seal_block(merge_b);
            self.cursor.switch_to(merge_b);
            let merged_handler = match (try_reaches, catch_reaches) {
                (true, true) => {
                    let combined = self.combine_branch_diffs_against_pre(&try_diff, &catch_diff);
                    Some(combined)
                }
                (true, false) => Some(try_diff),
                (false, true) => Some(catch_diff),
                (false, false) => None,
            };
            if let Some(diff) = merged_handler {
                self.merge_pre_with_exit_diff(diff);
            }
        } else {
            self.cursor.terminate_jump(merge_b);
            self.cursor.builder.seal_block(merge_b);
            self.cursor.switch_to(merge_b);
            if try_reaches {
                self.merge_pre_with_exit_diff(try_diff);
            }
        }

        if let Some(fin) = finalizer {
            if let Some(fbody) = fin.child_by_field_name("body") {
                self.lower_stmt(fbody)?;
            }
        }
        Ok(())
    }

    /// Records `this.<field>` single and union types inferred in the current function into `out`.
    pub(super) fn collect_this_field_types(&self, out: &mut BTreeMap<String, Vec<String>>) {
        for (k, ty) in &self.var_types {
            if let Some(prop) = k.strip_prefix("this.").filter(|p| !p.contains('.')) {
                out.entry(prop.to_owned())
                    .or_insert_with(|| vec![ty.clone()]);
            }
        }
        for (k, cands) in &self.var_union_types {
            if let Some(prop) = k.strip_prefix("this.").filter(|p| !p.contains('.')) {
                if !cands.is_empty() {
                    out.entry(prop.to_owned()).or_insert_with(|| cands.clone());
                }
            }
        }
    }

    /// Lowers a nested function, callback, arrow function, or method definition CST node in an isolated child variable scope and CFG branch.
    pub(super) fn lower_closure_node(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        self.lower_closure_node_with_fields(node, None)
    }

    /// Lowers a nested function or method definition, optionally exporting inferred `this.<field>` types.
    pub(super) fn lower_closure_node_with_fields(
        &mut self,
        node: Node<'_>,
        out_this_fields: Option<&mut BTreeMap<String, Vec<String>>>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if self.cursor.terminated || self.depth >= MAX_JS_LOWER_DEPTH {
            let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            return Ok(LoweredJsExpr {
                val: null_v,
                inferred_type: None,
                object_props: Vec::new(),
            });
        }

        let params_node = node
            .child_by_field_name("parameters")
            .or_else(|| node.child_by_field_name("parameter"));
        let params = params_node
            .map(|p| self.file_ctx.extract_cst_params(p))
            .unwrap_or_default();
        let body_opt = node.child_by_field_name("body");

        let saved_vars = self.vars.clone();
        let saved_locals = std::mem::take(&mut self.local_declared_vars);
        let saved_types = self.var_types.clone();
        let saved_union_types = self.var_union_types.clone();
        let saved_objects = self.var_objects.clone();
        let saved_branch_depth = self.branch_scope_depth;
        self.branch_scope_depth = 0;
        let saved_loops = std::mem::take(&mut self.loops);
        let saved_switches = std::mem::take(&mut self.switch_breaks);

        let lit_b = self.cursor.builder.new_block();
        let after_lit_b = self.cursor.builder.new_block();
        let cond = self
            .cursor
            .builder
            .emit(Inst::Const(Literal::Bool(true)), span);
        self.cursor.terminate_branch(cond, None, lit_b, after_lit_b);

        self.closure_exits.push(after_lit_b);
        self.cursor.switch_to(lit_b);
        self.cursor.builder.seal_block(lit_b);

        for (p_name, p_span) in params {
            let vk = fresh_var(&mut self.next_var_id);
            self.local_declared_vars.insert(p_name.clone());
            self.vars.insert(p_name.clone(), vk);
            self.var_types.remove(&p_name);
            self.var_union_types.remove(&p_name);
            self.var_objects.remove(&p_name);
            let p_val = self.cursor.builder.emit(
                Inst::Opaque {
                    kind: qlens_ir::OpaqueKind::ClosureParam,
                    label: Some(p_name),
                    args: Vec::new(),
                },
                p_span,
            );
            self.cursor.write_var(vk, p_val);
        }

        if let Some(p_node) = params_node {
            self.bind_param_ts_types(p_node);
            self.lower_param_defaults(p_node)?;
        }

        if let Some(body) = body_opt {
            if body.kind() == "statement_block" {
                self.lower_stmt(body)?;
            } else {
                let _ = self.lower_expr(body)?;
            }
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(after_lit_b);
        }

        if let Some(out_fields) = out_this_fields {
            self.collect_this_field_types(out_fields);
        }

        self.closure_exits.pop();
        self.loops = saved_loops;
        self.switch_breaks = saved_switches;
        self.vars = saved_vars;
        self.local_declared_vars = saved_locals;
        self.var_types = saved_types;
        self.var_union_types = saved_union_types;
        self.var_objects = saved_objects;
        self.branch_scope_depth = saved_branch_depth;

        self.cursor.builder.seal_block(after_lit_b);
        self.cursor.switch_to(after_lit_b);
        let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
        Ok(LoweredJsExpr {
            val: null_v,
            inferred_type: None,
            object_props: Vec::new(),
        })
    }

    /// Lowers a class declaration or class expression CST node (skipping excluded methods already lowered as top-level functions).
    pub(super) fn lower_class_node(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let saved_class_fields = std::mem::take(&mut self.class_field_types);
        let res = (|| -> Result<(), FrontendError> {
            let mut cur = node.walk();
            for child in node.named_children(&mut cur) {
                match child.kind() {
                    "decorator" => {
                        let _ = self.lower_expr(child)?;
                    }
                    "class_body" => {
                        let mut raw_fields = Vec::new();
                        collect_js_ts_class_fields(child, self.file_ctx.src, &mut raw_fields);
                        let mut class_fields = self.file_ctx.resolve_class_field_types(&raw_fields);
                        let mut members = Vec::new();
                        let mut bcur = child.walk();
                        for member in child.named_children(&mut bcur) {
                            if !self.is_excluded_node(member) {
                                members.push(member);
                            }
                        }
                        let mut deferred = Vec::new();
                        let mut ctor_methods = Vec::new();
                        for member in members {
                            if member.kind() == "method_definition"
                                && member
                                    .child_by_field_name("name")
                                    .map(|n| unquote_js_string(self.file_ctx.node_text(n)))
                                    .as_deref()
                                    == Some("constructor")
                            {
                                ctor_methods.push(member);
                            } else {
                                deferred.push(member);
                            }
                        }
                        self.class_field_types = class_fields.clone();
                        for ctor in ctor_methods {
                            let mut ctor_this_fields = BTreeMap::new();
                            let _ = self.lower_closure_node_with_fields(
                                ctor,
                                Some(&mut ctor_this_fields),
                            )?;
                            for (fname, fcands) in ctor_this_fields {
                                class_fields.entry(fname).or_insert(fcands);
                            }
                        }
                        self.class_field_types = class_fields;
                        for member in deferred {
                            match member.kind() {
                                "decorator" => {
                                    let _ = self.lower_expr(member)?;
                                }
                                "method_definition" => {
                                    let _ = self.lower_closure_node(member)?;
                                }
                                "field_definition" | "public_field_definition" => {
                                    let mut mcur = member.walk();
                                    for mchild in member.named_children(&mut mcur) {
                                        if mchild.kind() == "decorator" {
                                            let _ = self.lower_expr(mchild)?;
                                        }
                                    }
                                    if let Some(val) = member.child_by_field_name("value") {
                                        let _ = self.lower_expr(val)?;
                                    }
                                }
                                "class_static_block" => {
                                    if let Some(body) = member.child_by_field_name("body") {
                                        self.lower_stmt(body)?;
                                    }
                                }
                                "ERROR" => {
                                    self.lower_stmt(member)?;
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        })();
        self.class_field_types = saved_class_fields;
        res?;
        let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
        Ok(LoweredJsExpr {
            val: null_v,
            inferred_type: None,
            object_props: Vec::new(),
        })
    }

    /// Lowers an expression CST node with an optional declared TypeScript type hint.
    pub(super) fn lower_expr_with_type_hint(
        &mut self,
        node: Node<'_>,
        declared_ty: Option<&str>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if !self.cursor.terminated {
            if let Some((bytes, ty_name)) =
                eval_const_bytes_initializer(node, self.file_ctx.src, declared_ty)
            {
                let val = self
                    .cursor
                    .builder
                    .emit(Inst::Const(Literal::Bytes(bytes)), span);
                return Ok(LoweredJsExpr {
                    val,
                    inferred_type: Some(ty_name.to_owned()),
                    object_props: Vec::new(),
                });
            }
        }
        self.lower_expr(node)
    }
}
