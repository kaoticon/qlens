// Breadcrumb: crates/qlens-frontend-go/src/lower/fn_ctx.rs — Go function-scoped SSA lowering context and statement/control-flow lowering.
//! Function-scoped Go SSA lowering context and control-flow lowering.

use super::*;

/// Function-scoped multi-block SSA lowering context for Go functions and methods.
pub(super) struct FnLowerCtx<'a> {
    pub(super) file_ctx: &'a FileLowerCtx<'a>,
    pub(super) evidence: Evidence,
    pub(super) cursor: BlockCursor<'a>,
    pub(super) scopes: Vec<BTreeMap<String, VarKey>>,
    pub(super) next_var_id: u32,
    pub(super) loops: Vec<LoopTargets>,
    pub(super) switch_breaks: Vec<BlockIdx>,
    pub(super) break_hits: BTreeSet<BlockIdx>,
    pub(super) func_literal_exits: Vec<BlockIdx>,
    /// Captured variables assigned by a deferred or discarded literal.
    pub(super) delayed_writes: Option<(VarKey, BTreeSet<VarKey>)>,
    /// Outer bindings that a callback reads when it eventually runs.
    pub(super) captured_before: Option<VarKey>,
    pub(super) mutable_names: Option<BTreeSet<&'a str>>,
    pub(super) addressed: BTreeSet<VarKey>,
    pub(super) string_vars: BTreeSet<VarKey>,
    pub(super) string_values: BTreeSet<ValueIdx>,
    /// Static or inferred Go type attached to local variables when available.
    pub(super) var_types: BTreeMap<VarKey, String>,
    /// Static or inferred Go type attached to SSA values when available.
    pub(super) val_types: BTreeMap<ValueIdx, String>,
    /// SSA values whose instruction directly carries an IR type (`New`, `Param`, `Cast`, `This`).
    pub(super) explicit_typed_values: BTreeSet<ValueIdx>,
    /// Per-call return-tuple slot types indexed by the emitted `Inst::Call` value.
    pub(super) call_return_slots: BTreeMap<ValueIdx, Vec<Option<String>>>,
}

impl<'a> FnLowerCtx<'a> {
    /// Reuses a declaration in the current Go block or allocates a fresh SSA variable.
    pub(super) fn declare_var(&mut self, name: &str) -> VarKey {
        let scope = self.scopes.last_mut().expect("function scope");
        get_or_alloc_var(scope, &mut self.next_var_id, name)
    }

    pub(super) fn lookup_var(&self, name: &str) -> Option<VarKey> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name).copied())
    }

    /// Named result parameters are zero-initialized locals in the function body's block.
    pub(super) fn declare_named_results(&mut self, result: Option<Node<'_>>) {
        if let Some(result) = result.filter(|r| r.kind() == "parameter_list") {
            for (name, ty, span) in self.file_ctx.extract_parameter_list(result) {
                if name != "_" {
                    let key = self.declare_var(&name);
                    let value = if ty.as_ref().is_some_and(|t| t.as_str() == "string") {
                        self.string_vars.insert(key);
                        Inst::Const(Literal::Str(String::new()))
                    } else {
                        Inst::Opaque {
                            kind: OpaqueKind::ZeroValue,
                            label: None,
                            args: Vec::new(),
                        }
                    };
                    let mut zero = self.cursor.builder.emit(value, span);
                    if let Some(ref tref) = ty {
                        let ty_str = tref.as_str();
                        if is_non_trivial_go_type(ty_str) {
                            let cast = self.cursor.builder.emit(
                                Inst::Cast {
                                    value: zero,
                                    ty: tref.clone(),
                                },
                                span,
                            );
                            self.explicit_typed_values.insert(cast);
                            self.var_types.insert(key, ty_str.to_owned());
                            self.val_types.insert(cast, ty_str.to_owned());
                            zero = cast;
                        }
                    }
                    self.cursor.write_var(key, zero);
                }
            }
        }
    }

    pub(super) fn read_local(&mut self, name: &str, key: VarKey, span: Span) -> ValueIdx {
        let value = self.cursor.read_var(key);
        let mutable_capture = self.captured_before.is_some_and(|limit| key < limit)
            && self
                .mutable_names
                .as_ref()
                .is_some_and(|names| names.contains(name));
        let (kind, label) = if self.addressed.contains(&key) {
            (OpaqueKind::AddressOf, None)
        } else if mutable_capture {
            (OpaqueKind::UnprovenFlow, Some("mutable_capture".to_owned()))
        } else {
            if let Some(ty) = self.var_types.get(&key).cloned() {
                self.val_types.entry(value).or_insert(ty);
            }
            return value;
        };
        let opaque = self.cursor.builder.emit(
            Inst::Opaque {
                kind,
                label,
                args: vec![value],
            },
            span,
        );
        if let Some(ty) = self.var_types.get(&key).cloned() {
            let cast = self.cursor.builder.emit(
                Inst::Cast {
                    value: opaque,
                    ty: TypeRef::new(ty.clone()),
                },
                span,
            );
            self.explicit_typed_values.insert(cast);
            self.val_types.insert(cast, ty);
            return cast;
        }
        opaque
    }

    pub(super) fn assignment_var(&mut self, name: &str) -> VarKey {
        let key = self
            .lookup_var(name)
            .unwrap_or_else(|| self.declare_var(name));
        if let Some((first_local, writes)) = &mut self.delayed_writes {
            if key < *first_local {
                writes.insert(key);
            }
        }
        key
    }

    pub(super) fn in_scope<T>(
        &mut self,
        lower: impl FnOnce(&mut Self) -> Result<T, FrontendError>,
    ) -> Result<T, FrontendError> {
        self.scopes.push(BTreeMap::new());
        let result = lower(self);
        self.scopes.pop();
        result
    }

    pub(super) fn lower_children(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if child.kind() != "label_name" {
                self.lower_stmt(child)?;
            }
        }
        Ok(())
    }

    /// Lowers a statement or control-flow block node within a Go function.
    pub(super) fn lower_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        if self.cursor.terminated {
            return Ok(());
        }

        match node.kind() {
            "comment" | "empty_statement" | "type_declaration" | "fallthrough_statement" => {}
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
            "return_statement" => {
                let mut cur = node.walk();
                let mut first_val = None;
                for child in node.named_children(&mut cur) {
                    if child.kind() == "expression_list" {
                        let mut lcur = child.walk();
                        for expr in child.named_children(&mut lcur) {
                            if expr.kind() != "comment" {
                                let v = self.lower_expr(expr)?;
                                if first_val.is_none() {
                                    first_val = Some(v);
                                }
                            }
                        }
                    } else if child.kind() != "comment" {
                        let v = self.lower_expr(child)?;
                        if first_val.is_none() {
                            first_val = Some(v);
                        }
                    }
                }
                if let Some(&lit_exit) = self.func_literal_exits.last() {
                    self.cursor.terminate_jump(lit_exit);
                } else {
                    self.cursor.terminate_return(first_val);
                }
            }
            "short_var_declaration" | "assignment_statement" | "receive_statement" => {
                self.lower_assignment_stmt(node)?;
            }
            "var_declaration" | "const_declaration" => {
                let mut cur = node.walk();
                for child in node.named_children(&mut cur) {
                    if matches!(child.kind(), "var_spec" | "const_spec") {
                        self.lower_var_or_const_spec(child)?;
                    } else if matches!(child.kind(), "var_spec_list" | "const_spec_list") {
                        let mut lcur = child.walk();
                        for spec in child.named_children(&mut lcur) {
                            if matches!(spec.kind(), "var_spec" | "const_spec") {
                                self.lower_var_or_const_spec(spec)?;
                            }
                        }
                    }
                }
            }
            "var_spec" | "const_spec" => {
                self.lower_var_or_const_spec(node)?;
            }
            "inc_statement" | "dec_statement" => {
                let span = ts_node_span(node, self.file_ctx.file_sym);
                if let Some(child) = node.named_child(0) {
                    let v = self.lower_expr(child)?;
                    let one = self.cursor.builder.emit(Inst::Const(Literal::Int(1)), span);
                    let op = if node.kind() == "inc_statement" {
                        BinaryOp::Add
                    } else {
                        BinaryOp::Sub
                    };
                    let updated = self.cursor.builder.emit(
                        Inst::BinOp {
                            op,
                            lhs: v,
                            rhs: one,
                        },
                        span,
                    );
                    if child.kind() == "identifier" {
                        let name = self.file_ctx.src[child.byte_range()].trim();
                        if !name.is_empty() && name != "_" {
                            let vk = self.assignment_var(name);
                            self.cursor.write_var(vk, updated);
                        }
                    }
                }
            }
            "expression_statement" | "defer_statement" | "go_statement" | "send_statement" => {
                let mut cur = node.walk();
                for child in node.named_children(&mut cur) {
                    if child.kind() != "comment" {
                        let _ = self.lower_expr(child)?;
                    }
                }
            }
            "if_statement" => self.in_scope(|ctx| ctx.lower_if_stmt(node))?,
            "expression_switch_statement" => {
                self.in_scope(|ctx| ctx.lower_expr_switch_stmt(node))?;
            }
            "type_switch_statement" => self.in_scope(|ctx| ctx.lower_type_switch_stmt(node))?,
            "select_statement" => self.lower_select_stmt(node)?,
            "for_statement" => self.in_scope(|ctx| ctx.lower_for_stmt(node))?,
            "block" => self.in_scope(|ctx| ctx.lower_children(node))?,
            "statement_list" | "labeled_statement" => self.lower_children(node)?,
            _ => {
                let _ = self.lower_expr(node)?;
            }
        }
        Ok(())
    }

    /// Lowers a Go `short_var_declaration` (`a, b := expr`) or `assignment_statement` (`a = expr`).
    pub(super) fn lower_assignment_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let Some(right) = node.child_by_field_name("right") else {
            return Ok(());
        };

        let mut rhs_vals = Vec::new();
        if right.kind() == "expression_list" {
            let mut rcur = right.walk();
            for rchild in right.named_children(&mut rcur) {
                if rchild.kind() != "comment" {
                    rhs_vals.push(self.lower_expr(rchild)?);
                }
            }
        } else {
            rhs_vals.push(self.lower_expr(right)?);
        }

        let Some(left) = node.child_by_field_name("left") else {
            return Ok(());
        };
        let mut lhs_nodes = Vec::new();
        if left.kind() == "expression_list" {
            let mut lcur = left.walk();
            for lchild in left.named_children(&mut lcur) {
                if lchild.kind() != "comment" {
                    lhs_nodes.push(lchild);
                }
            }
        } else {
            lhs_nodes.push(left);
        }

        let fallback_val = rhs_vals.first().copied();
        let declares = has_short_declaration(node);
        for (idx, lhs) in lhs_nodes.into_iter().enumerate() {
            if self.is_blank_ident(lhs) {
                continue;
            }
            let val = if let Some(&v) = rhs_vals.get(idx) {
                v
            } else {
                let lhs_ident = (lhs.kind() == "identifier")
                    .then(|| self.file_ctx.src[lhs.byte_range()].trim());
                self.resolve_multi_return_slot(fallback_val, idx, lhs_ident, span)
            };
            self.assign_lhs_target(lhs, val, span, declares)?;
            if rhs_vals.len() == 1 && idx > 0 && lhs.kind() == "identifier" {
                let name = self.file_ctx.src[lhs.byte_range()].trim();
                if let Some(var) = self.lookup_var(name) {
                    self.evidence.bind_slot(var, val, idx);
                }
            }
        }
        Ok(())
    }

    /// Resolves a secondary Go multi-return tuple slot (`idx >= 1`) using declared return signatures
    /// when available, emitting `Inst::Cast` for non-status typed slots while keeping error/status
    /// bindings as detached opaque slots.
    pub(super) fn resolve_multi_return_slot(
        &mut self,
        fallback_val: Option<ValueIdx>,
        idx: usize,
        lhs_ident: Option<&str>,
        span: Span,
    ) -> ValueIdx {
        if lhs_ident.is_some_and(is_go_secondary_status_ident) {
            return self.cursor.builder.emit(
                Inst::Opaque {
                    kind: OpaqueKind::MultiReturnSlot,
                    label: None,
                    args: Vec::new(),
                },
                span,
            );
        }
        if let Some(fv) = fallback_val {
            if let Some(slot_ty) = self
                .call_return_slots
                .get(&fv)
                .and_then(|slots| slots.get(idx))
                .and_then(|opt| opt.as_ref())
                .cloned()
            {
                if is_go_status_return_type(&slot_ty) {
                    return self.cursor.builder.emit(
                        Inst::Opaque {
                            kind: OpaqueKind::MultiReturnSlot,
                            label: None,
                            args: Vec::new(),
                        },
                        span,
                    );
                }
                if is_non_trivial_go_type(&slot_ty) {
                    let raw = self.cursor.builder.emit(
                        Inst::Opaque {
                            kind: OpaqueKind::MultiReturnSlot,
                            label: None,
                            args: vec![fv],
                        },
                        span,
                    );
                    let cast = self.cursor.builder.emit(
                        Inst::Cast {
                            value: raw,
                            ty: TypeRef::new(slot_ty.clone()),
                        },
                        span,
                    );
                    self.explicit_typed_values.insert(cast);
                    self.val_types.insert(cast, slot_ty);
                    return cast;
                }
            }
            return fv;
        }
        self.cursor.builder.emit(
            Inst::Opaque {
                kind: OpaqueKind::MultiReturnSlot,
                label: None,
                args: Vec::new(),
            },
            span,
        )
    }

    /// Ensures `val` carries an explicit [`Inst::Cast`] when it has a known Go type from
    /// workspace signatures and is not already a typed `New`/`Param`/`Cast`/`This` value.
    pub(super) fn ensure_typed_receiver(&mut self, val: ValueIdx, span: Span) -> ValueIdx {
        if self.explicit_typed_values.contains(&val) {
            return val;
        }
        let Some(ty) = self.val_types.get(&val).cloned() else {
            return val;
        };
        if !is_non_trivial_go_type(&ty) {
            return val;
        }
        let cast = self.cursor.builder.emit(
            Inst::Cast {
                value: val,
                ty: TypeRef::new(ty.clone()),
            },
            span,
        );
        self.explicit_typed_values.insert(cast);
        self.val_types.insert(cast, ty);
        cast
    }

    /// Returns `true` if `node` is the Go blank discard identifier `_`.
    pub(super) fn is_blank_ident(&self, node: Node<'_>) -> bool {
        node.kind() == "identifier" && self.file_ctx.src[node.byte_range()].trim() == "_"
    }

    /// Assigns `val` to a single Go LHS target (`identifier`, `selector_expression`, `index_expression`).
    pub(super) fn assign_lhs_target(
        &mut self,
        lhs: Node<'_>,
        val: ValueIdx,
        span: Span,
        declares: bool,
    ) -> Result<(), FrontendError> {
        match lhs.kind() {
            "identifier" => {
                let name = self.file_ctx.src[lhs.byte_range()].trim();
                if !name.is_empty() && name != "_" {
                    let vk = if declares {
                        self.declare_var(name)
                    } else {
                        self.assignment_var(name)
                    };
                    if self.string_values.contains(&val) {
                        self.string_vars.insert(vk);
                    }
                    if let Some(ty) = self.val_types.get(&val).cloned() {
                        self.var_types.insert(vk, ty);
                    }
                    self.evidence.unbind_slot(vk);
                    self.cursor.write_var(vk, val);
                }
            }
            "selector_expression" => {
                if let (Some(op), Some(field)) = (
                    lhs.child_by_field_name("operand"),
                    lhs.child_by_field_name("field"),
                ) {
                    let base_val = self.lower_expr(op)?;
                    let fname = self.file_ctx.src[field.byte_range()].trim();
                    if !fname.is_empty() {
                        let _ = self.cursor.builder.emit(
                            Inst::Store {
                                base: base_val,
                                field: FieldName::new(fname),
                                value: val,
                            },
                            span,
                        );
                    }
                }
            }
            "index_expression" => {
                if let (Some(op), Some(idx)) = (
                    lhs.child_by_field_name("operand"),
                    lhs.child_by_field_name("index"),
                ) {
                    let base_val = self.lower_expr(op)?;
                    let idx_val = self.lower_expr(idx)?;
                    let _ = self.cursor.builder.emit(
                        Inst::IndexStore {
                            base: base_val,
                            idx: idx_val,
                            value: val,
                        },
                        span,
                    );
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Lowers a local `var_spec` or `const_spec` statement inside a function.
    pub(super) fn lower_var_or_const_spec(&mut self, spec: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(spec, self.file_ctx.file_sym);
        let mut rhs_vals = Vec::new();
        if let Some(val_node) = spec.child_by_field_name("value") {
            if val_node.kind() == "expression_list" {
                let mut rcur = val_node.walk();
                for rchild in val_node.named_children(&mut rcur) {
                    if rchild.kind() != "comment" {
                        rhs_vals.push(self.lower_expr(rchild)?);
                    }
                }
            } else {
                rhs_vals.push(self.lower_expr(val_node)?);
            }
        }

        let ty_range = spec.child_by_field_name("type").map(|t| t.byte_range());
        let val_range = spec.child_by_field_name("value").map(|v| v.byte_range());
        let mut names = Vec::new();
        let mut cur = spec.walk();
        for child in spec.named_children(&mut cur) {
            if child.kind() == "identifier"
                && ty_range
                    .as_ref()
                    .is_none_or(|tr| child.start_byte() < tr.start)
                && val_range
                    .as_ref()
                    .is_none_or(|vr| child.start_byte() < vr.start)
            {
                let name = self.file_ctx.src[child.byte_range()].trim();
                if !name.is_empty() {
                    names.push(name.to_owned());
                }
            }
        }

        let decl_ty_node = spec.child_by_field_name("type");
        let is_str_ty =
            decl_ty_node.is_some_and(|t| self.file_ctx.src[t.byte_range()].trim() == "string");
        let decl_resolved_ty = decl_ty_node
            .map(|t| {
                let raw = extract_go_field_type(t, self.file_ctx.src);
                self.file_ctx.resolve_type_name(&raw)
            })
            .filter(|s| is_non_trivial_go_type(s));
        let fallback_val = rhs_vals.first().copied();
        for (idx, name) in names.into_iter().enumerate() {
            if name == "_" {
                continue;
            }
            let mut val = if rhs_vals.is_empty() {
                let empty_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
                if let Some(ref ty) = decl_resolved_ty {
                    let cast = self.cursor.builder.emit(
                        Inst::Cast {
                            value: empty_v,
                            ty: TypeRef::new(ty.clone()),
                        },
                        span,
                    );
                    self.explicit_typed_values.insert(cast);
                    self.val_types.insert(cast, ty.clone());
                    cast
                } else {
                    empty_v
                }
            } else if let Some(&v) = rhs_vals.get(idx) {
                v
            } else {
                self.resolve_multi_return_slot(fallback_val, idx, Some(&name), span)
            };
            let vk = self.declare_var(&name);
            if rhs_vals.len() == 1 && idx > 0 {
                self.evidence.bind_slot(vk, val, idx);
            }
            if is_str_ty || self.string_values.contains(&val) {
                self.string_vars.insert(vk);
                self.string_values.insert(val);
            }
            if let Some(ty) = self
                .val_types
                .get(&val)
                .cloned()
                .or_else(|| decl_resolved_ty.clone())
            {
                if !self.val_types.contains_key(&val) {
                    let cast = self.cursor.builder.emit(
                        Inst::Cast {
                            value: val,
                            ty: TypeRef::new(ty.clone()),
                        },
                        span,
                    );
                    self.explicit_typed_values.insert(cast);
                    self.val_types.insert(cast, ty.clone());
                    val = cast;
                }
                self.var_types.insert(vk, ty);
            }
            self.cursor.write_var(vk, val);
        }
        Ok(())
    }

    /// Lowers a Go `if_statement` (including optional initializer and `else` / `else if`) into multi-block SSA CFG.
    pub(super) fn lower_if_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if let Some(init) = node.child_by_field_name("initializer") {
            self.lower_stmt(init)?;
        }
        let cond_node = node.child_by_field_name("condition");
        let cond_span = cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
        let cond_val = match cond_node {
            Some(c) => self.lower_expr(c)?,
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
        if let Some(conseq) = node.child_by_field_name("consequence") {
            self.lower_stmt(conseq)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }

        self.cursor.switch_to(else_b);
        self.cursor.builder.seal_block(else_b);
        if let Some(alt) = node.child_by_field_name("alternative") {
            self.lower_stmt(alt)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }

        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        if !merge_has_pred && !self.break_hits.contains(&merge_b) {
            let cont_b = self.cursor.builder.new_block();
            self.cursor.terminate_jump(cont_b);
            self.cursor.builder.seal_block(cont_b);
            self.cursor.switch_to(cont_b);
            self.cursor.mark_terminated();
        }
        Ok(())
    }

    /// Each switch or select clause declares its own implicit Go block.
    pub(super) fn lower_case(
        &mut self,
        node: Node<'_>,
        skip: Option<Node<'_>>,
        type_switch_binding: Option<(&str, ValueIdx, Option<&str>)>,
    ) -> Result<(), FrontendError> {
        self.in_scope(|ctx| {
            if let Some((name, value, case_ty)) = type_switch_binding {
                let key = ctx.declare_var(name);
                let bound_val = if let Some(ty) = case_ty.filter(|t| is_non_trivial_go_type(t)) {
                    let cast = ctx.cursor.builder.emit(
                        Inst::Cast {
                            value,
                            ty: TypeRef::new(ty),
                        },
                        ts_node_span(node, ctx.file_ctx.file_sym),
                    );
                    ctx.explicit_typed_values.insert(cast);
                    ctx.val_types.insert(cast, ty.to_owned());
                    ctx.var_types.insert(key, ty.to_owned());
                    cast
                } else {
                    value
                };
                ctx.cursor.write_var(key, bound_val);
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if Some(child) != skip {
                    ctx.lower_stmt(child)?;
                }
            }
            Ok(())
        })
    }

    /// Lowers a Go `expression_switch_statement` into a multi-block SSA CFG.
    pub(super) fn lower_expr_switch_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if let Some(init) = node.child_by_field_name("initializer") {
            self.lower_stmt(init)?;
        }
        let scrutinee_node = node.child_by_field_name("value");
        let scrutinee_span = scrutinee_node.map(|v| ts_node_span(v, self.file_ctx.file_sym));
        let scrutinee = match scrutinee_node {
            Some(v) => Some(self.lower_expr(v)?),
            None => None,
        };

        let mut expr_cases = Vec::new();
        let mut default_case = None;
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "expression_case" => expr_cases.push(child),
                "default_case" => default_case = Some(child),
                _ => {}
            }
        }

        let merge_b = self.cursor.builder.new_block();
        let mut merge_has_pred = false;
        self.switch_breaks.push(merge_b);

        if let Some(scrutinee_val) = scrutinee {
            let mut case_entries = Vec::with_capacity(expr_cases.len());
            let mut switch_cases = Vec::with_capacity(expr_cases.len());
            for case_node in expr_cases {
                let val_node = case_node.child_by_field_name("value");
                let mut values = Vec::new();
                if let Some(vn) = val_node {
                    if vn.kind() == "expression_list" {
                        let mut vcur = vn.walk();
                        for vchild in vn.named_children(&mut vcur) {
                            if vchild.kind() != "comment" {
                                values.push(self.lower_expr(vchild)?);
                            }
                        }
                    } else {
                        values.push(self.lower_expr(vn)?);
                    }
                }
                let case_b = self.cursor.builder.new_block();
                switch_cases.push(SwitchCase {
                    values,
                    target: case_b,
                });
                case_entries.push((case_node, val_node, case_b));
            }
            let default_b = self.cursor.builder.new_block();
            self.cursor
                .terminate_switch(scrutinee_val, scrutinee_span, switch_cases, default_b);

            for (case_node, val_node, case_b) in case_entries {
                self.cursor.switch_to(case_b);
                self.cursor.builder.seal_block(case_b);
                self.lower_case(case_node, val_node, None)?;
                if !self.cursor.terminated {
                    self.cursor.terminate_jump(merge_b);
                    merge_has_pred = true;
                }
            }

            self.cursor.switch_to(default_b);
            self.cursor.builder.seal_block(default_b);
        } else {
            for case_node in expr_cases {
                let case_span = ts_node_span(case_node, self.file_ctx.file_sym);
                let val_node = case_node.child_by_field_name("value");
                let cond_span =
                    val_node.map_or(case_span, |v| ts_node_span(v, self.file_ctx.file_sym));
                let mut cond_vals = Vec::new();
                if let Some(vn) = val_node {
                    if vn.kind() == "expression_list" {
                        let mut vcur = vn.walk();
                        for vchild in vn.named_children(&mut vcur) {
                            if vchild.kind() != "comment" {
                                cond_vals.push(self.lower_expr(vchild)?);
                            }
                        }
                    } else {
                        cond_vals.push(self.lower_expr(vn)?);
                    }
                }
                let mut iter = cond_vals.into_iter();
                let mut cond_val = iter.next().unwrap_or_else(|| {
                    self.cursor
                        .builder
                        .emit(Inst::Const(Literal::Bool(false)), cond_span)
                });
                for next in iter {
                    cond_val = self.cursor.builder.emit(
                        Inst::BinOp {
                            op: BinaryOp::LogicalOr,
                            lhs: cond_val,
                            rhs: next,
                        },
                        cond_span,
                    );
                }

                let case_b = self.cursor.builder.new_block();
                let next_test_b = self.cursor.builder.new_block();
                self.cursor
                    .terminate_branch(cond_val, Some(cond_span), case_b, next_test_b);

                self.cursor.switch_to(case_b);
                self.cursor.builder.seal_block(case_b);
                self.lower_case(case_node, val_node, None)?;
                if !self.cursor.terminated {
                    self.cursor.terminate_jump(merge_b);
                    merge_has_pred = true;
                }

                self.cursor.switch_to(next_test_b);
                self.cursor.builder.seal_block(next_test_b);
            }
        }

        if let Some(def_node) = default_case {
            self.lower_case(def_node, None, None)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }

        self.switch_breaks.pop();
        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        if !merge_has_pred && !self.break_hits.contains(&merge_b) {
            let cont_b = self.cursor.builder.new_block();
            let _ = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            self.cursor.terminate_jump(cont_b);
            self.cursor.builder.seal_block(cont_b);
            self.cursor.switch_to(cont_b);
            self.cursor.mark_terminated();
        }
        Ok(())
    }

    /// Lowers a Go `type_switch_statement` into a multi-block SSA CFG.
    pub(super) fn lower_type_switch_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        if let Some(init) = node.child_by_field_name("initializer") {
            self.lower_stmt(init)?;
        }
        let scrutinee = node
            .child_by_field_name("value")
            .map(|v| self.lower_expr(v))
            .transpose()?;
        let alias_name = node.child_by_field_name("alias").and_then(|alias| {
            let name = self.file_ctx.src[alias.byte_range()].trim();
            (!name.is_empty() && name != "_").then_some(name)
        });
        let type_switch_binding = alias_name.zip(scrutinee);

        let mut type_cases = Vec::new();
        let mut default_case = None;
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "type_case" => type_cases.push(child),
                "default_case" => default_case = Some(child),
                _ => {}
            }
        }

        let merge_b = self.cursor.builder.new_block();
        let mut merge_has_pred = false;
        self.switch_breaks.push(merge_b);

        for case_node in type_cases {
            let case_span = ts_node_span(case_node, self.file_ctx.file_sym);
            let ty_node = case_node.child_by_field_name("type");
            let cond_span = ty_node.map_or(case_span, |t| ts_node_span(t, self.file_ctx.file_sym));
            let resolved_case_ty = ty_node.map(|t| {
                let raw = extract_go_field_type(t, self.file_ctx.src);
                self.file_ctx.resolve_type_name(&raw)
            });
            let ty_str = resolved_case_ty.as_deref().unwrap_or("any");
            let cond_val = match scrutinee {
                Some(s) => self.cursor.builder.emit(
                    Inst::TypeTest {
                        value: s,
                        ty: TypeRef::new(ty_str),
                    },
                    cond_span,
                ),
                None => self.cursor.builder.emit(
                    Inst::Opaque {
                        kind: OpaqueKind::TypeCase,
                        label: None,
                        args: Vec::new(),
                    },
                    cond_span,
                ),
            };

            let case_b = self.cursor.builder.new_block();
            let next_test_b = self.cursor.builder.new_block();
            self.cursor
                .terminate_branch(cond_val, Some(cond_span), case_b, next_test_b);

            self.cursor.switch_to(case_b);
            self.cursor.builder.seal_block(case_b);
            let binding = type_switch_binding.map(|(n, v)| (n, v, resolved_case_ty.as_deref()));
            self.lower_case(case_node, ty_node, binding)?;
            if !self.cursor.terminated {
                self.cursor.terminate_jump(merge_b);
                merge_has_pred = true;
            }

            self.cursor.switch_to(next_test_b);
            self.cursor.builder.seal_block(next_test_b);
        }

        if let Some(def_node) = default_case {
            let binding = type_switch_binding.map(|(n, v)| (n, v, None));
            self.lower_case(def_node, None, binding)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }

        self.switch_breaks.pop();
        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        if !merge_has_pred && !self.break_hits.contains(&merge_b) {
            let cont_b = self.cursor.builder.new_block();
            self.cursor.terminate_jump(cont_b);
            self.cursor.builder.seal_block(cont_b);
            self.cursor.switch_to(cont_b);
            self.cursor.mark_terminated();
        }
        Ok(())
    }

    /// Lowers a Go `select_statement` into a multi-block SSA CFG.
    pub(super) fn lower_select_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let mut cases = Vec::new();
        let mut default_case = None;
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "communication_case" => cases.push(child),
                "default_case" => default_case = Some(child),
                _ => {}
            }
        }

        let merge_b = self.cursor.builder.new_block();
        let mut merge_has_pred = false;
        self.switch_breaks.push(merge_b);

        for case_node in cases {
            let case_span = ts_node_span(case_node, self.file_ctx.file_sym);
            let cond_val = self.cursor.builder.emit(
                Inst::Opaque {
                    kind: OpaqueKind::SelectCase,
                    label: None,
                    args: Vec::new(),
                },
                case_span,
            );
            let case_b = self.cursor.builder.new_block();
            let next_b = self.cursor.builder.new_block();
            self.cursor
                .terminate_branch(cond_val, Some(case_span), case_b, next_b);

            self.cursor.switch_to(case_b);
            self.cursor.builder.seal_block(case_b);
            self.lower_case(case_node, None, None)?;
            if !self.cursor.terminated {
                self.cursor.terminate_jump(merge_b);
                merge_has_pred = true;
            }

            self.cursor.switch_to(next_b);
            self.cursor.builder.seal_block(next_b);
        }

        if let Some(def_node) = default_case {
            self.lower_case(def_node, None, None)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(merge_b);
            merge_has_pred = true;
        }

        self.switch_breaks.pop();
        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        if !merge_has_pred && !self.break_hits.contains(&merge_b) {
            let cont_b = self.cursor.builder.new_block();
            self.cursor.terminate_jump(cont_b);
            self.cursor.builder.seal_block(cont_b);
            self.cursor.switch_to(cont_b);
            self.cursor.mark_terminated();
        }
        Ok(())
    }

    /// Lowers a Go `for_statement` (including `for_clause`, `range_clause`, or condition-only loops) into multi-block SSA CFG.
    pub(super) fn lower_for_stmt(&mut self, node: Node<'_>) -> Result<(), FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut for_clause = None;
        let mut range_clause = None;
        let mut condition_expr = None;
        let body_node = node.child_by_field_name("body");

        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if Some(child) == body_node || child.kind() == "comment" {
                continue;
            }
            match child.kind() {
                "for_clause" => for_clause = Some(child),
                "range_clause" => range_clause = Some(child),
                _ => condition_expr = Some(child),
            }
        }

        if let Some(fc) = for_clause {
            if let Some(init) = fc.child_by_field_name("initializer") {
                self.lower_stmt(init)?;
            }
        }

        let range_rhs_val = if let Some(rc) = range_clause {
            match rc.child_by_field_name("right") {
                Some(r) => Some(self.lower_expr(r)?),
                None => None,
            }
        } else {
            None
        };

        let header_b = self.cursor.builder.new_block();
        let body_b = self.cursor.builder.new_block();
        let step_b = self.cursor.builder.new_block();
        let exit_b = self.cursor.builder.new_block();

        self.cursor.terminate_jump(header_b);
        self.cursor.switch_to(header_b);

        if let Some(rc) = range_clause {
            let iter_v = range_rhs_val
                .unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span));
            let elem_v = self
                .cursor
                .builder
                .emit(Inst::IterNext { iter: iter_v }, span);
            let range_elem_ty = range_rhs_val
                .and_then(|rv| self.val_types.get(&rv))
                .and_then(|ty| slice_elem_from_typed_name(ty));
            if let Some(left) = rc.child_by_field_name("left") {
                let declares = has_short_declaration(rc);
                if left.kind() == "expression_list" {
                    let mut lcur = left.walk();
                    let lchildren: Vec<Node<'_>> = left
                        .named_children(&mut lcur)
                        .filter(|c| c.kind() != "comment")
                        .collect();
                    for (slot_idx, lchild) in lchildren.into_iter().enumerate() {
                        let bound = if slot_idx == 1 {
                            if let Some(ety) = range_elem_ty.as_deref() {
                                let cast = self.cursor.builder.emit(
                                    Inst::Cast {
                                        value: elem_v,
                                        ty: TypeRef::new(ety),
                                    },
                                    span,
                                );
                                self.explicit_typed_values.insert(cast);
                                self.val_types.insert(cast, ety.to_owned());
                                cast
                            } else {
                                elem_v
                            }
                        } else {
                            elem_v
                        };
                        self.assign_lhs_target(lchild, bound, span, declares)?;
                    }
                } else {
                    self.assign_lhs_target(left, elem_v, span, declares)?;
                }
            }
            self.cursor
                .terminate_branch(elem_v, Some(span), body_b, exit_b);
        } else {
            let cond_node = for_clause
                .and_then(|fc| fc.child_by_field_name("condition"))
                .or(condition_expr);
            let cond_span = cond_node.map(|c| ts_node_span(c, self.file_ctx.file_sym));
            let cond_val = match cond_node {
                Some(c) => self.lower_expr(c)?,
                None => self
                    .cursor
                    .builder
                    .emit(Inst::Const(Literal::Bool(true)), span),
            };
            self.cursor
                .terminate_branch(cond_val, cond_span, body_b, exit_b);
        }

        self.loops.push(LoopTargets {
            continue_block: step_b,
            break_block: exit_b,
        });

        self.cursor.switch_to(body_b);
        self.cursor.builder.seal_block(body_b);
        if let Some(body) = body_node {
            self.lower_stmt(body)?;
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(step_b);
        }

        self.loops.pop();
        self.cursor.switch_to(step_b);
        self.cursor.builder.seal_block(step_b);
        if let Some(fc) = for_clause {
            if let Some(upd) = fc.child_by_field_name("update") {
                self.lower_stmt(upd)?;
            }
        }
        if !self.cursor.terminated {
            self.cursor.terminate_jump(header_b);
        }

        self.cursor.builder.seal_block(header_b);
        self.cursor.builder.seal_block(exit_b);
        self.cursor.switch_to(exit_b);
        Ok(())
    }
}
