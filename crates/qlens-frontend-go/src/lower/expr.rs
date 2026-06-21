// Breadcrumb: crates/qlens-frontend-go/src/lower/expr.rs — Go expression, composite literal, and call lowering.
//! Go expression, composite literal, and call lowering.

use super::*;

/// Maps a Go unary operator token to a typed [`UnaryOp`].
fn map_go_unary_op(op: &str) -> Option<UnaryOp> {
    match op {
        "-" => Some(UnaryOp::Neg),
        "+" => Some(UnaryOp::Pos),
        "!" => Some(UnaryOp::Not),
        "^" => Some(UnaryOp::BitNot),
        "&" => Some(UnaryOp::AddrOf),
        "*" => Some(UnaryOp::Deref),
        "<-" => Some(UnaryOp::ChanRecv),
        _ => None,
    }
}

/// Maps a Go binary operator token to a typed [`BinaryOp`].
fn map_go_binary_op(op: &str) -> Option<BinaryOp> {
    match op {
        "+" => Some(BinaryOp::Add),
        "-" => Some(BinaryOp::Sub),
        "*" => Some(BinaryOp::Mul),
        "/" => Some(BinaryOp::Div),
        "%" => Some(BinaryOp::Rem),
        "&" => Some(BinaryOp::BitAnd),
        "|" => Some(BinaryOp::BitOr),
        "^" => Some(BinaryOp::BitXor),
        "&^" => Some(BinaryOp::BitClear),
        "<<" => Some(BinaryOp::Shl),
        ">>" => Some(BinaryOp::Shr),
        "==" => Some(BinaryOp::Eq),
        "!=" => Some(BinaryOp::Ne),
        "<" => Some(BinaryOp::Lt),
        "<=" => Some(BinaryOp::Le),
        ">" => Some(BinaryOp::Gt),
        ">=" => Some(BinaryOp::Ge),
        "&&" => Some(BinaryOp::LogicalAnd),
        "||" => Some(BinaryOp::LogicalOr),
        _ => None,
    }
}

impl<'a> FnLowerCtx<'a> {
    /// Lowers a Go `unary_expression` node, tracking taken variable addresses and pointer casts.
    fn lower_unary_expr(&mut self, node: Node<'_>, span: Span) -> Result<ValueIdx, FrontendError> {
        let Some(op_node) = node.child_by_field_name("operand") else {
            return Ok(self.cursor.builder.emit(Inst::Const(Literal::Null), span));
        };
        if op_node.kind() == "composite_literal" {
            return self.lower_composite_literal(op_node);
        }
        let v = self.lower_expr(op_node)?;
        let raw = self.file_ctx.src[node.byte_range()].trim();
        if raw.starts_with('&') {
            let referent = without_parentheses(op_node);
            if referent.kind() == "identifier" {
                let name = &self.file_ctx.src[referent.byte_range()];
                if let Some(key) = self.lookup_var(name) {
                    // Another pointer holder can now replace this variable's value.
                    self.addressed.insert(key);
                    // A loop backedge may reach a read lowered before this instruction.
                    let escaped = self.cursor.builder.emit(
                        Inst::Opaque {
                            kind: OpaqueKind::AddressOf,
                            label: None,
                            args: vec![v],
                        },
                        span,
                    );
                    if let Some(ty) = self.val_types.get(&v).cloned() {
                        self.val_types.insert(escaped, ty);
                    }
                    self.cursor.write_var(key, escaped);
                }
            }
            return Ok(v);
        }
        let op_tok = node
            .child_by_field_name("operator")
            .map(|n| self.file_ctx.src[n.byte_range()].trim())
            .unwrap_or_else(|| {
                raw.trim_end_matches(&self.file_ctx.src[op_node.byte_range()])
                    .trim()
            });
        let unary_inst = match map_go_unary_op(op_tok) {
            Some(op) => Inst::UnOp { op, value: v },
            None => Inst::Opaque {
                kind: OpaqueKind::Unmodeled,
                label: Some(op_tok.to_owned()),
                args: vec![v],
            },
        };
        let unary = self.cursor.builder.emit(unary_inst, span);
        if raw.starts_with('*') {
            if let Some(ty) = self.val_types.get(&v).cloned() {
                if is_non_trivial_go_type(&ty) {
                    let cast = self.cursor.builder.emit(
                        Inst::Cast {
                            value: unary,
                            ty: TypeRef::new(ty.clone()),
                        },
                        span,
                    );
                    self.explicit_typed_values.insert(cast);
                    self.val_types.insert(cast, ty);
                    return Ok(cast);
                }
            }
        }
        Ok(unary)
    }

    /// Lowers a Go `binary_expression` node, collapsing `+` chains into `Inst::Concat` when any
    /// operand is known to be a string.
    fn lower_binary_expr(&mut self, node: Node<'_>, span: Span) -> Result<ValueIdx, FrontendError> {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let op = self.file_ctx.src[left.end_byte()..right.start_byte()].trim();
            if op == "+" {
                let mut add_nodes = Vec::new();
                collect_go_add_operands(node, self.file_ctx.src, &mut add_nodes);
                let mut part_vals = Vec::with_capacity(add_nodes.len());
                let mut any_string = false;
                for part in add_nodes {
                    if matches!(
                        part.kind(),
                        "interpreted_string_literal" | "raw_string_literal"
                    ) {
                        any_string = true;
                    }
                    let pv = self.lower_expr(part)?;
                    if self.string_values.contains(&pv) {
                        any_string = true;
                    }
                    part_vals.push(pv);
                }
                if any_string {
                    let v = self.cursor.builder.emit(Inst::Concat(part_vals), span);
                    self.string_values.insert(v);
                    return Ok(v);
                }
                let concatenate = part_vals.iter().any(|v| self.evidence.strings.contains(v));
                let mut iter = part_vals.iter().copied();
                let first = iter
                    .next()
                    .unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span));
                let mut acc = first;
                for next in iter {
                    acc = self.cursor.builder.emit(
                        Inst::BinOp {
                            op: BinaryOp::Add,
                            lhs: acc,
                            rhs: next,
                        },
                        span,
                    );
                }
                if concatenate && part_vals.len() >= 2 {
                    self.evidence.strings.insert(acc);
                    self.evidence.changes.concatenations.insert(acc, part_vals);
                }
                return Ok(acc);
            }
            let lhs = self.lower_expr(left)?;
            let rhs = self.lower_expr(right)?;
            let inst = match map_go_binary_op(op) {
                Some(bin_op) => Inst::BinOp {
                    op: bin_op,
                    lhs,
                    rhs,
                },
                None => Inst::Opaque {
                    kind: OpaqueKind::Unmodeled,
                    label: Some(op.to_owned()),
                    args: vec![lhs, rhs],
                },
            };
            return Ok(self.cursor.builder.emit(inst, span));
        }
        let mut cur = node.walk();
        let mut operands = Vec::new();
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" {
                operands.push(self.lower_expr(child)?);
            }
        }
        Ok(self.cursor.builder.emit(
            Inst::Opaque {
                kind: OpaqueKind::Unmodeled,
                label: Some("binary_expression".to_owned()),
                args: operands,
            },
            span,
        ))
    }

    /// Lowers a Go `identifier` reference against local scopes, file globals, and workspace globals.
    fn lower_identifier_expr(&mut self, node: Node<'_>, span: Span) -> ValueIdx {
        let name = self.file_ctx.src[node.byte_range()].trim();
        if let Some(vk) = self.lookup_var(name) {
            let v = self.read_local(name, vk, span);
            if self.string_vars.contains(&vk) {
                self.string_values.insert(v);
            }
            return v;
        }
        if let Some(g) = self
            .file_ctx
            .globals
            .iter()
            .find(|g| g.name.as_str() == name)
        {
            let v = self.cursor.builder.emit(
                Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(name))),
                span,
            );
            if matches!(g.value, Some(Literal::Str(_)))
                || g.ty.as_ref().is_some_and(|t| t.as_str() == "string")
            {
                self.string_values.insert(v);
            }
            if let Some(gty) =
                g.ty.as_ref()
                    .map(|t| t.as_str().to_owned())
                    .or_else(|| {
                        self.file_ctx
                            .resolve_global_type(name)
                            .map(ToOwned::to_owned)
                    })
                    .filter(|t| is_non_trivial_go_type(t))
            {
                self.val_types.insert(v, gty);
            }
            return v;
        }
        if let Some(gty) = self
            .file_ctx
            .resolve_global_type(name)
            .filter(|t| is_non_trivial_go_type(t))
            .map(ToOwned::to_owned)
        {
            let qual_g = self.file_ctx.qualify_go_type_name(name);
            let v = self.cursor.builder.emit(
                Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(qual_g))),
                span,
            );
            self.val_types.insert(v, gty);
            return v;
        }
        let value = self
            .cursor
            .builder
            .emit(Inst::Const(Literal::Str(name.to_owned())), span);
        if let Some((symbol, ty)) = self.workspace_global(name) {
            self.evidence
                .replace(value, Inst::GlobalRef(GlobalTarget::Symbol(symbol)));
            self.evidence.set_type(value, ty);
        }
        value
    }

    /// Lowers a Go `selector_expression` as a typed field load or a nonlocal package selector.
    fn lower_selector_expr(
        &mut self,
        node: Node<'_>,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        if let (Some(op), Some(field_n)) = (
            node.child_by_field_name("operand"),
            node.child_by_field_name("field"),
        ) {
            let fname = self.file_ctx.src[field_n.byte_range()].trim();
            if self.is_value_selector_operand(op) {
                let raw_base = self.lower_expr(op)?;
                let base = self.ensure_typed_receiver(raw_base, span);
                let load_val = self.cursor.builder.emit(
                    Inst::Load {
                        base,
                        field: FieldName::new(fname),
                    },
                    span,
                );
                if let Some(ty) = self.evidence.types.get(&base) {
                    self.evidence
                        .changes
                        .receivers
                        .insert(load_val, Receiver::Typed(ty.clone()));
                }
                if let Some(base_ty) = self.val_types.get(&base).cloned() {
                    if let Some((fty, needs_cast)) =
                        self.file_ctx.resolve_field_type(&base_ty, fname)
                    {
                        if is_non_trivial_go_type(&fty) {
                            if needs_cast {
                                let cast = self.cursor.builder.emit(
                                    Inst::Cast {
                                        value: load_val,
                                        ty: TypeRef::new(fty.clone()),
                                    },
                                    span,
                                );
                                self.explicit_typed_values.insert(cast);
                                self.val_types.insert(cast, fty);
                                return Ok(cast);
                            }
                            self.val_types.insert(load_val, fty);
                        }
                    }
                }
                if !self.val_types.contains_key(&load_val) {
                    if let Some(ty) = self
                        .val_types
                        .get(&base)
                        .or_else(|| self.evidence.types.get(&base))
                    {
                        if let Some(field) = self
                            .file_ctx
                            .workspace
                            .and_then(|w| w.lookup)
                            .and_then(|lookup| lookup.resolve_field_type(ty, fname))
                        {
                            self.evidence.set_type(load_val, field);
                        }
                    }
                }
                return Ok(load_val);
            }
        }
        let text = normalize_go_callee(&self.file_ctx.src[node.byte_range()]);
        Ok(self.lower_nonlocal_selector(&text, span))
    }

    /// Lowers a Go `slice_expression`, preserving three-index capacity expressions as opaque nodes.
    fn lower_slice_expr(&mut self, node: Node<'_>, span: Span) -> Result<ValueIdx, FrontendError> {
        let Some(op) = node.child_by_field_name("operand") else {
            return Ok(self.cursor.builder.emit(Inst::Const(Literal::Null), span));
        };
        let base = self.lower_expr(op)?;
        let lo = node
            .child_by_field_name("start")
            .map(|n| self.lower_expr(n))
            .transpose()?;
        let hi = node
            .child_by_field_name("end")
            .map(|n| self.lower_expr(n))
            .transpose()?;
        let cap = node
            .child_by_field_name("capacity")
            .map(|n| self.lower_expr(n))
            .transpose()?;
        if let Some(cap_val) = cap {
            let mut args = vec![base];
            args.extend(lo);
            args.extend(hi);
            args.push(cap_val);
            Ok(self.cursor.builder.emit(
                Inst::Opaque {
                    kind: OpaqueKind::SliceUnknown,
                    label: Some("slice_capacity".to_owned()),
                    args,
                },
                span,
            ))
        } else if lo.is_none() && hi.is_none() {
            Ok(base)
        } else {
            Ok(self.cursor.builder.emit(Inst::Slice { base, lo, hi }, span))
        }
    }

    /// Lowers a Go expression node and returns its SSA [`ValueIdx`].
    pub(super) fn lower_expr(&mut self, node: Node<'_>) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        match node.kind() {
            "call_expression" => self.lower_call(node),
            "type_conversion_expression" => self.lower_type_conversion(node),
            "type_assertion_expression" => self.lower_type_assertion(node),
            "composite_literal" => self.lower_composite_literal(node),
            "unary_expression" => self.lower_unary_expr(node, span),
            "binary_expression" => self.lower_binary_expr(node, span),
            "func_literal" => self.in_scope(|ctx| ctx.lower_func_literal(node, &[])),
            "interpreted_string_literal" | "raw_string_literal" => {
                let raw = self.file_ctx.src[node.byte_range()].trim();
                let unquoted = raw.trim_matches(['"', '`']);
                let v = self
                    .cursor
                    .builder
                    .emit(Inst::Const(Literal::Str(unquoted.to_owned())), span);
                self.string_values.insert(v);
                Ok(v)
            }
            "int_literal" => {
                let raw = self.file_ctx.src[node.byte_range()].trim();
                let inst = match parse_int_literal(raw, IntSyntax::Go) {
                    Some(parsed) => Inst::Const(Literal::Int(parsed)),
                    None => Inst::Opaque {
                        kind: OpaqueKind::IntLiteral,
                        label: None,
                        args: Vec::new(),
                    },
                };
                Ok(self.cursor.builder.emit(inst, span))
            }
            "true" => Ok(self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bool(true)), span)),
            "false" => Ok(self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bool(false)), span)),
            "nil" => Ok(self.cursor.builder.emit(Inst::Const(Literal::Null), span)),
            "identifier" => Ok(self.lower_identifier_expr(node, span)),
            "field_identifier" | "package_identifier" | "type_identifier" => {
                let name = self.file_ctx.src[node.byte_range()].trim().to_owned();
                Ok(self
                    .cursor
                    .builder
                    .emit(Inst::Const(Literal::Str(name)), span))
            }
            "selector_expression" => self.lower_selector_expr(node, span),
            "index_expression" => {
                if let (Some(op), Some(idx)) = (
                    node.child_by_field_name("operand"),
                    node.child_by_field_name("index"),
                ) {
                    let base = self.lower_expr(op)?;
                    let index = self.lower_expr(idx)?;
                    let idx_val = self
                        .cursor
                        .builder
                        .emit(Inst::Index { base, idx: index }, span);
                    if let Some(elem_ty) = self
                        .val_types
                        .get(&base)
                        .and_then(|t| slice_elem_from_typed_name(t))
                    {
                        self.val_types.insert(idx_val, elem_ty);
                    }
                    return Ok(idx_val);
                }
                Ok(self.cursor.builder.emit(Inst::Const(Literal::Null), span))
            }
            "slice_expression" => self.lower_slice_expr(node, span),
            _ => {
                let mut cur = node.walk();
                let mut last = None;
                for child in node.named_children(&mut cur) {
                    if child.kind() != "comment" {
                        last = Some(self.lower_expr(child)?);
                    }
                }
                Ok(last
                    .unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span)))
            }
        }
    }

    pub(super) fn lower_func_literal(
        &mut self,
        node: Node<'_>,
        args: &[ValueIdx],
    ) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let execution = literal_execution(node, self.file_ctx.src);
        let previous_capture = self.captured_before;
        if execution != LiteralExecution::Immediate {
            self.captured_before = Some(VarKey::new(self.next_var_id));
            self.mutable_names
                .get_or_insert_with(|| potentially_mutated_go_names(node, self.file_ctx.src));
        }
        let previous_writes = (execution == LiteralExecution::Delayed).then(|| {
            self.delayed_writes
                .replace((VarKey::new(self.next_var_id), BTreeSet::new()))
        });
        let before_literal = self.cursor.cur_block;
        if let Some(params_n) = node.child_by_field_name("parameters") {
            let params = self.file_ctx.extract_parameter_list(params_n);
            let mut cursor = params_n.walk();
            let variadic = params_n
                .named_children(&mut cursor)
                .any(|n| n.kind() == "variadic_parameter_declaration");
            let param_count = params.len();
            for (index, (pname, pty, pspan)) in params.into_iter().enumerate() {
                if pname != "_" {
                    let resolved_pty = pty
                        .as_ref()
                        .map(|t| t.as_str().to_owned())
                        .filter(|t| is_non_trivial_go_type(t));
                    let pv = if args.len() == param_count && !(variadic && index + 1 == param_count)
                    {
                        args[index]
                    } else {
                        let opq = self.cursor.builder.emit(
                            Inst::Opaque {
                                kind: OpaqueKind::ClosureParam,
                                label: None,
                                args: Vec::new(),
                            },
                            pspan,
                        );
                        if let Some(ref ty) = resolved_pty {
                            let cast = self.cursor.builder.emit(
                                Inst::Cast {
                                    value: opq,
                                    ty: TypeRef::new(ty.clone()),
                                },
                                pspan,
                            );
                            self.explicit_typed_values.insert(cast);
                            self.val_types.insert(cast, ty.clone());
                            cast
                        } else {
                            opq
                        }
                    };
                    if let Some(ty) = resolved_pty {
                        self.val_types.entry(pv).or_insert_with(|| ty.clone());
                        let vk = self.declare_var(&pname);
                        self.var_types.insert(vk, ty);
                        self.cursor.write_var(vk, pv);
                    } else {
                        let vk = self.declare_var(&pname);
                        self.cursor.write_var(vk, pv);
                    }
                }
            }
        }
        self.declare_named_results(node.child_by_field_name("result"));
        if let Some(body) = node.child_by_field_name("body") {
            let lit_b = self.cursor.builder.new_block();
            let after_lit_b = self.cursor.builder.new_block();
            if execution == LiteralExecution::Immediate {
                self.cursor.terminate_jump(lit_b);
            } else {
                // Keep the body visible to analysis. A callback may run at an unknown time.
                let condition = self.cursor.builder.emit(
                    Inst::Opaque {
                        kind: OpaqueKind::ClosureInvoke,
                        label: None,
                        args: Vec::new(),
                    },
                    span,
                );
                self.cursor
                    .terminate_branch(condition, None, lit_b, after_lit_b);
            }

            let saved_loops = std::mem::take(&mut self.loops);
            let saved_switches = std::mem::take(&mut self.switch_breaks);
            self.func_literal_exits.push(after_lit_b);

            self.cursor.switch_to(lit_b);
            self.cursor.builder.seal_block(lit_b);
            self.lower_children(body)?;
            if !self.cursor.terminated {
                self.cursor.terminate_jump(after_lit_b);
            }

            self.func_literal_exits.pop();
            self.loops = saved_loops;
            self.switch_breaks = saved_switches;

            self.cursor.builder.seal_block(after_lit_b);
            self.cursor.switch_to(after_lit_b);
        }
        self.captured_before = previous_capture;
        if let Some(previous) = previous_writes {
            let (_, writes) = self.delayed_writes.take().expect("active deferred literal");
            self.delayed_writes = previous;
            for key in writes {
                let original = self.cursor.builder.read_var(key, before_literal);
                self.cursor.write_var(key, original);
            }
        }
        Ok(self.cursor.builder.emit(Inst::Const(Literal::Null), span))
    }

    /// Lowers a Go `type_conversion_expression` (e.g. `[]byte(x)`, `string(b)`).
    pub(super) fn lower_type_conversion(
        &mut self,
        node: Node<'_>,
    ) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let ty_node = node.child_by_field_name("type");
        let ty_text = ty_node
            .map(|t| normalize_go_callee(&self.file_ctx.src[t.byte_range()]))
            .unwrap_or_default();
        let mut cur = node.walk();
        let mut last = None;
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" && Some(child) != ty_node {
                last = Some(self.lower_expr(child)?);
            }
        }
        let val =
            last.unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span));
        if ty_text == "string" {
            self.string_values.insert(val);
            return Ok(val);
        }
        let resolved_ty = self.file_ctx.resolve_type_name(&ty_text);
        if is_non_trivial_go_type(&resolved_ty) {
            let cast = self.cursor.builder.emit(
                Inst::Cast {
                    value: val,
                    ty: TypeRef::new(resolved_ty.clone()),
                },
                span,
            );
            self.explicit_typed_values.insert(cast);
            self.val_types.insert(cast, resolved_ty);
            return Ok(cast);
        }
        Ok(val)
    }

    /// Lowers a Go `type_assertion_expression` (`expr.(T)`), preserving operand flow and
    /// attaching `Inst::Cast` for the resolved target type.
    pub(super) fn lower_type_assertion(
        &mut self,
        node: Node<'_>,
    ) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let Some(operand) = node.child_by_field_name("operand") else {
            return Ok(self.cursor.builder.emit(Inst::Const(Literal::Null), span));
        };
        let val = self.lower_expr(operand)?;
        let Some(ty_node) = node.child_by_field_name("type") else {
            return Ok(val);
        };
        let mut inner_ty = ty_node;
        while matches!(inner_ty.kind(), "pointer_type" | "parenthesized_type") {
            let mut cursor = inner_ty.walk();
            let Some(next) = inner_ty
                .named_children(&mut cursor)
                .find(|c| c.kind() != "comment")
            else {
                break;
            };
            inner_ty = next;
        }
        let raw_ty = extract_go_field_type(inner_ty, self.file_ctx.src);
        if raw_ty.is_empty() || raw_ty == "type" {
            return Ok(val);
        }
        let resolved_ty = self.file_ctx.resolve_composite_type(&raw_ty);
        let cast = self.cursor.builder.emit(
            Inst::Cast {
                value: val,
                ty: TypeRef::new(resolved_ty.clone()),
            },
            span,
        );
        self.explicit_typed_values.insert(cast);
        self.val_types.insert(cast, resolved_ty.clone());
        if resolved_ty == "string" || self.string_values.contains(&val) {
            self.string_values.insert(cast);
        }
        Ok(cast)
    }

    /// Lowers a single `keyed_element` inside a Go `composite_literal` and stores it on `obj`.
    fn lower_keyed_composite_elem(
        &mut self,
        obj: ValueIdx,
        child: Node<'_>,
        resolved_type: &str,
        elided_elem_type: &Option<String>,
        extra_config: Option<&Kb>,
    ) -> Result<(), FrontendError> {
        let key_node = child
            .child_by_field_name("key")
            .or_else(|| child.named_child(0));
        let val_node = child
            .child_by_field_name("value")
            .or_else(|| child.named_child(1));
        let field_name = key_node
            .map(|k| {
                let inner = if k.kind() == "literal_element" {
                    k.named_child(0).unwrap_or(k)
                } else {
                    k
                };
                self.file_ctx.src[inner.byte_range()].trim()
            })
            .unwrap_or("");
        let field_elided_ty =
            if inner_has_map_or_struct_elided_type(resolved_type, elided_elem_type) {
                elided_elem_type.clone().or_else(|| {
                    self.file_ctx
                        .resolve_field_type(resolved_type, field_name)
                        .map(|(t, _)| t)
                        .filter(|t| is_non_trivial_go_type(t))
                })
            } else {
                None
            };
        let val_idx = match val_node {
            Some(vn) => {
                let inner = if vn.kind() == "literal_element" {
                    vn.named_child(0).unwrap_or(vn)
                } else {
                    vn
                };
                let inner = without_parentheses(inner);
                // Preserve symbolic package slice references (e.g. `core.CipherSuites`)
                // on modeled `tls_cipher_suites` fields so `GlobalConstTable` uint16 decoding runs.
                let static_field = inner.kind() == "selector_expression"
                    && inner
                        .child_by_field_name("operand")
                        .is_some_and(|op| !self.is_value_selector_operand(op));
                if static_field
                    && self.file_ctx.kb.is_some_and(|kb| {
                        kb.type_has_field_meaning(
                            ModelLanguage::Go,
                            resolved_type,
                            field_name,
                            ParamMeaning::CipherSuites,
                        )
                    })
                {
                    let text = normalize_go_callee(&self.file_ctx.src[inner.byte_range()]);
                    let field_span = ts_node_span(inner, self.file_ctx.file_sym);
                    let v = self
                        .cursor
                        .builder
                        .emit(Inst::Const(Literal::Str(text)), field_span);
                    self.string_values.insert(v);
                    v
                } else if inner.kind() == "literal_value" && field_elided_ty.is_some() {
                    let ety = field_elided_ty.as_deref().expect("checked");
                    self.lower_elided_composite_literal(inner, ety)?
                } else {
                    let value = self.lower_expr(inner)?;
                    if static_field
                        && extra_config.is_some_and(|kb| {
                            kb.type_has_field_meaning(
                                ModelLanguage::Go,
                                resolved_type,
                                field_name,
                                ParamMeaning::CipherSuites,
                            )
                        })
                    {
                        let text = normalize_go_callee(&self.file_ctx.src[inner.byte_range()]);
                        self.evidence
                            .replace(value, Inst::Const(Literal::Str(text)));
                    }
                    value
                }
            }
            None => self.cursor.builder.emit(
                Inst::Const(Literal::Null),
                ts_node_span(child, self.file_ctx.file_sym),
            ),
        };
        let _ = self.cursor.builder.emit(
            Inst::Store {
                base: obj,
                field: FieldName::new(field_name),
                value: val_idx,
            },
            ts_node_span(child, self.file_ctx.file_sym),
        );
        Ok(())
    }

    /// Lowers a single unkeyed element inside a Go `composite_literal` as `OpaqueKind::AggregateElem`.
    fn lower_unkeyed_composite_elem(
        &mut self,
        obj: ValueIdx,
        child: Node<'_>,
        elem_node: Node<'_>,
        elided_elem_type: Option<&str>,
    ) -> Result<(), FrontendError> {
        let val_idx =
            if let (true, Some(ety)) = (elem_node.kind() == "literal_value", elided_elem_type) {
                self.lower_elided_composite_literal(elem_node, ety)?
            } else {
                self.lower_expr(elem_node)?
            };
        let _ = self.cursor.builder.emit(
            Inst::Opaque {
                kind: OpaqueKind::AggregateElem,
                label: None,
                args: vec![obj, val_idx],
            },
            ts_node_span(child, self.file_ctx.file_sym),
        );
        Ok(())
    }

    /// Lowers a Go `composite_literal` node as `Inst::Const(Literal::Bytes)` for constant numeric
    /// slice/array literals, or `Inst::New` followed by `Inst::Store` for each
    /// keyed element and `Inst::Opaque` for each unkeyed element.
    pub(super) fn lower_composite_literal(
        &mut self,
        node: Node<'_>,
    ) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if let Some((_, bytes)) = eval_go_const_numeric_composite(node, self.file_ctx.src) {
            return Ok(self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Bytes(bytes)), span));
        }
        let raw_type = node
            .child_by_field_name("type")
            .map(|t| normalize_go_callee(&self.file_ctx.src[t.byte_range()]))
            .unwrap_or_default();
        let resolved_type = self.file_ctx.resolve_composite_type(&raw_type);
        let elided_elem_type = self
            .file_ctx
            .resolve_slice_elem_type(&raw_type)
            .or_else(|| self.file_ctx.resolve_map_val_type(&raw_type));

        let extra_config = self.file_ctx.workspace.and_then(|w| w.kb).filter(|kb| {
            kb.package_owns_field_meaning(
                ModelLanguage::Go,
                resolved_type.rsplit_once('.').map_or("", |(p, _)| p),
                true,
                ParamMeaning::CipherSuites,
            )
        });

        let obj = self.cursor.builder.emit(
            Inst::New {
                ty: TypeRef::new(resolved_type.clone()),
                args: Vec::new(),
            },
            span,
        );
        self.explicit_typed_values.insert(obj);
        if is_non_trivial_go_type(&resolved_type) {
            self.val_types.insert(obj, resolved_type.clone());
        }

        if let Some(body) = node.child_by_field_name("body") {
            let mut cur = body.walk();
            for child in body.named_children(&mut cur) {
                match child.kind() {
                    "comment" => {}
                    "keyed_element" => {
                        self.lower_keyed_composite_elem(
                            obj,
                            child,
                            &resolved_type,
                            &elided_elem_type,
                            extra_config,
                        )?;
                    }
                    "literal_element" => {
                        let inner = child.named_child(0).unwrap_or(child);
                        self.lower_unkeyed_composite_elem(
                            obj,
                            child,
                            inner,
                            elided_elem_type.as_deref(),
                        )?;
                    }
                    _ => {
                        self.lower_unkeyed_composite_elem(
                            obj,
                            child,
                            child,
                            elided_elem_type.as_deref(),
                        )?;
                    }
                }
            }
        }

        Ok(obj)
    }

    /// Lowers a nested `literal_value` whose outer Go slice, array, map, or struct field provides
    /// its elided concrete type `resolved_type`.
    pub(super) fn lower_elided_composite_literal(
        &mut self,
        body: Node<'_>,
        resolved_type: &str,
    ) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(body, self.file_ctx.file_sym);
        let obj = self.cursor.builder.emit(
            Inst::New {
                ty: TypeRef::new(resolved_type.to_owned()),
                args: Vec::new(),
            },
            span,
        );
        self.explicit_typed_values.insert(obj);
        if is_non_trivial_go_type(resolved_type) {
            self.val_types.insert(obj, resolved_type.to_owned());
        }
        let mut cur = body.walk();
        for child in body.named_children(&mut cur) {
            match child.kind() {
                "comment" => {}
                "keyed_element" => {
                    let key_node = child
                        .child_by_field_name("key")
                        .or_else(|| child.named_child(0));
                    let val_node = child
                        .child_by_field_name("value")
                        .or_else(|| child.named_child(1));
                    let field_name = key_node
                        .map(|k| {
                            let inner = if k.kind() == "literal_element" {
                                k.named_child(0).unwrap_or(k)
                            } else {
                                k
                            };
                            self.file_ctx.src[inner.byte_range()].trim()
                        })
                        .unwrap_or("");
                    let val_idx = match val_node {
                        Some(vn) => {
                            let inner = if vn.kind() == "literal_element" {
                                vn.named_child(0).unwrap_or(vn)
                            } else {
                                vn
                            };
                            self.lower_expr(without_parentheses(inner))?
                        }
                        None => self.cursor.builder.emit(
                            Inst::Const(Literal::Null),
                            ts_node_span(child, self.file_ctx.file_sym),
                        ),
                    };
                    let _ = self.cursor.builder.emit(
                        Inst::Store {
                            base: obj,
                            field: FieldName::new(field_name),
                            value: val_idx,
                        },
                        ts_node_span(child, self.file_ctx.file_sym),
                    );
                }
                "literal_element" => {
                    let inner = child.named_child(0).unwrap_or(child);
                    let val_idx = self.lower_expr(inner)?;
                    let _ = self.cursor.builder.emit(
                        Inst::Opaque {
                            kind: OpaqueKind::AggregateElem,
                            label: None,
                            args: vec![obj, val_idx],
                        },
                        ts_node_span(child, self.file_ctx.file_sym),
                    );
                }
                _ => {
                    let val_idx = self.lower_expr(child)?;
                    let _ = self.cursor.builder.emit(
                        Inst::Opaque {
                            kind: OpaqueKind::AggregateElem,
                            label: None,
                            args: vec![obj, val_idx],
                        },
                        ts_node_span(child, self.file_ctx.file_sym),
                    );
                }
            }
        }
        Ok(obj)
    }

    /// Returns `true` when `op` in a `selector_expression` lowers to an SSA runtime value
    /// (local variable, call result, composite literal, index expression, or chained load)
    /// rather than an imported package or static dotted symbol path.
    pub(super) fn is_value_selector_operand(&self, op: Node<'_>) -> bool {
        let cur = without_parentheses(op);
        match cur.kind() {
            "identifier" => {
                let name = self.file_ctx.src[cur.byte_range()].trim();
                self.lookup_var(name).is_some()
            }
            "selector_expression" | "unary_expression" => cur
                .child_by_field_name("operand")
                .is_some_and(|inner| self.is_value_selector_operand(inner)),
            "call_expression"
            | "composite_literal"
            | "index_expression"
            | "slice_expression"
            | "type_assertion_expression" => true,
            _ => false,
        }
    }

    /// Lowers a non-value Go `selector_expression` (imported package constant, function reference,
    /// or package global such as `rand.Reader`).
    pub(super) fn lower_nonlocal_selector(&mut self, text: &str, span: Span) -> ValueIdx {
        let (resolved, pkg_opt) = self.file_ctx.resolve_package_selector(text);
        if let Some(value) = self
            .file_ctx
            .kb
            .and_then(|kb| selector_literal(kb, text, &resolved, pkg_opt.is_some()))
        {
            let is_string = matches!(value, Literal::Str(_));
            let result = self.cursor.builder.emit(Inst::Const(value), span);
            if is_string {
                self.string_values.insert(result);
            }
            return result;
        }
        let global_ty = self
            .file_ctx
            .resolve_global_type(&resolved)
            .filter(|t| is_non_trivial_go_type(t))
            .map(ToOwned::to_owned);
        let workspace = self.file_ctx.workspace;
        let extra_literal = workspace
            .and_then(|w| w.kb)
            .and_then(|kb| selector_literal(kb, text, &resolved, pkg_opt.is_some()));
        let extra_type = workspace
            .and_then(|w| w.lookup)
            .and_then(|idx| idx.resolve_global_type(&resolved));
        let gref = self.cursor.builder.emit(
            Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(resolved))),
            span,
        );
        if let Some(gty) = global_ty {
            self.val_types.insert(gref, gty);
        } else if let Some(value) = extra_literal {
            self.evidence.replace(gref, Inst::Const(value));
        } else if let Some(ty) = extra_type {
            self.evidence.set_type(gref, ty);
        }
        gref
    }

    /// Resolves declared Go return slot types for a call expression using local/workspace signatures.
    pub(super) fn resolve_go_call_return_slots(
        &self,
        raw_fn_text: &str,
        recv_val: Option<ValueIdx>,
        function_node: Node<'_>,
    ) -> Option<Vec<Option<String>>> {
        if let Some(rv) = recv_val {
            if let Some(recv_ty) = self.val_types.get(&rv) {
                let method = function_node
                    .child_by_field_name("field")
                    .map(|f| normalize_go_callee(&self.file_ctx.src[f.byte_range()]))
                    .unwrap_or_else(|| {
                        raw_fn_text
                            .rsplit('.')
                            .next()
                            .unwrap_or(raw_fn_text)
                            .to_owned()
                    });
                let key = format!("{recv_ty}.{method}");
                if let Some(slots) = self
                    .file_ctx
                    .resolve_fn_returns(&key)
                    .map(<[Option<String>]>::to_vec)
                    .or_else(|| FileLowerCtx::resolve_kb_return_slots(self.file_ctx.kb, &key))
                {
                    return Some(slots);
                }
            }
            return None;
        }

        if raw_fn_text.contains('.') {
            let (resolved_sel, pkg_opt) = self.file_ctx.resolve_package_selector(raw_fn_text);
            if pkg_opt.is_some() {
                if let Some(slots) = self
                    .file_ctx
                    .resolve_fn_returns(&resolved_sel)
                    .map(<[Option<String>]>::to_vec)
                    .or_else(|| {
                        FileLowerCtx::resolve_kb_return_slots(self.file_ctx.kb, &resolved_sel)
                    })
                {
                    return Some(slots);
                }
            }
            if let Some((prefix, method)) = raw_fn_text.rsplit_once('.') {
                let (resolved_prefix, _) = self.file_ctx.resolve_package_selector(prefix);
                if let Some(gty) = self.file_ctx.resolve_global_type(&resolved_prefix) {
                    let key = format!("{gty}.{method}");
                    if let Some(slots) = self
                        .file_ctx
                        .resolve_fn_returns(&key)
                        .map(<[Option<String>]>::to_vec)
                        .or_else(|| FileLowerCtx::resolve_kb_return_slots(self.file_ctx.kb, &key))
                    {
                        return Some(slots);
                    }
                }
            }
            return None;
        }

        let qual = self.file_ctx.qualify_go_type_name(raw_fn_text);
        self.file_ctx
            .resolve_fn_returns(&qual)
            .map(<[Option<String>]>::to_vec)
    }

    /// Lowers Go `[]byte(x)`, `string(x)`, and built-in `new(T)` call syntax when recognized.
    fn try_lower_builtin_cast_or_new(
        &mut self,
        node: Node<'_>,
        raw_fn_text: &str,
        span: Span,
    ) -> Result<Option<ValueIdx>, FrontendError> {
        if matches!(raw_fn_text, "[]byte" | "string") {
            if let Some(args_node) = node.child_by_field_name("arguments") {
                let mut cur = args_node.walk();
                let mut last = None;
                for child in args_node.named_children(&mut cur) {
                    if child.kind() != "comment" {
                        last = Some(self.lower_expr(child)?);
                    }
                }
                if let Some(val) = last {
                    if raw_fn_text == "string" {
                        self.string_values.insert(val);
                    }
                    return Ok(Some(val));
                }
            }
        }
        if raw_fn_text == "new" && self.lookup_var("new").is_none() {
            if let Some(args_node) = node.child_by_field_name("arguments") {
                let mut cur = args_node.walk();
                let type_nodes: Vec<Node<'_>> = args_node
                    .named_children(&mut cur)
                    .filter(|c| c.kind() != "comment")
                    .collect();
                if type_nodes.len() == 1 {
                    let raw_ty = self.file_ctx.src[type_nodes[0].byte_range()].trim();
                    let resolved_ty = self.file_ctx.resolve_type_name(raw_ty);
                    let alloc = self.cursor.builder.emit(
                        Inst::New {
                            ty: TypeRef::new(resolved_ty.clone()),
                            args: Vec::new(),
                        },
                        span,
                    );
                    if is_non_trivial_go_type(&resolved_ty) {
                        self.val_types.insert(alloc, resolved_ty);
                    }
                    return Ok(Some(alloc));
                }
            }
        }
        Ok(None)
    }

    /// Resolves an explicit receiver expression on a selector call, returning `(receiver, chained)`.
    fn resolve_call_receiver(
        &mut self,
        function_node: Node<'_>,
        span: Span,
    ) -> Result<(Option<ValueIdx>, bool), FrontendError> {
        if function_node.kind() != "selector_expression" {
            return Ok((None, false));
        }
        let Some(op) = function_node.child_by_field_name("operand") else {
            return Ok((None, false));
        };
        if op.kind() == "identifier" {
            let op_name = self.file_ctx.src[op.byte_range()].trim();
            if let Some(vk) = self.lookup_var(op_name) {
                return Ok((Some(self.read_local(op_name, vk, span)), false));
            }
            if let Some(gty) = self
                .file_ctx
                .resolve_global_type(op_name)
                .filter(|t| is_non_trivial_go_type(t))
                .map(ToOwned::to_owned)
            {
                let qual_g = self.file_ctx.qualify_go_type_name(op_name);
                let gref = self.cursor.builder.emit(
                    Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(qual_g))),
                    span,
                );
                self.val_types.insert(gref, gty);
                return Ok((Some(gref), false));
            }
            return Ok((None, false));
        }
        if self.is_value_selector_operand(op) {
            return Ok((Some(self.lower_expr(op)?), true));
        }
        let op_text = normalize_go_callee(&self.file_ctx.src[op.byte_range()]);
        let (resolved_op, _) = self.file_ctx.resolve_package_selector(&op_text);
        if let Some(gty) = self
            .file_ctx
            .resolve_global_type(&resolved_op)
            .filter(|t| is_non_trivial_go_type(t))
            .map(ToOwned::to_owned)
        {
            let gref = self.cursor.builder.emit(
                Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(resolved_op))),
                span,
            );
            self.val_types.insert(gref, gty);
            return Ok((Some(gref), false));
        }
        Ok((None, false))
    }

    /// Resolves a static call target to a KB-declared `env_read` or `config_read` global source.
    fn find_source_reader(
        &self,
        kb: &Kb,
        lookup: Option<&dyn GoLookup>,
        function_node: Node<'_>,
        function_name: &str,
    ) -> Option<fn(Option<String>) -> GlobalTarget> {
        let source_reader = |qualified| {
            kb.sinks_for_symbol(&SymbolPath::new(qualified))
                .iter()
                .find_map(|source| match source.kind.as_str() {
                    "env_read" => Some(GlobalTarget::Env as fn(Option<String>) -> GlobalTarget),
                    "config_read" => {
                        Some(GlobalTarget::Config as fn(Option<String>) -> GlobalTarget)
                    }
                    _ => None,
                })
        };
        if function_node.kind() == "identifier" {
            // A dot import exposes its package's exported names without a selector.
            if !self
                .file_ctx
                .imports
                .iter()
                .any(|import| import.is_wildcard)
            {
                return None;
            }
            let local = self.file_ctx.qualify_go_type_name(function_name);
            if self.file_ctx.resolve_fn_returns(&local).is_some()
                || lookup.is_some_and(|idx| idx.resolve_fn_returns(&local).is_some())
            {
                return None;
            }
            let mut matches = self
                .file_ctx
                .imports
                .iter()
                .filter(|import| import.is_wildcard)
                .filter_map(|import| {
                    source_reader(format!("{}.{function_name}", import.path.as_str()))
                });
            let reader = matches.next()?;
            return matches.next().is_none().then_some(reader);
        }
        let (qualified, _) = self.file_ctx.resolve_package_selector(function_name);
        source_reader(qualified)
    }

    /// Lowers positional argument expressions for a Go call, preserving a leading `slice_type`
    /// argument on `make` as an opaque type reference.
    fn lower_call_args(
        &mut self,
        arguments_node: Node<'_>,
        raw_fn_text: &str,
    ) -> Result<Vec<ValueIdx>, FrontendError> {
        let mut args = Vec::new();
        let mut cursor = arguments_node.walk();
        for child in arguments_node.named_children(&mut cursor) {
            if args.is_empty() && raw_fn_text == "make" && child.kind() == "slice_type" {
                // A slice type is legal here only in the built-in make. Preserve
                // it so a shadowing function named make cannot imply a length.
                args.push(self.cursor.builder.emit(
                    Inst::Opaque {
                        kind: OpaqueKind::TypeRef,
                        label: Some("slice_type".to_owned()),
                        args: Vec::new(),
                    },
                    ts_node_span(child, self.file_ctx.file_sym),
                ));
            } else if child.kind() != "comment" {
                args.push(self.lower_expr(child)?);
            }
        }
        Ok(args)
    }

    /// Lowers a recognized `env_read` or `config_read` call into an `Inst::GlobalRef` while
    /// still lowering any non-literal argument expressions for side effects and nested reads.
    fn lower_source_read_call(
        &mut self,
        arguments_node: Node<'_>,
        read: fn(Option<String>) -> GlobalTarget,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        let key = self.extract_first_string_arg_key(arguments_node);
        let mut cur = arguments_node.walk();
        for child in arguments_node.named_children(&mut cur) {
            if child.kind() != "comment"
                && !matches!(
                    child.kind(),
                    "interpreted_string_literal" | "raw_string_literal"
                )
            {
                let _ = self.lower_expr(child)?;
            }
        }
        let v = self.cursor.builder.emit(Inst::GlobalRef(read(key)), span);
        self.string_values.insert(v);
        Ok(v)
    }

    /// Lowers a Go `call_expression` node.
    pub(super) fn lower_call(&mut self, node: Node<'_>) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let function_node =
            node.child_by_field_name("function")
                .ok_or_else(|| FrontendError::Parse {
                    file: self.file_ctx.file.as_str().to_owned(),
                    reason: "call missing function".to_owned(),
                })?;

        let function_node = without_parentheses(function_node);
        let raw_fn_text = normalize_go_callee(&self.file_ctx.src[function_node.byte_range()]);
        if let Some(val) = self.try_lower_builtin_cast_or_new(node, &raw_fn_text, span)? {
            return Ok(val);
        }

        let (recv_val, chained_receiver_lowered) =
            self.resolve_call_receiver(function_node, span)?;
        let return_slots = self.resolve_go_call_return_slots(&raw_fn_text, recv_val, function_node);
        let typed_recv = recv_val.map(|rv| self.ensure_typed_receiver(rv, span));

        let shadows_import = recv_val.is_some()
            && raw_fn_text.split_once('.').is_some_and(|(owner, _)| {
                self.file_ctx
                    .imports
                    .iter()
                    .any(|import| go_import_matches_local_pkg(import, owner))
            });
        let function_name = if chained_receiver_lowered || shadows_import {
            function_node
                .child_by_field_name("field")
                .map(|f| normalize_go_callee(&self.file_ctx.src[f.byte_range()]))
                .unwrap_or_else(|| "<anonymous>".to_owned())
        } else {
            self.file_ctx.resolve_package_selector(&raw_fn_text).0
        };

        let local_callee = (function_node.kind() == "identifier")
            .then(|| self.lookup_var(&raw_fn_text))
            .flatten()
            .map(|var| self.read_local(&raw_fn_text, var, span));

        let arguments_node =
            node.child_by_field_name("arguments")
                .ok_or_else(|| FrontendError::Parse {
                    file: self.file_ctx.file.as_str().to_owned(),
                    reason: "call missing arguments".to_owned(),
                })?;

        let static_call = local_callee.is_none() && recv_val.is_none();
        let workspace_receiver = self.workspace_receiver(function_node, recv_val);
        let extra_read = self
            .file_ctx
            .workspace
            .filter(|_| static_call && workspace_receiver.is_none())
            .and_then(|w| {
                w.kb.and_then(|kb| {
                    self.find_source_reader(kb, w.lookup, function_node, &function_name)
                })
            });
        let read = self.file_ctx.kb.filter(|_| static_call).and_then(|kb| {
            self.find_source_reader(kb, self.file_ctx.lookup, function_node, &function_name)
        });
        if let Some(read) = read {
            return self.lower_source_read_call(arguments_node, read, span);
        }

        let args = self.lower_call_args(arguments_node, &raw_fn_text)?;
        if function_node.kind() == "func_literal" {
            // Go evaluates the arguments before entering an immediately invoked literal.
            self.in_scope(|ctx| ctx.lower_func_literal(function_node, &args))?;
        }

        let target = if let Some(callee) = local_callee {
            CallTarget::Dynamic(callee)
        } else {
            self.file_ctx
                .resolve_target
                .and_then(|resolve| resolve(&self.file_ctx.imports, &function_name))
                .unwrap_or_else(|| CallTarget::Static(SymbolPath::new(function_name)))
        };

        let additional_target = if static_call && workspace_receiver.is_none() {
            self.file_ctx
                .workspace
                .and_then(|w| w.resolve_target)
                .and_then(|resolve| {
                    if let CallTarget::Static(symbol) = &target {
                        resolve(&self.file_ctx.imports, symbol.as_str())
                    } else {
                        None
                    }
                })
        } else {
            None
        };
        let inst = Inst::Call {
            target,
            recv: typed_recv,
            args,
            kwargs: Vec::new(),
        };

        let call_val = self.cursor.builder.emit(inst, span);
        if let Some(read) = extra_read {
            let key = self.extract_first_string_arg_key(arguments_node);
            self.evidence.replace(call_val, Inst::GlobalRef(read(key)));
        } else {
            if let Some(target) = additional_target {
                self.evidence.changes.targets.insert(call_val, target);
            }
            if return_slots.is_none() && local_callee.is_none() {
                self.record_workspace_returns(
                    call_val,
                    &raw_fn_text,
                    function_node,
                    recv_val,
                    workspace_receiver.as_ref(),
                );
            }
            if let Some(receiver) = workspace_receiver {
                self.evidence.changes.receivers.insert(call_val, receiver);
            }
        }
        let returns_string = self
            .file_ctx
            .kb
            .and_then(|kb| kb.return_type_for_symbol(ModelLanguage::Go, &raw_fn_text, None))
            .is_some_and(|ret| matches!(ret.as_str(), "string" | "str"));
        if returns_string {
            self.string_values.insert(call_val);
        }
        if let Some(slots) = return_slots {
            if let Some(slot0_ty) = slots.first().and_then(|o| o.as_ref()).cloned() {
                if is_non_trivial_go_type(&slot0_ty) {
                    self.val_types.insert(call_val, slot0_ty);
                }
            }
            self.call_return_slots.insert(call_val, slots);
        }
        Ok(call_val)
    }

    /// Extracts a constant string key from the first argument of an env/config read call,
    /// returning `None` when the argument is missing or non-literal.
    pub(super) fn extract_first_string_arg_key(&self, arguments_node: Node<'_>) -> Option<String> {
        let mut cur = arguments_node.walk();
        let first_arg = arguments_node
            .named_children(&mut cur)
            .find(|c| c.kind() != "comment")?;
        match first_arg.kind() {
            "interpreted_string_literal" | "raw_string_literal" => {
                let raw = self.file_ctx.src[first_arg.byte_range()].trim();
                let unquoted = raw.trim_matches(['"', '`']);
                (!unquoted.is_empty()).then(|| unquoted.to_owned())
            }
            "identifier" => {
                let ident = self.file_ctx.src[first_arg.byte_range()].trim();
                for g in &self.file_ctx.globals {
                    if g.name.as_str() == ident {
                        if let Some(Literal::Str(ref s)) = g.value {
                            if !s.is_empty() {
                                return Some(s.clone());
                            }
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }
}
