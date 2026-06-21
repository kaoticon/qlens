// Breadcrumb: crates/qlens-frontend-python/src/lower/expr.rs — Python expression, factory descriptor, keyword argument, and call lowering.
//! Python expression, factory descriptor, keyword argument, and call lowering.

use qlens_frontend_common::{
    lowering::{fresh_var, ts_node_span},
    parse_int_literal, FrontendError, IntSyntax,
};
use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{DiagnosticLevel, Span};
use qlens_ir::{
    BinaryOp, CallTarget, FieldName, GlobalTarget, Inst, IrDiagnostic, IrDiagnosticCode, Literal,
    OpaqueKind, SymbolPath, TypeRef, UnaryOp, ValueIdx, VarKey,
};
use tree_sitter::Node;

/// Maps a Python unary operator token to a typed [`UnaryOp`].
fn map_python_unary_op(op: &str) -> Option<UnaryOp> {
    match op {
        "-" => Some(UnaryOp::Neg),
        "+" => Some(UnaryOp::Pos),
        "~" => Some(UnaryOp::BitNot),
        "not" => Some(UnaryOp::Not),
        _ => None,
    }
}

/// Maps a Python binary or comparison operator token to a typed [`BinaryOp`].
fn map_python_binary_op(op: &str) -> Option<BinaryOp> {
    match op {
        "+" => Some(BinaryOp::Add),
        "-" => Some(BinaryOp::Sub),
        "*" => Some(BinaryOp::Mul),
        "/" => Some(BinaryOp::Div),
        "//" => Some(BinaryOp::FloorDiv),
        "%" => Some(BinaryOp::Rem),
        "**" => Some(BinaryOp::Pow),
        "&" => Some(BinaryOp::BitAnd),
        "|" => Some(BinaryOp::BitOr),
        "^" => Some(BinaryOp::BitXor),
        "<<" => Some(BinaryOp::Shl),
        ">>" => Some(BinaryOp::Shr),
        "==" => Some(BinaryOp::Eq),
        "!=" => Some(BinaryOp::Ne),
        "<" => Some(BinaryOp::Lt),
        "<=" => Some(BinaryOp::Le),
        ">" => Some(BinaryOp::Gt),
        ">=" => Some(BinaryOp::Ge),
        "in" => Some(BinaryOp::In),
        "not in" => Some(BinaryOp::NotIn),
        "is" => Some(BinaryOp::Is),
        "is not" => Some(BinaryOp::IsNot),
        "and" => Some(BinaryOp::LogicalAnd),
        "or" => Some(BinaryOp::LogicalOr),
        _ => None,
    }
}

/// Looks up a KB sink classification mapping `env_read` / `config_read` to [`GlobalTarget`].
fn sink_global_target(kb: &Kb, symbol: &str) -> Option<fn(Option<String>) -> GlobalTarget> {
    kb.sinks_for_symbol(&SymbolPath::new(symbol))
        .iter()
        .find_map(|source| match source.kind.as_str() {
            "env_read" => Some(GlobalTarget::Env as fn(Option<String>) -> GlobalTarget),
            "config_read" => Some(GlobalTarget::Config as fn(Option<String>) -> GlobalTarget),
            _ => None,
        })
}

use super::*;
use crate::declarations::qualify_python_class;

impl<'a, 'b> FnLowerCtx<'a, 'b> {
    /// Lowers a Python ternary `conditional_expression` (`conseq if cond else alt`) across basic blocks.
    pub(super) fn lower_conditional_expr(
        &mut self,
        node: Node<'a>,
    ) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut cur = node.walk();
        let children: Vec<Node<'a>> = node
            .named_children(&mut cur)
            .filter(|c| c.kind() != "comment")
            .collect();
        if children.len() < 3 {
            let mut last = None;
            for c in children {
                last = Some(self.lower_expr(c)?);
            }
            return Ok(
                last.unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span))
            );
        }
        // In tree-sitter-python, `conditional_expression` children are `[consequence, condition, alternative]`.
        let conseq_node = children[0];
        let cond_node = children[1];
        let alt_node = children[2];

        let cond_val = self.lower_expr(cond_node)?;
        let narrowing = self.extract_isinstance_narrowing(cond_node);
        let non_null_narrowing = self.extract_non_null_var_narrowing(cond_node);
        let entry_state = self.capture_flow_state();
        let then_b = self.cursor.builder.new_block();
        let else_b = self.cursor.builder.new_block();
        let merge_b = self.cursor.builder.new_block();
        let tmp_vk = fresh_var(&mut self.next_var_id);

        let cond_span = Some(ts_node_span(cond_node, self.file_ctx.file_sym));
        self.cursor
            .terminate_branch(cond_val, cond_span, then_b, else_b);

        self.cursor.switch_to(then_b);
        self.cursor.builder.seal_block(then_b);
        self.restore_flow_state(&entry_state);
        if let Some(ref cond) = narrowing {
            self.apply_branch_narrowing(cond, true, span);
        }
        if let Some((ref var_name, keep_non_null)) = non_null_narrowing {
            self.apply_non_null_narrowing(var_name, keep_non_null, span);
        }
        let t_val = self.lower_expr(conseq_node)?;
        let t_types = self.node_type_set(conseq_node, t_val);
        let t_loader = self.node_polymorphic_loader(conseq_node, t_val);
        self.cursor.write_var(tmp_vk, t_val);
        self.cursor.terminate_jump(merge_b);

        self.cursor.switch_to(else_b);
        self.cursor.builder.seal_block(else_b);
        self.restore_flow_state(&entry_state);
        if let Some(ref cond) = narrowing {
            self.apply_branch_narrowing(cond, false, span);
        }
        if let Some((ref var_name, keep_non_null)) = non_null_narrowing {
            self.apply_non_null_narrowing(var_name, !keep_non_null, span);
        }
        let e_val = self.lower_expr(alt_node)?;
        let e_types = self.node_type_set(alt_node, e_val);
        let e_loader = self.node_polymorphic_loader(alt_node, e_val);
        self.cursor.write_var(tmp_vk, e_val);
        self.cursor.terminate_jump(merge_b);

        self.restore_flow_state(&entry_state);
        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        let mut merged_val = self.cursor.builder.read_var(tmp_vk, merge_b);
        if !t_types.is_empty() && !e_types.is_empty() {
            let mut merged_types = t_types;
            for ty in e_types {
                if !merged_types.contains(&ty) {
                    merged_types.push(ty);
                }
            }
            self.val_type_sets.insert(merged_val, merged_types.clone());
            if merged_types.len() == 1 {
                let cast_val = self.cursor.builder.emit(
                    Inst::Cast {
                        value: merged_val,
                        ty: TypeRef::new(&merged_types[0]),
                    },
                    span,
                );
                if self.parameter_values.contains(&t_val) && self.parameter_values.contains(&e_val)
                {
                    self.parameter_values.insert(cast_val);
                }
                self.val_type_sets.insert(cast_val, merged_types);
                merged_val = cast_val;
            }
        }
        if t_loader.is_some() && t_loader == e_loader {
            if let Some(kind) = t_loader {
                self.polymorphic_loader_vals.insert(merged_val, kind);
            }
        }
        Ok(merged_val)
    }

    /// Extracts the unquoted string content if `node` is a plain `string` literal without `interpolation`.
    pub(super) fn extract_plain_string_literal(&self, node: Node<'a>) -> Option<String> {
        if node.kind() != "string" {
            return None;
        }
        let mut cur = node.walk();
        if node
            .named_children(&mut cur)
            .any(|c| c.kind() == "interpolation")
        {
            return None;
        }
        let raw = self.file_ctx.src[node.byte_range()].trim();
        if is_python_bytes_literal(raw) {
            return None;
        }
        Some(strip_python_quotes(raw).to_owned())
    }

    /// Lowers a Python `string` CST node to `Inst::Const(Literal::Str)`, `Inst::Const(Literal::Bytes)`,
    /// or `Inst::Concat` (when it is an f-string with `interpolation` children).
    pub(super) fn lower_string_node(&mut self, node: Node<'a>) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut cur = node.walk();
        let has_interpolation = node
            .named_children(&mut cur)
            .any(|c| c.kind() == "interpolation");
        if !has_interpolation {
            let raw = self.file_ctx.src[node.byte_range()].trim();
            let unquoted = strip_python_quotes(raw);
            if is_python_bytes_literal(raw) {
                return Ok(self.cursor.builder.emit(
                    Inst::Const(Literal::Bytes(unquoted.as_bytes().to_vec())),
                    span,
                ));
            }
            let val = self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Str(unquoted.to_owned())), span);
            self.string_values.insert(val);
            return Ok(val);
        }

        let mut parts = Vec::new();
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "string_content" => {
                    let frag = &self.file_ctx.src[child.byte_range()];
                    let cspan = ts_node_span(child, self.file_ctx.file_sym);
                    let part_val = self
                        .cursor
                        .builder
                        .emit(Inst::Const(Literal::Str(frag.to_owned())), cspan);
                    self.string_values.insert(part_val);
                    parts.push(part_val);
                }
                "interpolation" => {
                    let expr_node = child.child_by_field_name("expression").or_else(|| {
                        let mut icur = child.walk();
                        let found = child.named_children(&mut icur).find(|n| {
                            !matches!(n.kind(), "type_conversion" | "format_specifier" | "comment")
                        });
                        found
                    });
                    if let Some(en) = expr_node {
                        parts.push(self.lower_expr(en)?);
                    }
                }
                _ => {}
            }
        }
        let val = self.cursor.builder.emit(Inst::Concat(parts), span);
        self.string_values.insert(val);
        Ok(val)
    }

    /// Keep a selector module member's imported identity separate from a runtime attribute.
    pub(super) fn selector_binding(&self, node: Node<'a>) -> Option<SelectorBinding<'a>> {
        let (owner, member) = match node.kind() {
            "attribute" => {
                let owner = node
                    .child_by_field_name("object")
                    .filter(|n| n.kind() == "identifier")?;
                let field = node.child_by_field_name("attribute")?;
                (owner, Some(self.file_ctx.src[field.byte_range()].trim()))
            }
            "identifier" => (node, None),
            _ => return None,
        };
        let hints = self.file_ctx.kb_hints?;
        let name = &self.file_ctx.src[owner.byte_range()];
        if !hints.selector_modules.contains_key(name)
            && !self.file_ctx.selector_mod_names.contains(name)
        {
            return None;
        }
        let runtime = SelectorBinding::Runtime { owner, member };
        if self.lookup_var(name).is_some()
            || self
                .file_ctx
                .module_import_is_rebound(name, node, self.fn_sym == "<module>")
        {
            return Some(runtime);
        }
        let Some(path) = self.file_ctx.visible_import(name, node) else {
            return Some(runtime);
        };
        let (sel_mod, selector) = hints.selector_member_of_import(path, member)?;
        if self
            .file_ctx
            .member_may_be_replaced(&sel_mod.module, selector)
        {
            return Some(runtime);
        }
        let resolved = match member {
            Some(field) => format!("{path}.{field}"),
            None => path.to_owned(),
        };
        Some(SelectorBinding::Imported(resolved))
    }

    /// Emits a runtime reference to a rebound, unimported, or member-replaced selector binding
    /// using `OpaqueKind::SourceIdent` so it stays distinct from static `GlobalTarget::Symbol`.
    pub(super) fn runtime_reference(
        &mut self,
        owner: Node<'a>,
        member: Option<&str>,
        span: Span,
    ) -> ValueIdx {
        let name = &self.file_ctx.src[owner.byte_range()];
        let base = if let Some(var) = self.lookup_var(name) {
            self.cursor.read_var(var)
        } else {
            self.cursor.builder.emit(
                Inst::Opaque {
                    kind: OpaqueKind::SourceIdent,
                    label: Some(name.to_owned()),
                    args: Vec::new(),
                },
                ts_node_span(owner, self.file_ctx.file_sym),
            )
        };
        match member {
            Some(field) => self.cursor.builder.emit(
                Inst::Load {
                    base,
                    field: FieldName::new(field),
                },
                span,
            ),
            None => base,
        }
    }

    /// Lowers a Python subscript expression, handling slices and KB-declared `__getitem__` sinks.
    fn lower_subscript_expr(
        &mut self,
        node: Node<'a>,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        let Some((val_node, sub_node)) = node
            .child_by_field_name("value")
            .zip(node.child_by_field_name("subscript"))
        else {
            return Ok(self.cursor.builder.emit(
                Inst::Opaque {
                    kind: OpaqueKind::Unmodeled,
                    label: Some(node.kind().to_owned()),
                    args: Vec::new(),
                },
                span,
            ));
        };
        if sub_node.kind() == "slice" {
            let base = self.lower_expr(val_node)?;
            let mut cur = sub_node.walk();
            let mut slots: [Option<(Node<'a>, ValueIdx)>; 3] = [None, None, None];
            let mut colon_count = 0usize;
            for child in sub_node.children(&mut cur) {
                if child.kind() == ":" {
                    if colon_count < 2 {
                        colon_count += 1;
                    }
                } else if child.is_named() && child.kind() != "comment" {
                    let lowered = self.lower_expr(child)?;
                    if slots[colon_count].is_none() {
                        slots[colon_count] = Some((child, lowered));
                    }
                }
            }
            let non_unit_step = slots[2].is_some_and(|(step_node, _)| {
                parse_int_literal(
                    self.file_ctx.src[step_node.byte_range()].trim(),
                    IntSyntax::Python,
                ) != Some(1)
            });
            if non_unit_step {
                let mut args = vec![base];
                for slot in slots.into_iter().flatten() {
                    args.push(slot.1);
                }
                return Ok(self.cursor.builder.emit(
                    Inst::Opaque {
                        kind: OpaqueKind::SliceUnknown,
                        label: Some("slice_step".to_owned()),
                        args,
                    },
                    span,
                ));
            }
            return Ok(self.cursor.builder.emit(
                Inst::Slice {
                    base,
                    lo: slots[0].map(|(_, v)| v),
                    hi: slots[1].map(|(_, v)| v),
                },
                span,
            ));
        }
        let base_name = normalize_callee_name(&self.file_ctx.src[val_node.byte_range()]);
        let (head, tail) = base_name
            .split_once('.')
            .map_or((base_name.as_str(), None), |(h, t)| (h, Some(t)));
        let sink_ctor = if self.lookup_var(head).is_none()
            && !self
                .file_ctx
                .module_import_is_rebound(head, val_node, self.fn_sym == "<module>")
        {
            self.file_ctx.kb_hints.and_then(|h| {
                let kb = h.kb.as_ref()?;
                let imported = self.file_ctx.visible_import(head, val_node)?;
                let resolved = match tail {
                    Some(t) => format!("{imported}.{t}"),
                    None => imported.to_owned(),
                };
                sink_global_target(kb, &format!("{resolved}.__getitem__"))
            })
        } else {
            None
        };
        if let Some(ctor) = sink_ctor {
            let literal_key = self
                .extract_plain_string_literal(sub_node)
                .filter(|s| !s.is_empty());
            if literal_key.is_none() {
                let _ = self.lower_expr(sub_node)?;
            }
            let val = self
                .cursor
                .builder
                .emit(Inst::GlobalRef(ctor(literal_key)), span);
            self.string_values.insert(val);
            return Ok(val);
        }
        let base = self.lower_expr(val_node)?;
        let idx = self.lower_expr(sub_node)?;
        Ok(self.cursor.builder.emit(Inst::Index { base, idx }, span))
    }

    /// Resolves a pure dotted attribute chain rooted at an unshadowed, unrebound,
    /// unconditionally imported symbol whose leading member has not been overwritten.
    fn resolve_unrebound_imported_attribute(&self, node: Node<'a>) -> Option<String> {
        let mut cur = node;
        let mut segments = Vec::new();
        while cur.kind() == "attribute" {
            let attr = cur.child_by_field_name("attribute")?;
            let name = self.file_ctx.src[attr.byte_range()].trim();
            if name.is_empty() {
                return None;
            }
            segments.push(name);
            cur = cur.child_by_field_name("object")?;
        }
        if cur.kind() != "identifier" {
            return None;
        }
        let head = self.file_ctx.src[cur.byte_range()].trim();
        if head.is_empty()
            || self.lookup_var(head).is_some()
            || self.implicit_receiver.as_deref() == Some(head)
            || self
                .file_ctx
                .module_import_is_rebound(head, node, self.fn_sym == "<module>")
        {
            return None;
        }
        let imported = self.file_ctx.visible_import(head, node)?;
        segments.reverse();
        let first_attr = segments.first()?;
        if self.file_ctx.member_may_be_replaced(imported, first_attr) {
            return None;
        }
        Some(format!("{imported}.{}", segments.join(".")))
    }

    /// Lowers a Python `attribute` node, emitting `Inst::GlobalRef(GlobalTarget::Symbol)` for
    /// unrebound imported symbol references while preserving receiver side effects and field types.
    fn lower_attribute_expr(
        &mut self,
        node: Node<'a>,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        if let Some(obj) = node.child_by_field_name("object") {
            if matches!(obj.kind(), "call" | "subscript")
                || self.file_ctx.src[obj.byte_range()].contains('(')
            {
                let _ = self.lower_expr(obj)?;
            }
        }
        let inst = if let Some(resolved) = self.resolve_unrebound_imported_attribute(node) {
            Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(resolved)))
        } else {
            let text = normalize_callee_name(&self.file_ctx.src[node.byte_range()]);
            Inst::Const(Literal::Str(text))
        };
        let val = self.cursor.builder.emit(inst, span);
        let attr_tys = self.resolve_attribute_field_types(node);
        if !attr_tys.is_empty() {
            self.val_type_sets.insert(val, attr_tys);
        }
        Ok(val)
    }

    /// Lowers a Python `identifier` node to an SSA read, `This`, `GlobalRef`, or bare symbol string.
    fn lower_identifier_expr(&mut self, node: Node<'a>, span: Span) -> ValueIdx {
        let text = self.file_ctx.src[node.byte_range()].trim();
        if let Some(vk) = self.lookup_var(text) {
            return self.cursor.read_var(vk);
        }
        if self.implicit_receiver.as_deref() == Some(text) {
            return self.cursor.builder.emit(Inst::This, span);
        }
        if let Some(glob) = self
            .file_ctx
            .globals
            .iter()
            .find(|g| g.name.as_str() == text)
        {
            let is_str_glob = matches!(glob.value, Some(Literal::Str(_)));
            let val = self.cursor.builder.emit(
                Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(text))),
                span,
            );
            if is_str_glob {
                self.string_values.insert(val);
            }
            return val;
        }
        if !self
            .file_ctx
            .module_import_is_rebound(text, node, self.fn_sym == "<module>")
        {
            if let Some(imported) = self.file_ctx.visible_import(text, node) {
                return self.cursor.builder.emit(
                    Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(imported))),
                    span,
                );
            }
        }
        self.cursor
            .builder
            .emit(Inst::Const(Literal::Str(text.to_owned())), span)
    }

    /// Lowers a Python `binary_operator`, promoting string `+` to `Inst::Concat`.
    fn lower_binary_op_expr(
        &mut self,
        node: Node<'a>,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        let op_tok = node
            .child_by_field_name("operator")
            .map(|op| self.file_ctx.src[op.byte_range()].trim());
        let is_plus = op_tok == Some("+");
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let lhs = self.lower_expr(left)?;
            let rhs = self.lower_expr(right)?;
            let is_str_concat = is_plus
                && (matches!(left.kind(), "string" | "concatenated_string")
                    || matches!(right.kind(), "string" | "concatenated_string")
                    || self.string_values.contains(&lhs)
                    || self.string_values.contains(&rhs));
            if is_str_concat {
                let val = self.cursor.builder.emit(Inst::Concat(vec![lhs, rhs]), span);
                self.string_values.insert(val);
                return Ok(val);
            }
            let inst = match op_tok.and_then(map_python_binary_op) {
                Some(op) => Inst::BinOp { op, lhs, rhs },
                None => Inst::Opaque {
                    kind: OpaqueKind::Unmodeled,
                    label: op_tok.map(str::to_owned),
                    args: vec![lhs, rhs],
                },
            };
            return Ok(self.cursor.builder.emit(inst, span));
        }
        self.lower_opaque_children(node, OpaqueKind::Unmodeled, span)
    }

    /// Lowers a Python `unary_operator`, constant-folding integer literals when possible.
    fn lower_unary_op_expr(
        &mut self,
        node: Node<'a>,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        if let Some(val) = eval_const_python_int(node, self.file_ctx.src) {
            return Ok(self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Int(val)), span));
        }
        let op_tok = node
            .child_by_field_name("operator")
            .map(|op| self.file_ctx.src[op.byte_range()].trim());
        let mut cur = node.walk();
        let mut operands = Vec::new();
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" {
                operands.push(self.lower_expr(child)?);
            }
        }
        let inst = match (op_tok.and_then(map_python_unary_op), operands.as_slice()) {
            (Some(op), &[value]) => Inst::UnOp { op, value },
            _ => Inst::Opaque {
                kind: OpaqueKind::Unmodeled,
                label: op_tok.map(str::to_owned),
                args: operands,
            },
        };
        Ok(self.cursor.builder.emit(inst, span))
    }

    /// Lowers a standalone Python `slice` node into `OpaqueKind::SliceUnknown`.
    fn lower_slice_expr(&mut self, node: Node<'a>, span: Span) -> Result<ValueIdx, FrontendError> {
        let mut cur = node.walk();
        let mut slots: [Option<ValueIdx>; 3] = [None, None, None];
        let mut colon_count = 0usize;
        for child in node.children(&mut cur) {
            if child.kind() == ":" {
                if colon_count < 2 {
                    colon_count += 1;
                }
            } else if child.is_named() && child.kind() != "comment" {
                let lowered = self.lower_expr(child)?;
                if slots[colon_count].is_none() {
                    slots[colon_count] = Some(lowered);
                }
            }
        }
        let args = slots
            .into_iter()
            .map(|opt| {
                opt.unwrap_or_else(|| self.cursor.builder.emit(Inst::Const(Literal::Null), span))
            })
            .collect();
        Ok(self.cursor.builder.emit(
            Inst::Opaque {
                kind: OpaqueKind::SliceUnknown,
                label: Some("slice".to_owned()),
                args,
            },
            span,
        ))
    }

    /// Lowers a Python dictionary `pair` node, tracking module descriptor and splat keyword values.
    fn lower_pair_expr(&mut self, node: Node<'a>, span: Span) -> Result<ValueIdx, FrontendError> {
        let mut cur = node.walk();
        let mut operands = Vec::new();
        let val_child = node.child_by_field_name("value");
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" {
                if self.fn_sym == "<module>" && Some(child) == val_child {
                    if let Some(desc_sym) = self.resolve_module_dict_descriptor_call(child) {
                        operands.push(self.cursor.builder.emit(
                            Inst::Const(Literal::Str(desc_sym)),
                            ts_node_span(child, self.file_ctx.file_sym),
                        ));
                        continue;
                    }
                }
                operands.push(self.lower_expr(child)?);
            }
        }
        if let Some(slot) = self.keyword_values.get_mut(&node.id()) {
            if let [_, value] = operands.as_slice() {
                *slot = Some(*value);
            }
        }
        Ok(self.cursor.builder.emit(
            Inst::Opaque {
                kind: OpaqueKind::KeyValuePair,
                label: None,
                args: operands,
            },
            span,
        ))
    }

    /// Lowers a Python `boolean_operator` chain while recording the union of operand types.
    fn lower_boolean_op_expr(
        &mut self,
        node: Node<'a>,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        let op_tok = node
            .child_by_field_name("operator")
            .map(|op| self.file_ctx.src[op.byte_range()].trim());
        let mut cur = node.walk();
        let mut operands = Vec::new();
        let mut union_types: Vec<String> = Vec::new();
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" {
                let op_val = self.lower_expr(child)?;
                for ty in self.node_type_set(child, op_val) {
                    if !union_types.contains(&ty) {
                        union_types.push(ty);
                    }
                }
                operands.push(op_val);
            }
        }
        let val = match (op_tok.and_then(map_python_binary_op), operands.as_slice()) {
            (Some(op), [first, rest @ ..]) if !rest.is_empty() => {
                let mut acc = *first;
                for &next in rest {
                    acc = self.cursor.builder.emit(
                        Inst::BinOp {
                            op,
                            lhs: acc,
                            rhs: next,
                        },
                        span,
                    );
                }
                acc
            }
            _ => self.cursor.builder.emit(
                Inst::Opaque {
                    kind: OpaqueKind::Unmodeled,
                    label: Some(node.kind().to_owned()),
                    args: operands,
                },
                span,
            ),
        };
        if !union_types.is_empty() {
            self.val_type_sets.insert(val, union_types);
        }
        Ok(val)
    }

    /// Lowers a Python `comparison_operator` node into `Inst::BinOp` or an opaque fallback.
    fn lower_comparison_op_expr(
        &mut self,
        node: Node<'a>,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        let mut cur = node.walk();
        let mut operands = Vec::new();
        let mut operators = Vec::new();
        for child in node.children(&mut cur) {
            if child.kind() == "comment" {
                continue;
            }
            if child.is_named() {
                operands.push(self.lower_expr(child)?);
            } else {
                let tok = self.file_ctx.src[child.byte_range()].trim();
                if !tok.is_empty() {
                    operators.push(tok);
                }
            }
        }
        let normalized_op = if !operators.is_empty() {
            Some(operators.join(" "))
        } else {
            None
        };
        let inst = match (
            normalized_op.as_deref().and_then(map_python_binary_op),
            operands.as_slice(),
        ) {
            (Some(op), &[lhs, rhs]) => Inst::BinOp { op, lhs, rhs },
            _ => Inst::Opaque {
                kind: OpaqueKind::Unmodeled,
                label: Some(node.kind().to_owned()),
                args: operands,
            },
        };
        Ok(self.cursor.builder.emit(inst, span))
    }

    /// Lowers all non-comment named children of `node` into an `Inst::Opaque` node of `kind`.
    fn lower_opaque_children(
        &mut self,
        node: Node<'a>,
        kind: OpaqueKind,
        span: Span,
    ) -> Result<ValueIdx, FrontendError> {
        let mut cur = node.walk();
        let mut operands = Vec::new();
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" {
                operands.push(self.lower_expr(child)?);
            }
        }
        Ok(self.cursor.builder.emit(
            Inst::Opaque {
                kind,
                label: Some(node.kind().to_owned()),
                args: operands,
            },
            span,
        ))
    }

    /// Lowers a Python expression node to a `qIR` [`ValueIdx`].
    pub(super) fn lower_expr(&mut self, node: Node<'a>) -> Result<ValueIdx, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if let Some(binding) = self.selector_binding(node) {
            return Ok(match binding {
                SelectorBinding::Imported(symbol) => self.cursor.builder.emit(
                    Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(symbol))),
                    span,
                ),
                SelectorBinding::Runtime { owner, member } => {
                    self.runtime_reference(owner, member, span)
                }
            });
        }
        match node.kind() {
            "call" => {
                if let Some(bytes) = eval_const_bytes_call(node, self.file_ctx.src) {
                    return Ok(self
                        .cursor
                        .builder
                        .emit(Inst::Const(Literal::Bytes(bytes)), span));
                }
                self.lower_call(node)
            }
            "list" | "tuple" | "set" => {
                if let Some(bytes) = eval_const_numeric_array_bytes(node, self.file_ctx.src) {
                    return Ok(self
                        .cursor
                        .builder
                        .emit(Inst::Const(Literal::Bytes(bytes)), span));
                }
                let mut cur = node.walk();
                let mut args = Vec::new();
                for child in node.named_children(&mut cur) {
                    if child.kind() != "comment" {
                        args.push(self.lower_expr(child)?);
                    }
                }
                Ok(self.cursor.builder.emit(
                    Inst::New {
                        ty: TypeRef::new(format!("builtins.{}", node.kind())),
                        args,
                    },
                    span,
                ))
            }
            "assignment" | "augmented_assignment" | "named_expression" => {
                self.lower_assignment(node)
            }
            "as_pattern" => self.lower_as_pattern(node),
            "conditional_expression" => self.lower_conditional_expr(node),
            "string" => self.lower_string_node(node),
            // Adjacent literals (`"AES/" "GCM/NoPadding"`) are one string value.
            "concatenated_string" => {
                let mut cur = node.walk();
                let mut parts = Vec::new();
                for child in node.named_children(&mut cur) {
                    if child.kind() == "string" {
                        parts.push(self.lower_expr(child)?);
                    }
                }
                if parts.is_empty() {
                    return Ok(self.cursor.builder.emit(Inst::Const(Literal::Null), span));
                }
                let val = self.cursor.builder.emit(Inst::Concat(parts), span);
                self.string_values.insert(val);
                Ok(val)
            }
            "subscript" => self.lower_subscript_expr(node, span),
            "integer" => {
                let raw = self.file_ctx.src[node.byte_range()].trim();
                let inst = match parse_int_literal(raw, IntSyntax::Python) {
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
            "none" => {
                let v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
                self.none_literal_values.insert(v);
                Ok(v)
            }
            "attribute" => self.lower_attribute_expr(node, span),
            "identifier" => Ok(self.lower_identifier_expr(node, span)),
            "binary_operator" => self.lower_binary_op_expr(node, span),
            "unary_operator" => self.lower_unary_op_expr(node, span),
            "slice" => self.lower_slice_expr(node, span),
            "pair" => self.lower_pair_expr(node, span),
            "boolean_operator" => self.lower_boolean_op_expr(node, span),
            "not_operator" => {
                let arg = node
                    .child_by_field_name("argument")
                    .map(|n| self.lower_expr(n))
                    .transpose()?;
                let inst = match arg {
                    Some(value) => Inst::UnOp {
                        op: UnaryOp::Not,
                        value,
                    },
                    None => Inst::Opaque {
                        kind: OpaqueKind::Unmodeled,
                        label: Some("not_operator".to_owned()),
                        args: Vec::new(),
                    },
                };
                Ok(self.cursor.builder.emit(inst, span))
            }
            "comparison_operator" => self.lower_comparison_op_expr(node, span),
            "list_splat" | "dictionary_splat" => {
                self.lower_opaque_children(node, OpaqueKind::Splat, span)
            }
            "dictionary"
            | "list_comprehension"
            | "set_comprehension"
            | "generator_expression"
            | "dictionary_comprehension" => {
                self.lower_opaque_children(node, OpaqueKind::CollectionExpr, span)
            }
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

    /// Resolve `getattr` only when the caller recognizes the owner.
    pub(super) fn try_resolve_external_getattr_target(
        &mut self,
        getattr_call_node: Node<'a>,
    ) -> Result<Option<(CallTarget, String)>, FrontendError> {
        match self
            .file_ctx
            .external_attribute(getattr_call_node, |name| self.lookup_var(name).is_some())
        {
            Some(ExternalAttribute::Fixed(target, key)) => Ok(Some((target, key))),
            Some(ExternalAttribute::Computed(name_node, diagnostic)) => {
                let name_src = self.file_ctx.src[name_node.byte_range()].trim();
                let name_val = self.lower_expr(name_node)?;
                self.file_ctx.diagnostics.push(diagnostic);
                Ok(Some((
                    CallTarget::Dynamic(name_val),
                    format!("getattr_dyn:{name_src}"),
                )))
            }
            None => Ok(None),
        }
    }

    /// Returns `true` when `owner_node` refers to an unrebound imported selector-module binding
    /// and neither `getattr` nor the target selector attribute has been replaced dynamically.
    pub(super) fn is_unrebound_imported_selector_module(
        &self,
        owner_node: Node<'a>,
        selector_literal: Option<&str>,
    ) -> bool {
        if owner_node.kind() != "identifier" {
            return false;
        }
        let owner_name = self.file_ctx.src[owner_node.byte_range()].trim();
        let in_module = self.fn_sym == "<module>";
        if self.lookup_var(owner_name).is_some() || self.lookup_var("getattr").is_some() {
            return false;
        }
        if self
            .file_ctx
            .module_import_is_rebound("getattr", owner_node, in_module)
            || self.file_ctx.imports.iter().any(|imp| {
                let local = imp.alias.as_deref().unwrap_or_else(|| {
                    imp.path
                        .as_str()
                        .rsplit('.')
                        .next()
                        .unwrap_or(imp.path.as_str())
                });
                local == "getattr" && imp.path.as_str() != "builtins.getattr"
            })
        {
            return false;
        }
        if self
            .file_ctx
            .module_import_is_rebound(owner_name, owner_node, in_module)
        {
            return false;
        }
        let Some(path) = self.file_ctx.visible_import(owner_name, owner_node) else {
            return false;
        };
        let Some(sel_mod) = self
            .file_ctx
            .kb_hints
            .and_then(|h| h.selector_modules.get(path))
        else {
            return false;
        };
        if let Some(lit) = selector_literal {
            !self.file_ctx.member_may_be_replaced(&sel_mod.module, lit)
        } else {
            !self.file_ctx.any_member_may_be_replaced(&sel_mod.module)
        }
    }

    /// Lowers the selector argument when `getattr_call_node` is a 2-argument `getattr(module, alg)` lookup.
    pub(super) fn try_resolve_selector_module_getattr_arg(
        &mut self,
        getattr_call_node: Node<'a>,
    ) -> Result<Option<ValueIdx>, FrontendError> {
        let Some(fn_node) = getattr_call_node.child_by_field_name("function") else {
            return Ok(None);
        };
        if fn_node.kind() != "identifier"
            || self.file_ctx.src[fn_node.byte_range()].trim() != "getattr"
        {
            return Ok(None);
        }
        let Some(args_node) = getattr_call_node.child_by_field_name("arguments") else {
            return Ok(None);
        };
        let mut cursor = args_node.walk();
        let mut positional = Vec::new();
        for child in args_node.named_children(&mut cursor) {
            match child.kind() {
                "comment" => {}
                "list_splat" | "dictionary_splat" | "keyword_argument" => return Ok(None),
                _ => positional.push(child),
            }
        }
        if positional.len() != 2 {
            return Ok(None);
        }
        let literal_sel = self.extract_plain_string_literal(positional[1]);
        if !self.is_unrebound_imported_selector_module(positional[0], literal_sel.as_deref()) {
            return Ok(None);
        }
        let raw_alg = self.lower_expr(positional[1])?;
        let mut sel_node = positional[1];
        while sel_node.kind() == "parenthesized_expression" {
            let mut scur = sel_node.walk();
            let Some(inner) = sel_node
                .named_children(&mut scur)
                .find(|c| c.kind() != "comment")
            else {
                break;
            };
            sel_node = inner;
        }
        let alg_val = if sel_node.kind() == "identifier" {
            let ident = self.file_ctx.src[sel_node.byte_range()].trim();
            if self
                .lookup_var(ident)
                .is_some_and(|vk| self.conditional_param_fallbacks.contains(&vk))
            {
                self.cursor.builder.emit(
                    Inst::Opaque {
                        kind: OpaqueKind::DynamicSelector,
                        label: Some("dynamic_digest_selector".to_owned()),
                        args: vec![raw_alg],
                    },
                    ts_node_span(positional[1], self.file_ctx.file_sym),
                )
            } else {
                raw_alg
            }
        } else {
            raw_alg
        };
        Ok(Some(alg_val))
    }

    /// Extracts an imported descriptor symbol or single resolved type FQN from a lowered call argument.
    pub(super) fn resolved_arg_hint(
        &self,
        mut val_node: Node<'a>,
        val: ValueIdx,
    ) -> Option<String> {
        while val_node.kind() == "parenthesized_expression" {
            let mut cur = val_node.walk();
            let Some(inner) = val_node
                .named_children(&mut cur)
                .find(|c| c.kind() != "comment")
            else {
                break;
            };
            val_node = inner;
        }
        match val_node.kind() {
            "call" => val_node
                .child_by_field_name("function")
                .map(|f| normalize_callee_name(&self.file_ctx.src[f.byte_range()]))
                .and_then(|raw| self.file_ctx.resolve_imported_name(&raw).or(Some(raw))),
            "attribute" => {
                let raw = normalize_callee_name(&self.file_ctx.src[val_node.byte_range()]);
                self.file_ctx.resolve_imported_name(&raw).or(Some(raw))
            }
            "identifier" => {
                let tys = self.node_type_set(val_node, val);
                if tys.len() == 1 {
                    return Some(tys[0].clone());
                }
                let ident = self.file_ctx.src[val_node.byte_range()].trim();
                self.file_ctx.resolve_imported_name(ident)
            }
            _ => None,
        }
    }

    /// Wraps call receiver `rv` in an `Inst::Cast` to `ty` while preserving `parameter_values`.
    pub(super) fn emit_recv_cast(&mut self, rv: ValueIdx, ty: &str, span: Span) -> ValueIdx {
        let cast_rv = self.cursor.builder.emit(
            Inst::Cast {
                value: rv,
                ty: TypeRef::new(ty),
            },
            span,
        );
        if self.parameter_values.contains(&rv) {
            self.parameter_values.insert(cast_rv);
        }
        self.val_type_sets.insert(cast_rv, vec![ty.to_owned()]);
        cast_rv
    }

    /// Resolves `fn_node` to `FactoryRef::Exact` when it denotes an unrebound KB member-selected factory.
    pub(super) fn resolve_unrebound_selector_module_expr_kind(
        &self,
        mut fn_node: Node<'a>,
    ) -> Option<FactoryRef> {
        fn_node = unwrap_python_parens(fn_node);
        let hints = self.file_ctx.kb_hints?;
        let path = match fn_node.kind() {
            "attribute" => {
                let owner = fn_node
                    .child_by_field_name("object")
                    .filter(|n| n.kind() == "identifier")?;
                let field = fn_node.child_by_field_name("attribute")?;
                let owner_name = self.file_ctx.src[owner.byte_range()].trim();
                if self.lookup_var(owner_name).is_some()
                    || self.file_ctx.module_import_is_rebound(
                        owner_name,
                        fn_node,
                        self.fn_sym == "<module>",
                    )
                {
                    return None;
                }
                let imp = self.file_ctx.visible_import(owner_name, fn_node)?;
                let member = self.file_ctx.src[field.byte_range()].trim();
                let (sel_mod, sel) = hints.selector_member_of_import(imp, Some(member))?;
                if sel_mod.arg_factory_member.as_deref() == Some(sel)
                    || self.file_ctx.member_may_be_replaced(&sel_mod.module, sel)
                {
                    return None;
                }
                format!("{}.{sel}", sel_mod.module)
            }
            "identifier" => {
                let owner_name = self.file_ctx.src[fn_node.byte_range()].trim();
                if self.lookup_var(owner_name).is_some()
                    || self.file_ctx.module_import_is_rebound(
                        owner_name,
                        fn_node,
                        self.fn_sym == "<module>",
                    )
                {
                    return None;
                }
                let imp = self.file_ctx.visible_import(owner_name, fn_node)?;
                let (sel_mod, sel) = hints.selector_member_of_import(imp, None)?;
                if sel_mod.arg_factory_member.as_deref() == Some(sel)
                    || self.file_ctx.member_may_be_replaced(&sel_mod.module, sel)
                {
                    return None;
                }
                format!("{}.{sel}", sel_mod.module)
            }
            _ => return None,
        };
        if !hints.is_member_factory(&path) {
            return None;
        }
        let raw_callee = normalize_callee_name(&self.file_ctx.src[fn_node.byte_range()]);
        (!raw_callee.is_empty()).then_some(FactoryRef::Exact {
            raw_callee,
            canonical: path,
        })
    }

    /// Looks up the effective factory origin of a local variable (flow-sensitive or function summary).
    pub(super) fn lookup_hash_factory_var(&self, vk: VarKey) -> Option<FactoryRef> {
        if self.selector_arg_vars.contains(&vk) {
            return None;
        }
        self.factory_vars
            .get(&vk)
            .cloned()
            .or_else(|| self.fn_factory_writes.get(&vk).and_then(Clone::clone))
    }

    /// Resolves an assignment RHS expression into a factory origin.
    pub(super) fn resolve_hash_factory_rhs(&self, rhs: Node<'a>) -> Option<FactoryRef> {
        let rhs = unwrap_python_parens(rhs);
        if let Some(exact) = self.resolve_unrebound_selector_module_expr_kind(rhs) {
            return Some(exact);
        }
        if rhs.kind() == "conditional_expression" {
            let mut cur = rhs.walk();
            let children: Vec<Node<'a>> = rhs
                .named_children(&mut cur)
                .filter(|c| c.kind() != "comment")
                .collect();
            if children.len() == 3 {
                let conseq = self.resolve_hash_factory_rhs(children[0])?;
                let alt = self.resolve_hash_factory_rhs(children[2])?;
                return Some(combine_factory_refs(&[&conseq, &alt]));
            }
            return None;
        }
        match rhs.kind() {
            "attribute" => {
                let obj = rhs
                    .child_by_field_name("object")
                    .filter(|n| n.kind() == "identifier")?;
                let attr = rhs.child_by_field_name("attribute")?;
                let obj_ident = self.file_ctx.src[obj.byte_range()].trim();
                let field_name = self.file_ctx.src[attr.byte_range()].trim();
                if self.implicit_receiver.as_deref() == Some(obj_ident) {
                    return self.class_hash_fields.get(field_name).cloned();
                }
                None
            }
            "subscript" => {
                let mut cur_node = rhs;
                while cur_node.kind() == "subscript" {
                    let inner = cur_node.child_by_field_name("value")?;
                    cur_node = unwrap_python_parens(inner);
                }
                match cur_node.kind() {
                    "identifier" => {
                        let dict_name = self.file_ctx.src[cur_node.byte_range()].trim();
                        (self.lookup_var(dict_name).is_none()
                            && self.file_ctx.selector_dicts.contains(dict_name))
                        .then_some(FactoryRef::Dynamic)
                    }
                    "attribute" => {
                        let obj = cur_node
                            .child_by_field_name("object")
                            .filter(|n| n.kind() == "identifier")?;
                        let attr = cur_node.child_by_field_name("attribute")?;
                        let obj_ident = self.file_ctx.src[obj.byte_range()].trim();
                        let field_name = self.file_ctx.src[attr.byte_range()].trim();
                        if self.implicit_receiver.as_deref() == Some(obj_ident) {
                            return self
                                .class_hash_dicts
                                .contains(field_name)
                                .then_some(FactoryRef::Dynamic);
                        }
                        self.file_ctx
                            .external_class_has_hash_dict(obj_ident, field_name)
                            .then_some(FactoryRef::Dynamic)
                    }
                    _ => None,
                }
            }
            "identifier" => {
                let rident = self.file_ctx.src[rhs.byte_range()].trim();
                self.lookup_var(rident)
                    .and_then(|rvk| self.lookup_hash_factory_var(rvk))
            }
            _ => None,
        }
    }

    /// Resolves a single-key subscript expression (`self._cipher_info[k]` or `Cls._cipher_info[k]`)
    /// into nested callable dict slots (`slot_name -> candidate_kb_symbols`).
    pub(super) fn resolve_callable_dict_slots(
        &self,
        mut expr: Node<'a>,
    ) -> Option<BTreeMap<String, Vec<String>>> {
        expr = unwrap_python_parens(expr);
        if expr.kind() != "subscript" {
            return None;
        }
        let dict_node = unwrap_python_parens(expr.child_by_field_name("value")?);
        if dict_node.kind() != "attribute" {
            return None;
        }
        let obj = dict_node
            .child_by_field_name("object")
            .filter(|n| n.kind() == "identifier")?;
        let attr = dict_node.child_by_field_name("attribute")?;
        let obj_ident = self.file_ctx.src[obj.byte_range()].trim();
        let field_name = self.file_ctx.src[attr.byte_range()].trim();
        let raw_slots = if self.implicit_receiver.as_deref() == Some(obj_ident) {
            self.class_callable_dicts.get(field_name)
        } else {
            self.file_ctx
                .resolve_external_class_callable_dict(obj_ident, field_name)
        }?;
        let nested: BTreeMap<String, Vec<String>> = raw_slots
            .iter()
            .filter(|(k, v)| !k.is_empty() && !v.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        (!nested.is_empty()).then_some(nested)
    }

    /// Resolves a callable expression (`modes.CBC`, `self.HASHES[k]`, `self._CIPHER_TABLE[k]["mode"]`,
    /// or a local variable holding branches of such) into candidate KB symbols when all are safe.
    pub(super) fn resolve_kb_descriptor_callable_expr(
        &self,
        mut expr: Node<'a>,
    ) -> Option<Vec<String>> {
        expr = unwrap_python_parens(expr);
        match expr.kind() {
            "identifier" => {
                let name = self.file_ctx.src[expr.byte_range()].trim();
                if let Some(vk) = self.lookup_var(name) {
                    if self.lookup_hash_factory_var(vk).is_some()
                        || self.selector_arg_vars.contains(&vk)
                    {
                        return None;
                    }
                    return self.var_kb_callables.get(&vk).cloned();
                }
                let in_module = self.fn_sym == "<module>";
                if self
                    .file_ctx
                    .module_import_is_rebound(name, expr, in_module)
                {
                    return None;
                }
                self.file_ctx
                    .resolve_safe_kb_descriptor_callable(expr)
                    .map(|sym| vec![sym])
            }
            "attribute" => {
                let root_ident = leftmost_python_ident(expr, self.file_ctx.src)?;
                if self.lookup_var(root_ident).is_some()
                    || self.file_ctx.module_import_is_rebound(
                        root_ident,
                        expr,
                        self.fn_sym == "<module>",
                    )
                {
                    return None;
                }
                self.file_ctx
                    .resolve_safe_kb_descriptor_callable(expr)
                    .map(|sym| vec![sym])
            }
            "subscript" => {
                let base_n = unwrap_python_parens(expr.child_by_field_name("value")?);
                let idx_n = unwrap_python_parens(expr.child_by_field_name("subscript")?);
                if base_n.kind() == "identifier" && idx_n.kind() == "string" {
                    let sub_s = strip_python_quotes(self.file_ctx.src[idx_n.byte_range()].trim());
                    if !sub_s.is_empty() {
                        let base_ident = self.file_ctx.src[base_n.byte_range()].trim();
                        if let Some(cands) = self
                            .lookup_var(base_ident)
                            .and_then(|vk| self.var_dict_slots.get(&vk))
                            .and_then(|slots| slots.get(sub_s))
                            .filter(|c| !c.is_empty())
                        {
                            return Some(cands.clone());
                        }
                    }
                }
                let (dict_node, subkey) = if base_n.kind() == "subscript" {
                    let sub_s = (idx_n.kind() == "string")
                        .then(|| strip_python_quotes(self.file_ctx.src[idx_n.byte_range()].trim()))
                        .filter(|s| !s.is_empty())?;
                    (
                        unwrap_python_parens(base_n.child_by_field_name("value")?),
                        sub_s,
                    )
                } else {
                    (base_n, "")
                };
                if dict_node.kind() != "attribute" {
                    return None;
                }
                let obj = dict_node
                    .child_by_field_name("object")
                    .filter(|n| n.kind() == "identifier")?;
                let attr = dict_node.child_by_field_name("attribute")?;
                let obj_ident = self.file_ctx.src[obj.byte_range()].trim();
                let field_name = self.file_ctx.src[attr.byte_range()].trim();
                let cands = if self.implicit_receiver.as_deref() == Some(obj_ident) {
                    self.class_callable_dicts
                        .get(field_name)
                        .and_then(|slots| slots.get(subkey))
                } else {
                    self.file_ctx
                        .resolve_external_class_callable_dict(obj_ident, field_name)
                        .and_then(|slots| slots.get(subkey))
                }?;
                (!cands.is_empty()).then(|| cands.clone())
            }
            _ => None,
        }
    }

    /// Returns the canonical KB symbol when a module-level dictionary value calls a pure
    /// `ParameterDescriptor` constructor with no crypto operations (`_oid.py` OID tables).
    pub(super) fn resolve_module_dict_descriptor_call(&self, mut expr: Node<'a>) -> Option<String> {
        expr = unwrap_python_parens(expr);
        if expr.kind() != "call" {
            return None;
        }
        let func_node = expr.child_by_field_name("function")?;
        if !is_python_ident_or_attr_chain(func_node) {
            return None;
        }
        let raw = normalize_callee_name(&self.file_ctx.src[func_node.byte_range()]);
        if raw.is_empty() {
            return None;
        }
        let resolved = self.file_ctx.resolve_imported_name(&raw).unwrap_or(raw);
        let hints = self.file_ctx.kb_hints?;
        (hints.parameter_descriptor_symbols.contains(&resolved)
            && !hints.symbol_ops.contains_key(&resolved))
        .then_some(resolved)
    }

    /// Monotonically updates the function-wide factory write summary for `vk`.
    pub(super) fn record_fn_hash_factory_write(&mut self, vk: VarKey, next: Option<FactoryRef>) {
        match (self.fn_factory_writes.get_mut(&vk), next) {
            (None, val) => {
                self.fn_factory_writes.insert(vk, val);
            }
            (Some(None), _) => {}
            (Some(slot @ Some(_)), None) => {
                *slot = None;
            }
            (Some(Some(prev)), Some(next_kind)) => {
                *prev = combine_factory_refs(&[prev, &next_kind]);
            }
        }
    }

    /// Resolves a factory invocation into its [`FactoryRef`].
    pub(super) fn resolve_chained_hash_factory_kind(
        &self,
        call_node: Node<'a>,
        include_direct_selector_module: bool,
    ) -> Option<(FactoryRef, Node<'a>)> {
        let call_node = unwrap_python_parens(call_node);
        if call_node.kind() != "call" {
            return None;
        }
        let fn_node = unwrap_python_parens(call_node.child_by_field_name("function")?);
        if include_direct_selector_module {
            if let Some(exact) = self.resolve_unrebound_selector_module_expr_kind(fn_node) {
                return Some((exact, call_node));
            }
        }
        if fn_node.kind() == "attribute" {
            let obj = fn_node
                .child_by_field_name("object")
                .filter(|n| n.kind() == "identifier")?;
            let attr = fn_node.child_by_field_name("attribute")?;
            let obj_ident = self.file_ctx.src[obj.byte_range()].trim();
            let field_name = self.file_ctx.src[attr.byte_range()].trim();
            if self.implicit_receiver.as_deref() == Some(obj_ident) {
                return self
                    .class_hash_fields
                    .get(field_name)
                    .cloned()
                    .map(|kind| (kind, call_node));
            }
            return None;
        }
        if fn_node.kind() == "identifier" {
            let ident = self.file_ctx.src[fn_node.byte_range()].trim();
            let vk = self.lookup_var(ident)?;
            if let Some(kind) = self.lookup_hash_factory_var(vk) {
                return Some((kind, call_node));
            }
        }
        None
    }

    /// Resolves a deferred factory initializer when `lhs_name` calls a declared terminal method.
    pub(super) fn resolve_deferred_hash_ctor_call(
        &self,
        rhs: Node<'a>,
        _lhs_name: &str,
    ) -> Option<(FactoryRef, Node<'a>)> {
        self.resolve_chained_hash_factory_kind(rhs, true)
    }

    /// Recognize only a literal mapping, optionally wrapped by Python's
    /// identity cast. A dynamic key or a replaced import invalidates the proof.
    pub(super) fn keyword_entries(&self, spread: Node<'a>) -> Option<Vec<(String, usize)>> {
        let text = |n: Node<'a>| &self.file_ctx.src[n.byte_range()];
        let mut dict = unwrap_python_parens(spread.named_child(0)?);
        if dict.kind() == "call" {
            let callee = dict.child_by_field_name("function")?;
            let (root, expected) = match callee.kind() {
                "identifier" => (text(callee), "typing.cast"),
                "attribute" if text(callee.child_by_field_name("attribute")?) == "cast" => {
                    let owner = callee.child_by_field_name("object")?;
                    if owner.kind() != "identifier" {
                        return None;
                    }
                    (text(owner), "typing")
                }
                _ => return None,
            };
            if self.lookup_var(root).is_some()
                || self.file_ctx.visible_import(root, callee) != Some(expected)
                || self
                    .file_ctx
                    .module_import_is_rebound(root, callee, self.fn_sym == "<module>")
                || self.file_ctx.member_may_be_replaced("typing", "cast")
            {
                return None;
            }
            let args = dict.child_by_field_name("arguments")?;
            if args.named_child_count() != 2
                || matches!(
                    args.named_child(0)?.kind(),
                    "keyword_argument" | "list_splat" | "dictionary_splat" | "comment"
                )
            {
                return None;
            }
            dict = unwrap_python_parens(args.named_child(1)?);
        }
        if dict.kind() != "dictionary" || dict.has_error() {
            return None;
        }
        let mut result = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor = dict.walk();
        for pair in dict
            .named_children(&mut cursor)
            .filter(|n| n.kind() != "comment")
        {
            if pair.kind() != "pair" {
                return None;
            }
            let key = pair.child_by_field_name("key")?;
            let raw = text(key);
            let name = self.extract_plain_string_literal(key)?;
            if !raw.starts_with(['\'', '"']) || name.contains('\\') || !seen.insert(name.clone()) {
                return None;
            }
            result.push((name, pair.id()));
        }
        Some(result)
    }

    /// Lowers all arguments of `call_node` without emitting the enclosing `Inst::Call`.
    pub(super) fn lower_call_args_only(
        &mut self,
        call_node: Node<'a>,
    ) -> Result<Vec<ValueIdx>, FrontendError> {
        let mut out = Vec::new();
        let Some(args_node) = call_node.child_by_field_name("arguments") else {
            return Ok(out);
        };
        let mut cur = args_node.walk();
        for child in args_node.named_children(&mut cur) {
            match child.kind() {
                "comment" => {}
                "keyword_argument" => {
                    if let Some(val_node) = child.child_by_field_name("value") {
                        out.push(self.lower_expr(val_node)?);
                    }
                }
                _ => {
                    out.push(self.lower_expr(child)?);
                }
            }
        }
        Ok(out)
    }

    /// Returns the leftmost identifier name when it can replace a module import binding.
    fn rebound_module_root(&self, function_node: Node<'a>, call_node: Node<'a>) -> Option<String> {
        let mut root = function_node;
        while root.kind() == "attribute" {
            let Some(object) = root.child_by_field_name("object") else {
                break;
            };
            root = object;
        }
        if root.kind() != "identifier" {
            return None;
        }
        let name = self.file_ctx.src[root.byte_range()].trim();
        let in_module = self.fn_sym == "<module>";
        ((in_module || self.lookup_var(name).is_none())
            && self
                .file_ctx
                .module_import_is_rebound(name, call_node, in_module))
        .then(|| name.to_owned())
    }

    /// Lowers a zero-argument chained terminal method on a selector-module factory call, if matched.
    fn try_lower_chained_selector_terminal(
        &mut self,
        node: Node<'a>,
        function_node: Node<'a>,
        arguments_node: Node<'a>,
    ) -> Result<Option<ValueIdx>, FrontendError> {
        if function_node.kind() != "attribute" {
            return Ok(None);
        }
        let attr_name = function_node
            .child_by_field_name("attribute")
            .map(|a| self.file_ctx.src[a.byte_range()].trim())
            .unwrap_or("");
        if !self
            .file_ctx
            .kb_hints
            .is_some_and(|h| h.selector_terminal_method(attr_name).is_some())
        {
            return Ok(None);
        }
        let mut acur = arguments_node.walk();
        let zero_args = arguments_node
            .named_children(&mut acur)
            .all(|c| c.kind() == "comment");
        if !zero_args {
            return Ok(None);
        }
        let Some(obj) = function_node.child_by_field_name("object") else {
            return Ok(None);
        };
        let obj = unwrap_python_parens(obj);
        if obj.kind() != "call" {
            return Ok(None);
        }
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if let Some((kind, inner_call)) = self.resolve_chained_hash_factory_kind(obj, false) {
            if let Some(factory_target) = kind.to_factory_call_target() {
                let inner_args = self.lower_call_args_only(inner_call)?;
                let inner_span = ts_node_span(inner_call, self.file_ctx.file_sym);
                let inner_val = self.cursor.builder.emit(
                    Inst::Call {
                        target: factory_target,
                        recv: None,
                        args: inner_args,
                        kwargs: Vec::new(),
                    },
                    inner_span,
                );
                let ret_ty = self
                    .file_ctx
                    .kb_hints
                    .and_then(PythonKbHints::selector_return_ty);
                let terminal_sym = self
                    .file_ctx
                    .kb_hints
                    .and_then(|h| h.selector_terminal_method(attr_name))
                    .map(str::to_owned);
                if let (Some(rt), Some(term)) = (ret_ty, terminal_sym) {
                    let recv = self.emit_recv_cast(inner_val, rt, inner_span);
                    return Ok(Some(self.cursor.builder.emit(
                        Inst::Call {
                            target: CallTarget::Static(SymbolPath::new(term)),
                            recv: Some(recv),
                            args: Vec::new(),
                            kwargs: Vec::new(),
                        },
                        span,
                    )));
                }
                return Ok(Some(inner_val));
            }
        } else if let Some((kind @ FactoryRef::Exact { .. }, inner_call)) =
            self.resolve_chained_hash_factory_kind(obj, true)
        {
            let inner_args = self.lower_call_args_only(inner_call)?;
            if !inner_args.is_empty() {
                if let Some(factory_target) = kind.to_factory_call_target() {
                    let inner_span = ts_node_span(inner_call, self.file_ctx.file_sym);
                    let inner_val = self.cursor.builder.emit(
                        Inst::Call {
                            target: factory_target,
                            recv: None,
                            args: inner_args,
                            kwargs: Vec::new(),
                        },
                        inner_span,
                    );
                    let ret_ty = self
                        .file_ctx
                        .kb_hints
                        .and_then(PythonKbHints::selector_return_ty)
                        .filter(|rt| {
                            matches!(
                                &kind,
                                FactoryRef::Exact { canonical, .. }
                                    if self
                                        .file_ctx
                                        .kb_hints
                                        .and_then(|h| h.symbol_returns.get(canonical))
                                        .is_some_and(|ret| ret == rt)
                            )
                        });
                    let terminal_sym = self
                        .file_ctx
                        .kb_hints
                        .and_then(|h| h.selector_terminal_method(attr_name))
                        .map(str::to_owned);
                    if let (Some(rt), Some(term)) = (ret_ty, terminal_sym) {
                        let recv = self.emit_recv_cast(inner_val, rt, inner_span);
                        return Ok(Some(self.cursor.builder.emit(
                            Inst::Call {
                                target: CallTarget::Static(SymbolPath::new(term)),
                                recv: Some(recv),
                                args: Vec::new(),
                                kwargs: Vec::new(),
                            },
                            span,
                        )));
                    }
                    return Ok(Some(inner_val));
                }
            }
        }
        Ok(None)
    }

    /// Resolves callee spelling, receiver SSA value, and optional `self.<field>` metadata.
    fn resolve_call_callee(
        &mut self,
        function_node: Node<'a>,
        rebound_module_name: Option<&str>,
        direct_getattr_target: Option<&(CallTarget, String)>,
        direct_selector_getattr: Option<ValueIdx>,
    ) -> Result<ResolvedCallCallee<'a>, FrontendError> {
        let mut recv_val = None;
        let mut recv_vk: Option<VarKey> = None;
        let mut recv_node: Option<Node<'a>> = None;
        let mut is_this_load_recv = false;
        let mut this_field_name: Option<&'a str> = None;
        let mut function_name = if let Some((_, key)) = direct_getattr_target {
            key.clone()
        } else if direct_selector_getattr.is_some() {
            self.file_ctx
                .kb_hints
                .and_then(PythonKbHints::arg_factory_symbol)
                .map(str::to_owned)
                .unwrap_or_default()
        } else if function_node.kind() == "attribute" {
            let attr_name = function_node
                .child_by_field_name("attribute")
                .map(|a| self.file_ctx.src[a.byte_range()].trim())
                .unwrap_or("");
            if let Some(obj) = function_node.child_by_field_name("object") {
                if obj.kind() == "call" {
                    let r = self.lower_expr(obj)?;
                    recv_val = Some(r);
                    recv_node = Some(obj);
                    let inner_fn = obj
                        .child_by_field_name("function")
                        .map(|f| normalize_callee_name(&self.file_ctx.src[f.byte_range()]))
                        .unwrap_or_default();
                    if let Some(ret_ty) = self
                        .val_type_sets
                        .get(&r)
                        .and_then(|tys| (tys.len() == 1).then(|| &tys[0]))
                    {
                        format!("{ret_ty}.{attr_name}")
                    } else {
                        format!("{inner_fn}.{attr_name}")
                    }
                } else if self.file_ctx.src[obj.byte_range()].contains('(') {
                    let r = self.lower_expr(obj)?;
                    recv_val = Some(r);
                    recv_node = Some(obj);
                    format!("<chain>.{attr_name}")
                } else if obj.kind() == "subscript" {
                    let r = self.lower_expr(obj)?;
                    recv_val = Some(r);
                    recv_node = Some(obj);
                    normalize_callee_name(&self.file_ctx.src[function_node.byte_range()])
                } else if obj.kind() == "attribute" {
                    if let (Some(inner_obj), Some(inner_attr)) = (
                        obj.child_by_field_name("object")
                            .filter(|n| n.kind() == "identifier"),
                        obj.child_by_field_name("attribute"),
                    ) {
                        let inner_ident = self.file_ctx.src[inner_obj.byte_range()].trim();
                        let field_name = self.file_ctx.src[inner_attr.byte_range()].trim();
                        if self.implicit_receiver.as_deref() == Some(inner_ident)
                            && !field_name.is_empty()
                        {
                            let this_val = self
                                .cursor
                                .builder
                                .emit(Inst::This, ts_node_span(inner_obj, self.file_ctx.file_sym));
                            let load_val = self.cursor.builder.emit(
                                Inst::Load {
                                    base: this_val,
                                    field: FieldName::new(field_name),
                                },
                                ts_node_span(obj, self.file_ctx.file_sym),
                            );
                            recv_val = Some(load_val);
                            recv_node = Some(obj);
                            is_this_load_recv = true;
                            this_field_name = Some(field_name);
                        } else if self.lookup_var(inner_ident).is_some()
                            && !self.resolve_attribute_field_types(obj).is_empty()
                        {
                            let r = self.lower_expr(obj)?;
                            recv_val = Some(r);
                            recv_node = Some(obj);
                        }
                    }
                    normalize_callee_name(&self.file_ctx.src[function_node.byte_range()])
                } else {
                    if obj.kind() == "identifier" {
                        let obj_ident = self.file_ctx.src[obj.byte_range()].trim();
                        if let Some(vk) = self.lookup_var(obj_ident) {
                            recv_vk = Some(vk);
                            recv_val = Some(self.cursor.read_var(vk));
                            recv_node = Some(obj);
                        }
                    }
                    normalize_callee_name(&self.file_ctx.src[function_node.byte_range()])
                }
            } else {
                normalize_callee_name(&self.file_ctx.src[function_node.byte_range()])
            }
        } else {
            normalize_callee_name(&self.file_ctx.src[function_node.byte_range()])
        };

        if !function_name.contains('.') && self.file_ctx.is_local_only_function(&function_name) {
            function_name = format!("local.{function_name}");
        } else if !function_name.contains('.')
            && rebound_module_name.is_none()
            && self.lookup_var(&function_name).is_none()
            && !self.file_ctx.is_imported_short_name(&function_name)
            && self.file_ctx.top_level_fn_defs.contains(&function_name)
        {
            if let Some(mod_name) = self.file_ctx.module_dotted_name() {
                let qualified = format!("{mod_name}.{function_name}");
                if self
                    .file_ctx
                    .kb_hints
                    .is_some_and(|h| h.symbol_ops.contains_key(&qualified))
                {
                    function_name = qualified;
                }
            }
        }

        Ok(ResolvedCallCallee {
            function_name,
            recv_val,
            recv_vk,
            recv_node,
            is_this_load_recv,
            this_field_name,
        })
    }

    /// Lowers a KB-declared `env_read` / `config_read` call sink directly to `Inst::GlobalRef`.
    fn try_lower_sink_call(
        &mut self,
        node: Node<'a>,
        function_node: Node<'a>,
        arguments_node: Node<'a>,
        callee: &ResolvedCallCallee<'a>,
        rebound_module_name: Option<&str>,
    ) -> Result<Option<ValueIdx>, FrontendError> {
        let sink_ctor = if rebound_module_name.is_none() && callee.recv_val.is_none() {
            let (head, tail) = callee
                .function_name
                .split_once('.')
                .map_or((callee.function_name.as_str(), None), |(h, t)| (h, Some(t)));
            if self.lookup_var(head).is_none() {
                self.file_ctx.kb_hints.and_then(|h| {
                    let kb = h.kb.as_ref()?;
                    let imported = self.file_ctx.visible_import(head, function_node)?;
                    let resolved = match tail {
                        Some(t) => format!("{imported}.{t}"),
                        None => imported.to_owned(),
                    };
                    sink_global_target(kb, &resolved)
                })
            } else {
                None
            }
        } else {
            None
        };
        let Some(ctor) = sink_ctor else {
            return Ok(None);
        };
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut cursor = arguments_node.walk();
        let mut first_arg_node = None;
        for child in arguments_node.named_children(&mut cursor) {
            if child.kind() == "comment" {
                continue;
            }
            if child.kind() == "keyword_argument" {
                if let (Some(name_node), Some(value_node)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("value"),
                ) {
                    let kname = self.file_ctx.src[name_node.byte_range()].trim();
                    if kname == "key" && first_arg_node.is_none() {
                        first_arg_node = Some(value_node);
                    }
                }
            } else if first_arg_node.is_none() {
                first_arg_node = Some(child);
            }
        }
        let literal_key = first_arg_node
            .and_then(|n| self.extract_plain_string_literal(n))
            .filter(|s| !s.is_empty());
        if literal_key.is_none() {
            if let Some(arg_n) = first_arg_node {
                let _ = self.lower_expr(arg_n)?;
            }
        }
        let val = self
            .cursor
            .builder
            .emit(Inst::GlobalRef(ctor(literal_key)), span);
        self.string_values.insert(val);
        Ok(Some(val))
    }

    /// Lowers positional, keyword, and dictionary-splat call arguments in source order.
    fn lower_call_args_and_kwargs(
        &mut self,
        arguments_node: Node<'a>,
    ) -> Result<LoweredCallArgs, FrontendError> {
        let mut args = Vec::new();
        let mut kwargs = Vec::new();
        let mut resolved_arg_hints = Vec::new();
        let mut cursor = arguments_node.walk();
        for child in arguments_node.named_children(&mut cursor) {
            match child.kind() {
                "comment" => {}
                "dictionary_splat" => {
                    // Lower the entire expression once in source order, retaining
                    // the cast, dictionary and each already-evaluated value.
                    let entries = self.keyword_entries(child);
                    if let Some(pairs) = &entries {
                        self.keyword_values
                            .extend(pairs.iter().map(|(_, id)| (*id, None)));
                    }
                    let value = self.lower_expr(child)?;
                    if let Some(pairs) = entries {
                        let expanded: Option<Vec<_>> = pairs
                            .into_iter()
                            .map(|(key, id)| self.keyword_values.remove(&id)?.map(|val| (key, val)))
                            .collect();
                        if let Some(expanded) = expanded {
                            args.extend(expanded.iter().map(|(_, val)| *val));
                            kwargs.extend(expanded);
                            continue;
                        }
                    }
                    // Unknown mappings cannot bind a positional argument.
                    args.push(value);
                    kwargs.push(("**".to_owned(), value));
                }
                "keyword_argument" => {
                    if let (Some(name_node), Some(value_node)) = (
                        child.child_by_field_name("name"),
                        child.child_by_field_name("value"),
                    ) {
                        let name = self.file_ctx.src[name_node.byte_range()].trim().to_owned();
                        let value = self.lower_expr(value_node)?;
                        if let Some(hint) = self.resolved_arg_hint(value_node, value) {
                            resolved_arg_hints.push(hint);
                        }
                        args.push(value);
                        kwargs.push((name, value));
                    }
                }
                _ => {
                    let value = self.lower_expr(child)?;
                    if let Some(hint) = self.resolved_arg_hint(child, value) {
                        resolved_arg_hints.push(hint);
                    }
                    args.push(value);
                }
            }
        }
        Ok((args, kwargs, resolved_arg_hints))
    }

    /// Selects the initial `qIR` [`CallTarget`] from rebound, runtime, factory, descriptor, and static origins.
    fn resolve_call_target(&mut self, inputs: CallTargetInputs<'a, '_>) -> CallTargetResolution {
        let mut matched_hash_factory = None;
        let mut resolved_descriptor_sym = None;
        // A receiver produced by a runtime call carries no static name from the
        // original expression. Preserve dispatch on that value through the chain.
        let runtime_receiver = !inputs.attr_method.is_empty()
            && inputs.recv_val.is_some_and(|r| {
                self.runtime_dispatch_results.contains(&r)
                    && self.val_type_sets.get(&r).is_none_or(Vec::is_empty)
            });
        let factory_var_ref = inputs
            .function_node
            .kind()
            .eq("identifier")
            .then(|| self.lookup_var(self.file_ctx.src[inputs.function_node.byte_range()].trim()))
            .flatten()
            .and_then(|vk| self.lookup_hash_factory_var(vk));
        let target = if let Some(name) = inputs.rebound_module_name {
            let callable = self.cursor.builder.emit(
                Inst::Opaque {
                    kind: OpaqueKind::SourceIdent,
                    label: Some(normalize_callee_name(
                        &self.file_ctx.src[inputs.function_node.byte_range()],
                    )),
                    args: Vec::new(),
                },
                inputs.span,
            );
            self.file_ctx.diagnostics.push(IrDiagnostic {
                level: DiagnosticLevel::Info,
                code: IrDiagnosticCode::PythonReboundModuleCall,
                message: format!(
                    "call target is dynamic because module name `{name}` can replace an imported binding"
                ),
                span: Some(inputs.span),
            });
            CallTarget::Dynamic(callable)
        } else if runtime_receiver {
            CallTarget::Virtual {
                method: inputs.attr_method.to_owned(),
            }
        } else if let Some(SelectorBinding::Runtime { owner, member }) =
            self.selector_binding(inputs.function_node)
        {
            CallTarget::Dynamic(self.runtime_reference(owner, member, inputs.span))
        } else if let Some(selector_sym) = inputs
            .selector_module_arg
            .is_some()
            .then(|| {
                self.file_ctx
                    .kb_hints
                    .and_then(PythonKbHints::arg_factory_symbol)
                    .filter(|s| !s.is_empty())
            })
            .flatten()
        {
            CallTarget::Static(SymbolPath::new(selector_sym))
        } else if let Some(tgt) = factory_var_ref
            .as_ref()
            .and_then(FactoryRef::to_factory_call_target)
        {
            matched_hash_factory = factory_var_ref;
            tgt
        } else if let Some(cands) = factory_var_ref
            .as_ref()
            .and_then(FactoryRef::union_candidates)
        {
            CallTarget::Candidates(cands.into_iter().map(SymbolPath::new).collect())
        } else if let Some(cands) = self.resolve_kb_descriptor_callable_expr(inputs.function_node) {
            if cands.len() == 1 {
                let descriptor_sym = cands.into_iter().next().expect("checked single candidate");
                resolved_descriptor_sym = Some(descriptor_sym.clone());
                CallTarget::Static(SymbolPath::new(descriptor_sym))
            } else {
                CallTarget::Candidates(cands.into_iter().map(SymbolPath::new).collect())
            }
        } else if let Some(callable) = inputs.local_callable {
            CallTarget::Dynamic(callable)
        } else if let Some((t, _)) = inputs.getattr_target {
            t
        } else if let Some(target) = self.file_ctx.external_target(inputs.function_name) {
            target
        } else {
            let parameter_method =
                inputs
                    .function_name
                    .split_once('.')
                    .filter(|(owner, method)| {
                        !method.contains('.')
                            && inputs
                                .recv_val
                                .is_some_and(|recv| self.parameter_values.contains(&recv))
                            && self.file_ctx.imports.iter().any(|import| {
                                import.alias.as_deref() == Some(*owner)
                                    || import.path.as_str().split('.').next() == Some(*owner)
                            })
                    });
            if let Some((_, method)) = parameter_method {
                CallTarget::Virtual {
                    method: method.to_owned(),
                }
            } else {
                let target_sym = if inputs.recv_val.is_none() {
                    self.file_ctx
                        .visible_reference(inputs.function_name, inputs.function_node)
                        .unwrap_or_else(|| inputs.function_name.to_owned())
                } else {
                    inputs.function_name.to_owned()
                };
                CallTarget::Static(SymbolPath::new(target_sym))
            }
        };
        CallTargetResolution {
            target,
            matched_hash_factory,
            resolved_descriptor_sym,
            runtime_receiver,
        }
    }

    /// Narrows a multi-type receiver union against KB symbols and operation sets for `attr_method`.
    fn refine_union_receiver_call(
        &mut self,
        refined: &mut RefinedCallReceiver,
        rv: ValueIdx,
        attr_method: &str,
        span: Span,
    ) {
        let Some(union_key) = canonical_union_key(&refined.recv_types) else {
            return;
        };
        let union_sym = format!("{union_key}.{attr_method}");
        if self
            .file_ctx
            .kb_hints
            .is_some_and(|h| h.symbol_ops.contains_key(&union_sym))
        {
            refined.recv_val = Some(self.emit_recv_cast(rv, &union_key, span));
            return;
        }
        let Some(hints) = self.file_ctx.kb_hints else {
            return;
        };
        let matching: Vec<&str> = refined
            .recv_types
            .iter()
            .filter(|rty| {
                let stem = format!("{rty}.{attr_method}");
                hints.known_symbols.contains(&stem)
                    || hints.symbol_ops.contains_key(&stem)
                    || hints.symbol_returns.contains_key(&stem)
            })
            .map(String::as_str)
            .collect();
        if matching.len() == 1 {
            let chosen = matching[0].to_owned();
            refined.recv_val = Some(self.emit_recv_cast(rv, &chosen, span));
            refined.recv_types = vec![chosen];
            return;
        }
        if matching.len() < 2 {
            return;
        }
        let first_op = hints
            .symbol_ops
            .get(&format!("{}.{attr_method}", matching[0]));
        let uniform_no_op = first_op.is_none()
            && matching.iter().all(|ty| {
                let stem = format!("{ty}.{attr_method}");
                !hints.symbol_ops.contains_key(&stem)
            });
        let uniform_op = first_op.is_some_and(|ops| !ops.is_empty())
            && matching.iter().all(|ty| {
                let stem = format!("{ty}.{attr_method}");
                hints.symbol_ops.get(&stem) == first_op
            });
        if !(uniform_no_op || uniform_op) {
            return;
        }
        for ty in &matching {
            if let Some(rt) = hints.symbol_returns.get(&format!("{ty}.{attr_method}")) {
                if !refined.preserved_multi_ret_types.contains(rt) {
                    refined.preserved_multi_ret_types.push(rt.clone());
                }
            }
        }
        if uniform_no_op {
            let chosen = matching[0].to_owned();
            refined.recv_val = Some(self.emit_recv_cast(rv, &chosen, span));
            refined.recv_types = vec![chosen];
        } else {
            let mut cands: Vec<String> = matching
                .iter()
                .map(|ty| format!("{ty}.{attr_method}"))
                .collect();
            cands.sort();
            cands.dedup();
            refined.target =
                CallTarget::Candidates(cands.into_iter().map(SymbolPath::new).collect());
            refined.recv_types = matching.iter().map(|s| (*s).to_owned()).collect();
        }
    }

    /// Refines receiver casts and types using class fields, loaders, extensions, and union checks.
    fn refine_call_receiver_and_target(
        &mut self,
        callee: &ResolvedCallCallee<'a>,
        attr_method: &str,
        resolved_arg_hints: &[String],
        target: CallTarget,
        span: Span,
    ) -> RefinedCallReceiver {
        let recv_types = match (callee.recv_vk, callee.recv_val, callee.recv_node) {
            (Some(vk), Some(rv), _) => self
                .var_type_sets
                .get(&vk)
                .cloned()
                .or_else(|| self.val_type_sets.get(&rv).cloned())
                .unwrap_or_default(),
            (None, Some(rv), Some(rn)) => self.node_type_set(rn, rv),
            (None, Some(rv), None) => self.val_type_sets.get(&rv).cloned().unwrap_or_default(),
            _ => Vec::new(),
        };
        let recv_loader = match (callee.recv_vk, callee.recv_val) {
            (Some(vk), Some(rv)) => self
                .polymorphic_loader_vars
                .get(&vk)
                .copied()
                .or_else(|| self.polymorphic_loader_vals.get(&rv).copied()),
            (None, Some(rv)) => self.polymorphic_loader_vals.get(&rv).copied(),
            _ => None,
        };
        let mut refined = RefinedCallReceiver {
            recv_val: callee.recv_val,
            recv_types,
            target,
            preserved_multi_ret_types: Vec::new(),
        };
        if !matches!(
            refined.target,
            CallTarget::Static(_) | CallTarget::Virtual { .. }
        ) || attr_method.is_empty()
        {
            return refined;
        }
        let Some(rv) = refined.recv_val else {
            return refined;
        };
        let field_has_untyped_fallback = callee.is_this_load_recv
            && callee.this_field_name.is_some_and(|field| {
                self.class_untyped_fields.contains(field)
                    && !self.self_field_overrides.contains_key(field)
            })
            && self
                .file_ctx
                .kb_hints
                .and_then(|h| {
                    h.extensions
                        .as_ref()?
                        .untyped_target(attr_method, resolved_arg_hints, false)
                })
                .is_some();
        if field_has_untyped_fallback {
            refined.recv_types.clear();
        } else if refined.recv_types.is_empty() && callee.is_this_load_recv {
            if let Some(field) = callee.this_field_name {
                let mut cls_tys = self
                    .self_field_overrides
                    .get(field)
                    .or_else(|| self.class_type_fields.get(field))
                    .cloned()
                    .unwrap_or_default();
                if let Some(cls) = self.class_prefix.as_deref() {
                    if let Some(prop_tys) =
                        self.file_ctx.fn_return_types.get(&format!("{cls}.{field}"))
                    {
                        for ty in prop_tys {
                            if !cls_tys.contains(ty) {
                                cls_tys.push(ty.clone());
                            }
                        }
                    }
                }
                if !cls_tys.is_empty() {
                    refined.recv_types = cls_tys;
                }
            }
        }
        if refined.recv_types.len() == 1 {
            let stem = format!("{}.{attr_method}", refined.recv_types[0]);
            let qual_stem = (!self.file_ctx.module_path.is_empty()
                && !refined.recv_types[0].contains('.'))
            .then(|| format!("{}.{stem}", self.file_ctx.module_path));
            let method_known = self.file_ctx.kb_hints.is_some_and(|h| {
                h.known_symbols.contains(&stem)
                    || h.symbol_ops.contains_key(&stem)
                    || h.symbol_returns.contains_key(&stem)
            }) || self.file_ctx.fn_return_types.contains_key(&stem)
                || self.file_ctx.class_index.is_some_and(|idx| {
                    idx.fn_return_types_for(&stem).is_some()
                        || qual_stem
                            .as_deref()
                            .is_some_and(|q| idx.fn_return_types_for(q).is_some())
                });
            if method_known {
                refined.recv_val = Some(self.emit_recv_cast(rv, &refined.recv_types[0], span));
            } else if callee.is_this_load_recv {
                refined.recv_types.clear();
            }
        }
        if refined.recv_types.is_empty() {
            if let Some(concrete_ty) = recv_loader.and_then(|kind| {
                self.file_ctx.kb_hints.and_then(|h| {
                    h.extensions
                        .as_ref()?
                        .loaded_target(kind, attr_method, resolved_arg_hints)
                })
            }) {
                refined.recv_val = Some(self.emit_recv_cast(rv, concrete_ty, span));
                refined.recv_types = vec![concrete_ty.to_owned()];
            } else if let Some(stream_ty) = callee
                .is_this_load_recv
                .then(|| {
                    callee
                        .this_field_name
                        .and_then(|f| self.class_stream_fields.get(f).cloned())
                })
                .flatten()
            {
                refined.recv_val = Some(self.emit_recv_cast(rv, &stream_ty, span));
                refined.recv_types = vec![stream_ty];
            } else if let Some(narrowed_ty) = self.file_ctx.kb_hints.and_then(|h| {
                if callee.is_this_load_recv || recv_loader.is_none() {
                    h.extensions.as_ref()?.untyped_target(
                        attr_method,
                        resolved_arg_hints,
                        callee.is_this_load_recv,
                    )
                } else {
                    None
                }
            }) {
                refined.recv_val = Some(self.emit_recv_cast(rv, narrowed_ty, span));
                refined.recv_types = vec![narrowed_ty.to_owned()];
            }
        } else if refined.recv_types.len() >= 2 {
            self.refine_union_receiver_call(&mut refined, rv, attr_method, span);
        }
        refined
    }

    /// Infers return types for a dispatched call from KB hints, local annotations, and class index.
    fn infer_call_return_types(&self, query: CallReturnQuery<'a, '_>) -> (Vec<String>, bool) {
        let mut ret_types = query.preserved_multi_ret_types;
        let mut from_local_fn = false;
        if let Some(hints) = self.file_ctx.kb_hints {
            if ret_types.is_empty() && !query.recv_types.is_empty() && !query.attr_method.is_empty()
            {
                for rty in query.recv_types {
                    let stem = format!("{rty}.{}", query.attr_method);
                    if let Some(r) = hints.symbol_returns.get(&stem) {
                        if !ret_types.contains(r) {
                            ret_types.push(r.clone());
                        }
                    }
                }
            }
            if ret_types.is_empty() {
                if let Some(r) = hints.symbol_returns.get(query.resolved_static).or_else(|| {
                    (query.recv_val.is_none() && query.resolved_static == query.function_name)
                        .then(|| hints.symbol_returns.get(query.function_name))
                        .flatten()
                }) {
                    ret_types.push(r.clone());
                }
            }
        }
        if !ret_types.is_empty() {
            return (ret_types, from_local_fn);
        }
        if !query.recv_types.is_empty() && !query.attr_method.is_empty() {
            for rty in query.recv_types {
                let stem = format!("{rty}.{}", query.attr_method);
                if let Some(tys) = self.file_ctx.fn_return_types.get(&stem) {
                    for ty in tys {
                        if !ret_types.contains(ty) {
                            ret_types.push(ty.clone());
                        }
                    }
                } else if let Some(idx) = self.file_ctx.class_index {
                    let qual_stem = if !self.file_ctx.module_path.is_empty() && !rty.contains('.') {
                        Some(format!("{}.{stem}", self.file_ctx.module_path))
                    } else {
                        None
                    };
                    if let Some(tys) = idx.fn_return_types_for(&stem).or_else(|| {
                        qual_stem
                            .as_deref()
                            .and_then(|q| idx.fn_return_types_for(q))
                    }) {
                        for ty in tys {
                            if !ret_types.contains(ty) {
                                ret_types.push(ty.clone());
                            }
                        }
                    }
                }
            }
        } else if query.recv_val.is_none() {
            let is_self_method = !query.attr_method.is_empty()
                && query.function_node.kind() == "attribute"
                && query
                    .function_node
                    .child_by_field_name("object")
                    .filter(|n| n.kind() == "identifier")
                    .is_some_and(|obj| {
                        self.implicit_receiver.as_deref()
                            == Some(self.file_ctx.src[obj.byte_range()].trim())
                    });
            if is_self_method {
                if let Some(cls) = self.class_prefix.as_deref() {
                    let self_stem = format!("{cls}.{}", query.attr_method);
                    if let Some(tys) = self.file_ctx.fn_return_types.get(&self_stem) {
                        ret_types.extend(tys.iter().cloned());
                    } else {
                        for (visit_key, local_key, _) in
                            self.file_ctx.traverse_class_ancestors_bfs(cls, false)
                        {
                            if let Some(tys) = self
                                .file_ctx
                                .fn_return_types
                                .get(&format!("{local_key}.{}", query.attr_method))
                            {
                                ret_types.extend(tys.iter().cloned());
                                break;
                            }
                            if let Some(idx) = self.file_ctx.class_index {
                                if let Some(tys) = idx.fn_return_types_for(&format!(
                                    "{visit_key}.{}",
                                    query.attr_method
                                )) {
                                    ret_types.extend(tys.iter().cloned());
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if ret_types.is_empty() {
                if let Some(tys) = self
                    .file_ctx
                    .fn_return_types
                    .get(query.function_name)
                    .or_else(|| self.file_ctx.fn_return_types.get(query.resolved_static))
                {
                    ret_types.extend(tys.iter().cloned());
                } else if let Some(idx) = self.file_ctx.class_index {
                    let mod_qual = (!self.file_ctx.module_path.is_empty()).then(|| {
                        qualify_python_class(&self.file_ctx.module_path, query.function_name)
                    });
                    if let Some(tys) = idx
                        .fn_return_types_for(query.resolved_static)
                        .or_else(|| mod_qual.as_deref().and_then(|q| idx.fn_return_types_for(q)))
                    {
                        ret_types.extend(tys.iter().cloned());
                    }
                }
            }
            if ret_types.is_empty()
                && self
                    .file_ctx
                    .class_summaries
                    .contains_key(query.function_name)
            {
                ret_types.push(query.function_name.to_owned());
            }
        }
        if !ret_types.is_empty() {
            from_local_fn = true;
        }
        (ret_types, from_local_fn)
    }

    /// Emits `Inst::Call` and records dispatch flags, loader origins, and inferred return types.
    fn emit_and_annotate_call(&mut self, emit: EmitCallContext<'a, '_>) -> ValueIdx {
        let runtime_dispatch = matches!(
            emit.refined.target,
            CallTarget::Dynamic(_) | CallTarget::Candidates(_) | CallTarget::Virtual { .. }
        );
        let is_dispatch_target = !emit.resolved_target.runtime_receiver
            && matches!(
                emit.refined.target,
                CallTarget::Static(_) | CallTarget::Virtual { .. }
            );
        let ret_val = self.cursor.builder.emit(
            Inst::Call {
                target: emit.refined.target,
                recv: emit.refined.recv_val,
                args: emit.args,
                kwargs: emit.kwargs,
            },
            emit.span,
        );
        if runtime_dispatch {
            self.runtime_dispatch_results.insert(ret_val);
        }
        if !is_dispatch_target && !emit.refined.preserved_multi_ret_types.is_empty() {
            self.val_type_sets
                .insert(ret_val, emit.refined.preserved_multi_ret_types.clone());
        }
        if emit.resolved_target.matched_hash_factory.is_some() {
            if let Some(ret_ty) = self
                .file_ctx
                .kb_hints
                .and_then(PythonKbHints::selector_return_ty)
            {
                return self.emit_recv_cast(ret_val, ret_ty, emit.span);
            }
        }
        if is_dispatch_target {
            let resolved_static =
                emit.resolved_target
                    .resolved_descriptor_sym
                    .unwrap_or_else(|| {
                        self.file_ctx
                            .resolve_imported_name(emit.function_name)
                            .unwrap_or_else(|| emit.function_name.to_owned())
                    });
            if emit.refined.recv_val.is_none() {
                if let Some(loader_kind) = self
                    .file_ctx
                    .kb_hints
                    .and_then(|h| detect_polymorphic_loader_kind(h, &resolved_static))
                {
                    self.polymorphic_loader_vals.insert(ret_val, loader_kind);
                }
            }
            let (ret_types, from_local_fn) = self.infer_call_return_types(CallReturnQuery {
                function_node: emit.function_node,
                function_name: emit.function_name,
                attr_method: emit.attr_method,
                recv_val: emit.refined.recv_val,
                recv_types: &emit.refined.recv_types,
                resolved_static: &resolved_static,
                preserved_multi_ret_types: emit.refined.preserved_multi_ret_types,
            });
            if !ret_types.is_empty() {
                self.val_type_sets.insert(ret_val, ret_types.clone());
                if from_local_fn && ret_types.len() == 1 {
                    return self.emit_recv_cast(ret_val, &ret_types[0], emit.span);
                }
            }
        }
        ret_val
    }

    /// Resolves a direct `getattr(module, alg)` expression into a cast selector-argument value.
    fn try_lower_self_selector_getattr(
        &mut self,
        node: Node<'a>,
        function_node: Node<'a>,
        function_name: &str,
        span: Span,
    ) -> Result<Option<ValueIdx>, FrontendError> {
        if function_node.kind() != "identifier" || function_name != "getattr" {
            return Ok(None);
        }
        let Some(alg_val) = self.try_resolve_selector_module_getattr_arg(node)? else {
            return Ok(None);
        };
        let ret_ty = self
            .file_ctx
            .kb_hints
            .and_then(PythonKbHints::selector_return_ty)
            .unwrap_or_default();
        let cast_val = self.cursor.builder.emit(
            Inst::Cast {
                value: alg_val,
                ty: TypeRef::new(ret_ty),
            },
            span,
        );
        self.selector_arg_values.insert(cast_val);
        Ok(Some(cast_val))
    }

    /// Lowers a Python function or method call expression into `Inst::Call` (or a KB-declared `Inst::GlobalRef` env/config read sink).
    pub(super) fn lower_call(&mut self, node: Node<'a>) -> Result<ValueIdx, FrontendError> {
        let function_node =
            node.child_by_field_name("function")
                .ok_or_else(|| FrontendError::Parse {
                    file: self.file_ctx.file.as_str().to_owned(),
                    reason: "call missing function".to_owned(),
                })?;

        // Preserve a module binding that may have replaced an import before any
        // special handling can reinterpret the old name.
        let rebound_module_name = self.rebound_module_root(function_node, node);

        let arguments_node =
            node.child_by_field_name("arguments")
                .ok_or_else(|| FrontendError::Parse {
                    file: self.file_ctx.file.as_str().to_owned(),
                    reason: "call missing arguments".to_owned(),
                })?;

        if rebound_module_name.is_none() {
            if let Some(chained) =
                self.try_lower_chained_selector_terminal(node, function_node, arguments_node)?
            {
                return Ok(chained);
            }
        }

        // Check for direct invocation `getattr(_lib, "SYM")(args...)` or `getattr(module, alg)(args...)`.
        let direct_getattr_target = if function_node.kind() == "call" {
            self.try_resolve_external_getattr_target(function_node)?
        } else {
            None
        };
        let direct_selector_getattr =
            if direct_getattr_target.is_none() && function_node.kind() == "call" {
                self.try_resolve_selector_module_getattr_arg(function_node)?
            } else {
                None
            };

        let mut callee = self.resolve_call_callee(
            function_node,
            rebound_module_name.as_deref(),
            direct_getattr_target.as_ref(),
            direct_selector_getattr,
        )?;
        if let Some(sink_val) = self.try_lower_sink_call(
            node,
            function_node,
            arguments_node,
            &callee,
            rebound_module_name.as_deref(),
        )? {
            return Ok(sink_val);
        }

        // Check if this call itself is `getattr(_lib, ...)` or `getattr(module, alg)`.
        let self_getattr_target =
            if direct_getattr_target.is_none() && callee.function_name == "getattr" {
                self.try_resolve_external_getattr_target(node)?
            } else {
                None
            };
        if let Some((_, ref key)) = self_getattr_target {
            callee.function_name = key.clone();
        }
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if direct_getattr_target.is_none()
            && direct_selector_getattr.is_none()
            && self_getattr_target.is_none()
        {
            if let Some(cast_val) = self.try_lower_self_selector_getattr(
                node,
                function_node,
                &callee.function_name,
                span,
            )? {
                return Ok(cast_val);
            }
        }

        let (mut args, kwargs, resolved_arg_hints) =
            self.lower_call_args_and_kwargs(arguments_node)?;

        // A bound local callable takes precedence over a same-named import.
        // Preserve its SSA identity instead of presenting it as a static API.
        let local_callable = if function_node.kind() == "identifier" {
            let name = self.file_ctx.src[function_node.byte_range()].trim();
            self.lookup_var(name).map(|var| self.cursor.read_var(var))
        } else {
            None
        };
        let local_selector_arg =
            if let (None, Some(callable)) = (direct_selector_getattr, local_callable) {
                let is_selector = if function_node.kind() == "identifier" {
                    let ident = self.file_ctx.src[function_node.byte_range()].trim();
                    self.lookup_var(ident)
                        .is_some_and(|vk| self.selector_arg_vars.contains(&vk))
                } else {
                    self.selector_arg_values.contains(&callable)
                };
                is_selector.then_some(callable)
            } else {
                None
            };
        let selector_module_arg = direct_selector_getattr.or(local_selector_arg);
        if let Some(alg_val) = selector_module_arg {
            args.insert(0, alg_val);
        }

        let attr_method = if function_node.kind() == "attribute" {
            function_node
                .child_by_field_name("attribute")
                .map(|a| self.file_ctx.src[a.byte_range()].trim())
                .unwrap_or("")
        } else {
            ""
        };
        let resolved_target = self.resolve_call_target(CallTargetInputs {
            function_node,
            function_name: &callee.function_name,
            attr_method,
            recv_val: callee.recv_val,
            rebound_module_name,
            local_callable,
            selector_module_arg,
            getattr_target: direct_getattr_target.or(self_getattr_target),
            span,
        });
        let refined = self.refine_call_receiver_and_target(
            &callee,
            attr_method,
            &resolved_arg_hints,
            resolved_target.target.clone(),
            span,
        );
        Ok(self.emit_and_annotate_call(EmitCallContext {
            function_node,
            function_name: &callee.function_name,
            attr_method,
            resolved_target,
            refined,
            args,
            kwargs,
            span,
        }))
    }
}

/// Bundled call-emission inputs after target selection and receiver refinement.
struct EmitCallContext<'a, 'b> {
    function_node: Node<'a>,
    function_name: &'b str,
    attr_method: &'b str,
    resolved_target: CallTargetResolution,
    refined: RefinedCallReceiver,
    args: Vec<ValueIdx>,
    kwargs: Vec<(String, ValueIdx)>,
    span: Span,
}

/// Callee spelling, receiver SSA value, and optional `self.<field>` provenance for a call.
struct ResolvedCallCallee<'a> {
    function_name: String,
    recv_val: Option<ValueIdx>,
    recv_vk: Option<VarKey>,
    recv_node: Option<Node<'a>>,
    is_this_load_recv: bool,
    this_field_name: Option<&'a str>,
}

/// Inputs required to choose the initial `qIR` [`CallTarget`] for a Python call site.
struct CallTargetInputs<'a, 'b> {
    function_node: Node<'a>,
    function_name: &'b str,
    attr_method: &'b str,
    recv_val: Option<ValueIdx>,
    rebound_module_name: Option<String>,
    local_callable: Option<ValueIdx>,
    selector_module_arg: Option<ValueIdx>,
    getattr_target: Option<(CallTarget, String)>,
    span: Span,
}

/// Selected `qIR` [`CallTarget`] along with factory, descriptor, and runtime-receiver metadata.
struct CallTargetResolution {
    target: CallTarget,
    matched_hash_factory: Option<FactoryRef>,
    resolved_descriptor_sym: Option<String>,
    runtime_receiver: bool,
}

/// Receiver value, resolved type set, target, and preserved multi-branch return types.
struct RefinedCallReceiver {
    recv_val: Option<ValueIdx>,
    recv_types: Vec<String>,
    target: CallTarget,
    preserved_multi_ret_types: Vec<String>,
}

/// Query bundle for inferring return types of a dispatched Python call.
struct CallReturnQuery<'a, 'b> {
    function_node: Node<'a>,
    function_name: &'b str,
    attr_method: &'b str,
    recv_val: Option<ValueIdx>,
    recv_types: &'b [String],
    resolved_static: &'b str,
    preserved_multi_ret_types: Vec<String>,
}

/// Positional args, keyword args, and resolved literal argument hints from a call site.
type LoweredCallArgs = (Vec<ValueIdx>, Vec<(String, ValueIdx)>, Vec<String>);
