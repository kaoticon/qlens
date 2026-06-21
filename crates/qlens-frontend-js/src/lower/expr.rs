// Breadcrumb: crates/qlens-frontend-js/src/lower/expr.rs — JavaScript/TypeScript expression, call, member, and symbol-resolution lowering.
//! JavaScript/TypeScript expression, call, member, and symbol-resolution lowering.

use std::cell::Cell;
use std::rc::Rc;

use qlens_core::Span;
use qlens_frontend_common::lowering::{fresh_var, get_or_alloc_var, make_span, ts_node_span};
use qlens_frontend_common::FrontendError;
use qlens_ir::{
    BinaryOp, CallTarget, FieldName, GlobalTarget, Inst, Literal, OpaqueKind, SymbolPath, TypeRef,
    UnaryOp, ValueIdx,
};
use qlens_kb::Kb;

/// Maps a JavaScript/TypeScript unary operator token to a typed [`UnaryOp`].
fn map_js_unary_op(op: &str) -> Option<UnaryOp> {
    match op {
        "-" => Some(UnaryOp::Neg),
        "+" => Some(UnaryOp::Pos),
        "!" => Some(UnaryOp::Not),
        "~" => Some(UnaryOp::BitNot),
        "typeof" => Some(UnaryOp::TypeOf),
        "void" => Some(UnaryOp::Void),
        "delete" => Some(UnaryOp::Delete),
        _ => None,
    }
}

/// Maps a JavaScript/TypeScript binary operator token to a typed [`BinaryOp`].
fn map_js_binary_op(op: &str) -> Option<BinaryOp> {
    match op {
        "+" => Some(BinaryOp::Add),
        "-" => Some(BinaryOp::Sub),
        "*" => Some(BinaryOp::Mul),
        "/" => Some(BinaryOp::Div),
        "%" => Some(BinaryOp::Rem),
        "**" => Some(BinaryOp::Pow),
        "&" => Some(BinaryOp::BitAnd),
        "|" => Some(BinaryOp::BitOr),
        "^" => Some(BinaryOp::BitXor),
        "<<" => Some(BinaryOp::Shl),
        ">>" => Some(BinaryOp::Shr),
        ">>>" => Some(BinaryOp::UShr),
        "==" => Some(BinaryOp::Eq),
        "===" => Some(BinaryOp::StrictEq),
        "!=" => Some(BinaryOp::Ne),
        "!==" => Some(BinaryOp::StrictNe),
        "<" => Some(BinaryOp::Lt),
        "<=" => Some(BinaryOp::Le),
        ">" => Some(BinaryOp::Gt),
        ">=" => Some(BinaryOp::Ge),
        "in" => Some(BinaryOp::In),
        "&&" => Some(BinaryOp::LogicalAnd),
        "||" => Some(BinaryOp::LogicalOr),
        "??" => Some(BinaryOp::NullishCoalesce),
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
use qlens_kb::WhenArgValue;
use tree_sitter::Node;

use super::*;
use crate::package::is_relative_module_specifier;

impl<'a> JsFnLowerCtx<'a> {
    /// Lowers an expression CST node and returns its [`LoweredJsExpr`].
    pub(super) fn lower_expr(&mut self, node: Node<'_>) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if self.cursor.terminated || self.depth >= MAX_JS_LOWER_DEPTH || self.is_excluded_node(node)
        {
            let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            return Ok(LoweredJsExpr {
                val: null_v,
                inferred_type: None,
                object_props: Vec::new(),
            });
        }
        self.depth += 1;
        let res = self.lower_expr_inner(node);
        self.depth -= 1;
        res
    }

    /// Emits a `null` constant expression at `span` with no inferred type.
    fn lower_null_expr(&mut self, span: Span) -> LoweredJsExpr {
        let val = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
        LoweredJsExpr {
            val,
            inferred_type: None,
            object_props: Vec::new(),
        }
    }

    /// Lowers the last non-comment child expression of a grouping or fallback node.
    fn lower_last_child_expr(
        &mut self,
        node: Node<'_>,
        span: Span,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let mut cur = node.walk();
        let mut last = None;
        for child in node.named_children(&mut cur) {
            if child.kind() != "comment" {
                last = Some(self.lower_expr(child)?);
            }
        }
        match last {
            Some(expr) => Ok(expr),
            None => Ok(self.lower_null_expr(span)),
        }
    }

    /// Lowers an expression wrapped with an optional TypeScript type annotation or assertion.
    fn lower_ts_type_narrow_expr(
        &mut self,
        inner: Option<Node<'_>>,
        type_node: Option<Node<'_>>,
        span: Span,
    ) -> Result<LoweredJsExpr, FrontendError> {
        match inner {
            Some(inner_node) => {
                let mut lowered = self.lower_expr(inner_node)?;
                if let Some(tn) = type_node {
                    if lowered.inferred_type.is_none()
                        && !self.val_union_types.contains_key(&lowered.val)
                    {
                        let cands = self.file_ctx.resolve_ts_type_node_candidates(tn);
                        match cands.as_slice() {
                            [only] => lowered.inferred_type = Some(only.clone()),
                            many if many.len() > 1 => {
                                self.val_union_types.insert(lowered.val, cands);
                            }
                            _ => {}
                        }
                    }
                }
                Ok(lowered)
            }
            None => Ok(self.lower_null_expr(span)),
        }
    }

    /// Lowers a legacy angle-bracket TypeScript `type_assertion` expression (`<T>expr`).
    fn lower_type_assertion_expr(
        &mut self,
        node: Node<'_>,
        span: Span,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let mut cur = node.walk();
        let children: Vec<_> = node
            .named_children(&mut cur)
            .filter(|c| c.kind() != "comment")
            .collect();
        let type_node = children
            .iter()
            .find(|c| c.kind() == "type_arguments")
            .copied()
            .or_else(|| (children.len() >= 2).then(|| children[0]));
        let last = children
            .iter()
            .rev()
            .find(|c| c.kind() != "type_arguments")
            .copied();
        self.lower_ts_type_narrow_expr(last, type_node, span)
    }

    /// Lowers a `spread_element` (`...expr`), preserving tracked object properties.
    fn lower_spread_expr(
        &mut self,
        node: Node<'_>,
        span: Span,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let mut cur = node.walk();
        let first = node
            .named_children(&mut cur)
            .find(|c| c.kind() != "comment");
        let Some(inner) = first else {
            return Ok(self.lower_null_expr(span));
        };
        let lowered = self.lower_expr(inner)?;
        let tracked = self.expr_tracked_props(&lowered);
        let opq = self.cursor.builder.emit(
            Inst::Opaque {
                kind: OpaqueKind::Spread,
                label: None,
                args: vec![lowered.val],
            },
            span,
        );
        if let Some(tp) = tracked {
            self.push_recent_expr_tracked(opq, tp);
        }
        Ok(LoweredJsExpr {
            val: opq,
            inferred_type: None,
            object_props: lowered.object_props,
        })
    }

    /// Inner CST expression dispatcher.
    pub(super) fn lower_expr_inner(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);

        if let Some((bytes, ty_name)) = eval_const_bytes_initializer(node, self.file_ctx.src, None)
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

        match node.kind() {
            "parenthesized_expression" | "sequence_expression" => {
                self.lower_last_child_expr(node, span)
            }
            "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "instantiation_expression" => {
                let mut cur = node.walk();
                let mut children = node
                    .named_children(&mut cur)
                    .filter(|c| c.kind() != "comment");
                let first = children.next();
                let type_node = if matches!(node.kind(), "as_expression" | "satisfies_expression") {
                    node.child_by_field_name("type").or_else(|| children.next())
                } else {
                    None
                };
                self.lower_ts_type_narrow_expr(first, type_node, span)
            }
            "type_assertion" => self.lower_type_assertion_expr(node, span),
            "await_expression" | "yield_expression" | "decorator" => {
                let mut cur = node.walk();
                let first = node
                    .named_children(&mut cur)
                    .find(|c| c.kind() != "comment");
                match first {
                    Some(inner) => self.lower_expr(inner),
                    None => Ok(self.lower_null_expr(span)),
                }
            }
            "spread_element" => self.lower_spread_expr(node, span),
            "string" => {
                let s = unquote_js_string(self.file_ctx.node_text(node));
                let val = self
                    .cursor
                    .builder
                    .emit(Inst::Const(Literal::Str(s.clone())), span);
                self.const_strs.insert(val, s);
                Ok(LoweredJsExpr {
                    val,
                    inferred_type: Some("string".to_owned()),
                    object_props: Vec::new(),
                })
            }
            "template_string" => self.lower_template_string(node),
            "number" => {
                let val = match parse_js_int(self.file_ctx.node_text(node)) {
                    Some(n) => {
                        let v = self.cursor.builder.emit(Inst::Const(Literal::Int(n)), span);
                        self.const_ints.insert(v, n);
                        v
                    }
                    None => self.cursor.builder.emit(
                        Inst::Opaque {
                            kind: OpaqueKind::NumberLiteral,
                            label: None,
                            args: Vec::new(),
                        },
                        span,
                    ),
                };
                Ok(LoweredJsExpr {
                    val,
                    inferred_type: Some("number".to_owned()),
                    object_props: Vec::new(),
                })
            }
            "true" | "false" => {
                let val = self
                    .cursor
                    .builder
                    .emit(Inst::Const(Literal::Bool(node.kind() == "true")), span);
                Ok(LoweredJsExpr {
                    val,
                    inferred_type: Some("boolean".to_owned()),
                    object_props: Vec::new(),
                })
            }
            "null" | "undefined" => Ok(self.lower_null_expr(span)),
            "regex" => {
                let raw = self.file_ctx.node_text(node);
                let val = self.cursor.builder.emit(
                    Inst::Opaque {
                        kind: OpaqueKind::RegexLiteral,
                        label: None,
                        args: Vec::new(),
                    },
                    span,
                );
                if let Some(lit_pat) = extract_literal_regex_pattern(raw) {
                    self.const_strs.insert(val, lit_pat);
                }
                Ok(LoweredJsExpr {
                    val,
                    inferred_type: Some("RegExp".to_owned()),
                    object_props: Vec::new(),
                })
            }
            "unary_expression" => self.lower_unary_expr(node),
            "update_expression" => self.lower_update_expr(node),
            "binary_expression" => self.lower_binary_expr(node),
            "assignment_expression" | "augmented_assignment_expression" => {
                self.lower_assignment_expr(node)
            }
            "ternary_expression" => self.lower_ternary_expr(node),
            "function_expression" | "generator_function" | "arrow_function" => {
                self.lower_closure_node(node)
            }
            "class" => self.lower_class_node(node),
            "object" => self.lower_object_literal(node),
            "array" => self.lower_array_literal(node),
            "new_expression" => self.lower_new_expr(node),
            "call_expression" => self.lower_call_expr(node),
            "member_expression" => self.lower_member_expr(node),
            "subscript_expression" => self.lower_subscript_expr(node),
            "identifier"
            | "property_identifier"
            | "private_property_identifier"
            | "shorthand_property_identifier"
            | "this"
            | "super" => {
                let name = self.file_ctx.node_text(node);
                Ok(self.resolve_ident_value(name, span))
            }
            _ => self.lower_last_child_expr(node, span),
        }
    }

    /// Lowers a `template_string` CST node into `Inst::Const(Literal::Str)` (when no substitutions exist)
    /// or `Inst::Concat` over its static string fragments and lowered `template_substitution` expressions.
    pub(super) fn lower_template_string(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut substitutions = Vec::new();
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if child.kind() == "template_substitution" {
                substitutions.push(child);
            }
        }

        if substitutions.is_empty() {
            let s = unquote_js_string(self.file_ctx.node_text(node));
            let val = self
                .cursor
                .builder
                .emit(Inst::Const(Literal::Str(s.clone())), span);
            self.const_strs.insert(val, s);
            return Ok(LoweredJsExpr {
                val,
                inferred_type: Some("string".to_owned()),
                object_props: Vec::new(),
            });
        }

        let content_start = node.start_byte().saturating_add(1);
        let content_end = node.end_byte().saturating_sub(1).max(content_start);
        let mut seg_start = content_start;
        let mut concat_vals = Vec::new();

        for sub in substitutions {
            let sub_start = sub.start_byte();
            if sub_start > seg_start {
                if let Some(raw_frag) = self.file_ctx.text.get(seg_start..sub_start) {
                    let frag = qlens_frontend_common::lowering::unescape_fragment(raw_frag);
                    if !frag.is_empty() {
                        let frag_span = make_span(self.file_ctx.file_sym, seg_start, sub_start);
                        let pv = self
                            .cursor
                            .builder
                            .emit(Inst::Const(Literal::Str(frag.clone())), frag_span);
                        self.const_strs.insert(pv, frag);
                        concat_vals.push(pv);
                    }
                }
            }

            let mut scur = sub.walk();
            let sub_expr_opt = sub
                .named_children(&mut scur)
                .find(|c| c.kind() != "comment");
            let is_single_line = sub.start_position().row == sub.end_position().row;
            if let (true, Some(sub_expr)) = (is_single_line, sub_expr_opt) {
                let lowered = self.lower_expr(sub_expr)?;
                concat_vals.push(lowered.val);
            } else {
                let opq = self.cursor.builder.emit(
                    Inst::Opaque {
                        kind: OpaqueKind::TemplateExpr,
                        label: None,
                        args: Vec::new(),
                    },
                    ts_node_span(sub, self.file_ctx.file_sym),
                );
                concat_vals.push(opq);
            }
            seg_start = sub.end_byte();
        }

        if content_end > seg_start {
            if let Some(raw_tail) = self.file_ctx.text.get(seg_start..content_end) {
                let tail = qlens_frontend_common::lowering::unescape_fragment(raw_tail);
                if !tail.is_empty() {
                    let tail_span = make_span(self.file_ctx.file_sym, seg_start, content_end);
                    let pv = self
                        .cursor
                        .builder
                        .emit(Inst::Const(Literal::Str(tail.clone())), tail_span);
                    self.const_strs.insert(pv, tail);
                    concat_vals.push(pv);
                }
            }
        }

        let val = self.cursor.builder.emit(Inst::Concat(concat_vals), span);
        Ok(LoweredJsExpr {
            val,
            inferred_type: Some("string".to_owned()),
            object_props: Vec::new(),
        })
    }

    /// Lowers a `unary_expression` CST node.
    pub(super) fn lower_unary_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let op = node
            .child_by_field_name("operator")
            .map(|n| self.file_ctx.node_text(n))
            .unwrap_or("");
        let Some(arg_node) = node.child_by_field_name("argument") else {
            let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            return Ok(LoweredJsExpr {
                val: null_v,
                inferred_type: None,
                object_props: Vec::new(),
            });
        };
        let arg = self.lower_expr(arg_node)?;
        if op == "-" {
            if let Some(&n) = self.const_ints.get(&arg.val) {
                let neg = -n;
                let val = self
                    .cursor
                    .builder
                    .emit(Inst::Const(Literal::Int(neg)), span);
                self.const_ints.insert(val, neg);
                return Ok(LoweredJsExpr {
                    val,
                    inferred_type: Some("number".to_owned()),
                    object_props: Vec::new(),
                });
            }
        }
        let inst = match map_js_unary_op(op) {
            Some(unary_op) => Inst::UnOp {
                op: unary_op,
                value: arg.val,
            },
            None => Inst::Opaque {
                kind: OpaqueKind::Unmodeled,
                label: Some(op.to_owned()),
                args: vec![arg.val],
            },
        };
        let val = self.cursor.builder.emit(inst, span);
        Ok(LoweredJsExpr {
            val,
            inferred_type: None,
            object_props: Vec::new(),
        })
    }

    /// Lowers an `update_expression` (`i++`, `--i`) CST node.
    pub(super) fn lower_update_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let Some(arg_node) = node.child_by_field_name("argument") else {
            let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            return Ok(LoweredJsExpr {
                val: null_v,
                inferred_type: None,
                object_props: Vec::new(),
            });
        };
        let arg = self.lower_expr(arg_node)?;
        let op_node = node.child_by_field_name("operator");
        let is_prefix = op_node.is_some_and(|op| op.start_byte() == node.start_byte());
        let inst = match op_node.map(|op| self.file_ctx.node_text(op)) {
            Some("++") => Inst::UnOp {
                op: if is_prefix {
                    UnaryOp::PreInc
                } else {
                    UnaryOp::PostInc
                },
                value: arg.val,
            },
            Some("--") => Inst::UnOp {
                op: if is_prefix {
                    UnaryOp::PreDec
                } else {
                    UnaryOp::PostDec
                },
                value: arg.val,
            },
            _ => Inst::Opaque {
                kind: OpaqueKind::UpdateExpr,
                label: None,
                args: vec![arg.val],
            },
        };
        let upd = self.cursor.builder.emit(inst, span);
        if arg_node.kind() == "identifier" {
            let name = self.file_ctx.node_text(arg_node);
            if !name.is_empty() {
                let vk = get_or_alloc_var(&mut self.vars, &mut self.next_var_id, name);
                self.cursor.write_var(vk, upd);
            }
        }
        Ok(LoweredJsExpr {
            val: upd,
            inferred_type: Some("number".to_owned()),
            object_props: Vec::new(),
        })
    }

    /// Lowers a `binary_expression` CST node, emitting `Inst::Concat` for `+` string concatenation.
    pub(super) fn lower_binary_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let op = node
            .child_by_field_name("operator")
            .map(|n| self.file_ctx.node_text(n))
            .unwrap_or("");
        let Some(left_node) = node.child_by_field_name("left") else {
            let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            return Ok(LoweredJsExpr {
                val: null_v,
                inferred_type: None,
                object_props: Vec::new(),
            });
        };
        let Some(right_node) = node.child_by_field_name("right") else {
            return self.lower_expr(left_node);
        };

        let lhs = self.lower_expr(left_node)?;
        if matches!(op, "||" | "??") {
            let non_nullish = op == "??";
            let use_left = match left_node.kind() {
                "null" | "undefined" => Some(false),
                "false" => Some(non_nullish),
                "true" | "object" | "array" | "regex" => Some(true),
                _ => match lhs.inferred_type.as_deref() {
                    Some("string") => self
                        .const_strs
                        .get(&lhs.val)
                        .map(|s| non_nullish || !s.is_empty()),
                    Some("number") if left_node.kind() == "number" => {
                        parse_js_exact_int(self.file_ctx.node_text(left_node))
                            .map(|n| non_nullish || n != 0)
                    }
                    _ => None,
                },
            };
            match use_left {
                Some(true) => return Ok(lhs),
                Some(false) => return self.lower_expr(right_node),
                None => {}
            }
        }
        let rhs = self.lower_expr(right_node)?;

        if op == "+" {
            let lhs_int = self.const_ints.get(&lhs.val).copied();
            let rhs_int = self.const_ints.get(&rhs.val).copied();
            let lhs_str = self.const_strs.get(&lhs.val).cloned();
            let rhs_str = self.const_strs.get(&rhs.val).cloned();

            if let (Some(li), Some(ri)) = (lhs_int, rhs_int) {
                if let Some(sum) = li.checked_add(ri) {
                    let val = self
                        .cursor
                        .builder
                        .emit(Inst::Const(Literal::Int(sum)), span);
                    self.const_ints.insert(val, sum);
                    return Ok(LoweredJsExpr {
                        val,
                        inferred_type: Some("number".to_owned()),
                        object_props: Vec::new(),
                    });
                }
            }

            let is_numeric_only = lhs_str.is_none()
                && rhs_str.is_none()
                && lhs.inferred_type.as_deref() == Some("number")
                && rhs.inferred_type.as_deref() == Some("number");

            if !is_numeric_only {
                let cat = self
                    .cursor
                    .builder
                    .emit(Inst::Concat(vec![lhs.val, rhs.val]), span);
                let combined = match (lhs_str, rhs_str) {
                    (Some(a), Some(b)) => Some(format!("{a}{b}")),
                    (Some(a), None) => match rhs_int {
                        Some(ri) => Some(format!("{a}{ri}")),
                        None => Some(format!("{a}*")),
                    },
                    (None, Some(b)) => match lhs_int {
                        Some(li) => Some(format!("{li}{b}")),
                        None => Some(format!("*{b}")),
                    },
                    (None, None) => None,
                };
                if let Some(s) = combined {
                    self.const_strs.insert(cat, s);
                }
                return Ok(LoweredJsExpr {
                    val: cat,
                    inferred_type: Some("string".to_owned()),
                    object_props: Vec::new(),
                });
            }
        }

        let inst = match map_js_binary_op(op) {
            Some(bin_op) => Inst::BinOp {
                op: bin_op,
                lhs: lhs.val,
                rhs: rhs.val,
            },
            None => Inst::Opaque {
                kind: OpaqueKind::Unmodeled,
                label: Some(op.to_owned()),
                args: vec![lhs.val, rhs.val],
            },
        };
        let opq = self.cursor.builder.emit(inst, span);
        Ok(LoweredJsExpr {
            val: opq,
            inferred_type: None,
            object_props: Vec::new(),
        })
    }

    /// Lowers an `assignment_expression` or `augmented_assignment_expression` CST node.
    pub(super) fn lower_assignment_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let Some(left) = node.child_by_field_name("left") else {
            let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            return Ok(LoweredJsExpr {
                val: null_v,
                inferred_type: None,
                object_props: Vec::new(),
            });
        };
        let Some(right) = node.child_by_field_name("right") else {
            return self.lower_expr(left);
        };

        let rhs = self.lower_expr(right)?;
        let is_plain_assign = node.kind() == "assignment_expression";

        match left.kind() {
            "identifier" => {
                let var_name = self.file_ctx.node_text(left);
                if !var_name.is_empty() && is_plain_assign {
                    self.bind_var_value(var_name, &rhs);
                }
            }
            "member_expression" => {
                if let Some(dotted) = extract_dotted_path(left, self.file_ctx.src) {
                    if let Some(field_name) = dotted.strip_prefix("this.") {
                        if !field_name.is_empty() && !field_name.contains('.') {
                            if is_plain_assign {
                                self.bind_var_value(&dotted, &rhs);
                            }
                            let this_val = self.cursor.builder.emit(Inst::This, span);
                            let _ = self.cursor.builder.emit(
                                Inst::Store {
                                    base: this_val,
                                    field: FieldName::new(field_name.to_owned()),
                                    value: rhs.val,
                                },
                                span,
                            );
                            return Ok(rhs);
                        }
                    }
                    if let Some((obj_var, prop_name)) = dotted.split_once('.') {
                        if !prop_name.contains('.') && self.vars.contains_key(obj_var) {
                            let mut props = self
                                .var_objects
                                .get(obj_var)
                                .map(|rc| rc.as_ref().clone())
                                .unwrap_or_default();
                            props.retain(|(k, _)| k != prop_name);
                            props.push((
                                prop_name.to_owned(),
                                TrackedObjectProp {
                                    def: TrackedPropDef::Single {
                                        block: self.cursor.cur_block,
                                        val: rhs.val,
                                    },
                                    lazy_var: Cell::new(None),
                                },
                            ));
                            self.set_var_object(obj_var, Some(Rc::new(props)));
                        }
                    }
                }
                if let (Some(obj_n), Some(prop_n)) = (
                    left.child_by_field_name("object"),
                    left.child_by_field_name("property"),
                ) {
                    let base_expr = self.lower_expr(obj_n)?;
                    let prop_name = self.file_ctx.node_text(prop_n);
                    if !prop_name.is_empty() {
                        let _ = self.cursor.builder.emit(
                            Inst::Store {
                                base: base_expr.val,
                                field: FieldName::new(prop_name.to_owned()),
                                value: rhs.val,
                            },
                            span,
                        );
                    }
                }
            }
            "subscript_expression" => {
                if let (Some(obj_n), Some(idx_n)) = (
                    left.child_by_field_name("object"),
                    left.child_by_field_name("index"),
                ) {
                    let base_expr = self.lower_expr(obj_n)?;
                    let idx_expr = self.lower_expr(idx_n)?;
                    let _ = self.cursor.builder.emit(
                        Inst::IndexStore {
                            base: base_expr.val,
                            idx: idx_expr.val,
                            value: rhs.val,
                        },
                        span,
                    );
                }
            }
            "object_pattern" => {
                let bindings = self.file_ctx.extract_cst_object_pattern_bindings(left);
                self.bind_destructured_object_pattern(&bindings, &rhs, span, false);
            }
            "array_pattern" => {
                self.bind_pattern_identifiers(left, rhs.val, false);
            }
            _ => {}
        }

        Ok(rhs)
    }

    /// Lowers a `ternary_expression` (`cond ? conseq : alt`) across multi-block SSA basic blocks with a `Phi` merge.
    pub(super) fn lower_ternary_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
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
        let tmp_vk = fresh_var(&mut self.next_var_id);

        self.cursor
            .terminate_branch(cond_val, cond_span, then_b, else_b);

        self.cursor.switch_to(then_b);
        self.cursor.builder.seal_block(then_b);
        let then_cp = self.enter_branch_scope();
        let then_expr = match node.child_by_field_name("consequence") {
            Some(c) => self.lower_expr(c)?,
            None => LoweredJsExpr {
                val: self.cursor.builder.emit(Inst::Const(Literal::Null), span),
                inferred_type: None,
                object_props: Vec::new(),
            },
        };
        let then_reaches = !self.cursor.terminated;
        if then_reaches {
            self.cursor.write_var(tmp_vk, then_expr.val);
            self.cursor.terminate_jump(merge_b);
        }
        let then_diff = self.finish_branch_and_restore(&then_cp);

        self.cursor.switch_to(else_b);
        self.cursor.builder.seal_block(else_b);
        let else_cp = self.enter_branch_scope();
        let else_expr = match node.child_by_field_name("alternative") {
            Some(a) => self.lower_expr(a)?,
            None => LoweredJsExpr {
                val: self.cursor.builder.emit(Inst::Const(Literal::Null), span),
                inferred_type: None,
                object_props: Vec::new(),
            },
        };
        let else_reaches = !self.cursor.terminated;
        if else_reaches {
            self.cursor.write_var(tmp_vk, else_expr.val);
            self.cursor.terminate_jump(merge_b);
        }
        let else_diff = self.finish_branch_and_restore(&else_cp);

        self.cursor.builder.seal_block(merge_b);
        self.cursor.switch_to(merge_b);
        match (then_reaches, else_reaches) {
            (true, false) => self.apply_branch_diff(then_diff),
            (false, true) => self.apply_branch_diff(else_diff),
            (true, true) => self.merge_two_branch_diffs(&then_diff, &else_diff),
            (false, false) => self.cursor.mark_terminated(),
        }
        let merged_val = self.cursor.builder.read_var(tmp_vk, merge_b);
        let then_union = self.val_union_types.get(&then_expr.val).cloned();
        let else_union = self.val_union_types.get(&else_expr.val).cloned();
        let (inferred_type, merged_union) = Self::merge_branch_type_candidates(
            then_expr.inferred_type.as_deref(),
            then_union.as_deref(),
            else_expr.inferred_type.as_deref(),
            else_union.as_deref(),
            false,
        );
        if inferred_type.is_none() {
            if let Some(cands) = merged_union {
                self.val_union_types.insert(merged_val, cands);
            }
        }
        Ok(LoweredJsExpr {
            val: merged_val,
            inferred_type,
            object_props: Vec::new(),
        })
    }

    /// Lowers an `object` literal CST node `{ k: v, shorthand, ...spread, method() {} }` into `Inst::New` + `Inst::Store` instructions.
    pub(super) fn lower_object_literal(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut props: Vec<(String, ValueIdx)> = Vec::new();

        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            match child.kind() {
                "comment" => {}
                "spread_element" => {
                    let spread_expr = self.lower_expr(child)?;
                    if self.expr_tracked_props(&spread_expr).is_none()
                        && spread_expr.object_props.is_empty()
                    {
                        props.clear();
                    }
                    for (sk, sv) in self.materialize_expr_props(&spread_expr) {
                        props.retain(|(ek, _)| ek != &sk);
                        props.push((sk, sv));
                    }
                }
                "method_definition" => {
                    let _ = self.lower_closure_node(child)?;
                }
                "shorthand_property_identifier" | "shorthand_property_identifier_pattern" => {
                    let key = self.file_ctx.node_text(child).to_owned();
                    if !key.is_empty() {
                        let resolved = self
                            .resolve_ident_value(&key, ts_node_span(child, self.file_ctx.file_sym));
                        let nested = self.materialize_expr_props(&resolved);
                        push_object_prop(&mut props, &key, resolved.val, &nested);
                    }
                }
                "pair" => {
                    let key_node = child.child_by_field_name("key");
                    let val_node = child.child_by_field_name("value");
                    if let Some(kn) = key_node {
                        if kn.kind() == "computed_property_name" {
                            props.clear();
                            let _ = self.lower_expr(kn)?;
                            if let Some(vn) = val_node {
                                let _ = self.lower_expr(vn)?;
                            }
                            continue;
                        }
                    }
                    let key_opt = key_node
                        .map(|kn| unquote_js_string(self.file_ctx.node_text(kn)))
                        .filter(|s| !s.is_empty());
                    if let (Some(key), Some(vn)) = (key_opt, val_node) {
                        let val_expr = self.lower_expr(vn)?;
                        let nested = self.materialize_expr_props(&val_expr);
                        push_object_prop(&mut props, &key, val_expr.val, &nested);
                    } else if let Some(vn) = val_node {
                        let _ = self.lower_expr(vn)?;
                    }
                }
                "object_assignment_pattern" => {
                    let left_opt = child
                        .child_by_field_name("left")
                        .map(|l| self.file_ctx.node_text(l).to_owned())
                        .filter(|s| !s.is_empty());
                    if let Some(rn) = child.child_by_field_name("right") {
                        let val_expr = self.lower_expr(rn)?;
                        if let Some(key) = left_opt {
                            let nested = self.materialize_expr_props(&val_expr);
                            push_object_prop(&mut props, &key, val_expr.val, &nested);
                        }
                    }
                }
                _ => {
                    let _ = self.lower_expr(child)?;
                }
            }
        }

        let prop_vals: Vec<ValueIdx> = props.iter().map(|(_, v)| *v).collect();
        let obj_val = self.cursor.builder.emit(
            Inst::New {
                ty: TypeRef::new("Object"),
                args: prop_vals,
            },
            span,
        );

        let primary_val = select_kb_object_prop(&props, self.file_ctx.kb_data).unwrap_or(obj_val);
        let prop_vars = self.record_object_props(&props);
        self.val_objects.insert(primary_val, Rc::clone(&prop_vars));
        self.push_recent_expr_tracked(primary_val, prop_vars);

        for (k, v) in &props {
            let _ = self.cursor.builder.emit(
                Inst::Store {
                    base: primary_val,
                    field: FieldName::new(k.clone()),
                    value: *v,
                },
                span,
            );
        }

        Ok(LoweredJsExpr {
            val: primary_val,
            inferred_type: Some("Object".to_owned()),
            object_props: props,
        })
    }

    /// Lowers a non-bytes `array` literal CST node `[elem1, elem2]`.
    pub(super) fn lower_array_literal(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut elems = Vec::new();
        let mut str_elems = Vec::new();

        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            if child.kind() == "comment" {
                continue;
            }
            let elem = self.lower_expr(child)?;
            if let Some(s) = self.const_strs.get(&elem.val) {
                str_elems.push(s.clone());
            }
            elems.push(elem.val);
        }

        let arr_val = if elems.len() == 1 {
            elems[0]
        } else {
            self.cursor.builder.emit(
                Inst::New {
                    ty: TypeRef::new("Array"),
                    args: elems,
                },
                span,
            )
        };
        if !str_elems.is_empty() {
            if let Some(first) = str_elems.first() {
                self.const_strs
                    .entry(arr_val)
                    .or_insert_with(|| first.clone());
            }
            self.array_strs.insert(arr_val, str_elems);
        }

        Ok(LoweredJsExpr {
            val: arr_val,
            inferred_type: Some("Array".to_owned()),
            object_props: Vec::new(),
        })
    }

    /// Lowers a `new_expression` CST node (`new <Ctor>(args)`).
    pub(super) fn lower_new_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let mut imported_type = None;
        let canonical_ctor = if let Some(ctor_node) = node.child_by_field_name("constructor") {
            if let Some(dotted) = extract_dotted_path(ctor_node, self.file_ctx.src) {
                imported_type = self
                    .file_ctx
                    .constructor_types
                    .get(&dotted)
                    .filter(|_| !self.file_ctx.shadowed(&dotted, ctor_node.start_byte()))
                    .cloned();
                self.resolve_js_callee_symbol(&dotted)
            } else {
                let ctor_expr = self.lower_expr(ctor_node)?;
                ctor_expr.inferred_type.unwrap_or_default()
            }
        } else {
            String::new()
        };

        let mut args = Vec::new();
        let mut kwargs = Vec::new();
        if let Some(args_node) = node.child_by_field_name("arguments") {
            self.lower_call_arguments_node(args_node, &mut args, &mut kwargs)?;
        }

        let new_val = self.cursor.builder.emit(
            Inst::New {
                ty: TypeRef::new(canonical_ctor.clone()),
                args: args.clone(),
            },
            span,
        );

        let call_val = if !canonical_ctor.is_empty()
            && !matches!(
                canonical_ctor.as_str(),
                "Uint8Array"
                    | "Uint16Array"
                    | "Uint32Array"
                    | "Int8Array"
                    | "Int16Array"
                    | "Int32Array"
                    | "BigUint64Array"
                    | "BigInt64Array"
                    | "Uint8ClampedArray"
                    | "Buffer"
                    | "TextEncoder"
                    | "TextDecoder"
                    | "Date"
                    | "Error"
                    | "Map"
                    | "Set"
                    | "Promise"
                    | "RegExp"
                    | "Array"
                    | "Object"
            ) {
            self.cursor.builder.emit(
                Inst::Call {
                    target: CallTarget::Static(SymbolPath::new(canonical_ctor.clone())),
                    recv: Some(new_val),
                    args,
                    kwargs,
                },
                span,
            )
        } else {
            new_val
        };

        Ok(LoweredJsExpr {
            val: call_val,
            inferred_type: imported_type.or(Some(canonical_ctor)),
            object_props: Vec::new(),
        })
    }

    /// Resolves receiver, shadowing, and canonical symbol for a direct or dotted call site.
    fn resolve_dotted_call_binding(
        &mut self,
        node: Node<'_>,
        dotted: &str,
        full_span: Span,
    ) -> (bool, String, Option<ValueIdx>, Option<String>) {
        let head = dotted.split('.').next().unwrap_or(dotted);
        let site = (node.start_byte(), node.end_byte());
        let owner = self.file_ctx.lexical.receivers.get(&site);
        let shadowed = self.file_ctx.lexical.local.contains(&site)
            || owner.is_none()
                && (head == "require"
                    || self.file_ctx.aliases.contains_key(head)
                    || self.is_js_kb_callable(dotted))
                && self.file_ctx.shadowed(head, node.start_byte())
                && !self.var_types.contains_key(head)
                && !self.var_union_types.contains_key(head);
        let (canonical_callee, recv_val, inferred_ret_ty) = if let Some((path, method)) =
            owner.zip(dotted.rsplit_once('.').map(|(_, method)| method))
        {
            let recv = self.vars.get(head).map(|&vk| self.cursor.read_var(vk));
            let target = self.resolve_js_callee_symbol(&format!("{path}.{method}"));
            (target, recv, None)
        } else if shadowed {
            let recv = dotted
                .contains('.')
                .then(|| self.vars.get(head).map(|&vk| self.cursor.read_var(vk)))
                .flatten();
            (dotted.to_owned(), recv, None)
        } else {
            self.resolve_call_target_and_receiver(dotted, full_span)
        };
        (shadowed, canonical_callee, recv_val, inferred_ret_ty)
    }

    /// Resolves module-loading and resolver-backed return types for a direct or dotted call.
    #[expect(
        clippy::too_many_arguments,
        reason = "direct call return inference needs AST nodes, callee name, lowered args/kwargs, and shadowing state"
    )]
    fn resolve_direct_call_return_type(
        &mut self,
        fn_node: Node<'_>,
        args_node: Option<Node<'_>>,
        canonical_callee: &str,
        args: &[ValueIdx],
        kwargs: &[(String, ValueIdx)],
        shadowed: bool,
        inferred_ret_ty: &mut Option<String>,
    ) -> Option<String> {
        let mut loaded = None;
        if !shadowed && (canonical_callee == "require" || canonical_callee == "import") {
            let first_arg_ident = args_node.and_then(|an| {
                let mut cur = an.walk();
                let first = an
                    .named_children(&mut cur)
                    .find(|c| c.kind() != "comment")?;
                (first.kind() == "identifier").then(|| self.file_ctx.node_text(first))
            });
            if let Some(id) = first_arg_ident {
                if let Some(mod_id) = self
                    .var_types
                    .get(id)
                    .or_else(|| self.file_ctx.aliases.get(id))
                    .and_then(|t| self.file_ctx.resolver?.path_target(t))
                {
                    *inferred_ret_ty = Some(mod_id);
                }
            }
            if inferred_ret_ty.is_none() {
                if let Some(&arg0) = args.first() {
                    if let Some(s) = self.const_strs.get(&arg0) {
                        let resolved = self.file_ctx.resolve_js_module_specifier(s);
                        if self.file_ctx.is_external(&resolved)
                            || !is_relative_module_specifier(&resolved)
                        {
                            if canonical_callee == "require"
                                && self.file_ctx.native_require(fn_node.start_byte())
                                && !is_relative_module_specifier(s)
                                && !self.file_ctx.is_external(&resolved)
                            {
                                loaded = Some(resolved.clone());
                            }
                            *inferred_ret_ty = Some(resolved);
                        }
                    }
                }
            }
        } else if let Some(resolver) = self.file_ctx.resolver.filter(|_| !shadowed) {
            let arg = args
                .first()
                .and_then(|v| self.const_strs.get(v))
                .map(String::as_str);
            if let Some(ty) =
                resolver.load_target(self.file_ctx.file, canonical_callee, arg, &|opt| {
                    kwargs
                        .iter()
                        .find(|(k, _)| k == opt)
                        .and_then(|(_, v)| self.const_strs.get(v))
                        .cloned()
                })
            {
                *inferred_ret_ty = Some(ty);
            }
            if let Some(ty) = args
                .get(1)
                .and_then(|v| self.const_strs.get(v))
                .and_then(|arg| resolver.exports_target(canonical_callee, arg))
            {
                self.set_var_type("module.exports", Some(ty.clone()));
                self.set_var_type("exports", Some(ty));
            }
        }
        if self
            .file_ctx
            .kb_data
            .is_some_and(|d| d.terminal_non_this_methods.contains(canonical_callee))
        {
            *inferred_ret_ty = None;
        } else if inferred_ret_ty.is_none() {
            *inferred_ret_ty = infer_js_return_type(canonical_callee, self.file_ctx.kb_data, None);
        }
        loaded
    }

    /// Propagates string-method constants, records special call effects, and applies fluent `this` returns.
    #[expect(
        clippy::too_many_arguments,
        reason = "call finalization propagates target symbol, receiver, arguments, emitted value, span, and type"
    )]
    fn finish_js_call_effects(
        &mut self,
        target_sym: &str,
        method_tail: &str,
        recv_val: Option<ValueIdx>,
        args: &[ValueIdx],
        call_val: ValueIdx,
        span: Span,
        inferred_type: Option<String>,
    ) -> LoweredJsExpr {
        if let Some(rv) = recv_val {
            self.propagate_string_method_consts(method_tail, rv, args, call_val);
        }
        let (call_obj_props, synth_obj_val) =
            self.record_special_call_effects(target_sym, recv_val, args, call_val, span);
        // Fluent `Update` methods returning `this` preserve their SSA receiver for
        // chained terminal calls while retaining the update instruction and span.
        let is_fluent_update = self
            .file_ctx
            .kb_data
            .is_some_and(|d| d.fluent_self_update_methods.contains(target_sym));
        let result = synth_obj_val
            .unwrap_or_else(|| recv_val.filter(|_| is_fluent_update).unwrap_or(call_val));
        LoweredJsExpr {
            val: result,
            inferred_type,
            object_props: call_obj_props,
        }
    }

    /// Lowers a call whose callee is not a direct identifier, dotted path, or member expression.
    fn lower_dynamic_call_expr(
        &mut self,
        fn_node: Node<'_>,
        args_node: Option<Node<'_>>,
        full_span: Span,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let mut base = self.lower_expr(fn_node)?;
        let mut args = Vec::new();
        let mut kwargs = Vec::new();
        if let Some(an) = args_node {
            self.lower_call_arguments_node(an, &mut args, &mut kwargs)?;
        }
        if let (Some(resolver), Some(callee)) =
            (self.file_ctx.resolver, base.inferred_type.as_deref())
        {
            let arg = args
                .first()
                .and_then(|v| self.const_strs.get(v))
                .map(String::as_str);
            if let Some(ty) = resolver.load_target(self.file_ctx.file, callee, arg, &|opt| {
                kwargs
                    .iter()
                    .find(|(k, _)| k == opt)
                    .and_then(|(_, v)| self.const_strs.get(v))
                    .cloned()
            }) {
                base.inferred_type = Some(ty);
            }
        }
        let mut unbound_export = (fn_node.kind() == "sequence_expression")
            .then(|| {
                let mut cursor = fn_node.walk();
                let value = fn_node
                    .named_children(&mut cursor)
                    .filter(|n| n.kind() != "comment")
                    .last()?;
                let path = extract_dotted_path(value, self.file_ctx.src)?;
                let (name, member) = path.split_once('.')?;
                let namespace = self.var_types.get(name)?;
                if member.contains('.') || is_relative_module_specifier(namespace) {
                    return None;
                }
                // A modeled export may carry its complete namespace even
                // when the catalog does not supply a module alias.
                let data = self.file_ctx.kb_data?;
                let export = format!("{namespace}.{member}");
                if data.root_module_namespaces.contains(namespace.as_str()) {
                    return Some(export);
                }
                if !data.callable_symbols.contains(&export) {
                    return None;
                }
                let value = self.cursor.read_var(*self.vars.get(name)?);
                (self.loaded_modules.get(&value) == Some(namespace)).then_some(export)
            })
            .flatten();
        if let Some(target) = &mut unbound_export {
            self.normalize_call_target_and_args(target, None, &mut args, full_span);
        }
        let result_type = if self.file_ctx.native_require(fn_node.start_byte())
            && commonjs::returns_loader(fn_node, self.file_ctx.src)
        {
            Some(commonjs::LOADER.to_owned())
        } else if base.inferred_type.as_deref() == Some(commonjs::LOADER) {
            // Calling a loader returns the requested module, including when the loader
            // itself was detached by a comma expression. The module is not a loader.
            unbound_export = Some("require".to_owned());
            args.first()
                .and_then(|v| self.const_strs.get(v))
                .map(|name| self.file_ctx.resolve_js_module_specifier(name))
                .filter(|resolved| {
                    self.file_ctx.is_external(resolved) || !is_relative_module_specifier(resolved)
                })
        } else if let Some(export) = &unbound_export {
            infer_js_return_type(export, self.file_ctx.kb_data, None)
        } else {
            base.inferred_type
        };
        let call_val = self.cursor.builder.emit(
            Inst::Call {
                target: unbound_export.map_or(CallTarget::Dynamic(base.val), |s| {
                    CallTarget::Static(SymbolPath::new(s))
                }),
                recv: None,
                args,
                kwargs,
            },
            full_span,
        );
        Ok(LoweredJsExpr {
            val: call_val,
            inferred_type: result_type,
            object_props: Vec::new(),
        })
    }

    /// Lowers a direct identifier, dotted path, or dynamic `import(...)` call expression.
    fn lower_dotted_call_expr(
        &mut self,
        node: Node<'_>,
        fn_node: Node<'_>,
        args_node: Option<Node<'_>>,
        dotted: &str,
        full_span: Span,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let mut args = Vec::new();
        let mut kwargs = Vec::new();
        if let Some(an) = args_node {
            self.lower_call_arguments_node(an, &mut args, &mut kwargs)?;
        }
        let (shadowed, mut canonical_callee, recv_val, mut inferred_ret_ty) =
            self.resolve_dotted_call_binding(node, dotted, full_span);
        let mut bound_union_types: Option<Vec<String>> = None;
        if let Some(bind_prefix) = dotted
            .strip_suffix(".bind")
            .filter(|p| !p.is_empty() && !self.is_js_kb_callable(&canonical_callee))
        {
            if let Some(ty) = self.var_types.get(bind_prefix).cloned() {
                inferred_ret_ty = Some(ty);
            } else if let Some(cands) = self.var_union_types.get(bind_prefix).cloned() {
                bound_union_types = Some(cands);
            } else {
                let (sym, _, _) = self.resolve_call_target_and_receiver(bind_prefix, full_span);
                inferred_ret_ty = Some(sym);
            }
        }
        if !shadowed && !self.file_ctx.is_external(&canonical_callee) {
            self.normalize_call_target_and_args(
                &mut canonical_callee,
                recv_val,
                &mut args,
                full_span,
            );
            if self.is_when_arg_suppressed(&canonical_callee, &args, &kwargs) {
                let mut suppressed = self.lower_null_expr(full_span);
                suppressed.inferred_type = inferred_ret_ty;
                return Ok(suppressed);
            }
        }
        let loaded = self.resolve_direct_call_return_type(
            fn_node,
            args_node,
            &canonical_callee,
            &args,
            &kwargs,
            shadowed,
            &mut inferred_ret_ty,
        );
        let call_target = if shadowed {
            inferred_ret_ty = None;
            CallTarget::Unknown {
                name: dotted.to_owned(),
            }
        } else {
            self.file_ctx.call_target(&canonical_callee)
        };
        let call_val = self.cursor.builder.emit(
            Inst::Call {
                target: call_target,
                recv: recv_val,
                args: args.clone(),
                kwargs,
            },
            full_span,
        );
        if let Some(module) = loaded {
            self.loaded_modules.insert(call_val, module);
        }
        if inferred_ret_ty.is_none() {
            if let Some(cands) = bound_union_types {
                self.val_union_types.insert(call_val, cands);
            }
        }
        let method_tail = canonical_callee
            .rsplit_once('.')
            .map(|(_, m)| m)
            .unwrap_or(&canonical_callee);
        Ok(self.finish_js_call_effects(
            &canonical_callee,
            method_tail,
            recv_val,
            &args,
            call_val,
            full_span,
            inferred_ret_ty,
        ))
    }

    /// Lowers a `call_expression` CST node (`callee(args)`).
    pub(super) fn lower_call_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let full_span = ts_node_span(node, self.file_ctx.file_sym);
        let Some(raw_fn_node) = node.child_by_field_name("function") else {
            return Ok(self.lower_null_expr(full_span));
        };
        let fn_node = unwrap_js_expr_node(raw_fn_node);
        let args_node = node.child_by_field_name("arguments");

        // Direct identifiers, dotted paths and dynamic imports.
        if member_obj_ts_cast(fn_node).is_none() {
            if let Some(dotted) = extract_dotted_path(fn_node, self.file_ctx.src)
                .or_else(|| (fn_node.kind() == "import").then(|| "import".to_owned()))
            {
                return self.lower_dotted_call_expr(node, fn_node, args_node, &dotted, full_span);
            }
        }

        // Method call on a complex expression.
        if fn_node.kind() == "member_expression" {
            let Some(obj_node) = fn_node.child_by_field_name("object") else {
                return Ok(self.lower_null_expr(full_span));
            };
            let Some(prop_node) = fn_node.child_by_field_name("property") else {
                return self.lower_expr(obj_node);
            };
            let base = self.lower_expr(obj_node)?;
            let method_name = self.file_ctx.node_text(prop_node).to_owned();
            let site = (node.start_byte(), node.end_byte());
            let call_span = if self.file_ctx.lexical.receivers.contains_key(&site) {
                full_span
            } else {
                make_span(
                    self.file_ctx.file_sym,
                    prop_node.start_byte(),
                    node.end_byte(),
                )
            };
            let mut args = Vec::new();
            let mut kwargs = Vec::new();
            if let Some(an) = args_node {
                self.lower_call_arguments_node(an, &mut args, &mut kwargs)?;
            }
            let receiver = self
                .file_ctx
                .lexical
                .receivers
                .get(&site)
                .or(base.inferred_type.as_ref());
            let raw_target_opt = match receiver.map(String::as_str) {
                Some(ty) if !ty.is_empty() => Some(format!("{ty}.{method_name}")),
                _ => self
                    .val_union_types
                    .get(&base.val)
                    .and_then(|cands| self.disambiguate_union_method(cands, &method_name))
                    .map(|ty| format!("{ty}.{method_name}")),
            };
            let mut target_sym = match raw_target_opt {
                Some(raw_target) => self.resolve_js_callee_symbol(&raw_target),
                None => method_name.clone(),
            };
            if !self.file_ctx.is_external(&target_sym) {
                self.normalize_call_target_and_args(
                    &mut target_sym,
                    Some(base.val),
                    &mut args,
                    call_span,
                );
                if self.is_when_arg_suppressed(&target_sym, &args, &kwargs) {
                    let mut suppressed = self.lower_null_expr(call_span);
                    suppressed.inferred_type =
                        infer_js_return_type(&target_sym, self.file_ctx.kb_data, None)
                            .or_else(|| base.inferred_type.clone());
                    return Ok(suppressed);
                }
            }
            let next_ty = if self
                .file_ctx
                .kb_data
                .is_some_and(|d| d.terminal_non_this_methods.contains(target_sym.as_str()))
            {
                None
            } else {
                infer_js_return_type(&target_sym, self.file_ctx.kb_data, None)
                    .or_else(|| base.inferred_type.clone())
            };
            let call_target = if self.file_ctx.lexical.local.contains(&site) {
                CallTarget::Unknown {
                    name: method_name.clone(),
                }
            } else {
                self.file_ctx.call_target(&target_sym)
            };
            let call_val = self.cursor.builder.emit(
                Inst::Call {
                    target: call_target,
                    recv: Some(base.val),
                    args: args.clone(),
                    kwargs,
                },
                call_span,
            );
            if method_name == "bind" && !self.is_js_kb_callable(&target_sym) && next_ty.is_none() {
                if let Some(cands) = self.val_union_types.get(&base.val).cloned() {
                    self.val_union_types.insert(call_val, cands);
                }
            }
            return Ok(self.finish_js_call_effects(
                &target_sym,
                &method_name,
                Some(base.val),
                &args,
                call_val,
                call_span,
                next_ty,
            ));
        }

        // Case 3: callee is not a dotted member (`crypto["createHash"]("sha256")`, IIFE, `require('bindings')('name')`).
        self.lower_dynamic_call_expr(fn_node, args_node, full_span)
    }

    /// Emits `Inst::Store` property bindings onto `base` for cloned or merged options objects.
    pub(super) fn emit_tracked_object_stores(
        &mut self,
        base: ValueIdx,
        props: &[(String, ValueIdx)],
        span: Span,
    ) {
        for (k, v) in props {
            let _ = self.cursor.builder.emit(
                Inst::Store {
                    base,
                    field: FieldName::new(k.clone()),
                    value: *v,
                },
                span,
            );
        }
    }

    /// Track object properties for the `Object.assign` language intrinsic and KB-declared
    /// `copy_of` / `merge_of` value-preserving return contracts.
    pub(super) fn record_special_call_effects(
        &mut self,
        canonical_callee: &str,
        _recv_val: Option<ValueIdx>,
        args: &[ValueIdx],
        call_val: ValueIdx,
        span: Span,
    ) -> (Vec<(String, ValueIdx)>, Option<ValueIdx>) {
        let mut call_obj_props = Vec::new();
        let copy_src = self
            .file_ctx
            .kb_data
            .and_then(|d| d.copy_of_returns.get(canonical_callee).copied());
        let merge_indices = self
            .file_ctx
            .kb_data
            .and_then(|d| d.merge_of_returns.get(canonical_callee).cloned());
        if let Some(src_idx) = copy_src {
            if let Some(&arg_src) = args.get(src_idx) {
                if let Some(s) = self.const_strs.get(&arg_src).cloned() {
                    self.const_strs.insert(call_val, s);
                }
                if let Some(prop_vars) = self.val_objects.get(&arg_src).cloned() {
                    call_obj_props = self.read_tracked_props(&prop_vars);
                    self.emit_tracked_object_stores(call_val, &call_obj_props, span);
                    self.val_objects.insert(call_val, Rc::clone(&prop_vars));
                    self.push_recent_expr_tracked(call_val, prop_vars);
                }
            }
        } else if canonical_callee == "Object.assign" || merge_indices.is_some() {
            let selected_args: Vec<ValueIdx> = match merge_indices {
                Some(indices) => indices
                    .into_iter()
                    .filter_map(|idx| args.get(idx).copied())
                    .collect(),
                None => args.to_vec(),
            };
            let mut merged_props = Vec::new();
            for arg in selected_args {
                if let Some(prop_vars) = self.val_objects.get(&arg).cloned() {
                    let read_props = self.read_tracked_props(&prop_vars);
                    for (k, v) in read_props {
                        merged_props.retain(|(ek, _)| ek != &k);
                        merged_props.push((k, v));
                    }
                } else {
                    // A later source with unknown keys can override any earlier property.
                    merged_props.clear();
                }
            }
            if let Some(primary) = select_kb_object_prop(&merged_props, self.file_ctx.kb_data) {
                if let Some(s) = self.const_strs.get(&primary).cloned() {
                    self.const_strs.insert(call_val, s);
                }
            }
            let prop_vars = self.record_object_props(&merged_props);
            self.emit_tracked_object_stores(call_val, &merged_props, span);
            if canonical_callee == "Object.assign" {
                if let Some(&target) = args.first() {
                    self.emit_tracked_object_stores(target, &merged_props, span);
                    if let Some(previous) = self.val_objects.get(&target) {
                        // Aliases share the same SSA object. A shallow copy may share
                        // its property list, but has its own object value.
                        let bindings: Vec<_> = self
                            .var_objects
                            .iter()
                            .filter(|(_, props)| Rc::ptr_eq(props, previous))
                            .filter_map(|(name, _)| {
                                self.vars.get(name).map(|&key| (name.clone(), key))
                            })
                            .collect();
                        for (name, key) in bindings {
                            if self.cursor.read_var(key) == target {
                                self.cursor.write_var(key, call_val);
                                self.set_var_object(&name, Some(Rc::clone(&prop_vars)));
                            }
                        }
                    }
                }
            }
            self.val_objects.insert(call_val, Rc::clone(&prop_vars));
            self.push_recent_expr_tracked(call_val, prop_vars);
            call_obj_props = merged_props;
        }

        if let Some(option) = self
            .file_ctx
            .resolver
            .and_then(|r| r.factory_option(canonical_callee))
        {
            self.factory_options.insert(call_val, option);
        }

        (call_obj_props, None)
    }

    /// Lowers a `member_expression` CST node (`obj.prop` or `obj?.prop`).
    pub(super) fn lower_member_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        if let Some(dotted) = extract_dotted_path(node, self.file_ctx.src) {
            return Ok(self.resolve_ident_value(&dotted, span));
        }

        let Some(obj_node) = node.child_by_field_name("object") else {
            let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            return Ok(LoweredJsExpr {
                val: null_v,
                inferred_type: None,
                object_props: Vec::new(),
            });
        };
        let Some(prop_node) = node.child_by_field_name("property") else {
            return self.lower_expr(obj_node);
        };

        let base = self.lower_expr(obj_node)?;
        let prop_name = self.file_ctx.node_text(prop_node).to_owned();
        let prop_span = ts_node_span(prop_node, self.file_ctx.file_sym);
        let next_ty = base
            .inferred_type
            .as_ref()
            .map(|t| format!("{t}.{prop_name}"));

        let load_val = self.cursor.builder.emit(
            Inst::Load {
                base: base.val,
                field: FieldName::new(prop_name),
            },
            prop_span,
        );

        Ok(LoweredJsExpr {
            val: load_val,
            inferred_type: next_ty,
            object_props: Vec::new(),
        })
    }

    /// Lowers a `subscript_expression` CST node (`obj[idx]` or `obj?.[idx]`).
    pub(super) fn lower_subscript_expr(
        &mut self,
        node: Node<'_>,
    ) -> Result<LoweredJsExpr, FrontendError> {
        let span = ts_node_span(node, self.file_ctx.file_sym);
        let Some(obj_node) = node.child_by_field_name("object") else {
            let null_v = self.cursor.builder.emit(Inst::Const(Literal::Null), span);
            return Ok(LoweredJsExpr {
                val: null_v,
                inferred_type: None,
                object_props: Vec::new(),
            });
        };
        let Some(idx_node) = node.child_by_field_name("index") else {
            return self.lower_expr(obj_node);
        };

        if let Some(sink_ctor) = extract_dotted_path(obj_node, self.file_ctx.src).and_then(|path| {
            self.file_ctx
                .kb
                .and_then(|kb| sink_global_target(kb, &path))
        }) {
            let idx_expr = self.lower_expr(idx_node)?;
            let env_key = self
                .const_strs
                .get(&idx_expr.val)
                .filter(|s| !s.is_empty())
                .cloned();
            let val = self
                .cursor
                .builder
                .emit(Inst::GlobalRef(sink_ctor(env_key)), span);
            return Ok(LoweredJsExpr {
                val,
                inferred_type: None,
                object_props: Vec::new(),
            });
        }

        let base_expr = self.lower_expr(obj_node)?;
        let idx_expr = self.lower_expr(idx_node)?;
        let idx_val = self.cursor.builder.emit(
            Inst::Index {
                base: base_expr.val,
                idx: idx_expr.val,
            },
            span,
        );
        Ok(LoweredJsExpr {
            val: idx_val,
            inferred_type: base_expr.inferred_type,
            object_props: Vec::new(),
        })
    }

    /// Lowers call arguments inside a CST `arguments` node into `args` and `kwargs`.
    pub(super) fn lower_call_arguments_node(
        &mut self,
        args_node: Node<'_>,
        args: &mut Vec<ValueIdx>,
        kwargs: &mut Vec<(String, ValueIdx)>,
    ) -> Result<(), FrontendError> {
        let mut cur = args_node.walk();
        for child in args_node.named_children(&mut cur) {
            if child.kind() == "comment" {
                continue;
            }
            let expr = self.lower_expr(child)?;
            if let Some(ref ty) = expr.inferred_type {
                self.val_types.insert(expr.val, ty.clone());
            }
            args.push(expr.val);
            if !expr.object_props.is_empty() {
                for (k, v) in &expr.object_props {
                    kwargs.push((k.clone(), *v));
                }
            } else if let Some(tp) = self.expr_tracked_props(&expr) {
                let props = self.read_tracked_props(&tp);
                if !self.const_strs.contains_key(&expr.val) {
                    if let Some(primary) = select_kb_object_prop(&props, self.file_ctx.kb_data) {
                        if let Some(s) = self.const_strs.get(&primary).cloned() {
                            self.const_strs.insert(expr.val, s);
                        }
                    }
                }
                self.val_objects.entry(expr.val).or_insert(tp);
                for (k, v) in props {
                    kwargs.push((k, v));
                }
            }
        }
        Ok(())
    }

    /// Resolves a dotted identifier reference (`alg`, `process.env.KEY`, `opts.name`, `alg.hash.name`) to a [`LoweredJsExpr`].
    pub(super) fn resolve_ident_value(&mut self, dotted: &str, span: Span) -> LoweredJsExpr {
        if let Some((owner, key)) = dotted.rsplit_once('.') {
            if !key.is_empty() {
                if let Some(sink_ctor) = self
                    .file_ctx
                    .kb
                    .and_then(|kb| sink_global_target(kb, owner))
                {
                    let val = self
                        .cursor
                        .builder
                        .emit(Inst::GlobalRef(sink_ctor(Some(key.to_owned()))), span);
                    return LoweredJsExpr {
                        val,
                        inferred_type: None,
                        object_props: Vec::new(),
                    };
                }
            }
        }

        if let Some((obj_var, prop_tail)) = dotted.split_once('.') {
            if let Some(prop_vars) = self.var_objects.get(obj_var).cloned() {
                if let Some(resolved_val) = self.lookup_nested_object_prop(&prop_vars, prop_tail) {
                    if let Some(sub_props) = self.val_objects.get(&resolved_val).cloned() {
                        self.push_recent_expr_tracked(resolved_val, sub_props);
                    }
                    return LoweredJsExpr {
                        val: resolved_val,
                        inferred_type: None,
                        object_props: Vec::new(),
                    };
                }
            }
        }

        if let Some(prop) = dotted.strip_prefix("this.") {
            if !prop.contains('.') && !self.vars.contains_key(dotted) {
                if let Some(cands) = self.class_field_types.get(prop).cloned() {
                    let this_val = self.cursor.builder.emit(Inst::This, span);
                    let load_val = self.cursor.builder.emit(
                        Inst::Load {
                            base: this_val,
                            field: FieldName::new(prop.to_owned()),
                        },
                        span,
                    );
                    let inferred_type = match cands.as_slice() {
                        [only] => Some(only.clone()),
                        _ => {
                            self.val_union_types.insert(load_val, cands);
                            None
                        }
                    };
                    return LoweredJsExpr {
                        val: load_val,
                        inferred_type,
                        object_props: Vec::new(),
                    };
                }
            }
        }

        if let Some(&vk) = self.vars.get(dotted) {
            let val = self.cursor.read_var(vk);
            let inferred_type = self.var_types.get(dotted).cloned();
            if inferred_type.is_none() {
                if let Some(cands) = self.var_union_types.get(dotted).cloned() {
                    self.val_union_types.insert(val, cands);
                }
            }
            if let Some(pv) = self.var_objects.get(dotted).cloned() {
                self.push_recent_expr_tracked(val, pv);
            }
            return LoweredJsExpr {
                val,
                inferred_type,
                object_props: Vec::new(),
            };
        }

        if let Some(lit) = self.file_ctx.const_literals.get(dotted) {
            let val = self.cursor.builder.emit(Inst::Const(lit.clone()), span);
            match lit {
                Literal::Str(s) => {
                    self.const_strs.insert(val, s.clone());
                }
                Literal::Int(n) => {
                    self.const_ints.insert(val, *n);
                }
                _ => {}
            }
            return LoweredJsExpr {
                val,
                inferred_type: None,
                object_props: Vec::new(),
            };
        }

        let val = self.cursor.builder.emit(
            Inst::GlobalRef(GlobalTarget::Symbol(SymbolPath::new(dotted))),
            span,
        );
        let inferred_type =
            if dotted == "require" && self.file_ctx.native_require(span.byte_start as usize) {
                Some(commonjs::LOADER.to_owned())
            } else {
                self.file_ctx
                    .aliases
                    .get(dotted)
                    .cloned()
                    .or_else(|| self.resolve_dotted_ident_type(dotted))
            };
        LoweredJsExpr {
            val,
            inferred_type,
            object_props: Vec::new(),
        }
    }

    /// Recursively resolves a dotted property path `prop_tail` (`name` or `hash.name`) through tracked object properties.
    pub(super) fn lookup_nested_object_prop(
        &mut self,
        prop_vars: &[(String, TrackedObjectProp)],
        prop_tail: &str,
    ) -> Option<ValueIdx> {
        if let Some((head, rest)) = prop_tail.split_once('.') {
            let prop = prop_vars.iter().find(|(k, _)| k == head)?.1.clone();
            let inter_val = self.resolve_tracked_prop_val(&prop);
            let nested_vars = self.val_objects.get(&inter_val)?.clone();
            self.lookup_nested_object_prop(&nested_vars, rest)
        } else {
            let prop = prop_vars.iter().find(|(k, _)| k == prop_tail)?.1.clone();
            Some(self.resolve_tracked_prop_val(&prop))
        }
    }

    /// Propagates constant string values across `.toLowerCase()`, `.toUpperCase()`, `.trim()`, and `.replace(...)` calls.
    pub(super) fn propagate_string_method_consts(
        &mut self,
        method_name: &str,
        recv_val: ValueIdx,
        args: &[ValueIdx],
        call_val: ValueIdx,
    ) {
        if matches!(method_name, "toLowerCase" | "toUpperCase" | "trim") {
            if let Some(s) = self.const_strs.get(&recv_val).cloned() {
                let mapped = match method_name {
                    "toLowerCase" => s.to_ascii_lowercase(),
                    "toUpperCase" => s.to_ascii_uppercase(),
                    _ => s.trim().to_owned(),
                };
                self.const_strs.insert(call_val, mapped);
            }
        } else if method_name == "replace" {
            let base_str_opt = self.const_strs.get(&recv_val).cloned();
            let pat_str_opt = args.first().and_then(|v| self.const_strs.get(v)).cloned();
            let rep_str_opt = args.get(1).and_then(|v| self.const_strs.get(v)).cloned();
            if let (Some(bs), Some(ps), Some(rs)) = (base_str_opt, pat_str_opt, rep_str_opt) {
                // String.replace with a string pattern replaces only its first occurrence.
                // A replacement with substitution tokens requires the JavaScript runtime rules.
                if !rs.contains('$') {
                    self.const_strs.insert(call_val, bs.replacen(&ps, &rs, 1));
                }
            }
        }
    }

    /// Resolves a dotted non-local identifier expression (e.g. `tls.connect`) to its canonical
    /// target/type string when its base is a known variable or module alias.
    pub(super) fn resolve_dotted_ident_type(&self, dotted: &str) -> Option<String> {
        let (head, tail) = dotted.split_once('.')?;
        if let Some(head_ty) = self.var_types.get(head) {
            if !head_ty.contains('.')
                && !head_ty.contains(':')
                && !self.file_ctx.aliases.contains_key(head_ty)
            {
                return None;
            }
            let cand = format!("{head_ty}.{tail}");
            let resolved = self.resolve_js_callee_symbol(&cand);
            if resolved != cand
                || self.is_js_kb_callable(&resolved)
                || self.file_ctx.kb.is_some_and(|kb| kb.has_type(&resolved))
            {
                return Some(resolved);
            }
            return None;
        }
        if !self.file_ctx.aliases.contains_key(head)
            && !self
                .file_ctx
                .kb_data
                .is_some_and(|d| d.callable_symbols.contains(dotted))
        {
            return None;
        }
        let resolved = self.resolve_js_callee_symbol(dotted);
        (resolved != dotted || self.is_js_kb_callable(&resolved)).then_some(resolved)
    }

    /// Resolves `recv_ty.member_tail` to its canonical callee symbol and inferred return type,
    /// clearing the receiver type when hitting a terminal non-`this` KB method.
    pub(super) fn resolve_typed_receiver_call(
        &self,
        recv_ty: String,
        member_tail: &str,
        recv: ValueIdx,
    ) -> (String, Option<ValueIdx>, Option<String>) {
        let sym = self.resolve_js_callee_symbol(&format!("{recv_ty}.{member_tail}"));
        let ret_ty = if self
            .file_ctx
            .kb_data
            .is_some_and(|d| d.terminal_non_this_methods.contains(sym.as_str()))
        {
            None
        } else {
            infer_js_return_type(&sym, self.file_ctx.kb_data, None).or(Some(recv_ty))
        };
        (sym, Some(recv), ret_ty)
    }

    /// Resolves a dotted callee path to its canonical JS symbol, optional receiver SSA value, and inferred return type.
    pub(super) fn resolve_call_target_and_receiver(
        &mut self,
        dotted: &str,
        span: Span,
    ) -> (String, Option<ValueIdx>, Option<String>) {
        // Check `this.prop.method` first using either current-function `this.prop` bindings or
        // enclosing class field declarations / constructor `this.prop` types.
        if let Some(after_this) = dotted.strip_prefix("this.") {
            if let Some((prop, tail)) = after_this.split_once('.') {
                let first_member = tail.split('.').next().unwrap_or(tail);
                let this_key = format!("this.{prop}");
                let local_resolved = if let Some(&vk) = self.vars.get(&this_key) {
                    let var_ty_opt = self.var_types.get(&this_key).cloned().or_else(|| {
                        self.var_union_types
                            .get(&this_key)
                            .and_then(|cands| self.disambiguate_union_method(cands, first_member))
                    });
                    var_ty_opt.map(|ty| (self.cursor.read_var(vk), ty))
                } else {
                    None
                };
                let resolved_pair = local_resolved.or_else(|| {
                    let cands = self.class_field_types.get(prop)?;
                    let var_ty = match cands.as_slice() {
                        [only] => only.clone(),
                        _ => self.disambiguate_union_method(cands, first_member)?,
                    };
                    let this_val = self.cursor.builder.emit(Inst::This, span);
                    let load_val = self.cursor.builder.emit(
                        Inst::Load {
                            base: this_val,
                            field: FieldName::new(prop.to_owned()),
                        },
                        span,
                    );
                    Some((load_val, var_ty))
                });
                if let Some((recv, var_ty)) = resolved_pair {
                    return self.resolve_typed_receiver_call(var_ty, tail, recv);
                }
            }
        }

        if self
            .var_types
            .get(dotted)
            .is_some_and(|ty| ty == commonjs::LOADER)
        {
            return ("require".to_owned(), None, None);
        }

        // Check destructured external functions and modeled callables.
        if let Some(var_ty) = self.var_types.get(dotted).cloned() {
            if self.file_ctx.is_external(&var_ty) {
                return (var_ty, None, None);
            }
            if !dotted.contains('.')
                && (var_ty.contains('.')
                    || var_ty.contains(':')
                    || self
                        .file_ctx
                        .kb_data
                        .is_some_and(|d| d.callable_symbols.contains(var_ty.as_str())))
            {
                let resolved = self.resolve_js_callee_symbol(&var_ty);
                if self.is_js_kb_callable(&resolved) {
                    let ret_ty = infer_js_return_type(&resolved, self.file_ctx.kb_data, None);
                    return (resolved, None, ret_ty);
                }
            }
        } else if !dotted.contains('.') {
            if let Some(sym) = self
                .var_union_types
                .get(dotted)
                .and_then(|cands| self.disambiguate_union_callable(cands))
            {
                let ret_ty = infer_js_return_type(&sym, self.file_ctx.kb_data, None);
                return (sym, None, ret_ty);
            }
        }

        // Check if the prefix before the last `.` is bound to a external module or a nested object property.
        if let Some((prefix, method)) = dotted.rsplit_once('.') {
            if let Some(prefix_ty) = self
                .var_types
                .get(prefix)
                .or_else(|| self.file_ctx.aliases.get(prefix))
                .cloned()
            {
                if self.file_ctx.is_external(&prefix_ty) {
                    let recv = self.vars.get(prefix).map(|&vk| self.cursor.read_var(vk));
                    return (format!("{prefix_ty}.{method}"), recv, None);
                }
            }
            if prefix.contains('.') {
                if let Some((root_var, _)) = prefix.split_once('.') {
                    if self.var_objects.contains_key(root_var) {
                        let recv_expr = self.resolve_ident_value(prefix, span);
                        if let Some(recv_ty) = recv_expr.inferred_type {
                            return self.resolve_typed_receiver_call(
                                recv_ty,
                                method,
                                recv_expr.val,
                            );
                        }
                        return (dotted.to_owned(), Some(recv_expr.val), None);
                    }
                }
            }
        }

        // Check if the first segment is a local variable with an inferred receiver type (e.g. `cipher.update(...)`, `hash.digest(...)`).
        if let Some((head, tail)) = dotted.split_once('.') {
            if let Some(&vk) = self.vars.get(head) {
                let recv = self.cursor.read_var(vk);
                let resolved_var_ty = self.var_types.get(head).cloned().or_else(|| {
                    let first_member = tail.split('.').next().unwrap_or(tail);
                    self.var_union_types
                        .get(head)
                        .and_then(|cands| self.disambiguate_union_method(cands, first_member))
                });
                if let Some(var_ty) = resolved_var_ty {
                    return self.resolve_typed_receiver_call(var_ty, tail, recv);
                }
                return (dotted.to_owned(), Some(recv), None);
            }
        }

        let canonical = self.resolve_js_callee_symbol(dotted);
        let ret_ty = infer_js_return_type(&canonical, self.file_ctx.kb_data, None);
        (canonical, None, ret_ty)
    }

    pub(super) fn resolve_js_callee_symbol(&self, dotted: &str) -> String {
        self.file_ctx.resolve_js_callee_symbol(dotted)
    }

    /// Evaluates KB `when_arg` suppression rules (`role: unknown, operation: "none"`) statically
    /// when argument constants, option-object fields, or inferred types are already resolved.
    pub(super) fn is_when_arg_suppressed(
        &mut self,
        canonical_callee: &str,
        args: &[ValueIdx],
        kwargs: &[(String, ValueIdx)],
    ) -> bool {
        let Some(rules) = self
            .file_ctx
            .kb_data
            .and_then(|d| d.static_when_arg_suppressions.get(canonical_callee))
        else {
            return false;
        };
        for rule in rules {
            let selected = rule
                .keyword
                .as_deref()
                .and_then(|kw| kwargs.iter().find(|(k, _)| k == kw).map(|(_, v)| *v))
                .or_else(|| rule.index.and_then(|i| args.get(i).copied()));
            if let Some(expect_omitted) = rule.omitted {
                if selected.is_none() != expect_omitted {
                    continue;
                }
            }
            let needs_value = rule.equals.is_some()
                || rule.in_values.is_some()
                || rule.arg_type_in.is_some()
                || rule.field_equals.is_some();
            if !needs_value {
                if rule.omitted.is_some() {
                    return true;
                }
                continue;
            }
            let Some(arg_val) = selected else {
                continue;
            };
            if let Some(WhenArgValue::String(expected)) = &rule.equals {
                if self.const_strs.get(&arg_val) != Some(expected) {
                    continue;
                }
            }
            if let Some(allowed) = &rule.in_values {
                let Some(actual) = self.const_strs.get(&arg_val) else {
                    continue;
                };
                let matched = allowed.iter().any(|cand| match cand {
                    WhenArgValue::String(s) => s == actual,
                    _ => false,
                });
                if !matched {
                    continue;
                }
            }
            if let Some(allowed_types) = &rule.arg_type_in {
                let Some(actual_ty) = self.val_types.get(&arg_val) else {
                    continue;
                };
                if !allowed_types.iter().any(|cand| cand == actual_ty) {
                    continue;
                }
            }
            if let Some(fe) = &rule.field_equals {
                let WhenArgValue::String(expected) = &fe.value else {
                    continue;
                };
                let props = self.val_objects.get(&arg_val).cloned();
                let mut field_ok = false;
                if let Some(tp) = props {
                    for (pname, val_idx) in self.read_tracked_props(&tp) {
                        if pname == fe.field && self.const_strs.get(&val_idx) == Some(expected) {
                            field_ok = true;
                        }
                    }
                }
                if !field_ok {
                    continue;
                }
            }
            return true;
        }
        false
    }

    /// Applies KB-driven argument normalization (usage-array hints and resolver operation selection).
    pub(super) fn normalize_call_target_and_args(
        &mut self,
        canonical_callee: &mut String,
        _recv_val: Option<ValueIdx>,
        args: &mut [ValueIdx],
        span: Span,
    ) {
        if let Some(hints) = self
            .file_ctx
            .kb_data
            .and_then(|d| d.array_usage_arg_hints.get(canonical_callee.as_str()))
        {
            for (rule_idx, expected_scalar, alg_idx, implied_alg) in hints {
                if *alg_idx < args.len() && !self.const_strs.contains_key(&args[*alg_idx]) {
                    let matches_rule = args.get(*rule_idx).is_some_and(|v| {
                        self.array_strs
                            .get(v)
                            .is_some_and(|arr| arr.iter().any(|u| u == expected_scalar))
                            || self.const_strs.get(v).is_some_and(|s| s == expected_scalar)
                    });
                    if matches_rule {
                        let alg_v = self
                            .cursor
                            .builder
                            .emit(Inst::Const(Literal::Str(implied_alg.clone())), span);
                        self.const_strs.insert(alg_v, implied_alg.clone());
                        args[*alg_idx] = alg_v;
                        break;
                    }
                }
            }
        }

        if let Some(resolver) = self.file_ctx.resolver {
            let method = canonical_callee
                .rsplit('.')
                .next()
                .unwrap_or(canonical_callee);
            let literal = args
                .get(1)
                .and_then(|v| self.const_strs.get(v))
                .map(String::as_str);
            let factory = args
                .first()
                .and_then(|v| self.factory_options.get(v))
                .map(String::as_str);
            if let Some(target) = resolver.operation_target(method, literal, factory) {
                *canonical_callee = target.to_owned();
            }
        }
    }
}
