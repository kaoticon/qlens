// Breadcrumb: crates/qlens-ir/src/print.rs — Deterministic line-oriented text printer for qIR modules and functions.
//! Deterministic, line-oriented text printer for `qIR` modules and functions.
//!
//! Produces stable golden output suitable for frontend and lowering snapshot
//! tests.

use std::fmt::Write as _;

use crate::ir::{
    CallTarget, ConditionalTag, Function, Inst, InstData, Literal, Module, Terminator, ValueIdx,
};

/// Formats a complete [`Module`] in deterministic, line-oriented text form.
#[must_use]
pub fn print_module(m: &Module) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "module {} ({})", m.file, m.language);

    for imp in &m.imports {
        let mut line = format!("import {}", imp.path);
        if imp.is_wildcard {
            line.push_str(".*");
        }
        if let Some(alias) = &imp.alias {
            let _ = write!(line, " as {alias}");
        }
        let _ = writeln!(
            out,
            "  {line}  @ {}..{}",
            imp.span.byte_start, imp.span.byte_end
        );
    }

    for glob in &m.globals {
        let mut line = String::from("global ");
        if glob.is_const {
            line.push_str("const ");
        }
        line.push_str(glob.name.as_str());
        if let Some(ty) = &glob.ty {
            let _ = write!(line, ": {ty}");
        }
        if let Some(lit) = &glob.value {
            let _ = write!(line, " = {}", fmt_literal(lit));
        }
        let _ = writeln!(
            out,
            "  {line}  @ {}..{}",
            glob.span.byte_start, glob.span.byte_end
        );
    }

    for diag in &m.diagnostics {
        let level = diag.level.as_str();
        let _ = match diag.span {
            Some(span) => writeln!(
                out,
                "  diagnostic {level} {}: {}  @ {}..{}",
                diag.code, diag.message, span.byte_start, span.byte_end
            ),
            None => writeln!(out, "  diagnostic {level} {}: {}", diag.code, diag.message),
        };
    }

    let has_header_items =
        !m.imports.is_empty() || !m.globals.is_empty() || !m.diagnostics.is_empty();
    for (idx, func) in m.functions.iter().enumerate() {
        if idx > 0 || has_header_items {
            out.push('\n');
        }
        out.push_str(&print_function(func));
    }

    out
}

/// Formats a single [`Function`] in deterministic, line-oriented text form.
#[must_use]
pub fn print_function(f: &Function) -> String {
    let mut out = String::new();
    let params = f
        .params
        .iter()
        .map(|p| match &p.ty {
            Some(ty) => format!("{}: {ty}", p.name),
            None => p.name.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ");

    let type_params_suffix = if f.attrs.type_params.is_empty() {
        String::new()
    } else {
        format!("<{}>", f.attrs.type_params.join(", "))
    };
    let ret_suffix = match &f.attrs.return_ty {
        Some(ty) => format!(" -> {ty}"),
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "fn {}{type_params_suffix}({params}){ret_suffix}  @ {}..{} {{",
        f.name, f.span.byte_start, f.span.byte_end
    );

    for (b_idx, block) in f.blocks.iter_enumerated() {
        if block.preds.is_empty() {
            let _ = writeln!(out, "  {b_idx}:");
        } else {
            let preds = join_display(&block.preds);
            let _ = writeln!(out, "  {b_idx}:  ; preds: {preds}");
        }

        for &inst_idx in &block.insts {
            let val_idx = inst_idx.to_value();
            match f.values.get(val_idx) {
                Some(data) => {
                    let _ = writeln!(out, "    {}", print_inst(val_idx, data, &f.conditionals));
                }
                None => {
                    let _ = writeln!(out, "    {val_idx} = <dangling {inst_idx}>");
                }
            }
        }

        let _ = writeln!(out, "    {}", fmt_terminator(&block.terminator));
    }

    out.push_str("}\n");
    out
}

/// Formats a single SSA instruction `data` bound to `val` without a trailing newline, resolving
/// interned conditional compilation tags against `conditionals`.
#[must_use]
pub fn print_inst(val: ValueIdx, data: &InstData, conditionals: &[ConditionalTag]) -> String {
    let rhs = fmt_inst(&data.inst);
    let cond = match data.conditional {
        Some(idx) => match conditionals.get(idx as usize) {
            Some(ConditionalTag::Active { condition }) => format!(" [if active: {condition}]"),
            Some(ConditionalTag::Inactive { condition }) => format!(" [if inactive: {condition}]"),
            None => format!(" [if cond#{idx}]"),
        },
        None => String::new(),
    };
    format!(
        "{val} = {rhs}{cond}  @ {}..{}",
        data.span.byte_start, data.span.byte_end
    )
}

/// Joins displayable items with `", "`.
fn join_display<T: std::fmt::Display>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Formats receiver, positional arguments, and keyword arguments for a call instruction.
fn fmt_call_args(
    recv: Option<ValueIdx>,
    args: &[ValueIdx],
    kwargs: &[(String, ValueIdx)],
) -> String {
    let mut parts = Vec::new();
    if let Some(r) = recv {
        parts.push(format!("recv={r}"));
    }
    for a in args {
        parts.push(a.to_string());
    }
    for (k, v) in kwargs {
        parts.push(format!("{k}={v}"));
    }
    parts.join(", ")
}

/// Formats a constant literal in deterministic printer syntax.
fn fmt_literal(lit: &Literal) -> String {
    match lit {
        Literal::Str(s) => format!("{s:?}"),
        Literal::Int(n) => n.to_string(),
        Literal::Bytes(bytes) => {
            let mut hex = String::with_capacity(bytes.len() * 2 + 3);
            hex.push_str("b\"");
            for b in bytes {
                let _ = write!(hex, "\\x{b:02x}");
            }
            hex.push('"');
            hex
        }
        Literal::Bool(b) => b.to_string(),
        Literal::Null => "null".to_owned(),
    }
}

/// Formats an SSA instruction body without its destination binding or source span.
fn fmt_inst(inst: &Inst) -> String {
    match inst {
        Inst::Const(lit) => format!("const {}", fmt_literal(lit)),
        Inst::Param(idx) => format!("param {idx}"),
        Inst::This => "this".to_owned(),
        Inst::Undef => "undef".to_owned(),
        Inst::BinOp { op, lhs, rhs } => format!("binop {op} {lhs}, {rhs}"),
        Inst::UnOp { op, value } => format!("unop {op} {value}"),
        Inst::Load { base, field } => format!("load {base}.{field}"),
        Inst::Store { base, field, value } => format!("store {base}.{field}, {value}"),
        Inst::Index { base, idx } => format!("index {base}[{idx}]"),
        Inst::IndexStore { base, idx, value } => format!("index_store {base}[{idx}], {value}"),
        Inst::Slice { base, lo, hi } => {
            let lo_str = lo.map(|v| v.to_string()).unwrap_or_default();
            let hi_str = hi.map(|v| v.to_string()).unwrap_or_default();
            format!("slice {base}[{lo_str}..{hi_str}]")
        }
        Inst::IterNext { iter } => format!("iter_next {iter}"),
        Inst::Concat(vals) => format!("concat({})", join_display(vals)),
        Inst::New { ty, args } => format!("new {ty}({})", join_display(args)),
        Inst::Call {
            target,
            recv,
            args,
            kwargs,
        } => {
            let arg_list = fmt_call_args(*recv, args, kwargs);
            match target {
                CallTarget::Static(sym) => format!("call static {sym}({arg_list})"),
                CallTarget::Virtual { method } => format!("call virtual {method}({arg_list})"),
                CallTarget::Dynamic(callee) => format!("call dynamic {callee}({arg_list})"),
                CallTarget::Candidates(cands) => {
                    format!("call candidates [{}]({arg_list})", join_display(cands))
                }
                CallTarget::Unknown { name } => format!("call unknown {name}({arg_list})"),
                CallTarget::Foreign { abi, symbol } => {
                    format!("call foreign({abi}) {symbol}({arg_list})")
                }
            }
        }
        Inst::Phi(ops) => {
            let formatted = ops
                .iter()
                .map(|(b, v)| format!("{b}: {v}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("phi({formatted})")
        }
        Inst::Cast { value, ty } => format!("cast {value} as {ty}"),
        Inst::TypeTest { value, ty } => format!("is {value}, {ty}"),
        Inst::Lambda { func, captures } => format!("lambda {func}[{}]", join_display(captures)),
        Inst::GlobalRef(target) => format!("global {target}"),
        Inst::TryEdge { handler } => format!("try_edge {handler}"),
        Inst::CatchMatch { exc, ty: Some(ty) } => format!("catch_match {exc}, {ty}"),
        Inst::CatchMatch { exc, ty: None } => format!("catch_match {exc}"),
        Inst::ExceptionValue => "exception_value".to_owned(),
        Inst::Rethrow => "rethrow".to_owned(),
        Inst::Opaque {
            kind,
            label: None,
            args,
        } => format!("opaque {kind}({})", join_display(args)),
        Inst::Opaque {
            kind,
            label: Some(label),
            args,
        } => format!("opaque {kind}[{label:?}]({})", join_display(args)),
    }
}

/// Formats a basic block terminator.
fn fmt_terminator(term: &Terminator) -> String {
    match term {
        Terminator::Jump(target) => format!("jump {target}"),
        Terminator::Branch {
            cond, then, els, ..
        } => format!("branch {cond}, {then}, {els}"),
        Terminator::Switch {
            scrutinee,
            cases,
            default,
            ..
        } => {
            let mut arms: Vec<String> = cases
                .iter()
                .map(|c| format!("{} -> {}", join_display(&c.values), c.target))
                .collect();
            arms.push(format!("default -> {default}"));
            format!("switch {scrutinee} [{}]", arms.join("; "))
        }
        Terminator::Return(Some(val)) => format!("ret {val}"),
        Terminator::Return(None) => "ret".to_owned(),
        Terminator::Throw(val) => format!("throw {val}"),
        Terminator::Unreachable => "unreachable".to_owned(),
        Terminator::None => "<missing terminator>".to_owned(),
    }
}
