// Breadcrumb: crates/qlens-policy/src/expr.rs — CEL expression grammar and abstract syntax tree.
//! Parser and AST for the three-valued CEL expression subset.

use std::fmt;

use cel::common::ast::{
    operators, CallExpr as CelCallExpr, ComprehensionExpr as CelComprehensionExpr, Expr as CelExpr,
    IdedExpr, LiteralValue as CelLiteralValue, SelectExpr as CelSelectExpr, SourceInfo,
};
use cel::parser::{ParseError as CelParseError, Parser as CelParser};

/// Dotted field access path (for example `u.algorithm.family`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldPath(pub Vec<String>);

impl FieldPath {
    /// Creates a field path from segment strings.
    #[must_use]
    pub fn new(segments: Vec<String>) -> Self {
        Self(segments)
    }

    /// Parses a dotted path such as `"u.params.key_size"`.
    #[must_use]
    pub fn from_dotted(dotted: &str) -> Self {
        Self(dotted.split('.').map(ToOwned::to_owned).collect())
    }

    /// Returns the ordered path segments.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.0
    }

    /// Formats the path in dotted notation.
    #[must_use]
    pub fn to_dotted(&self) -> String {
        self.0.join(".")
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_dotted())
    }
}

/// Scalar literal supported by the CEL subset.
#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    /// Boolean literal (`true` or `false`).
    Bool(bool),
    /// 64-bit signed integer literal.
    Int(i64),
    /// 64-bit IEEE-754 floating-point literal.
    Float(f64),
    /// UTF-8 string literal.
    String(String),
    /// Null literal (`null`).
    Null,
}

/// Binary comparison operator supported by the CEL subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    /// Equality (`==`).
    Eq,
    /// Inequality (`!=`).
    Ne,
    /// Strictly less than (`<`).
    Lt,
    /// Less than or equal (`<=`).
    Le,
    /// Strictly greater than (`>`).
    Gt,
    /// Greater than or equal (`>=`).
    Ge,
    /// List membership (`in`).
    In,
}

/// String prefix/suffix helper method supported by the CEL subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringMethod {
    /// `s.startsWith(prefix)`.
    StartsWith,
    /// `s.endsWith(suffix)`.
    EndsWith,
}

/// Quantifier comprehension kind over a list-valued expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComprehensionKind {
    /// Existential quantifier `xs.exists(x, predicate)`.
    Exists,
    /// Universal quantifier `xs.all(x, predicate)`.
    All,
}

/// Typed AST node for the CEL subset.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// Scalar literal value.
    Literal(Literal),
    /// Homogeneous or mixed literal/expression list `[a, b, ...]`.
    List(Vec<Expr>),
    /// Identifier or dotted field path (`u.algorithm.family`).
    Field(FieldPath),
    /// Logical negation (`!expr`).
    Not(Box<Expr>),
    /// Logical conjunction (`lhs && rhs`).
    And(Box<Expr>, Box<Expr>),
    /// Logical disjunction (`lhs || rhs`).
    Or(Box<Expr>, Box<Expr>),
    /// Comparison or membership (`lhs op rhs`).
    Cmp {
        /// Comparison operator.
        op: CmpOp,
        /// Left-hand operand.
        lhs: Box<Expr>,
        /// Right-hand operand.
        rhs: Box<Expr>,
    },
    /// Presence check `has(field.path)`.
    Has(FieldPath),
    /// Length helper `size(expr)`.
    Size(Box<Expr>),
    /// String prefix or suffix check.
    StringCall {
        /// Which string method was invoked.
        method: StringMethod,
        /// Target string expression.
        target: Box<Expr>,
        /// Prefix or suffix argument expression.
        arg: Box<Expr>,
    },
    /// List quantifier (`exists` or `all`).
    Comprehension {
        /// Quantifier kind.
        kind: ComprehensionKind,
        /// List expression being quantified over.
        target: Box<Expr>,
        /// Bound loop variable name.
        var: String,
        /// Predicate evaluated for each element.
        body: Box<Expr>,
    },
}

/// Standard CEL construct explicitly excluded from policy expressions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsupportedConstruct {
    /// Ternary conditional operator (`cond ? a : b`).
    Ternary,
    /// Arithmetic operator (`+`, `-`, `*`, `/`, `%`).
    Arithmetic(String),
    /// Bitwise operator (`&`, `|`, `^`, `<<`, `>>`, `~`).
    Bitwise(String),
    /// Map or message literal (`{...}`).
    MapLiteral,
    /// Bytes literal (`b"..."` / `B"..."`).
    BytesLiteral,
    /// Index operator (`expr[idx]`).
    Indexing,
    /// Disallowed CEL macro (`map`, `filter`, `exists_one`, etc.).
    Macro(String),
    /// Disallowed function or method call (`matches`, `duration`, etc.).
    Function(String),
}

impl fmt::Display for UnsupportedConstruct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ternary => f.write_str("ternary operator '? :'"),
            Self::Arithmetic(op) => write!(f, "arithmetic operator '{op}'"),
            Self::Bitwise(op) => write!(f, "bitwise operator '{op}'"),
            Self::MapLiteral => f.write_str("map/message literal '{...}'"),
            Self::BytesLiteral => f.write_str("bytes literal 'b\"...\"'"),
            Self::Indexing => f.write_str("index operator '[...]'"),
            Self::Macro(name) => write!(f, "unsupported macro '{name}'"),
            Self::Function(name) => write!(f, "unsupported function '{name}'"),
        }
    }
}

/// Parse failure returned by [`parse_expr`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExprError {
    /// Empty or whitespace-only expression string.
    #[error("empty expression")]
    Empty,
    /// Lexical error at a byte offset.
    #[error("invalid token at offset {offset}: {detail}")]
    InvalidToken {
        /// Byte offset in the input string.
        offset: usize,
        /// Human-readable lexical diagnostic.
        detail: String,
    },
    /// Grammar mismatch at a byte offset.
    #[error("expected {expected} at offset {offset}, found {found}")]
    UnexpectedToken {
        /// Byte offset in the input string.
        offset: usize,
        /// Description of what the parser expected.
        expected: &'static str,
        /// Rendered unexpected token.
        found: String,
    },
    /// Invalid argument passed to `has(...)`.
    #[error(
        "has() requires a field selection path such as has(u.params.key_size) at offset {offset}"
    )]
    InvalidHas {
        /// Byte offset of the invalid `has(...)` call.
        offset: usize,
    },
    /// Malformed comprehension invocation.
    #[error("invalid comprehension at offset {offset}: {detail}")]
    InvalidComprehension {
        /// Byte offset of the comprehension call.
        offset: usize,
        /// Description of the argument requirement.
        detail: &'static str,
    },
    /// Construct outside the supported subset.
    #[error("unsupported CEL construct at offset {offset}: {construct}")]
    Unsupported {
        /// Byte offset where the construct begins.
        offset: usize,
        /// Specific excluded construct.
        construct: UnsupportedConstruct,
    },
    /// Unexpected tokens left after parsing a complete expression.
    #[error("unexpected trailing token '{token}' at offset {offset}")]
    TrailingInput {
        /// Byte offset of the trailing token.
        offset: usize,
        /// Rendered trailing token.
        token: String,
    },
}

/// Parses a rule or gate expression written in the CEL subset using `cel::parser::Parser`.
///
/// # Errors
///
/// Returns [`ExprError`] when the expression is empty, malformed, has trailing tokens,
/// or uses a CEL construct outside the supported subset.
pub fn parse_expr(src: &str) -> Result<Expr, ExprError> {
    if is_empty_or_comments_only(src) {
        return Err(ExprError::Empty);
    }

    let (ided, source_info) = match CelParser::new().parse_with_source_info(src) {
        Ok(parsed) => parsed,
        Err(errs) => return Err(map_cel_parse_errors(src, &errs.errors)),
    };

    convert_ided_expr(&ided, src, &source_info)
}

/// Returns `true` when `src` contains only ASCII whitespace and `//` line comments.
fn is_empty_or_comments_only(src: &str) -> bool {
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        return false;
    }
    true
}

/// Maps a 1-based `(line, col)` position from `cel::parser::ParseError` to a byte offset in `src`.
fn line_col_to_offset(src: &str, line: isize, col: isize) -> usize {
    if line <= 0 || col <= 0 {
        return 0;
    }
    let target_line = usize::try_from(line).unwrap_or(1);
    let target_col = usize::try_from(col).unwrap_or(1);
    let mut cur_line = 1usize;
    let mut line_start = 0usize;
    for (idx, ch) in src.char_indices() {
        if cur_line == target_line {
            line_start = idx;
            break;
        }
        if ch == '\n' {
            cur_line += 1;
            line_start = idx + 1;
        }
    }
    for (cur_col, (rel_idx, _ch)) in (1usize..).zip(src[line_start..].char_indices()) {
        if cur_col == target_col {
            return line_start + rel_idx;
        }
    }
    src.len()
}

/// Scans `src` outside comments and string literals for a bitwise operator (`<<`, `>>`, `&`, `|`, `^`, `~`).
fn find_bitwise_operator(src: &str) -> Option<(usize, &'static str)> {
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            let quote = ch;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() {
            match &bytes[i..i + 2] {
                b"&&" | b"||" | b"<=" | b">=" | b"==" | b"!=" => {
                    i += 2;
                    continue;
                }
                b"<<" => return Some((i, "<<")),
                b">>" => return Some((i, ">>")),
                _ => {}
            }
        }
        match ch {
            b'&' => return Some((i, "&")),
            b'|' => return Some((i, "|")),
            b'^' => return Some((i, "^")),
            b'~' => return Some((i, "~")),
            _ => i += 1,
        }
    }
    None
}

/// Converts [`CelParseError`] diagnostics from `cel::parser::Parser` into [`ExprError`].
fn map_cel_parse_errors(src: &str, errors: &[CelParseError]) -> ExprError {
    if let Some((offset, op)) = find_bitwise_operator(src) {
        return ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Bitwise(op.to_owned()),
        };
    }

    for err in errors {
        let offset = line_col_to_offset(src, err.pos.0, err.pos.1);
        if err.msg.contains("invalid argument to has() macro") {
            return ExprError::InvalidHas { offset };
        }
        if err.msg.contains("argument must be a simple name") {
            return ExprError::InvalidComprehension {
                offset,
                detail: "first argument must be a loop variable identifier",
            };
        }
    }

    if let Some(first) = errors.first() {
        let offset = line_col_to_offset(src, first.pos.0, first.pos.1);
        return ExprError::InvalidToken {
            offset,
            detail: first.msg.clone(),
        };
    }

    ExprError::InvalidToken {
        offset: 0,
        detail: "CEL parse error".to_owned(),
    }
}

/// Returns the starting byte offset recorded in `source_info` for AST node `id`.
fn node_offset(source_info: &SourceInfo, id: u64) -> usize {
    source_info
        .offset_for(id)
        .map_or(0, |(start, _)| start as usize)
}

/// Returns the ending byte offset (exclusive) recorded in `source_info` for AST node `id`.
fn node_stop_offset(source_info: &SourceInfo, id: u64) -> usize {
    source_info
        .offset_for(id)
        .map_or(0, |(_, stop)| (stop as usize).saturating_add(1))
}

/// Checks whether the slice `src[start..end]` has zero net open parentheses outside string literals.
///
/// Used to distinguish `LogicManager::balanced_tree` right-associations (`a && b && c && d`)
/// from explicit parenthesized right operands (`a && (b && c)`).
fn is_unparenthesized_between(src: &str, start: usize, end: usize) -> bool {
    let Some(slice) = src.get(start..end) else {
        return false;
    };
    let bytes = slice.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            let quote = ch;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == b'(' {
            depth += 1;
        } else if ch == b')' {
            depth -= 1;
        }
        i += 1;
    }
    depth == 0
}

/// Flattens a `cel` `LogicManager` balanced binary tree for `op_func` (`_&&_` or `_||_`)
/// into the source-order sequence of operands when unparenthesized.
fn collect_unparenthesized_logic_terms<'a>(
    ided: &'a IdedExpr,
    op_func: &str,
    src: &str,
    source_info: &SourceInfo,
    out: &mut Vec<&'a IdedExpr>,
) {
    if let CelExpr::Call(call) = &ided.expr {
        if call.target.is_none() && call.func_name == op_func && call.args.len() == 2 {
            let lhs = &call.args[0];
            let rhs = &call.args[1];
            let op_start = node_offset(source_info, ided.id);
            let op_stop = node_stop_offset(source_info, ided.id);

            let lhs_unparen = matches!(
                &lhs.expr,
                CelExpr::Call(c)
                    if c.target.is_none()
                        && c.func_name == op_func
                        && c.args.len() == 2
                        && is_unparenthesized_between(src, node_stop_offset(source_info, lhs.id), op_start)
            );
            if lhs_unparen {
                collect_unparenthesized_logic_terms(lhs, op_func, src, source_info, out);
            } else {
                out.push(lhs);
            }

            let rhs_unparen = matches!(
                &rhs.expr,
                CelExpr::Call(c)
                    if c.target.is_none()
                        && c.func_name == op_func
                        && c.args.len() == 2
                        && is_unparenthesized_between(src, op_stop, node_offset(source_info, rhs.id))
            );
            if rhs_unparen {
                collect_unparenthesized_logic_terms(rhs, op_func, src, source_info, out);
            } else {
                out.push(rhs);
            }
            return;
        }
    }
    out.push(ided);
}

/// Validates an [`IdedExpr`] without retaining the converted AST.
fn validate_ided_expr(
    ided: &IdedExpr,
    src: &str,
    source_info: &SourceInfo,
) -> Result<(), ExprError> {
    convert_ided_expr(ided, src, source_info).map(|_| ())
}

/// Converts a [`cel::common::ast::IdedExpr`] into a qlens [`Expr`].
fn convert_ided_expr(
    ided: &IdedExpr,
    src: &str,
    source_info: &SourceInfo,
) -> Result<Expr, ExprError> {
    let offset = node_offset(source_info, ided.id);
    match &ided.expr {
        CelExpr::Unspecified => Err(ExprError::Empty),
        CelExpr::Literal(lit) => convert_literal(lit, offset),
        CelExpr::Ident(name) => Ok(Expr::Field(FieldPath(vec![name.clone()]))),
        CelExpr::Select(select) => convert_select(select, offset, src, source_info),
        CelExpr::List(list) => {
            if !list.optional_indices.is_empty() {
                return Err(ExprError::InvalidToken {
                    offset,
                    detail: "optional list element syntax is not supported".to_owned(),
                });
            }
            let mut items = Vec::with_capacity(list.elements.len());
            for elem in &list.elements {
                items.push(convert_ided_expr(elem, src, source_info)?);
            }
            Ok(Expr::List(items))
        }
        CelExpr::Map(_) | CelExpr::Struct(_) => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::MapLiteral,
        }),
        CelExpr::Call(call) => convert_call(ided, call, offset, src, source_info),
        CelExpr::Comprehension(comp) => convert_comprehension(comp, offset, src, source_info),
    }
}

/// Converts a [`CelLiteralValue`] into a qlens [`Expr::Literal`].
fn convert_literal(lit: &CelLiteralValue, offset: usize) -> Result<Expr, ExprError> {
    match lit {
        CelLiteralValue::Boolean(b) => Ok(Expr::Literal(Literal::Bool(b.into_inner()))),
        CelLiteralValue::Int(i) => Ok(Expr::Literal(Literal::Int(i.into_inner()))),
        CelLiteralValue::Double(d) => Ok(Expr::Literal(Literal::Float(d.into_inner()))),
        CelLiteralValue::String(s) => Ok(Expr::Literal(Literal::String(s.inner().to_owned()))),
        CelLiteralValue::Null => Ok(Expr::Literal(Literal::Null)),
        CelLiteralValue::Bytes(_) => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::BytesLiteral,
        }),
        CelLiteralValue::UInt(_) => Err(ExprError::InvalidToken {
            offset,
            detail: "invalid numeric literal suffix".to_owned(),
        }),
    }
}

/// Converts a [`CelSelectExpr`] (either field access `a.b` or macro expansion `has(a.b)`) into [`Expr`].
fn convert_select(
    select: &CelSelectExpr,
    offset: usize,
    src: &str,
    source_info: &SourceInfo,
) -> Result<Expr, ExprError> {
    let operand = convert_ided_expr(&select.operand, src, source_info)?;
    if select.test {
        match operand {
            Expr::Field(mut path) => {
                path.0.push(select.field.clone());
                if path.0.len() >= 2 {
                    Ok(Expr::Has(path))
                } else {
                    Err(ExprError::InvalidHas { offset })
                }
            }
            _ => Err(ExprError::InvalidHas { offset }),
        }
    } else {
        match operand {
            Expr::Field(mut path) => {
                path.0.push(select.field.clone());
                Ok(Expr::Field(path))
            }
            _ => Err(ExprError::UnexpectedToken {
                offset,
                expected: "field-selectable identifier",
                found: format!("'.{}'", select.field),
            }),
        }
    }
}

/// Returns an unsupported-macro error when `func_name` names a disallowed CEL macro.
fn unsupported_macro_error(func_name: &str, offset: usize) -> Option<ExprError> {
    let canonical = match func_name {
        "map" | "filter" | "exists_one" => func_name,
        "existsOne" => "exists_one",
        _ => return None,
    };
    Some(ExprError::Unsupported {
        offset,
        construct: UnsupportedConstruct::Macro(canonical.to_owned()),
    })
}

/// Converts a receiver method call (`target.method(...)`) into [`Expr`].
fn convert_method_call(
    target_ided: &IdedExpr,
    call: &CelCallExpr,
    offset: usize,
    src: &str,
    source_info: &SourceInfo,
) -> Result<Expr, ExprError> {
    let target = convert_ided_expr(target_ided, src, source_info)?;
    if let Some(err) = unsupported_macro_error(&call.func_name, offset) {
        return Err(err);
    }
    match call.func_name.as_str() {
        "startsWith" | "endsWith" => {
            if call.args.len() != 1 {
                return Err(ExprError::UnexpectedToken {
                    offset,
                    expected: "single string argument",
                    found: format!("{} arguments", call.args.len()),
                });
            }
            let method = if call.func_name == "startsWith" {
                StringMethod::StartsWith
            } else {
                StringMethod::EndsWith
            };
            let arg = convert_ided_expr(&call.args[0], src, source_info)?;
            Ok(Expr::StringCall {
                method,
                target: Box::new(target),
                arg: Box::new(arg),
            })
        }
        "exists" | "all" => Err(ExprError::InvalidComprehension {
            offset,
            detail: "comprehension requires loop variable and predicate arguments",
        }),
        other => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Function(other.to_owned()),
        }),
    }
}

/// Converts a flat unparenthesized chain of `&&` or `||` terms into left-associative [`Expr`] nodes.
fn convert_logical_chain(
    ided: &IdedExpr,
    op: &str,
    src: &str,
    source_info: &SourceInfo,
    build: fn(Box<Expr>, Box<Expr>) -> Expr,
) -> Result<Expr, ExprError> {
    let mut terms = Vec::new();
    collect_unparenthesized_logic_terms(ided, op, src, source_info, &mut terms);
    let mut iter = terms.into_iter();
    let first = iter.next().ok_or(ExprError::Empty)?;
    let mut acc = convert_ided_expr(first, src, source_info)?;
    for next in iter {
        let rhs = convert_ided_expr(next, src, source_info)?;
        acc = build(Box::new(acc), Box::new(rhs));
    }
    Ok(acc)
}

/// Converts a binary comparison or membership call (`==`, `!=`, `<`, `<=`, `>`, `>=`, `in`).
fn convert_comparison(
    call: &CelCallExpr,
    offset: usize,
    src: &str,
    source_info: &SourceInfo,
) -> Result<Expr, ExprError> {
    if call.args.len() != 2 {
        return Err(ExprError::UnexpectedToken {
            offset,
            expected: "binary comparison operands",
            found: format!("{} operands", call.args.len()),
        });
    }
    let op = match call.func_name.as_str() {
        operators::EQUALS => CmpOp::Eq,
        operators::NOT_EQUALS => CmpOp::Ne,
        operators::LESS => CmpOp::Lt,
        operators::LESS_EQUALS => CmpOp::Le,
        operators::GREATER => CmpOp::Gt,
        operators::GREATER_EQUALS => CmpOp::Ge,
        _ => CmpOp::In,
    };
    let lhs = convert_ided_expr(&call.args[0], src, source_info)?;
    let rhs = convert_ided_expr(&call.args[1], src, source_info)?;
    Ok(Expr::Cmp {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    })
}

/// Converts a [`CelCallExpr`] (operator, global function, or receiver method) into [`Expr`].
fn convert_call(
    ided: &IdedExpr,
    call: &CelCallExpr,
    offset: usize,
    src: &str,
    source_info: &SourceInfo,
) -> Result<Expr, ExprError> {
    if let Some(target_ided) = &call.target {
        return convert_method_call(target_ided, call, offset, src, source_info);
    }

    if let Some(err) = unsupported_macro_error(&call.func_name, offset) {
        return Err(err);
    }

    match call.func_name.as_str() {
        operators::CONDITIONAL => {
            if let Some(cond) = call.args.first() {
                validate_ided_expr(cond, src, source_info)?;
            }
            Err(ExprError::Unsupported {
                offset,
                construct: UnsupportedConstruct::Ternary,
            })
        }
        operators::LOGICAL_OR => {
            convert_logical_chain(ided, operators::LOGICAL_OR, src, source_info, Expr::Or)
        }
        operators::LOGICAL_AND => {
            convert_logical_chain(ided, operators::LOGICAL_AND, src, source_info, Expr::And)
        }
        operators::LOGICAL_NOT => {
            let inner = call.args.first().ok_or(ExprError::UnexpectedToken {
                offset,
                expected: "expression",
                found: "end of input".to_owned(),
            })?;
            Ok(Expr::Not(Box::new(convert_ided_expr(
                inner,
                src,
                source_info,
            )?)))
        }
        operators::EQUALS
        | operators::NOT_EQUALS
        | operators::LESS
        | operators::LESS_EQUALS
        | operators::GREATER
        | operators::GREATER_EQUALS
        | operators::IN => convert_comparison(call, offset, src, source_info),
        operators::ADD => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Arithmetic("+".to_owned()),
        }),
        operators::SUBSTRACT => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Arithmetic("-".to_owned()),
        }),
        operators::MULTIPLY => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Arithmetic("*".to_owned()),
        }),
        operators::DIVIDE => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Arithmetic("/".to_owned()),
        }),
        operators::MODULO => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Arithmetic("%".to_owned()),
        }),
        operators::NEGATE => {
            if let Some(arg) = call.args.first() {
                match &arg.expr {
                    CelExpr::Literal(CelLiteralValue::Int(i)) => {
                        let val = i.into_inner().checked_neg().ok_or_else(|| {
                            ExprError::InvalidToken {
                                offset,
                                detail: "integer literal overflow".to_owned(),
                            }
                        })?;
                        return Ok(Expr::Literal(Literal::Int(val)));
                    }
                    CelExpr::Literal(CelLiteralValue::Double(d)) => {
                        return Ok(Expr::Literal(Literal::Float(-d.into_inner())));
                    }
                    _ => {}
                }
            }
            Err(ExprError::Unsupported {
                offset,
                construct: UnsupportedConstruct::Arithmetic("-".to_owned()),
            })
        }
        operators::INDEX | operators::OPT_INDEX => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Indexing,
        }),
        "size" => {
            if call.args.len() != 1 {
                return Err(ExprError::UnexpectedToken {
                    offset,
                    expected: "single argument to size()",
                    found: format!("{} arguments", call.args.len()),
                });
            }
            let arg = convert_ided_expr(&call.args[0], src, source_info)?;
            Ok(Expr::Size(Box::new(arg)))
        }
        "has" => Err(ExprError::InvalidHas { offset }),
        "exists" | "all" => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Macro(call.func_name.clone()),
        }),
        other => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Function(other.to_owned()),
        }),
    }
}

/// Converts a macro-expanded [`CelComprehensionExpr`] back into [`Expr::Comprehension`] or rejects
/// disallowed macros (`filter`, `map`, `exists_one`).
fn convert_comprehension(
    comp: &CelComprehensionExpr,
    offset: usize,
    src: &str,
    source_info: &SourceInfo,
) -> Result<Expr, ExprError> {
    let target = convert_ided_expr(&comp.iter_range, src, source_info)?;
    match &comp.accu_init.expr {
        CelExpr::Literal(CelLiteralValue::Boolean(b)) => {
            let is_all = b.into_inner();
            let expected_op = if is_all {
                operators::LOGICAL_AND
            } else {
                operators::LOGICAL_OR
            };
            let kind = if is_all {
                ComprehensionKind::All
            } else {
                ComprehensionKind::Exists
            };
            if let CelExpr::Call(step_call) = &comp.loop_step.expr {
                if step_call.func_name == expected_op && step_call.args.len() == 2 {
                    let body = convert_ided_expr(&step_call.args[1], src, source_info)?;
                    if contains_comprehension_var(&target, &comp.iter_var)
                        || contains_comprehension_var(&body, &comp.iter_var)
                    {
                        return Err(ExprError::InvalidComprehension {
                            offset,
                            detail: "nested comprehension must use a distinct loop variable",
                        });
                    }
                    return Ok(Expr::Comprehension {
                        kind,
                        target: Box::new(target),
                        var: comp.iter_var.clone(),
                        body: Box::new(body),
                    });
                }
            }
            Err(ExprError::InvalidComprehension {
                offset,
                detail: "unrecognized boolean comprehension expansion",
            })
        }
        CelExpr::Literal(CelLiteralValue::Int(_)) => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Macro("exists_one".to_owned()),
        }),
        CelExpr::List(_) => {
            let prefix = src.get(..offset).unwrap_or("").trim_end();
            let macro_name = if prefix.ends_with("filter") {
                "filter"
            } else if prefix.ends_with("map") {
                "map"
            } else if matches!(
                &comp.loop_step.expr,
                CelExpr::Call(c) if c.func_name == operators::CONDITIONAL
            ) {
                "filter"
            } else {
                "map"
            };
            Err(ExprError::Unsupported {
                offset,
                construct: UnsupportedConstruct::Macro(macro_name.to_owned()),
            })
        }
        _ => Err(ExprError::Unsupported {
            offset,
            construct: UnsupportedConstruct::Macro("comprehension".to_owned()),
        }),
    }
}

/// Returns `true` if `expr` contains a nested comprehension binding `var_name`.
fn contains_comprehension_var(expr: &Expr, var_name: &str) -> bool {
    match expr {
        Expr::Literal(_) | Expr::Field(_) | Expr::Has(_) => false,
        Expr::List(items) => items
            .iter()
            .any(|item| contains_comprehension_var(item, var_name)),
        Expr::Not(inner) | Expr::Size(inner) => contains_comprehension_var(inner, var_name),
        Expr::And(lhs, rhs)
        | Expr::Or(lhs, rhs)
        | Expr::Cmp { lhs, rhs, .. }
        | Expr::StringCall {
            target: lhs,
            arg: rhs,
            ..
        } => contains_comprehension_var(lhs, var_name) || contains_comprehension_var(rhs, var_name),
        Expr::Comprehension {
            target, var, body, ..
        } => {
            var == var_name
                || contains_comprehension_var(target, var_name)
                || contains_comprehension_var(body, var_name)
        }
    }
}
