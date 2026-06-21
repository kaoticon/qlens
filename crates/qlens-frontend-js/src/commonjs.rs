// Breadcrumb: crates/qlens-frontend-js/src/commonjs.rs — CommonJS loader binding evidence.
use std::ops::Range;
use tree_sitter::Node;

use super::{unquote_js_string, unwrap_js_expr_node};

pub(super) const LOADER: &str = "node:module.require";

/// A declaration shadows an outer binding throughout its lexical scope. A
/// write replaces a value only after evaluation and on the path that took it.
pub(super) fn shadow_scope(mut name: Node<'_>, src: &[u8]) -> Option<Range<usize>> {
    let ident = name.utf8_text(src).ok()?;
    loop {
        let parent = name.parent()?;
        let bound = match parent.kind() {
            "assignment_expression"
            | "augmented_assignment_expression"
            | "update_expression"
            | "for_in_statement"
                if parent
                    .child_by_field_name("left")
                    .or_else(|| parent.child_by_field_name("argument"))
                    == Some(name) =>
            {
                // Writes to the runtime loader can affect other closures.
                if ident == "require" {
                    return Some(0..src.len());
                }
                let path = std::iter::successors(parent.parent(), |n| n.parent()).find(|n| {
                    matches!(
                        n.kind(),
                        "program"
                            | "if_statement"
                            | "try_statement"
                            | "catch_clause"
                            | "switch_case"
                            | "switch_default"
                            | "while_statement"
                            | "do_statement"
                            | "for_statement"
                            | "for_in_statement"
                            | "function_declaration"
                            | "function_expression"
                            | "arrow_function"
                            | "method_definition"
                            | "generator_function_declaration"
                            | "generator_function"
                            | "ternary_expression"
                    )
                })?;
                let end = if matches!(
                    path.kind(),
                    "if_statement" | "try_statement" | "ternary_expression"
                ) {
                    std::iter::successors(Some(parent), |n| n.parent())
                        .find(|n| n.parent() == Some(path))?
                        .end_byte()
                } else {
                    path.end_byte()
                };
                return Some(parent.end_byte()..end);
            }
            "variable_declarator"
            | "function_declaration"
            | "function_expression"
            | "generator_function_declaration"
            | "generator_function"
            | "class_declaration"
            | "class" => parent.child_by_field_name("name") == Some(name),
            "arrow_function" | "catch_clause" => {
                parent.child_by_field_name("parameter") == Some(name)
            }
            "formal_parameters" => true,
            "required_parameter" | "optional_parameter"
                if parent.child_by_field_name("pattern") != Some(name) =>
            {
                return None
            }
            "assignment_pattern" if parent.child_by_field_name("left") != Some(name) => {
                return None
            }
            "pair_pattern" if parent.child_by_field_name("value") != Some(name) => return None,
            "required_parameter" | "optional_parameter" | "array_pattern" | "object_pattern"
            | "pair_pattern" | "assignment_pattern" | "rest_pattern" => {
                name = parent;
                continue;
            }
            _ => false,
        };
        if !bound {
            return None;
        }
        // A local wrapper around a same-named callable preserves the source
        // spelling for catalog lookup. Do not infer the wrapper's return type.
        if ident != "require"
            && name.kind() == "identifier"
            && parent.kind() == "variable_declarator"
            && parent
                .parent()
                .and_then(|decl| decl.parent())
                .is_some_and(|scope| matches!(scope.kind(), "program" | "export_statement"))
        {
            if let Some(args) = parent
                .child_by_field_name("value")
                .filter(|value| value.kind() == "call_expression")
                .and_then(|call| call.child_by_field_name("arguments"))
            {
                let mut cursor = args.walk();
                if args.named_children(&mut cursor).any(|arg| {
                    arg.child_by_field_name("property")
                        .is_some_and(|property| property.utf8_text(src) == Ok(ident))
                }) {
                    return None;
                }
            }
        }
        let lexical = matches!(
            parent.kind(),
            "function_declaration" | "generator_function_declaration" | "class_declaration"
        ) || parent.kind() == "variable_declarator"
            && parent
                .parent()
                .is_some_and(|decl| decl.kind() == "lexical_declaration");
        let scope = if matches!(
            parent.kind(),
            "function_declaration" | "generator_function_declaration"
        ) {
            parent.parent()?
        } else {
            parent
        };
        return std::iter::successors(Some(scope), |n| n.parent())
            .find(|n| {
                (lexical
                    && matches!(
                        n.kind(),
                        "statement_block" | "for_statement" | "for_in_statement" | "switch_body"
                    ))
                    || matches!(
                        n.kind(),
                        "program"
                            | "function_declaration"
                            | "function_expression"
                            | "arrow_function"
                            | "method_definition"
                            | "catch_clause"
                            | "generator_function_declaration"
                            | "generator_function"
                    )
            })
            .map(|n| n.byte_range());
    }
}

/// Evaluate a literal typeof comparison when CommonJS supplies its native require function.
fn native_guard(node: Node<'_>, source: &[u8]) -> Option<bool> {
    let expr = unwrap_js_expr_node(node);
    let left = unwrap_js_expr_node(expr.child_by_field_name("left")?);
    let right = unwrap_js_expr_node(expr.child_by_field_name("right")?);
    fn operand(node: Node<'_>, source: &[u8]) -> Option<(String, bool)> {
        if node.kind() == "string" {
            return Some((unquote_js_string(node.utf8_text(source).ok()?), false));
        }
        if node.kind() == "unary_expression"
            && node.child_by_field_name("operator")?.kind() == "typeof"
            && node
                .child_by_field_name("argument")?
                .utf8_text(source)
                .ok()?
                == "require"
        {
            return Some(("function".to_string(), true));
        }
        None
    }
    let (l, lhs_typeof) = operand(left, source)?;
    let (r, rhs_typeof) = operand(right, source)?;
    if lhs_typeof == rhs_typeof || !l.is_ascii() || !r.is_ascii() {
        return None;
    }
    Some(match expr.child_by_field_name("operator")?.kind() {
        "===" | "==" => l == r,
        "!==" | "!=" => l != r,
        "<" => l < r,
        ">" => l > r,
        "<=" => l <= r,
        ">=" => l >= r,
        _ => return None,
    })
}

/// A side-effect-free arrow result may select the native loader in CommonJS and a
/// fallback in another runtime. The fallback's name or implementation is immaterial.
pub(super) fn returns_loader(function: Node<'_>, source: &[u8]) -> bool {
    if function.kind() != "arrow_function" || function.child(0).is_some_and(|n| n.kind() == "async")
    {
        return false;
    }
    let Some(mut body) = function.child_by_field_name("body") else {
        return false;
    };
    loop {
        body = unwrap_js_expr_node(body);
        if body.kind() == "identifier" {
            return body.utf8_text(source).ok() == Some("require");
        }
        if body.kind() != "ternary_expression" {
            return false;
        }
        let Some(native) = body
            .child_by_field_name("condition")
            .and_then(|x| native_guard(x, source))
        else {
            return false;
        };
        let Some(result) =
            body.child_by_field_name(if native { "consequence" } else { "alternative" })
        else {
            return false;
        };
        body = result;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_named_wrapped_member_keeps_its_source_symbol() {
        let src = b"const action = wrap(owner.action); const unrelated = wrap(owner.other);";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let root = tree.root_node();
        let name = |i| {
            root.named_child(i)
                .unwrap()
                .named_child(0)
                .unwrap()
                .child_by_field_name("name")
                .unwrap()
        };
        assert!(shadow_scope(name(0), src).is_none());
        assert_eq!(shadow_scope(name(1), src), Some(root.byte_range()));
    }
}
