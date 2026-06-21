// Breadcrumb: crates/qlens-frontend-python/src/lower/file_ctx.rs — File-scoped Python binding, class summary, import, and declaration lowering.
//! File-scoped Python binding, class summary, import, and declaration lowering.

use qlens_frontend_common::{
    lowering::{get_or_alloc_var, ts_node_span, BlockCursor},
    parse_int_literal, FrontendError, IntSyntax,
};
use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{RepoPath, Span, Symbol, Symbols};
use qlens_ir::{
    CallableMethodKind, FuncAttrs, FuncIdx, Function, FunctionBuilder, Global, Import, IndexVec,
    IrDiagnostic, Literal, ParamBindingMeta, ParamKind, SymbolPath, TypeDecl, TypeField,
    TypeMethod, TypeRef,
};
use tree_sitter::Node;

use super::*;
use crate::declarations::{
    qualify_python_class, resolve_relative_python_import, PythonClassSummary,
};

/// A single source import, including repeated imports in independent functions.
#[derive(Clone, Debug)]
pub(crate) struct BindingSite {
    pub(super) path: String,
    pub(super) scope: std::ops::Range<usize>,
    pub(super) unconditional: bool,
    pub(super) end: usize,
}

/// Returns `(except_clause, try_body)` when `stmt` is a direct statement inside an
/// `except_clause` of a `try_statement`.
pub(super) fn enclosing_try_body_for_except(stmt: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let except_body = stmt.parent().filter(|n| n.kind() == "block")?;
    let except_clause = except_body
        .parent()
        .filter(|n| n.kind() == "except_clause")?;
    let try_stmt = except_clause
        .parent()
        .filter(|n| n.kind() == "try_statement")?;
    let try_body = try_stmt.child_by_field_name("body")?;
    Some((except_clause, try_body))
}

/// Returns `true` when `node` is an unavailability-stub function defined inside an
/// `except` clause whose only executable behavior is raising an exception and whose
/// enclosing `try` body imports a binding for the same local name.
pub(super) fn is_except_raising_stub_for_try_import(func_node: Node<'_>, src: &str) -> bool {
    if func_node.kind() != "function_definition" {
        return false;
    }
    let Some(name) = func_node
        .child_by_field_name("name")
        .map(|n| src[n.byte_range()].trim())
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Some((_, try_body)) = enclosing_try_body_for_except(func_node) else {
        return false;
    };
    let Some(fn_body) = func_node.child_by_field_name("body") else {
        return false;
    };
    let mut saw_raise = false;
    let mut cursor = fn_body.walk();
    for stmt in fn_body.named_children(&mut cursor) {
        if stmt.is_extra() {
            continue;
        }
        match stmt.kind() {
            "raise_statement" => saw_raise = true,
            "expression_statement" => {
                let mut sub = stmt.walk();
                let is_docstring = stmt
                    .named_children(&mut sub)
                    .filter(|c| !c.is_extra())
                    .collect::<Vec<_>>();
                if !matches!(is_docstring.as_slice(), [only] if only.kind() == "string") {
                    return false;
                }
            }
            _ => return false,
        }
    }
    if !saw_raise {
        return false;
    }
    block_imports_local_name(try_body, name, src)
}

/// Returns `true` when an `assignment` node's right-hand side (following any chained
/// `a = b = None` assignments) is the `None` literal.
pub(super) fn is_none_assignment_rhs(mut node: Node<'_>) -> bool {
    while node.kind() == "assignment" {
        let Some(right) = node.child_by_field_name("right") else {
            return false;
        };
        node = right;
    }
    node.kind() == "none"
}

/// Returns the byte range of the enclosing `except_clause` when `assign_node` is a direct
/// `name = None` fallback inside that clause for a name imported in the paired `try` block.
pub(super) fn except_null_fallback_range(
    mut assign_node: Node<'_>,
    name: &str,
    src: &str,
) -> Option<std::ops::Range<usize>> {
    while let Some(parent) = assign_node.parent() {
        if parent.kind() == "assignment" {
            assign_node = parent;
        } else {
            break;
        }
    }
    let stmt = assign_node
        .parent()
        .filter(|n| n.kind() == "expression_statement")?;
    let (except_clause, try_body) = enclosing_try_body_for_except(stmt)?;
    block_imports_local_name(try_body, name, src).then(|| except_clause.byte_range())
}

/// Returns `true` when `block` contains an import statement binding local identifier `target`.
pub(super) fn block_imports_local_name(block: Node<'_>, target: &str, src: &str) -> bool {
    let mut cursor = block.walk();
    for stmt in block.named_children(&mut cursor) {
        if stmt.kind() == "import_from_statement" {
            let module_node = stmt.child_by_field_name("module_name");
            let mut sub = stmt.walk();
            for child in stmt.named_children(&mut sub) {
                if Some(child) == module_node {
                    continue;
                }
                match child.kind() {
                    "aliased_import" => {
                        if child
                            .child_by_field_name("alias")
                            .is_some_and(|a| src[a.byte_range()].trim() == target)
                        {
                            return true;
                        }
                    }
                    "dotted_name" | "identifier" => {
                        let item = src[child.byte_range()].trim();
                        if item.rsplit('.').next() == Some(target) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        } else if stmt.kind() == "import_statement" {
            let mut sub = stmt.walk();
            for child in stmt.named_children(&mut sub) {
                match child.kind() {
                    "aliased_import" => {
                        if child
                            .child_by_field_name("alias")
                            .is_some_and(|a| src[a.byte_range()].trim() == target)
                        {
                            return true;
                        }
                    }
                    "dotted_name" | "identifier" => {
                        let item = src[child.byte_range()].trim();
                        if item.split('.').next() == Some(target) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

pub(super) fn binding_scope(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), |scope| scope.parent()).find(|scope| {
        matches!(
            scope.kind(),
            "module" | "function_definition" | "class_definition" | "lambda"
        )
    })
}

/// A closure may inherit a module import only if the intermediate function
/// contains no possible bare binding outside separate nested namespaces.
pub(super) fn enclosing_may_bind(scope: Node<'_>, name: &str, src: &str) -> bool {
    let mut stack = vec![scope];
    while let Some(node) = stack.pop() {
        if node != scope
            && matches!(
                node.kind(),
                "function_definition" | "lambda" | "class_definition"
            )
        {
            // Its declaration and defaults execute in this scope. Its body does not.
            let body = node.child_by_field_name("body");
            let mut cursor = node.walk();
            stack.extend(
                node.named_children(&mut cursor)
                    .filter(|child| Some(*child) != body),
            );
            continue;
        }
        if node.kind() == "identifier" && &src[node.byte_range()] == name {
            // Reading an attribute cannot bind the name of its receiver. All
            // other bare occurrences conservatively count as potential captures.
            if !node.parent().is_some_and(|parent| {
                parent.kind() == "attribute" && parent.child_by_field_name("object") == Some(node)
            }) {
                return true;
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

/// Outcome of classifying a typed or defaulted Python formal parameter CST node.
enum ComplexParamOutcome<'a> {
    /// Parameter introduces `*args`, making subsequent parameters keyword-only.
    ListSplat,
    /// Parameter introduces `**kwargs`, making subsequent parameters keyword-only.
    DictSplat,
    /// Parameter is a tuple unpacking pattern occupying one positional slot when not keyword-only.
    TuplePattern,
    /// Leading implicit receiver (`self` or `cls`) stripped from a method signature.
    ImplicitReceiver(String),
    /// Named formal parameter whose binding mode and positional slot are assigned by the caller.
    Named {
        name: String,
        ty: Option<TypeRef>,
        type_union: Vec<String>,
        default_expr: Option<Node<'a>>,
    },
    /// Ignored parameter node (for example, an empty identifier).
    Skip,
}

pub(super) enum SelectorBinding<'a> {
    Imported(String),
    Runtime {
        owner: Node<'a>,
        member: Option<&'a str>,
    },
}

/// A module write and whether its only replacement value is the null sentinel.
#[derive(Clone, Debug)]
pub(crate) struct ModuleBindingWrite {
    pub(super) span: Span,
    pub(super) is_null: bool,
    /// Byte range of the enclosing `except` clause when this null write is a fallback
    /// for a name imported in the paired `try` block.
    pub(super) except_fallback_range: Option<std::ops::Range<usize>>,
}

/// File-scoped lowering state for a single Python module.
pub struct FileLowerCtx<'a> {
    pub(super) file: &'a RepoPath,
    pub(super) file_sym: Symbol,
    pub(super) src: &'a str,
    pub(super) symbols: &'a Symbols,
    pub(super) kb_hints: Option<&'a PythonKbHints>,
    pub(super) class_index: Option<&'a dyn ClassLookup>,
    pub(super) module_path: String,
    pub(super) is_init_pkg: bool,
    pub(super) imports: Vec<Import>,
    pub(super) seen_imports: BTreeSet<(String, Option<String>, bool)>,
    pub(super) selector_mod_names: BTreeSet<String>,
    pub(super) bindings: BTreeMap<String, Vec<BindingSite>>,
    pub(super) member_writes: BTreeMap<String, BTreeSet<String>>,
    pub(super) top_level_fn_defs: BTreeSet<String>,
    pub(super) top_level_class_defs: BTreeSet<String>,
    pub(super) type_aliases: BTreeMap<String, Option<String>>,
    pub(super) globals: Vec<Global>,
    pub(super) module_rebindings: BTreeMap<String, Vec<ModuleBindingWrite>>,
    pub(super) selector_dicts: BTreeSet<String>,
    pub(super) class_summaries: BTreeMap<String, PythonClassSummary>,
    /// Class-level non-primitive `self.<field>` candidate types populated across method passes.
    pub(super) class_type_fields: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    /// Class-level `self.<field>` names written with polymorphic loaders or untyped parameters.
    pub(super) class_untyped_fields: BTreeMap<String, BTreeSet<String>>,
    pub(super) functions: IndexVec<FuncIdx, Function>,
    pub(super) func_field_stores: BTreeMap<FuncIdx, BTreeMap<String, Option<String>>>,
    pub(super) fn_return_types: BTreeMap<String, Vec<String>>,
    pub(super) types: Vec<TypeDecl>,
    pub(super) top_level_stmts: Vec<Node<'a>>,
    pub(super) diagnostics: Vec<IrDiagnostic>,
    pub(super) external_bindings: Option<Box<dyn ExternalBindings>>,
}

impl<'a> FileLowerCtx<'a> {
    /// Recursively collects all `import` and `from ... import ...` statements anywhere in the module
    /// (including inside `try`/`if` blocks) as well as module-level function/class definition names and FFI aliases.
    pub(super) fn collect_imports_and_top_defs(
        &mut self,
        node: Node<'a>,
        inside_class_or_fn: bool,
    ) {
        let target = match node.kind() {
            "assignment" | "augmented_assignment"
                if node.child_by_field_name("right").is_some() =>
            {
                node.child_by_field_name("left")
            }
            "delete_statement" => node.named_child(0),
            _ => None,
        };
        if let Some(target) = target.filter(|n| n.kind() == "attribute") {
            if let (Some(owner), Some(field)) = (
                target
                    .child_by_field_name("object")
                    .filter(|n| n.kind() == "identifier"),
                target.child_by_field_name("attribute"),
            ) {
                self.member_writes
                    .entry(self.src[field.byte_range()].to_owned())
                    .or_default()
                    .insert(self.src[owner.byte_range()].to_owned());
            }
        }
        if node.kind() == "call"
            && node.child_by_field_name("function").is_some_and(|f| {
                matches!(
                    &self.src[f.byte_range()],
                    "setattr" | "delattr" | "builtins.setattr" | "builtins.delattr"
                )
            })
        {
            if let Some(args) = node.child_by_field_name("arguments") {
                if let (Some(owner), Some(field)) = (
                    args.named_child(0).filter(|n| n.kind() == "identifier"),
                    args.named_child(1),
                ) {
                    let raw = &self.src[field.byte_range()];
                    let literal = strip_python_quotes(raw);
                    // A computed or escaped name can replace any member.
                    let member = if field.kind() == "string"
                        && literal != raw
                        && literal
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    {
                        literal
                    } else {
                        "*"
                    };
                    self.member_writes
                        .entry(member.to_owned())
                        .or_default()
                        .insert(self.src[owner.byte_range()].to_owned());
                }
            }
        }
        match node.kind() {
            "import_statement" => {
                self.lower_import_stmt(node);
            }
            "import_from_statement" => {
                self.lower_import_from_stmt(node);
            }
            "assignment" => {
                if !inside_class_or_fn {
                    self.collect_top_level_assignment(node);
                    self.collect_top_level_type_alias(node);
                } else {
                    self.collect_member_external_assignment(node);
                    let mut cursor = node.walk();
                    for child in node.named_children(&mut cursor) {
                        self.collect_imports_and_top_defs(child, true);
                    }
                }
            }
            "type_alias_statement" if !inside_class_or_fn => {
                self.collect_type_alias_statement(node);
            }
            "function_definition" => {
                if !inside_class_or_fn {
                    if let Some(name_node) = node.child_by_field_name("name") {
                        let name = self.src[name_node.byte_range()].trim();
                        if !name.is_empty() {
                            self.top_level_fn_defs.insert(name.to_owned());
                        }
                    }
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.collect_imports_and_top_defs(child, true);
                }
            }
            "class_definition" => {
                if !inside_class_or_fn {
                    if let Some(name_node) = node.child_by_field_name("name") {
                        let name = self.src[name_node.byte_range()].trim();
                        if !name.is_empty() {
                            self.top_level_class_defs.insert(name.to_owned());
                        }
                    }
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.collect_imports_and_top_defs(child, true);
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.collect_imports_and_top_defs(child, inside_class_or_fn);
                }
            }
        }
    }

    /// Collects writes to module names independently of initializer values or API models.
    /// Function/class bodies have separate namespaces; their declaration names bind here.
    pub(super) fn collect_module_rebindings(&mut self, node: Node<'_>) {
        match node.kind() {
            "function_definition" | "class_definition" => {
                if let Some(name) = node.child_by_field_name("name") {
                    if !is_except_raising_stub_for_try_import(node, self.src) {
                        self.record_module_target(
                            name,
                            ts_node_span(node, self.file_sym),
                            false,
                            None,
                        );
                    }
                }
                return;
            }
            "lambda" => return,
            "assignment" | "augmented_assignment" => {
                // A variable annotation without an initializer does not replace its value.
                if node.child_by_field_name("right").is_some() {
                    if let Some(left) = node.child_by_field_name("left") {
                        let is_null = node.kind() == "assignment" && is_none_assignment_rhs(node);
                        let except_fallback_range = (is_null && left.kind() == "identifier")
                            .then(|| {
                                let name = self.src[left.byte_range()].trim();
                                except_null_fallback_range(node, name, self.src)
                            })
                            .flatten();
                        self.record_module_target(
                            left,
                            ts_node_span(node, self.file_sym),
                            is_null,
                            except_fallback_range,
                        );
                    }
                }
            }
            "named_expression" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.record_module_target(name, ts_node_span(node, self.file_sym), false, None);
                }
            }
            "for_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    // Evaluate the iterable before assigning the loop target.
                    let evaluated = node.child_by_field_name("right").unwrap_or(left);
                    self.record_module_target(
                        left,
                        ts_node_span(evaluated, self.file_sym),
                        false,
                        None,
                    );
                }
            }
            "as_pattern" => {
                if let Some(alias) = node.child_by_field_name("alias") {
                    self.record_module_target(
                        alias,
                        ts_node_span(alias, self.file_sym),
                        false,
                        None,
                    );
                }
            }
            "delete_statement" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.record_module_target(
                        child,
                        ts_node_span(node, self.file_sym),
                        false,
                        None,
                    );
                }
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_module_rebindings(child);
        }
    }

    /// Destructuring binds names; writing attributes or indices does not rebind their owner.
    pub(super) fn record_module_target(
        &mut self,
        target: Node<'_>,
        span: Span,
        is_null: bool,
        except_fallback_range: Option<std::ops::Range<usize>>,
    ) {
        match target.kind() {
            "identifier" => {
                self.module_rebindings
                    .entry(self.src[target.byte_range()].trim().to_owned())
                    .or_default()
                    .push(ModuleBindingWrite {
                        span,
                        is_null,
                        except_fallback_range,
                    });
            }
            "pattern_list" | "tuple_pattern" | "list_pattern" | "list_splat_pattern" | "tuple"
            | "list" | "as_pattern_target" => {
                let mut cursor = target.walk();
                for child in target.named_children(&mut cursor) {
                    self.record_module_target(child, span, false, None);
                }
            }
            _ => {}
        }
    }

    /// Imported names that can be replaced cannot establish a static API identity.
    /// Function calls can occur before or after module initialization finishes, so
    /// retain uncertainty for any module write rather than assuming source order.
    pub(super) fn module_import_is_rebound(
        &self,
        name: &str,
        call: Node<'_>,
        in_module: bool,
    ) -> bool {
        let Some(writes) = self.module_rebindings.get(name) else {
            return false;
        };
        if writes.iter().all(|write| write.is_null)
            && (non_null_module_guard(call, name, self.src)
                || writes.iter().all(|write| {
                    write
                        .except_fallback_range
                        .as_ref()
                        .is_some_and(|range| !range.contains(&call.start_byte()))
                }))
        {
            return false;
        }
        if in_module
            && !writes
                .iter()
                .any(|write| write.span.byte_end <= ts_node_span(call, self.file_sym).byte_start)
        {
            return false;
        }
        self.imports.iter().any(|import| {
            import.is_wildcard
                || import.alias.as_deref().unwrap_or_else(|| {
                    import.path.as_str().rsplit('.').next().unwrap_or(import.path.as_str())
                }) == name
                // Plain dotted imports also bind their first path component.
                || (import.alias.is_none() && import.path.as_str().split('.').next() == Some(name))
        })
    }

    /// Only an unconditional, earlier import in a visible scope establishes its binding.
    /// Class members are not lexical parents of method bodies.
    pub(super) fn visible_import(&self, name: &str, expression: Node<'_>) -> Option<&str> {
        let sites = self.bindings.get(name)?;
        let enclosing = binding_scope(expression)?;
        for scope in std::iter::successors(Some(enclosing), |s| binding_scope(*s)) {
            // Each function is lowered independently. Its enclosing function can
            // bind this name through a parameter or local; its SSA is unavailable here.
            if scope != enclosing
                && matches!(scope.kind(), "function_definition" | "lambda")
                && enclosing_may_bind(scope, name, self.src)
            {
                return None;
            }
            if scope.kind() == "class_definition" && scope != enclosing {
                continue;
            }
            let mut local = sites
                .iter()
                .filter(|site| site.scope == scope.byte_range())
                .peekable();
            if local.peek().is_none() {
                continue;
            }
            let proven = local
                .clone()
                .find(|site| site.unconditional && site.end <= expression.start_byte())?;
            if scope.kind() == "module" && self.imports.iter().any(|import| import.is_wildcard) {
                return None;
            }
            return local
                .all(|site| site.path == proven.path)
                .then_some(proven.path.as_str());
        }
        None
    }

    /// An explicitly overwritten module attribute is no longer a reliable API identity.
    pub(super) fn member_may_be_replaced(&self, module: &str, member: &str) -> bool {
        self.member_writes
            .get(member)
            .into_iter()
            .chain(self.member_writes.get("*"))
            .flatten()
            .any(|owner| {
                self.bindings
                    .get(owner)
                    .is_some_and(|sites| sites.iter().any(|site| site.path == module))
            })
    }

    /// Returns `true` when any attribute of `module` is overwritten or replaced dynamically.
    pub(super) fn any_member_may_be_replaced(&self, module: &str) -> bool {
        self.member_writes.values().flatten().any(|owner| {
            self.bindings
                .get(owner)
                .is_some_and(|sites| sites.iter().any(|site| site.path == module))
        })
    }

    /// Forwards an assignment target and RHS to `external_bindings` without modifying `self.globals`.
    fn forward_external_assignment(&mut self, left: Node<'_>, right: Node<'_>) -> Option<String> {
        let lhs_raw = self.src[left.byte_range()].trim();
        if lhs_raw.is_empty() {
            return None;
        }
        let lhs_name = if left.kind() == "attribute" {
            normalize_callee_name(lhs_raw)
        } else {
            lhs_raw.to_owned()
        };
        let rhs_raw = self.src[right.byte_range()].trim();
        let rhs_norm = normalize_callee_name(rhs_raw);
        if let Some(bindings) = &mut self.external_bindings {
            bindings.assignment(&lhs_name, rhs_raw, &rhs_norm);
        }
        Some(lhs_name)
    }

    /// Forwards `self.<attr>` and `cls.<attr>` assignments inside classes or methods to `external_bindings`.
    fn collect_member_external_assignment(&mut self, node: Node<'_>) {
        if self.external_bindings.is_none() {
            return;
        }
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        if left.kind() == "attribute"
            && is_python_ident_or_attr_chain(left)
            && matches!(leftmost_python_ident(left, self.src), Some("self" | "cls"))
        {
            self.forward_external_assignment(left, right);
        }
    }

    /// Records module-level aliases and literal globals.
    pub(super) fn collect_top_level_assignment(&mut self, node: Node<'_>) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        if left.kind() == "attribute" {
            if is_python_ident_or_attr_chain(left) {
                self.forward_external_assignment(left, right);
            }
            return;
        }
        if left.kind() != "identifier" {
            return;
        }
        let Some(lhs_name) = self.forward_external_assignment(left, right) else {
            return;
        };
        let rhs_raw = self.src[right.byte_range()].trim();
        if right.kind() == "string" {
            let unquoted = strip_python_quotes(rhs_raw);
            let value = if is_python_bytes_literal(rhs_raw) {
                Literal::Bytes(unquoted.as_bytes().to_vec())
            } else {
                Literal::Str(unquoted.to_owned())
            };
            self.globals.push(Global {
                name: SymbolPath::new(&lhs_name),
                ty: None,
                value: Some(value),
                span: ts_node_span(node, self.file_sym),
                is_const: lhs_name.chars().all(|c| !c.is_ascii_lowercase()),
            });
        } else if right.kind() == "integer" {
            if let Some(parsed) = parse_int_literal(rhs_raw, IntSyntax::Python) {
                self.globals.push(Global {
                    name: SymbolPath::new(&lhs_name),
                    ty: None,
                    value: Some(Literal::Int(parsed)),
                    span: ts_node_span(node, self.file_sym),
                    is_const: lhs_name.chars().all(|c| !c.is_ascii_lowercase()),
                });
            }
        } else if let Some(bytes) = eval_const_bytes_initializer(right, self.src) {
            self.globals.push(Global {
                name: SymbolPath::new(&lhs_name),
                ty: None,
                value: Some(Literal::Bytes(bytes)),
                span: ts_node_span(node, self.file_sym),
                is_const: lhs_name.chars().all(|c| !c.is_ascii_lowercase()),
            });
        }
    }

    /// Records each visible binding, with a deduplicated module import table.
    pub(super) fn push_import(
        &mut self,
        path: String,
        alias: Option<String>,
        is_wildcard: bool,
        statement: Node<'a>,
    ) {
        let span = ts_node_span(statement, self.file_sym);
        if !is_wildcard {
            let local_key = alias
                .clone()
                .unwrap_or_else(|| path.rsplit('.').next().unwrap_or(&path).to_owned());
            if let Some(scope) = binding_scope(statement) {
                let parent = statement.parent();
                let unconditional = parent == Some(scope)
                    || parent.is_some_and(|block| {
                        block.kind() == "block" && block.parent() == Some(scope)
                    });
                self.bindings
                    .entry(local_key.clone())
                    .or_default()
                    .push(BindingSite {
                        path: path.clone(),
                        scope: scope.byte_range(),
                        unconditional,
                        end: statement.end_byte(),
                    });
            }
            if self
                .kb_hints
                .is_some_and(|h| h.is_selector_module_or_member(&path))
            {
                self.selector_mod_names.insert(local_key.clone());
            }
            if let Some(bindings) = &mut self.external_bindings {
                bindings.import(&path, &local_key, alias.is_none());
            }
        }
        if self
            .seen_imports
            .insert((path.clone(), alias.clone(), is_wildcard))
        {
            self.imports.push(Import {
                path: SymbolPath::new(path),
                alias,
                is_wildcard,
                span,
            });
        }
    }

    /// Returns `true` if `name` is explicitly imported by short name or alias in this module.
    pub(super) fn is_imported_short_name(&self, name: &str) -> bool {
        self.imports.iter().any(|imp| {
            if let Some(ref alias) = imp.alias {
                return alias == name;
            }
            !imp.is_wildcard && imp.path.as_str().rsplit('.').next() == Some(name)
        })
    }

    /// Derives the dotted Python module path (stripping leading `src/` and `.py`) for self-module calls.
    pub(super) fn module_dotted_name(&self) -> Option<String> {
        let path = self.file.as_str().trim_start_matches("./");
        let stripped = path.strip_prefix("src/").unwrap_or(path);
        let no_ext = stripped.strip_suffix(".py")?;
        let mod_path = no_ext.strip_suffix("/__init__").unwrap_or(no_ext);
        (!mod_path.is_empty()).then(|| mod_path.replace('/', "."))
    }

    /// Returns `true` if `name` is a locally defined wrapper shadowing a KB polymorphic key loader
    /// in this module that was not imported by short name.
    pub(super) fn is_local_only_function(&self, name: &str) -> bool {
        if !self
            .kb_hints
            .is_some_and(|h| h.polymorphic_loader_short_names.contains(name))
        {
            return false;
        }
        if !self.top_level_fn_defs.contains(name) {
            return false;
        }
        !self.is_imported_short_name(name)
    }

    /// Resolves a module- or class-level CST reference to an unrebound selector-module constructor
    /// as `(raw_in_scope_callee, canonical_digest_symbol)`.
    pub(super) fn resolve_unrebound_selector_module_ctor(
        &self,
        mut node: Node<'_>,
    ) -> Option<(String, String)> {
        while node.kind() == "parenthesized_expression" {
            let mut cur = node.walk();
            node = node
                .named_children(&mut cur)
                .find(|c| c.kind() != "comment")?;
        }
        let (owner, member) = match node.kind() {
            "attribute" => {
                let owner = node
                    .child_by_field_name("object")
                    .filter(|n| n.kind() == "identifier")?;
                let field = node.child_by_field_name("attribute")?;
                (owner, Some(self.src[field.byte_range()].trim()))
            }
            "identifier" => (node, None),
            _ => return None,
        };
        let hints = self.kb_hints?;
        let owner_name = self.src[owner.byte_range()].trim();
        if !hints.selector_modules.contains_key(owner_name)
            && !self.selector_mod_names.contains(owner_name)
        {
            return None;
        }
        if self.module_import_is_rebound(owner_name, node, false) {
            return None;
        }
        let path = self.visible_import(owner_name, node)?;
        let (sel_mod, selector) = hints.selector_member_of_import(path, member)?;
        if sel_mod.arg_factory_member.as_deref() == Some(selector)
            || self.member_may_be_replaced(&sel_mod.module, selector)
        {
            return None;
        }
        let canonical = format!("{}.{selector}", sel_mod.module);
        if !hints.is_member_factory(&canonical) {
            return None;
        }
        let raw_callee = normalize_callee_name(&self.src[node.byte_range()]);
        (!raw_callee.is_empty()).then_some((raw_callee, canonical))
    }

    /// Collects module-level selector-module lookup dicts and class-level hash/streaming field summaries.
    pub(super) fn collect_selector_module_dicts_and_class_summaries(
        &mut self,
        node: Node<'a>,
        class_prefix: Option<&str>,
    ) {
        match node.kind() {
            "function_definition" | "lambda" => return,
            "decorated_definition" => {
                if let Some(def) = node.child_by_field_name("definition") {
                    self.collect_selector_module_dicts_and_class_summaries(def, class_prefix);
                }
                return;
            }
            "class_definition" => {
                let Some(name_node) = node.child_by_field_name("name") else {
                    return;
                };
                let cls_name = self.src[name_node.byte_range()].trim();
                let full_cls = match class_prefix {
                    Some(p) => format!("{p}.{cls_name}"),
                    None => cls_name.to_owned(),
                };
                let mut summary = PythonClassSummary::default();
                if let Some(super_node) = node.child_by_field_name("superclasses") {
                    let mut scur = super_node.walk();
                    for schild in super_node.named_children(&mut scur) {
                        if matches!(
                            schild.kind(),
                            "comment" | "keyword_argument" | "dictionary_splat" | "list_splat"
                        ) {
                            continue;
                        }
                        let raw_super = normalize_callee_name(&self.src[schild.byte_range()]);
                        if !raw_super.is_empty() && raw_super != "object" {
                            summary.bases.push(raw_super);
                        }
                    }
                }
                if let Some(body) = node.child_by_field_name("body") {
                    if let Some(ext) = self.kb_hints.and_then(|h| h.extensions.as_ref()) {
                        ext.infer_fields(body, self.src, &mut summary.stream_fields);
                    }
                    self.collect_selector_module_class_body(body, &full_cls, &mut summary);
                }
                self.class_summaries.insert(full_cls, summary);
                return;
            }
            "assignment" if class_prefix.is_none() => {
                if let (Some(left), Some(mut right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    if left.kind() == "identifier" {
                        while right.kind() == "parenthesized_expression" {
                            let mut cur = right.walk();
                            let Some(inner) = right
                                .named_children(&mut cur)
                                .find(|c| c.kind() != "comment")
                            else {
                                break;
                            };
                            right = inner;
                        }
                        if right.kind() == "dictionary"
                            && self.dict_contains_selector_module_ctors(right, false)
                        {
                            let name = self.src[left.byte_range()].trim();
                            if !name.is_empty() {
                                self.selector_dicts.insert(name.to_owned());
                            }
                        }
                    }
                }
                return;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_selector_module_dicts_and_class_summaries(child, class_prefix);
        }
    }

    /// Returns `true` when `dict_node` maps entries directly (or via one nested descriptor dict)
    /// to unrebound selector-module constructors.
    pub(super) fn dict_contains_selector_module_ctors(
        &self,
        dict_node: Node<'a>,
        allow_nested: bool,
    ) -> bool {
        let mut cur = dict_node.walk();
        let mut has_pair = false;
        let mut saw_nested_selector = false;
        for entry in dict_node.named_children(&mut cur) {
            match entry.kind() {
                "comment" => {}
                "pair" => {
                    has_pair = true;
                    let Some(val) = entry.child_by_field_name("value") else {
                        return false;
                    };
                    if self.resolve_unrebound_selector_module_ctor(val).is_some() {
                        continue;
                    }
                    if allow_nested && val.kind() == "dictionary" {
                        let mut ncur = val.walk();
                        let inner_has_selector = val.named_children(&mut ncur).any(|sub| {
                            sub.kind() == "pair"
                                && sub.child_by_field_name("value").is_some_and(|sv| {
                                    self.resolve_unrebound_selector_module_ctor(sv).is_some()
                                })
                        });
                        if inner_has_selector {
                            saw_nested_selector = true;
                            continue;
                        }
                    }
                    return false;
                }
                _ => return false,
            }
        }
        has_pair && (!allow_nested || saw_nested_selector)
    }

    /// Recursively extracts class-attribute selector-module constructors and nested classes inside a class body.
    pub(super) fn collect_selector_module_class_body(
        &mut self,
        node: Node<'a>,
        full_cls: &str,
        summary: &mut PythonClassSummary,
    ) {
        match node.kind() {
            "function_definition" | "lambda" => return,
            "class_definition" => {
                self.collect_selector_module_dicts_and_class_summaries(node, Some(full_cls));
                return;
            }
            "decorated_definition" => {
                if let Some(def) = node.child_by_field_name("definition") {
                    if def.kind() == "class_definition" {
                        self.collect_selector_module_dicts_and_class_summaries(def, Some(full_cls));
                    }
                }
                return;
            }
            "assignment" => {
                if let (Some(left), Some(mut right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    if left.kind() == "identifier" {
                        while right.kind() == "parenthesized_expression" {
                            let mut pcur = right.walk();
                            let Some(inner) = right
                                .named_children(&mut pcur)
                                .find(|c| c.kind() != "comment")
                            else {
                                break;
                            };
                            right = inner;
                        }
                        let field_name = self.src[left.byte_range()].trim();
                        if !field_name.is_empty() {
                            if let Some(resolved) =
                                self.resolve_unrebound_selector_module_ctor(right)
                            {
                                summary
                                    .hash_fields
                                    .entry(field_name.to_owned())
                                    .or_default()
                                    .push(resolved);
                            } else if right.kind() == "dictionary" {
                                if self.dict_contains_selector_module_ctors(right, true) {
                                    summary.hash_dicts.insert(field_name.to_owned());
                                }
                                let slots = self.extract_callable_dict_slots(right);
                                if !slots.is_empty() {
                                    summary.callable_dicts.insert(field_name.to_owned(), slots);
                                }
                            }
                        }
                    }
                }
                return;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_selector_module_class_body(child, full_cls, summary);
        }
    }

    /// Resolves `raw_bases` into module-qualified candidates using imports and local class declarations.
    pub fn resolve_class_base_candidates(
        &self,
        raw_bases: &[String],
        include_raw_fallback: bool,
    ) -> Vec<String> {
        let mut out = Vec::new();
        for raw_base in raw_bases {
            if let Some(imp) = self.resolve_imported_name(raw_base) {
                let abs = resolve_relative_python_import(&self.module_path, self.is_init_pkg, &imp);
                if !out.contains(&abs) {
                    out.push(abs);
                }
            } else if self.class_summaries.contains_key(raw_base.as_str()) {
                let local_qual = qualify_python_class(&self.module_path, raw_base);
                if !out.contains(&local_qual) {
                    out.push(local_qual);
                }
            }
            if include_raw_fallback && !out.contains(raw_base) {
                out.push(raw_base.clone());
            }
        }
        out
    }

    pub(super) fn traverse_class_ancestors_bfs(
        &self,
        name: &str,
        include_self: bool,
    ) -> Vec<ClassView<'_>> {
        if let Some(index) = self.class_index {
            return index.ancestors(self, name, include_self);
        }
        if include_self {
            if let Some(summary) = self.class_summaries.get(name) {
                return vec![(
                    qualify_python_class(&self.module_path, name),
                    name.to_owned(),
                    summary,
                )];
            }
        }
        Vec::new()
    }

    pub(super) fn collect_descendant_and_self_summaries(
        &self,
        name: &str,
    ) -> Vec<&PythonClassSummary> {
        if let Some(index) = self.class_index {
            return index.descendants(self, name);
        }
        self.class_summaries.get(name).into_iter().collect()
    }

    /// Resolve a lexical import at the point of use, before qualifying a static call.
    pub(super) fn visible_reference(&self, name: &str, node: Node<'_>) -> Option<String> {
        let (head, tail) = name
            .split_once('.')
            .map_or((name, None), |(owner, attr)| (owner, Some(attr)));
        let path = self.visible_import(head, node)?;
        if self.kb_hints.is_some_and(|h| {
            h.required_modules.iter().any(|module| {
                path == module
                    || path
                        .strip_prefix(module.as_str())
                        .is_some_and(|suffix| suffix.starts_with('.'))
            })
        }) {
            return None;
        }
        let qualified = match tail {
            Some(attr) => format!("{path}.{attr}"),
            None => path.to_owned(),
        };
        // Workspace dispatch resolves application classes and functions from
        // their lexical bindings. Qualifying an alias here would require the
        // caller to have imported its defining module under that name as well.
        if self.class_index.is_some()
            && self.kb_hints.is_none_or(|h| {
                !h.known_symbols.contains(name) && !h.known_symbols.contains(&qualified)
            })
        {
            return None;
        }
        // An unaliased re-export can expose a modeled module under its original
        // name. Preserve that spelling when only it has a model. An unrelated
        // import renamed to the same identifier must keep its own qualified path.
        if path.rsplit('.').next() == Some(head)
            && self.kb_hints.is_some_and(|h| {
                h.known_symbols.contains(name) && !h.known_symbols.contains(&qualified)
            })
        {
            return None;
        }
        Some(qualified)
    }

    /// Resolves `expr` when it strictly forms a dotted identifier/attribute chain naming a
    /// KB-modeled non-operation or `ParameterDescriptor` callable (without nested calls/subscripts).
    pub(super) fn resolve_safe_kb_descriptor_callable(&self, expr: Node<'a>) -> Option<String> {
        self.resolve_safe_kb_descriptor_callable_inner(expr, false)
    }

    /// Resolves `expr` when it strictly forms a dotted identifier/attribute chain naming a
    /// safe KB callable; when `allow_non_hash_ops` is `true`, nested dictionary entries may
    /// include non-hash KB constructors (such as AEAD cipher classes alongside descriptors).
    pub(super) fn resolve_safe_kb_descriptor_callable_inner(
        &self,
        mut expr: Node<'a>,
        allow_non_hash_ops: bool,
    ) -> Option<String> {
        while expr.kind() == "parenthesized_expression" {
            let mut cur = expr.walk();
            expr = expr
                .named_children(&mut cur)
                .find(|c| c.kind() != "comment")?;
        }
        if !is_python_ident_or_attr_chain(expr) {
            return None;
        }
        let raw = normalize_callee_name(&self.src[expr.byte_range()]);
        if raw.is_empty() {
            return None;
        }
        let resolved = self.resolve_imported_name(&raw).unwrap_or(raw);
        let hints = self.kb_hints?;
        let is_non_factory_known = allow_non_hash_ops
            && hints.known_symbols.contains(&resolved)
            && !hints.is_member_factory(&resolved);
        let safe = hints.parameter_descriptor_symbols.contains(&resolved)
            || (hints.known_symbols.contains(&resolved)
                && !hints.symbol_ops.contains_key(&resolved))
            || is_non_factory_known;
        safe.then_some(resolved)
    }

    /// Extracts flat (`""`) and nested-subkey callable slots from a class-level dict literal
    /// when every value in a slot resolves to a safe KB descriptor/non-op symbol.
    pub(super) fn extract_callable_dict_slots(
        &self,
        dict_node: Node<'a>,
    ) -> BTreeMap<String, Vec<String>> {
        let mut flat: Vec<String> = Vec::new();
        let mut flat_invalid = false;
        let mut nested: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut nested_invalid: BTreeSet<String> = BTreeSet::new();
        let mut cur = dict_node.walk();
        for entry in dict_node.named_children(&mut cur) {
            if entry.kind() == "comment" {
                continue;
            }
            if entry.kind() != "pair" {
                return BTreeMap::new();
            }
            let Some(mut val) = entry.child_by_field_name("value") else {
                continue;
            };
            while val.kind() == "parenthesized_expression" {
                let mut vcur = val.walk();
                let Some(inner) = val
                    .named_children(&mut vcur)
                    .find(|c| c.kind() != "comment")
                else {
                    break;
                };
                val = inner;
            }
            if val.kind() == "dictionary" {
                flat_invalid = true;
                let mut ncur = val.walk();
                for sub in val.named_children(&mut ncur) {
                    if sub.kind() != "pair" {
                        continue;
                    }
                    let (Some(sk), Some(sv)) = (
                        sub.child_by_field_name("key"),
                        sub.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    if sk.kind() != "string" {
                        continue;
                    }
                    let sub_name = strip_python_quotes(self.src[sk.byte_range()].trim());
                    if sub_name.is_empty() || nested_invalid.contains(sub_name) {
                        continue;
                    }
                    if let Some(sym) = self.resolve_safe_kb_descriptor_callable_inner(sv, true) {
                        let list = nested.entry(sub_name.to_owned()).or_default();
                        if !list.contains(&sym) {
                            list.push(sym);
                        }
                    } else {
                        nested_invalid.insert(sub_name.to_owned());
                        nested.remove(sub_name);
                    }
                }
            } else if !flat_invalid {
                if let Some(sym) = self.resolve_safe_kb_descriptor_callable(val) {
                    if !flat.contains(&sym) {
                        flat.push(sym);
                    }
                } else {
                    flat_invalid = true;
                    flat.clear();
                }
            }
        }
        let mut out = BTreeMap::new();
        if !flat_invalid && !flat.is_empty() {
            out.insert(String::new(), flat);
        }
        for (k, v) in nested {
            if !nested_invalid.contains(&k) && !v.is_empty() {
                out.insert(k, v);
            }
        }
        out
    }

    /// Resolves effective `self.<field>` factory references across `cls_name`, its subclasses, and ancestors.
    pub(super) fn resolve_class_hash_fields(&self, cls_name: &str) -> BTreeMap<String, FactoryRef> {
        let mut per_field: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for summary in self.collect_descendant_and_self_summaries(cls_name) {
            for (field, entries) in &summary.hash_fields {
                let slot = per_field.entry(field.clone()).or_default();
                for item in entries {
                    if !slot.contains(item) {
                        slot.push(item.clone());
                    }
                }
            }
        }
        for (_, _, summary) in self.traverse_class_ancestors_bfs(cls_name, false) {
            for (field, entries) in &summary.hash_fields {
                let slot = per_field.entry(field.clone()).or_default();
                if slot.is_empty() {
                    for item in entries {
                        if !slot.contains(item) {
                            slot.push(item.clone());
                        }
                    }
                }
            }
        }
        per_field
            .into_iter()
            .filter_map(|(field, entries)| merge_factory_refs(&entries).map(|kind| (field, kind)))
            .collect()
    }

    /// Resolves unambiguous `self.<field>` streaming cipher role (`Encryptor` vs `Decryptor`) on `cls_name`.
    pub fn resolve_class_stream_fields(&self, cls_name: &str) -> BTreeMap<String, String> {
        let mut acc: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut absorb = |summary: &PythonClassSummary| {
            for (field, ty) in &summary.stream_fields {
                match acc.get_mut(field) {
                    None => {
                        acc.insert(field.clone(), Some(ty.clone()));
                    }
                    Some(Some(prev)) if prev == ty => {}
                    Some(slot) => {
                        *slot = None;
                    }
                }
            }
        };
        for summary in self.collect_descendant_and_self_summaries(cls_name) {
            absorb(summary);
        }
        for (_, _, summary) in self.traverse_class_ancestors_bfs(cls_name, false) {
            absorb(summary);
        }
        acc.into_iter()
            .filter_map(|(field, ty_opt)| ty_opt.map(|ty| (field, ty)))
            .collect()
    }

    /// Resolves effective `self.<dict>` hash-factory dict field names across `cls_name`, its subclasses, and ancestors.
    pub(super) fn resolve_class_hash_dicts(&self, cls_name: &str) -> BTreeSet<String> {
        let mut dicts = BTreeSet::new();
        for summary in self.collect_descendant_and_self_summaries(cls_name) {
            dicts.extend(summary.hash_dicts.iter().cloned());
        }
        for (_, _, summary) in self.traverse_class_ancestors_bfs(cls_name, false) {
            dicts.extend(summary.hash_dicts.iter().cloned());
        }
        dicts
    }

    /// Resolves class-level descriptor callable dict slots across `cls_name` and ancestors.
    pub(super) fn resolve_class_callable_dicts(
        &self,
        cls_name: &str,
    ) -> BTreeMap<String, BTreeMap<String, Vec<String>>> {
        let mut out: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
        for (_, _, summary) in self.traverse_class_ancestors_bfs(cls_name, true) {
            for (dict_name, slots) in &summary.callable_dicts {
                out.entry(dict_name.clone())
                    .or_insert_with(|| slots.clone());
            }
        }
        out
    }

    /// Looks up a class-level callable descriptor dict (`Cls._cipher_info`) across local and indexed classes.
    pub fn resolve_external_class_callable_dict(
        &self,
        obj_ident: &str,
        field_name: &str,
    ) -> Option<&BTreeMap<String, Vec<String>>> {
        self.traverse_class_ancestors_bfs(obj_ident, true)
            .into_iter()
            .find_map(|(_, _, summary)| summary.callable_dicts.get(field_name))
    }

    /// Returns `true` when `obj_ident.<field_name>` resolves to a hash lookup dictionary in local or indexed classes.
    pub(super) fn external_class_has_hash_dict(&self, obj_ident: &str, field_name: &str) -> bool {
        self.traverse_class_ancestors_bfs(obj_ident, true)
            .into_iter()
            .any(|(_, _, summary)| summary.hash_dicts.contains(field_name))
    }

    /// Resolves accumulated non-primitive `self.<field>` candidate types across `cls_name` and ancestors.
    pub(super) fn resolve_class_type_fields(
        &self,
        cls_name: &str,
    ) -> BTreeMap<String, Vec<String>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (visit_key, local_key, _) in self.traverse_class_ancestors_bfs(cls_name, true) {
            let fields = self
                .class_type_fields
                .get(&local_key)
                .or_else(|| self.class_type_fields.get(&visit_key));
            if let Some(fields) = fields {
                for (field, tys) in fields {
                    let slot = out.entry(field.clone()).or_default();
                    for ty in tys {
                        if !slot.contains(ty) {
                            slot.push(ty.clone());
                        }
                    }
                }
            }
        }
        out
    }

    /// Collects `self.<field>` names assigned polymorphic/untyped values across `cls_name` and ancestors.
    pub fn resolve_class_untyped_fields(&self, cls_name: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (visit_key, local_key, _) in self.traverse_class_ancestors_bfs(cls_name, true) {
            if let Some(fields) = self
                .class_untyped_fields
                .get(&local_key)
                .or_else(|| self.class_untyped_fields.get(&visit_key))
            {
                out.extend(fields.iter().cloned());
            }
        }
        out
    }

    /// Resolves a written Python type or superclass reference against module imports and local classes.
    ///
    /// Returns `(canonical_type_ref, resolved)`.
    pub(super) fn resolve_supertype_ref(&self, raw_ty: &str) -> (TypeRef, bool) {
        let base = raw_ty
            .split('[')
            .next()
            .unwrap_or(raw_ty)
            .split('(')
            .next()
            .unwrap_or(raw_ty)
            .trim();
        if base.is_empty() {
            return (TypeRef::new(raw_ty.trim()), false);
        }
        if matches!(
            base,
            "object"
                | "Exception"
                | "BaseException"
                | "ValueError"
                | "TypeError"
                | "RuntimeError"
                | "KeyError"
                | "OSError"
                | "IOError"
                | "ABC"
                | "abc.ABC"
                | "Enum"
                | "IntEnum"
                | "StrEnum"
                | "Flag"
                | "IntFlag"
                | "enum.Enum"
                | "enum.IntEnum"
                | "enum.Flag"
                | "enum.IntFlag"
                | "Protocol"
                | "typing.Protocol"
                | "Generic"
                | "typing.Generic"
                | "NamedTuple"
                | "typing.NamedTuple"
                | "TypedDict"
                | "typing.TypedDict"
        ) {
            return (TypeRef::new(base), true);
        }
        if self.top_level_class_defs.contains(base) {
            return (TypeRef::new(base), true);
        }
        if let Some(resolved) = self.resolve_imported_name(base) {
            return (TypeRef::new(resolved), true);
        }
        (TypeRef::new(base), false)
    }

    /// Resolves a written Python identifier or dotted reference against non-wildcard module imports.
    pub fn resolve_imported_name(&self, name: &str) -> Option<String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        for imp in &self.imports {
            if imp.is_wildcard {
                continue;
            }
            let imp_path = imp.path.as_str();
            let local_name = imp
                .alias
                .as_deref()
                .unwrap_or_else(|| imp_path.rsplit('.').next().unwrap_or(imp_path));
            if trimmed == local_name {
                return Some(imp_path.to_owned());
            }
            if let Some((head, tail)) = trimmed.split_once('.') {
                if head == local_name {
                    return Some(format!("{imp_path}.{tail}"));
                }
            }
        }
        None
    }

    /// Records a module-level or `if TYPE_CHECKING:` type alias (`Alias = T1 | T2`) when RHS is a type expression.
    pub(super) fn collect_top_level_type_alias(&mut self, node: Node<'_>) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        if left.kind() != "identifier" {
            return;
        }
        let lhs = self.src[left.byte_range()].trim();
        if lhs.is_empty() {
            return;
        }
        if !is_type_expr_node(right, self.src) {
            self.type_aliases.insert(lhs.to_owned(), None);
            return;
        }
        let rhs = normalize_type_expr(&self.src[right.byte_range()]);
        if rhs.is_empty() {
            return;
        }
        match self.type_aliases.get_mut(lhs) {
            Some(None) => {}
            Some(Some(prev)) => {
                if prev != &rhs {
                    *prev = format!("{prev} | {rhs}");
                }
            }
            None => {
                self.type_aliases.insert(lhs.to_owned(), Some(rhs));
            }
        }
    }

    /// Records a PEP 695 `type Alias = T1 | T2` statement into `self.type_aliases`.
    pub(super) fn collect_type_alias_statement(&mut self, node: Node<'_>) {
        let mut cur = node.walk();
        let children: Vec<Node<'_>> = node
            .named_children(&mut cur)
            .filter(|c| c.kind() != "comment")
            .collect();
        let Some(lhs_node) = node
            .child_by_field_name("left")
            .or_else(|| children.first().copied())
        else {
            return;
        };
        let Some(rhs_node) = node
            .child_by_field_name("right")
            .or_else(|| children.last().copied())
        else {
            return;
        };
        if lhs_node == rhs_node {
            return;
        }
        let lhs = self.src[lhs_node.byte_range()]
            .split('[')
            .next()
            .unwrap_or("")
            .trim();
        if !lhs.is_empty() && is_type_expr_node(rhs_node, self.src) {
            let rhs = normalize_type_expr(&self.src[rhs_node.byte_range()]);
            if !rhs.is_empty() {
                self.type_aliases.insert(lhs.to_owned(), Some(rhs));
            }
        }
    }

    /// Resolves a written Python type annotation or alias union into deduplicated canonical member types.
    pub(super) fn resolve_type_union(&self, raw: &str) -> Vec<String> {
        let mut visited = BTreeSet::new();
        let mut out = Vec::new();
        self.expand_type_expr_str(raw, &mut visited, &mut out);
        out
    }

    /// Recursively expands union syntax (`A | B`, `Union[A, B]`, `Optional[A]`) and file-level type aliases.
    pub(super) fn expand_type_expr_str(
        &self,
        raw: &str,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        let expr = strip_outer_parens(raw.trim());
        let expr = strip_matching_quotes(expr).trim();
        if expr.is_empty() || expr == "None" {
            return;
        }
        let union_parts = split_top_level_delim(expr, '|');
        if union_parts.len() > 1 {
            for part in union_parts {
                self.expand_type_expr_str(part, visited, out);
            }
            return;
        }
        if let Some((head, inner)) = split_generic_wrapper(expr) {
            let head_short = head.rsplit('.').next().unwrap_or(head);
            match head_short {
                "Union" | "Optional" => {
                    for part in split_top_level_delim(inner, ',') {
                        self.expand_type_expr_str(part, visited, out);
                    }
                    return;
                }
                "Annotated" | "ClassVar" | "Final" => {
                    if let Some(first) = split_top_level_delim(inner, ',').into_iter().next() {
                        self.expand_type_expr_str(first, visited, out);
                    }
                    return;
                }
                _ => {
                    self.expand_type_expr_str(head, visited, out);
                    return;
                }
            }
        }
        if let Some(Some(alias_rhs)) = self.type_aliases.get(expr) {
            if visited.insert(expr.to_owned()) {
                self.expand_type_expr_str(alias_rhs, visited, out);
                visited.remove(expr);
                return;
            }
        }
        let resolved = self
            .resolve_imported_name(expr)
            .unwrap_or_else(|| expr.to_owned());
        if !resolved.is_empty() && !out.contains(&resolved) {
            out.push(resolved);
        }
    }

    /// Pre-collects explicit non-nullable return type annotations for top-level functions and class methods.
    pub(super) fn collect_fn_return_types(&mut self, node: Node<'a>, class_prefix: Option<&str>) {
        match node.kind() {
            "function_definition" => {
                let Some(name_node) = node.child_by_field_name("name") else {
                    return;
                };
                let name = self.src[name_node.byte_range()].trim();
                if name.is_empty() {
                    return;
                }
                let fn_sym = match class_prefix {
                    Some(cls) => format!("{cls}.{name}"),
                    None => name.to_owned(),
                };
                if let Some(rt_node) = node.child_by_field_name("return_type") {
                    let raw = normalize_type_expr(&self.src[rt_node.byte_range()]);
                    if !raw.is_empty()
                        && !raw.contains("Optional[")
                        && !split_top_level_delim(&raw, '|')
                            .into_iter()
                            .any(|p| p.trim() == "None")
                    {
                        let non_prim = filter_non_primitive_types(&self.resolve_type_union(&raw));
                        if !non_prim.is_empty() {
                            self.fn_return_types.insert(fn_sym, non_prim);
                        }
                    }
                }
                return;
            }
            "decorated_definition" => {
                if let Some(def) = node.child_by_field_name("definition") {
                    self.collect_fn_return_types(def, class_prefix);
                }
                return;
            }
            "class_definition" => {
                let Some(name_node) = node.child_by_field_name("name") else {
                    return;
                };
                let cls_name = self.src[name_node.byte_range()].trim();
                let full_cls = match class_prefix {
                    Some(p) => format!("{p}.{cls_name}"),
                    None => cls_name.to_owned(),
                };
                if let Some(body) = node.child_by_field_name("body") {
                    let mut cur = body.walk();
                    for child in body.named_children(&mut cur) {
                        self.collect_fn_return_types(child, Some(&full_cls));
                    }
                }
                return;
            }
            "module" | "block" | "if_statement" | "elif_clause" | "else_clause"
            | "try_statement" | "except_clause" | "finally_clause" => {}
            _ => return,
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_fn_return_types(child, class_prefix);
        }
    }

    /// Extracts the normalized callee or identifier name from a Python `decorator` CST node.
    pub(super) fn decorator_name(&self, dec_node: Node<'_>) -> Option<String> {
        let mut cursor = dec_node.walk();
        let expr = dec_node
            .named_children(&mut cursor)
            .find(|c| c.kind() != "comment")?;
        let raw = match expr.kind() {
            "call" => expr
                .child_by_field_name("function")
                .map(|f| &self.src[f.byte_range()])
                .unwrap_or(&self.src[expr.byte_range()]),
            _ => &self.src[expr.byte_range()],
        };
        let name = normalize_callee_name(raw);
        (!name.is_empty()).then_some(name)
    }

    /// Lowers a top-level or class-level CST node.
    pub(super) fn lower_node(
        &mut self,
        node: Node<'a>,
        class_prefix: Option<&str>,
    ) -> Result<Option<(String, FuncIdx)>, FrontendError> {
        match node.kind() {
            "module" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    let _ = self.lower_node(child, class_prefix)?;
                }
                Ok(None)
            }
            "decorated_definition" => {
                let mut cursor = node.walk();
                let mut has_staticmethod = false;
                let mut has_classmethod = false;
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "decorator" {
                        if class_prefix.is_none() {
                            self.top_level_stmts.push(child);
                        } else if let Some(dec_name) = self.decorator_name(child) {
                            match dec_name.as_str() {
                                "staticmethod" | "builtins.staticmethod" => has_staticmethod = true,
                                "classmethod" | "builtins.classmethod" => has_classmethod = true,
                                _ => {}
                            }
                        }
                    }
                }
                if let Some(def) = node.child_by_field_name("definition") {
                    if def.kind() == "function_definition" {
                        let method_kind = if class_prefix.is_none() {
                            CallableMethodKind::FreeFunction
                        } else if has_staticmethod {
                            CallableMethodKind::StaticMethod
                        } else if has_classmethod {
                            CallableMethodKind::ClassMethod
                        } else {
                            CallableMethodKind::InstanceMethod
                        };
                        let method_pair = self.lower_function(def, class_prefix, method_kind)?;
                        return Ok(Some(method_pair));
                    }
                    return self.lower_node(def, class_prefix);
                }
                Ok(None)
            }
            "function_definition" => {
                let method_kind = if class_prefix.is_some() {
                    CallableMethodKind::InstanceMethod
                } else {
                    CallableMethodKind::FreeFunction
                };
                let method_pair = self.lower_function(node, class_prefix, method_kind)?;
                Ok(Some(method_pair))
            }
            "class_definition" => {
                self.lower_class(node, class_prefix)?;
                Ok(None)
            }
            "import_statement" | "import_from_statement" => Ok(None),
            _ => {
                if class_prefix.is_none() {
                    self.top_level_stmts.push(node);
                }
                Ok(None)
            }
        }
    }

    /// Extracts module imports from an `import_statement` node.
    pub(super) fn lower_import_stmt(&mut self, node: Node<'a>) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "dotted_name" => {
                    let path = self.src[child.byte_range()].trim();
                    if !path.is_empty() {
                        self.push_import(path.to_owned(), None, false, node);
                    }
                }
                "aliased_import" => {
                    let name = child
                        .child_by_field_name("name")
                        .map(|n| self.src[n.byte_range()].trim().to_owned());
                    let alias = child
                        .child_by_field_name("alias")
                        .map(|a| self.src[a.byte_range()].trim().to_owned());
                    if let Some(p) = name.filter(|s| !s.is_empty()) {
                        self.push_import(p, alias, false, node);
                    }
                }
                _ => {}
            }
        }
    }

    /// Extracts symbol imports from an `import_from_statement` node.
    pub(super) fn lower_import_from_stmt(&mut self, node: Node<'a>) {
        let module_name = node
            .child_by_field_name("module_name")
            .map(|n| self.src[n.byte_range()].trim().to_owned())
            .unwrap_or_default();
        if module_name.is_empty() {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if Some(child) == node.child_by_field_name("module_name") {
                continue;
            }
            match child.kind() {
                "wildcard_import" => {
                    let path = if module_name.starts_with('.') {
                        let resolved = resolve_relative_python_import(
                            &self.module_path,
                            self.is_init_pkg,
                            &module_name,
                        );
                        if resolved.is_empty() {
                            module_name.clone()
                        } else {
                            resolved
                        }
                    } else {
                        module_name.clone()
                    };
                    self.push_import(path, None, true, node);
                }
                "dotted_name" | "identifier" => {
                    let item = self.src[child.byte_range()].trim();
                    if !item.is_empty() {
                        let raw_path = if module_name.ends_with('.') {
                            format!("{module_name}{item}")
                        } else {
                            format!("{module_name}.{item}")
                        };
                        let path = if raw_path.starts_with('.') {
                            resolve_relative_python_import(
                                &self.module_path,
                                self.is_init_pkg,
                                &raw_path,
                            )
                        } else {
                            raw_path
                        };
                        self.push_import(path, None, false, node);
                    }
                }
                "aliased_import" => {
                    let name = child
                        .child_by_field_name("name")
                        .map(|n| self.src[n.byte_range()].trim().to_owned());
                    let alias = child
                        .child_by_field_name("alias")
                        .map(|a| self.src[a.byte_range()].trim().to_owned());
                    if let Some(item) = name.filter(|s| !s.is_empty()) {
                        let raw_path = if module_name.ends_with('.') {
                            format!("{module_name}{item}")
                        } else {
                            format!("{module_name}.{item}")
                        };
                        let path = if raw_path.starts_with('.') {
                            resolve_relative_python_import(
                                &self.module_path,
                                self.is_init_pkg,
                                &raw_path,
                            )
                        } else {
                            raw_path
                        };
                        self.push_import(path, alias, false, node);
                    }
                }
                _ => {}
            }
        }
    }

    /// Lowers a `class_definition` node, lowering its methods, nested classes, class-level initializer
    /// statements, and recording a [`TypeDecl`] in `self.types`.
    pub(super) fn lower_class(
        &mut self,
        node: Node<'a>,
        parent_prefix: Option<&str>,
    ) -> Result<(), FrontendError> {
        let Some(name_node) = node.child_by_field_name("name") else {
            return Ok(());
        };
        let cls_name = self.src[name_node.byte_range()].trim();
        let full_cls = match parent_prefix {
            Some(p) => format!("{p}.{cls_name}"),
            None => cls_name.to_owned(),
        };

        let mut supertypes = Vec::new();
        let mut supertypes_resolved = true;
        if let Some(super_node) = node.child_by_field_name("superclasses") {
            let mut scur = super_node.walk();
            for schild in super_node.named_children(&mut scur) {
                if matches!(
                    schild.kind(),
                    "comment" | "keyword_argument" | "dictionary_splat" | "list_splat"
                ) {
                    continue;
                }
                let raw_super = self.src[schild.byte_range()].trim();
                if raw_super.is_empty() {
                    continue;
                }
                let (ty_ref, resolved) = self.resolve_supertype_ref(raw_super);
                if ty_ref.as_str() != "object" {
                    supertypes.push(ty_ref);
                    if !resolved {
                        supertypes_resolved = false;
                    }
                }
            }
        }

        let fn_base = self.functions.len();
        let ty_base = self.types.len();
        let (methods, method_fidxs) = match node.child_by_field_name("body") {
            Some(body) => {
                self.lower_class_body_fixpoint(node, body, &full_cls, fn_base, ty_base)?
            }
            None => (Vec::new(), Vec::new()),
        };
        let fields = self.collect_unambiguous_class_fields(&method_fidxs);

        if !supertypes.is_empty() || !methods.is_empty() || !fields.is_empty() {
            self.types.push(TypeDecl {
                name: TypeRef::new(full_cls),
                supertypes,
                supertypes_resolved,
                methods,
                fields,
                span: ts_node_span(node, self.file_sym),
            });
        }
        Ok(())
    }

    /// Lowers a class body's methods, nested classes, and class-level initializer statements to a
    /// bounded three-pass fixpoint over inferred field types and method return types.
    fn lower_class_body_fixpoint(
        &mut self,
        node: Node<'a>,
        body: Node<'a>,
        full_cls: &str,
        fn_base: usize,
        ty_base: usize,
    ) -> Result<(Vec<TypeMethod>, Vec<FuncIdx>), FrontendError> {
        let mut methods = Vec::new();
        let mut method_fidxs = Vec::new();
        let mut cursor = body.walk();
        let mut method_nodes = Vec::new();
        let mut class_stmts = Vec::new();
        for child in body.named_children(&mut cursor) {
            match child.kind() {
                "function_definition" | "decorated_definition" | "class_definition" => {
                    method_nodes.push(child);
                }
                _ => {
                    class_stmts.push(child);
                }
            }
        }
        let init_returns_snapshot = self.fn_return_types.clone();
        for _pass in 0..3 {
            let prev_fields = self.class_type_fields.get(full_cls).cloned();
            let prev_returns = self.fn_return_types.clone();
            self.functions.truncate(fn_base);
            self.types.truncate(ty_base);
            methods.clear();
            method_fidxs.clear();
            for &child in &method_nodes {
                if let Some((mname, fidx)) = self.lower_node(child, Some(full_cls))? {
                    methods.push(TypeMethod {
                        name: mname,
                        func: fidx,
                    });
                    method_fidxs.push(fidx);
                }
            }
            if !class_stmts.is_empty() {
                let (init_fn, init_summary) = self.lower_stmt_list(
                    &format!("{full_cls}.<class_init>"),
                    Some(full_cls),
                    ts_node_span(node, self.file_sym),
                    &class_stmts,
                    &[],
                    CallableMethodKind::FreeFunction,
                    None,
                )?;
                let init_fidx = self.functions.push(init_fn);
                if !init_summary.field_stores.is_empty() {
                    self.func_field_stores
                        .insert(init_fidx, init_summary.field_stores);
                }
                method_fidxs.push(init_fidx);
            }

            let mut next_fields: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for &fidx in &method_fidxs {
                if let Some(stores) = self.func_field_stores.get(&fidx) {
                    for (fname, fty_opt) in stores {
                        if let Some(ty) = fty_opt {
                            let slot = next_fields.entry(fname.clone()).or_default();
                            if !slot.contains(ty) {
                                slot.push(ty.clone());
                            }
                        }
                    }
                }
            }
            // Merge field type sets stored directly in FnLowerCtx during this pass.
            if let Some(existing) = self.class_type_fields.get(full_cls) {
                for (fname, tys) in existing {
                    let slot = next_fields.entry(fname.clone()).or_default();
                    for ty in tys {
                        if !slot.contains(ty) {
                            slot.push(ty.clone());
                        }
                    }
                }
            }
            let fields_changed =
                !next_fields.is_empty() && prev_fields.as_ref() != Some(&next_fields);
            let returns_changed = self.fn_return_types != prev_returns
                || (_pass == 0 && self.fn_return_types != init_returns_snapshot);
            if !next_fields.is_empty() {
                self.class_type_fields
                    .insert(full_cls.to_owned(), next_fields);
            }
            if !fields_changed && !returns_changed {
                break;
            }
        }
        Ok((methods, method_fidxs))
    }

    /// Consolidates per-function field stores into unambiguous [`TypeField`] declarations.
    fn collect_unambiguous_class_fields(&self, method_fidxs: &[FuncIdx]) -> Vec<TypeField> {
        let mut field_acc: BTreeMap<String, Option<String>> = BTreeMap::new();
        for fidx in method_fidxs {
            if let Some(stores) = self.func_field_stores.get(fidx) {
                for (fname, fty_opt) in stores {
                    match (field_acc.get(fname), fty_opt) {
                        (_, None) => {
                            field_acc.insert(fname.clone(), None);
                        }
                        (Some(None), _) => {}
                        (Some(Some(prev)), Some(next)) => {
                            if prev != next {
                                field_acc.insert(fname.clone(), None);
                            }
                        }
                        (None, Some(next)) => {
                            field_acc.insert(fname.clone(), Some(next.clone()));
                        }
                    }
                }
            }
        }
        field_acc
            .into_iter()
            .filter_map(|(name, ty_opt)| {
                let ty = ty_opt?;
                let is_private = name.starts_with('_');
                Some(TypeField {
                    name,
                    ty: TypeRef::new(ty),
                    is_private,
                })
            })
            .collect()
    }

    /// Extracts formal parameters from a function's `parameters` CST node along with each
    /// parameter's Python 3 binding kind, 0-based positional slot, and any stripped leading
    /// implicit receiver (`self` or `cls`) when `strip_implicit_receiver` is `true`.
    pub(super) fn extract_formal_params(
        &self,
        params_node: Node<'a>,
        strip_implicit_receiver: bool,
    ) -> (Vec<ExtractedPythonParam<'a>>, Option<String>) {
        let mut out: Vec<ExtractedPythonParam<'a>> = Vec::new();
        let mut in_kw_only = false;
        let mut seen_dict_splat = false;
        let mut next_pos_slot: usize = 0;
        let mut at_first_param = true;
        let mut stripped_receiver: Option<String> = None;
        let mut cursor = params_node.walk();
        for child in params_node.named_children(&mut cursor) {
            if child.kind() == "comment" {
                continue;
            }
            let is_first_param = at_first_param;
            at_first_param = false;
            let pspan = ts_node_span(child, self.file_sym);
            match child.kind() {
                "positional_separator" => {
                    if !in_kw_only && !seen_dict_splat {
                        for param in &mut out {
                            if param.kind == ParamKind::PositionalOrKeyword {
                                param.kind = ParamKind::PositionalOnly;
                            }
                        }
                    }
                }
                "keyword_separator" | "list_splat_pattern" => {
                    in_kw_only = true;
                }
                "dictionary_splat_pattern" => {
                    seen_dict_splat = true;
                    in_kw_only = true;
                }
                "identifier" => {
                    let pname = self.src[child.byte_range()].trim();
                    if !pname.is_empty() {
                        if strip_implicit_receiver
                            && is_first_param
                            && !in_kw_only
                            && matches!(pname, "self" | "cls")
                        {
                            stripped_receiver = Some(pname.to_owned());
                            continue;
                        }
                        let (kind, pos_slot) = if in_kw_only {
                            (ParamKind::KeywordOnly, None)
                        } else {
                            let slot = next_pos_slot;
                            next_pos_slot += 1;
                            (ParamKind::PositionalOrKeyword, Some(slot))
                        };
                        out.push(ExtractedPythonParam {
                            name: pname.to_owned(),
                            ty: None,
                            type_union: Vec::new(),
                            default_expr: None,
                            span: pspan,
                            kind,
                            pos_slot,
                        });
                    }
                }
                "typed_parameter" | "default_parameter" | "typed_default_parameter" => {
                    match self.classify_complex_param(
                        child,
                        strip_implicit_receiver,
                        is_first_param,
                        in_kw_only,
                    ) {
                        ComplexParamOutcome::ListSplat => in_kw_only = true,
                        ComplexParamOutcome::DictSplat => {
                            seen_dict_splat = true;
                            in_kw_only = true;
                        }
                        ComplexParamOutcome::TuplePattern => {
                            if !in_kw_only {
                                next_pos_slot += 1;
                            }
                        }
                        ComplexParamOutcome::ImplicitReceiver(recv) => {
                            stripped_receiver = Some(recv);
                        }
                        ComplexParamOutcome::Named {
                            name,
                            ty,
                            type_union,
                            default_expr,
                        } => {
                            let (kind, pos_slot) = if in_kw_only {
                                (ParamKind::KeywordOnly, None)
                            } else {
                                let slot = next_pos_slot;
                                next_pos_slot += 1;
                                (ParamKind::PositionalOrKeyword, Some(slot))
                            };
                            out.push(ExtractedPythonParam {
                                name,
                                ty,
                                type_union,
                                default_expr,
                                span: pspan,
                                kind,
                                pos_slot,
                            });
                        }
                        ComplexParamOutcome::Skip => {}
                    }
                }
                "tuple_pattern" if !in_kw_only => {
                    next_pos_slot += 1;
                }
                _ => {}
            }
        }
        (out, stripped_receiver)
    }

    /// Classifies a `typed_parameter`, `default_parameter`, or `typed_default_parameter` CST node
    /// into splat markers, tuple unpacking, an implicit receiver, or a named formal parameter.
    fn classify_complex_param(
        &self,
        child: Node<'a>,
        strip_implicit_receiver: bool,
        is_first_param: bool,
        in_kw_only: bool,
    ) -> ComplexParamOutcome<'a> {
        let mut has_list_splat = false;
        let mut has_dict_splat = false;
        let mut has_tuple_pattern = false;
        let mut ccur = child.walk();
        for sub in child.named_children(&mut ccur) {
            match sub.kind() {
                "list_splat_pattern" => has_list_splat = true,
                "dictionary_splat_pattern" => has_dict_splat = true,
                "tuple_pattern" => has_tuple_pattern = true,
                _ => {}
            }
        }
        if has_list_splat {
            return ComplexParamOutcome::ListSplat;
        }
        if has_dict_splat {
            return ComplexParamOutcome::DictSplat;
        }
        let name_node_opt = child.child_by_field_name("name").or_else(|| {
            let mut ncur = child.walk();
            let found = child
                .named_children(&mut ncur)
                .find(|n| n.kind() == "identifier");
            found
        });
        let Some(nnode) = name_node_opt else {
            return if has_tuple_pattern {
                ComplexParamOutcome::TuplePattern
            } else {
                ComplexParamOutcome::Skip
            };
        };
        if nnode.kind() == "tuple_pattern" || has_tuple_pattern {
            return ComplexParamOutcome::TuplePattern;
        }
        let pname = self.src[nnode.byte_range()].trim();
        if pname.is_empty() {
            return ComplexParamOutcome::Skip;
        }
        if strip_implicit_receiver
            && is_first_param
            && !in_kw_only
            && matches!(pname, "self" | "cls")
        {
            return ComplexParamOutcome::ImplicitReceiver(pname.to_owned());
        }
        let raw_ty_opt = child
            .child_by_field_name("type")
            .map(|tn| self.src[tn.byte_range()].trim())
            .filter(|s| !s.is_empty());
        let (ty, type_union) = match raw_ty_opt {
            Some(raw) => {
                let resolved = self.resolve_type_union(raw);
                let non_prim = filter_non_primitive_types(&resolved);
                if non_prim.len() == 1 {
                    (Some(TypeRef::new(&non_prim[0])), non_prim)
                } else if !non_prim.is_empty() {
                    (Some(TypeRef::new(raw)), non_prim)
                } else {
                    (Some(TypeRef::new(raw)), resolved)
                }
            }
            None => (None, Vec::new()),
        };
        let default_expr = child
            .child_by_field_name("value")
            .filter(|def_node| python_node_contains_kind(*def_node, "call"));
        ComplexParamOutcome::Named {
            name: pname.to_owned(),
            ty,
            type_union,
            default_expr,
        }
    }

    /// Lowers a `function_definition` node into a `qIR` [`Function`] and returns its short name and [`FuncIdx`].
    pub(super) fn lower_function(
        &mut self,
        node: Node<'a>,
        class_prefix: Option<&str>,
        method_kind: CallableMethodKind,
    ) -> Result<(String, FuncIdx), FrontendError> {
        let name_node = node
            .child_by_field_name("name")
            .ok_or_else(|| FrontendError::Parse {
                file: self.file.as_str().to_owned(),
                reason: "function missing name".to_owned(),
            })?;
        let name = self.src[name_node.byte_range()].trim();
        let fn_sym = match class_prefix {
            Some(cls) => format!("{cls}.{name}"),
            None => name.to_owned(),
        };

        let strip_implicit_receiver = matches!(
            method_kind,
            CallableMethodKind::InstanceMethod | CallableMethodKind::ClassMethod
        );
        let params_opt = node.child_by_field_name("parameters");
        let (formal_params, stripped_receiver) = params_opt
            .map(|p| self.extract_formal_params(p, strip_implicit_receiver))
            .unwrap_or_else(|| (Vec::new(), None));

        let body = node
            .child_by_field_name("body")
            .ok_or_else(|| FrontendError::Parse {
                file: self.file.as_str().to_owned(),
                reason: "function missing body".to_owned(),
            })?;

        let return_ty = node
            .child_by_field_name("return_type")
            .map(|rt| TypeRef::new(self.src[rt.byte_range()].trim()));

        let mut cursor = body.walk();
        let stmts: Vec<Node<'a>> = body.named_children(&mut cursor).collect();
        let (mut func, field_summary) = self.lower_stmt_list(
            &fn_sym,
            class_prefix,
            ts_node_span(node, self.file_sym),
            &stmts,
            &formal_params,
            method_kind,
            stripped_receiver.as_deref(),
        )?;
        if let Some(cls) = class_prefix {
            if !field_summary.field_type_sets.is_empty() {
                let cls_slot = self.class_type_fields.entry(cls.to_owned()).or_default();
                for (fname, tys) in field_summary.field_type_sets {
                    let slot = cls_slot.entry(fname).or_default();
                    for ty in tys {
                        if !slot.contains(&ty) {
                            slot.push(ty);
                        }
                    }
                }
            }
            if !field_summary.untyped_fields.is_empty() {
                self.class_untyped_fields
                    .entry(cls.to_owned())
                    .or_default()
                    .extend(field_summary.untyped_fields);
            }
        }
        let method_kind_attr = func.attrs.method_kind;
        let param_bindings_attr = std::mem::take(&mut func.attrs.param_bindings);
        func.attrs = FuncAttrs {
            is_method: matches!(
                method_kind,
                CallableMethodKind::InstanceMethod | CallableMethodKind::ClassMethod
            ),
            is_constructor: method_kind == CallableMethodKind::InstanceMethod && name == "__init__",
            is_async: self.src[node.byte_range()]
                .trim_start()
                .starts_with("async "),
            is_test: name.starts_with("test_")
                || class_prefix.is_some_and(|c| c.starts_with("Test")),
            return_ty,
            method_kind: method_kind_attr,
            param_bindings: param_bindings_attr,
            ..FuncAttrs::default()
        };
        let fidx = self.functions.push(func);
        if !field_summary.field_stores.is_empty() {
            self.func_field_stores
                .insert(fidx, field_summary.field_stores);
        }
        Ok((name.to_owned(), fidx))
    }

    /// Lowers a slice of statement nodes into a multi-block SSA `qIR` [`Function`] and observed
    /// `self.<field>` store types.
    #[expect(
        clippy::too_many_arguments,
        reason = "statement-list lowering threads scope metadata, parameter list, method kind, and implicit receiver directly"
    )]
    pub(super) fn lower_stmt_list(
        &mut self,
        fn_sym: &str,
        class_prefix: Option<&str>,
        span: Span,
        stmts: &[Node<'a>],
        formal_params: &[ExtractedPythonParam<'a>],
        method_kind: CallableMethodKind,
        implicit_receiver: Option<&str>,
    ) -> Result<(Function, LoweredClassFieldSummary), FrontendError> {
        let class_hash_fields = class_prefix
            .and_then(|cls| cls.rsplit('.').next().map(|_| cls))
            .map(|cls| self.resolve_class_hash_fields(cls))
            .unwrap_or_default();
        let class_hash_dicts = class_prefix
            .map(|cls| self.resolve_class_hash_dicts(cls))
            .unwrap_or_default();
        let class_callable_dicts = class_prefix
            .map(|cls| self.resolve_class_callable_dicts(cls))
            .unwrap_or_default();
        let class_stream_fields = class_prefix
            .map(|cls| self.resolve_class_stream_fields(cls))
            .unwrap_or_default();
        let class_type_fields = class_prefix
            .map(|cls| self.resolve_class_type_fields(cls))
            .unwrap_or_default();
        let class_untyped_fields = class_prefix
            .map(|cls| self.resolve_class_untyped_fields(cls))
            .unwrap_or_default();
        let vars_with_digest_call = collect_fn_hash_var_usage(stmts, self.src, self.kb_hints);

        let cursor =
            BlockCursor::with_entry(FunctionBuilder::with_symbols(fn_sym, span, self.symbols));
        let mut fn_ctx = FnLowerCtx {
            file_ctx: self,
            cursor,
            fn_sym: fn_sym.to_owned(),
            class_prefix: class_prefix.map(str::to_owned),
            implicit_receiver: implicit_receiver.map(str::to_owned),
            vars: BTreeMap::new(),
            next_var_id: 0,
            loops: Vec::new(),
            keyword_values: BTreeMap::new(),
            string_values: BTreeSet::new(),
            parameter_values: BTreeSet::new(),
            runtime_dispatch_results: BTreeSet::new(),
            parameter_vars: BTreeSet::new(),
            conditional_param_fallbacks: BTreeSet::new(),
            var_type_sets: BTreeMap::new(),
            assigned_vars: BTreeSet::new(),
            none_literal_values: BTreeSet::new(),
            none_literal_vars: BTreeSet::new(),
            nullable_var_types: BTreeMap::new(),
            val_type_sets: BTreeMap::new(),
            polymorphic_loader_vals: BTreeMap::new(),
            polymorphic_loader_vars: BTreeMap::new(),
            selector_arg_values: BTreeSet::new(),
            selector_arg_vars: BTreeSet::new(),
            class_field_stores: BTreeMap::new(),
            class_field_type_sets: BTreeMap::new(),
            class_field_untyped_writes: BTreeSet::new(),
            class_hash_fields,
            class_hash_dicts,
            class_callable_dicts,
            class_stream_fields,
            class_type_fields,
            class_untyped_fields,
            self_field_overrides: BTreeMap::new(),
            vars_with_digest_call,
            factory_vars: BTreeMap::new(),
            fn_factory_writes: BTreeMap::new(),
            var_kb_callables: BTreeMap::new(),
            var_dict_slots: BTreeMap::new(),
            returned_val_types: Vec::new(),
        };

        for param in formal_params {
            let pval =
                fn_ctx
                    .cursor
                    .builder
                    .add_param(param.name.clone(), param.ty.clone(), param.span);
            fn_ctx.parameter_values.insert(pval);
            if param.ty.as_ref().is_some_and(|t| t.as_str() == "str") {
                fn_ctx.string_values.insert(pval);
            }
            let vk = get_or_alloc_var(&mut fn_ctx.vars, &mut fn_ctx.next_var_id, &param.name);
            fn_ctx.parameter_vars.insert(vk);
            fn_ctx.assigned_vars.insert(vk);
            fn_ctx.cursor.write_var(vk, pval);
            let non_prim = filter_non_primitive_types(&param.type_union);
            if !non_prim.is_empty() {
                fn_ctx.val_type_sets.insert(pval, non_prim.clone());
                fn_ctx.var_type_sets.insert(vk, non_prim);
            }
        }
        let attrs = fn_ctx.cursor.builder.attrs_mut();
        attrs.method_kind = Some(method_kind);
        attrs.param_bindings = formal_params
            .iter()
            .map(|param| ParamBindingMeta {
                name: param.name.clone(),
                kind: param.kind,
                pos_slot: param.pos_slot,
            })
            .collect();

        for param in formal_params {
            if let Some(def_node) = param.default_expr {
                let _ = fn_ctx.lower_expr(def_node)?;
            }
        }

        for &stmt in stmts {
            fn_ctx.lower_stmt(stmt)?;
        }

        let class_field_stores = std::mem::take(&mut fn_ctx.class_field_stores);
        let class_field_type_sets = std::mem::take(&mut fn_ctx.class_field_type_sets);
        let class_field_untyped_writes = std::mem::take(&mut fn_ctx.class_field_untyped_writes);
        let returned_val_types = std::mem::take(&mut fn_ctx.returned_val_types);
        let cursor = fn_ctx.cursor;
        if fn_sym != "<module>"
            && !returned_val_types.is_empty()
            && returned_val_types.iter().all(Option::is_some)
        {
            let mut combined = self
                .fn_return_types
                .get(fn_sym)
                .cloned()
                .unwrap_or_default();
            for ret_tys in returned_val_types.into_iter().flatten() {
                for ty in ret_tys {
                    if !combined.contains(&ty) {
                        combined.push(ty);
                    }
                }
            }
            if !combined.is_empty() {
                self.fn_return_types.insert(fn_sym.to_owned(), combined);
            }
        }
        let func = cursor.finish().map_err(|err| FrontendError::InvalidIr {
            file: self.file.as_str().to_owned(),
            reason: format!("function `{fn_sym}` failed qIR finish: {err}"),
        })?;

        Ok((
            func,
            LoweredClassFieldSummary {
                field_stores: class_field_stores,
                field_type_sets: class_field_type_sets,
                untyped_fields: class_field_untyped_writes,
            },
        ))
    }
}
