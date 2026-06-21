// Breadcrumb: crates > qlens-frontend-js > src > lexical.rs
//! Lexically scoped call evidence from the original syntax tree.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use qlens_core::{DiagnosticLevel, Symbol};
use qlens_frontend_common::lowering::{make_span, ts_node_span};
use qlens_ir::{
    IrDiagnostic, IrDiagnosticCode, JsArgument, JsCallBinding, JsExport, JsForward, JsSummary,
    Module,
};
use tree_sitter::Node;

use super::{
    commonjs, extract_dotted_path, unquote_js_string, unwrap_js_expr_node, MAX_JS_LOWER_DEPTH,
};

#[derive(Default)]
pub(super) struct Evidence {
    /// Proven receiver at the original call, independent of either catalog.
    pub(super) receivers: BTreeMap<(usize, usize), String>,
    /// Never dispatch an unproved local helper or its result by its spelling.
    pub(super) local: BTreeSet<(usize, usize)>,
    /// All writes keyed by lexical declaration, including unrecognized writes.
    writes: BTreeMap<usize, Vec<Range<usize>>>,
}

pub(super) type Shadows = BTreeMap<String, Vec<(Range<usize>, usize)>>;

struct Binding<'t> {
    name: Node<'t>,
    scope: Range<usize>,
    value: Option<Node<'t>>,
    immutable: bool,
}

struct Index<'t, 's> {
    src: &'s [u8],
    file: Symbol,
    declarations: BTreeMap<&'s str, Vec<Binding<'t>>>,
    writes: BTreeSet<usize>,
    globals_written: BTreeSet<&'s str>,
    properties_written: BTreeSet<String>,
    origins: BTreeMap<usize, Option<Origin>>,
    functions: BTreeMap<usize, Function<'t>>,
    active: BTreeSet<usize>,
    resolved: BTreeMap<usize, Option<String>>,
    incomplete: BTreeSet<usize>,
}

/// A normal return path. Exits via throw are deliberately absent.
struct Exit<'t> {
    statement: Node<'t>,
    result: Option<Node<'t>>,
    guards: Vec<(Node<'t>, bool)>,
}

struct Function<'t> {
    declaration: Node<'t>,
    body: Node<'t>,
    exits: Vec<Exit<'t>>,
    complete: bool,
    limited: bool,
}

fn text<'s>(n: Node<'_>, src: &'s [u8]) -> &'s str {
    n.utf8_text(src).unwrap_or_default()
}

fn named(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cur = node.walk();
    node.named_children(&mut cur)
        .filter(|n| n.kind() != "comment")
        .collect()
}

fn token(node: Node<'_>, kind: &str) -> bool {
    let mut cur = node.walk();
    let found = node.children(&mut cur).any(|n| n.kind() == kind);
    found
}

fn exports(node: Node<'_>, src: &[u8], file: Symbol, out: &mut Vec<JsExport>) {
    if node.has_error() || token(node, "type") {
        return;
    }
    let source = node
        .child_by_field_name("source")
        .map(|v| unquote_js_string(text(v, src)));
    let mut push = |name: &str, local: &str, span: Node<'_>| {
        out.push(JsExport {
            name: name.into(),
            local: local.into(),
            source: source.clone(),
            span: ts_node_span(span, file),
        });
    };
    for child in named(node) {
        match child.kind() {
            "lexical_declaration" | "variable_declaration" => {
                for decl in named(child) {
                    if let Some(id) = decl
                        .child_by_field_name("name")
                        .filter(|n| n.kind() == "identifier")
                    {
                        push(text(id, src), text(id, src), id);
                    }
                }
            }
            "function_declaration" | "generator_function_declaration" | "class_declaration" => {
                if let Some(id) = child.child_by_field_name("name") {
                    let local = text(id, src);
                    push(
                        if token(node, "default") {
                            "default"
                        } else {
                            local
                        },
                        local,
                        id,
                    );
                }
            }
            "identifier" if token(node, "default") => push("default", text(child, src), child),
            "export_clause" => {
                for spec in named(child) {
                    if spec.kind() != "export_specifier" || token(spec, "type") {
                        continue;
                    }
                    if let Some(id) = spec.child_by_field_name("name") {
                        let alias = spec.child_by_field_name("alias").unwrap_or(id);
                        push(
                            &unquote_js_string(text(alias, src)),
                            &unquote_js_string(text(id, src)),
                            spec,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn import_binding(id: Node<'_>) -> bool {
    let Some(parent) = id.parent() else {
        return false;
    };
    if !matches!(
        parent.kind(),
        "namespace_import" | "import_clause" | "import_specifier"
    ) || parent
        .child_by_field_name("alias")
        .is_some_and(|alias| alias != id)
        || token(parent, "type")
    {
        return false;
    }
    std::iter::successors(Some(parent), |p| p.parent())
        .find(|p| p.kind() == "import_statement")
        .is_some_and(|n| !token(n, "type"))
}

fn write_target(mut id: Node<'_>) -> bool {
    while let Some(parent) = id.parent() {
        match parent.kind() {
            "assignment_expression"
            | "augmented_assignment_expression"
            | "update_expression"
            | "for_in_statement" => {
                return parent
                    .child_by_field_name("left")
                    .or_else(|| parent.child_by_field_name("argument"))
                    == Some(id)
            }
            "unary_expression" if token(parent, "delete") => return true,
            "object_pattern" | "array_pattern" | "rest_pattern" | "parenthesized_expression" => {
                id = parent;
            }
            "pair_pattern" if parent.child_by_field_name("value") == Some(id) => id = parent,
            "assignment_pattern" if parent.child_by_field_name("left") == Some(id) => id = parent,
            _ => return false,
        }
    }
    false
}

// Return Some(true) if control can reach the following statement. Unsupported
// constructs cannot justify a return proof, including possible loop exits.
fn exits<'t>(
    node: Node<'t>,
    guards: &mut Vec<(Node<'t>, bool)>,
    out: &mut Vec<Exit<'t>>,
    depth: usize,
    limited: &mut bool,
) -> Option<bool> {
    if depth == 0 || guards.len() > MAX_JS_LOWER_DEPTH {
        *limited = true;
        return None;
    }
    match node.kind() {
        "statement_block" | "else_clause" | "finally_clause" => {
            let count = guards.len();
            for child in named(node) {
                if !exits(child, guards, out, depth - 1, limited)? {
                    guards.truncate(count);
                    return Some(false);
                }
            }
            guards.truncate(count);
            Some(true)
        }
        "return_statement" => {
            out.push(Exit {
                statement: node,
                result: named(node).first().copied(),
                guards: guards.clone(),
            });
            Some(false)
        }
        "throw_statement" => Some(false),
        "if_statement" => {
            let test = node.child_by_field_name("condition")?;
            let base = guards.len();
            guards.push((test, true));
            let yes = exits(
                node.child_by_field_name("consequence")?,
                guards,
                out,
                depth - 1,
                limited,
            )?;
            guards.truncate(base);
            let no = if let Some(other) = node.child_by_field_name("alternative") {
                guards.push((test, false));
                exits(other, guards, out, depth - 1, limited)?
            } else {
                true
            };
            guards.truncate(base);
            if yes != no {
                guards.push((test, yes));
            }
            Some(yes || no)
        }
        "try_statement" => {
            let before = out.len();
            let body = exits(
                node.child_by_field_name("body")?,
                guards,
                out,
                depth - 1,
                limited,
            )?;
            let caught = if let Some(handler) = node.child_by_field_name("handler") {
                exits(
                    handler.child_by_field_name("body")?,
                    guards,
                    out,
                    depth - 1,
                    limited,
                )?
            } else {
                false
            };
            if let Some(fin) = node.child_by_field_name("finalizer") {
                let previous = out.len();
                if !exits(fin, guards, out, depth - 1, limited)? {
                    out.drain(before..previous);
                    return Some(false);
                }
            }
            Some(body || caught)
        }
        "lexical_declaration"
        | "variable_declaration"
        | "empty_statement"
        | "expression_statement"
        | "function_declaration" => Some(true),
        _ => None,
    }
}

fn function<'t>(declaration: Node<'t>, value: Node<'t>) -> Option<Function<'t>> {
    if !matches!(
        value.kind(),
        "function_declaration" | "function_expression" | "arrow_function"
    ) || value.has_error()
        || token(value, "async")
    {
        return None;
    }
    let body = value.child_by_field_name("body")?;
    let mut paths = Vec::new();
    let mut limited = false;
    let complete = if body.kind() == "statement_block" {
        exits(
            body,
            &mut Vec::new(),
            &mut paths,
            MAX_JS_LOWER_DEPTH,
            &mut limited,
        ) == Some(false)
    } else {
        paths.push(Exit {
            statement: body,
            result: Some(body),
            guards: Vec::new(),
        });
        true
    };
    Some(Function {
        declaration,
        body,
        exits: paths,
        complete,
        limited,
    })
}

fn non_null(node: Node<'_>, truth: bool, name: &str, src: &[u8], depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let node = unwrap_js_expr_node(node);
    if node.kind() == "identifier" {
        return truth && text(node, src) == name;
    }
    if node.kind() == "unary_expression" && token(node, "!") {
        return node
            .child_by_field_name("argument")
            .is_some_and(|arg| non_null(arg, !truth, name, src, depth - 1));
    }
    let (Some(left), Some(right), Some(op)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
        node.child_by_field_name("operator"),
    ) else {
        return false;
    };
    match (op.kind(), truth) {
        ("&&", true) | ("||", false) => {
            non_null(left, truth, name, src, depth - 1)
                || non_null(right, truth, name, src, depth - 1)
        }
        ("!=", true) | ("==", false) => [(left, right), (right, left)]
            .into_iter()
            .any(|(a, b)| text(a, src) == name && b.kind() == "null"),
        _ => false,
    }
}

/// A conditional or optional access can also produce null or undefined.
/// A matching guard must exclude these possibilities before publication.
#[derive(Clone)]
enum Origin {
    Absent,
    Object(String, bool),
}

impl<'t, 's> Index<'t, 's> {
    fn declaration(&self, name: &str, at: usize) -> Option<&Binding<'t>> {
        let mut matching = self
            .declarations
            .get(name)?
            .iter()
            .filter(|b| b.scope.contains(&at));
        let mut best = matching.next()?;
        let mut duplicate = false;
        for b in matching {
            if b.scope.len() < best.scope.len() {
                best = b;
                duplicate = false;
            } else if b.scope == best.scope {
                duplicate = true;
            }
        }
        (!duplicate).then_some(best)
    }

    fn stable(&self, id: Node<'t>) -> Option<&Binding<'t>> {
        let binding = self.declaration(text(id, self.src), id.start_byte())?;
        (binding.immutable
            && !self.writes.contains(&binding.name.start_byte())
            && binding.value.is_some_and(|n| {
                n.kind() == "function_declaration" || n.end_byte() <= id.start_byte()
            }))
        .then_some(binding)
    }

    fn target(&self, mut id: Node<'t>) -> Option<usize> {
        for _ in 0..MAX_JS_LOWER_DEPTH {
            if id.kind() != "identifier" {
                return None;
            }
            let binding = self.stable(id)?;
            if self.functions.contains_key(&binding.name.start_byte()) {
                return Some(binding.name.start_byte());
            }
            id = unwrap_js_expr_node(binding.value?);
        }
        None
    }

    fn origin(&mut self, node: Node<'t>, depth: usize) -> Option<Origin> {
        if depth == 0 {
            self.incomplete.extend(self.active.iter().copied());
            return None;
        }
        let node = unwrap_js_expr_node(node);
        // A conditional can reference an earlier initializer on both arms.
        // Share this result so the work stays linear in initializer count.
        if let Some(previous) = self.origins.get(&node.id()) {
            return previous.clone();
        }
        let result = self.origin_inner(node, depth);
        self.origins.insert(node.id(), result.clone());
        result
    }

    fn origin_inner(&mut self, node: Node<'t>, depth: usize) -> Option<Origin> {
        match node.kind() {
            "null" => Some(Origin::Absent),
            "identifier" => {
                let name = text(node, self.src);
                if name == "globalThis"
                    && !self.globals_written.contains(name)
                    && !self.declarations.get(name).is_some_and(|decls| {
                        decls.iter().any(|b| b.scope.contains(&node.start_byte()))
                    })
                {
                    return Some(Origin::Object(name.into(), false));
                }
                let value = self.stable(node)?.value?;
                self.origin(value, depth - 1)
            }
            "member_expression" => {
                let Origin::Object(mut path, nullable) =
                    self.origin(node.child_by_field_name("object")?, depth - 1)?
                else {
                    return None;
                };
                path.push('.');
                path.push_str(text(node.child_by_field_name("property")?, self.src));
                if self.properties_written.contains(&path) {
                    return None;
                }
                Some(Origin::Object(
                    path,
                    nullable || token(node, "optional_chain") || token(node, "?."),
                ))
            }
            "ternary_expression" => {
                let yes = self.origin(node.child_by_field_name("consequence")?, depth - 1)?;
                let no = self.origin(node.child_by_field_name("alternative")?, depth - 1)?;
                match (yes, no) {
                    (Origin::Absent, Origin::Object(p, _))
                    | (Origin::Object(p, _), Origin::Absent) => Some(Origin::Object(p, true)),
                    (Origin::Object(a, x), Origin::Object(b, y)) if a == b => {
                        Some(Origin::Object(a, x || y))
                    }
                    _ => None,
                }
            }
            "call_expression" => {
                let key =
                    self.target(unwrap_js_expr_node(node.child_by_field_name("function")?))?;
                self.receiver(key, depth - 1)
                    .map(|p| Origin::Object(p, false))
            }
            _ => None,
        }
    }

    fn receiver(&mut self, key: usize, depth: usize) -> Option<String> {
        if let Some(cached) = self.resolved.get(&key) {
            return cached.clone();
        }
        if depth == 0 || !self.active.insert(key) {
            self.incomplete.insert(key);
            return None;
        }
        let proof = self.prove(key, depth - 1);
        self.active.remove(&key);
        self.resolved.insert(key, proof.clone());
        proof
    }

    fn guarded(&self, ret: Node<'t>, exit: &Exit<'t>) -> bool {
        let name = text(ret, self.src);
        let Some(binding) = self.declaration(name, ret.start_byte()) else {
            return false;
        };
        exit.guards.iter().any(|&(test, truth)| {
            self.declaration(name, test.start_byte())
                .is_some_and(|b| b.name == binding.name)
                && non_null(test, truth, name, self.src, MAX_JS_LOWER_DEPTH)
        })
    }

    fn prove(&mut self, key: usize, depth: usize) -> Option<String> {
        let f = self.functions.get(&key)?;
        if f.limited {
            self.incomplete.insert(key);
        }
        if !f.complete || f.exits.is_empty() {
            return None;
        }
        let mut common = None;
        for i in 0..f.exits.len() {
            let ret = unwrap_js_expr_node(self.functions[&key].exits[i].result?);
            let Origin::Object(path, nullable) = self.origin(ret, depth)? else {
                return None;
            };
            if nullable
                && (ret.kind() != "identifier"
                    || !self.guarded(ret, &self.functions[&key].exits[i]))
            {
                return None;
            }
            if common.as_ref().is_some_and(|p| p != &path) {
                return None;
            }
            common = Some(path);
        }
        common
    }

    fn forwarding(&self, f: &Function<'t>, exit: &Exit<'t>) -> Option<JsForward> {
        let call = unwrap_js_expr_node(exit.result?);
        if call.kind() != "call_expression" {
            return None;
        }
        let target = extract_dotted_path(call.child_by_field_name("function")?, self.src)?;
        let function = f.body.parent()?;
        let params = function
            .child_by_field_name("parameters")
            .map(named)
            .or_else(|| function.child_by_field_name("parameter").map(|n| vec![n]))
            .unwrap_or_default();
        let mut arguments = Vec::new();
        for actual in named(call.child_by_field_name("arguments")?) {
            let id = unwrap_js_expr_node(actual);
            let binding = (id.kind() == "identifier")
                .then(|| self.declaration(text(id, self.src), id.start_byte()))
                .flatten();
            let declaration = binding.map(|b| ts_node_span(b.name, self.file));
            let parameter = binding
                .filter(|b| !self.writes.contains(&b.name.start_byte()))
                .and_then(|b| {
                    params.iter().position(|p| {
                        let arg = p.child_by_field_name("pattern").unwrap_or(*p);
                        arg == b.name
                    })
                })
                .and_then(|idx| u32::try_from(idx).ok());
            arguments.push(JsArgument {
                expression: ts_node_span(actual, self.file),
                parameter,
                declaration,
            });
        }
        Some(JsForward {
            call: ts_node_span(call, self.file),
            target,
            arguments,
            conditions: exit
                .guards
                .iter()
                .map(|(n, _)| ts_node_span(*n, self.file))
                .collect(),
            returned: ts_node_span(exit.statement, self.file),
        })
    }
}

impl<'t> Index<'t, '_> {
    fn helper_receiver(&self, mut obj: Node<'t>) -> Option<usize> {
        for _ in 0..MAX_JS_LOWER_DEPTH {
            obj = unwrap_js_expr_node(obj);
            match obj.kind() {
                "identifier" => obj = self.stable(obj)?.value?,
                "call_expression" => {
                    return self.target(unwrap_js_expr_node(obj.child_by_field_name("function")?))
                }
                _ => return None,
            }
        }
        None
    }

    fn record(&mut self, call: Node<'t>, evidence: &mut Evidence, module: &mut Module) {
        let Some(callee) = call
            .child_by_field_name("function")
            .map(unwrap_js_expr_node)
        else {
            return;
        };
        let span = (call.start_byte(), call.end_byte());
        let name = extract_dotted_path(callee, self.src);
        if let Some(owner) = callee
            .child_by_field_name("object")
            .and_then(|obj| self.helper_receiver(obj))
        {
            let path = self.receiver(owner, MAX_JS_LOWER_DEPTH).filter(|p| {
                !name
                    .as_ref()
                    .is_some_and(|n| self.properties_written.contains(n))
                    && callee
                        .child_by_field_name("property")
                        .is_some_and(|member| {
                            !self
                                .properties_written
                                .contains(&format!("{p}.{}", text(member, self.src)))
                        })
            });
            if let Some(path) = path {
                module
                    .ext
                    .js
                    .get_or_insert_with(Default::default)
                    .receivers
                    .push(qlens_ir::JsReceiver {
                        call: ts_node_span(call, self.file),
                        declaration: ts_node_span(self.functions[&owner].declaration, self.file),
                        path: path.clone(),
                    });
                evidence.receivers.insert(span, path);
            } else {
                evidence.local.insert(span);
            }
        }
        let Some(name) = name else {
            return;
        };
        let first = name.split('.').next().unwrap_or(&name);
        let Some(binding) = self.declaration(first, callee.start_byte()) else {
            return;
        };
        let pos = binding.name.start_byte();
        let function = self
            .target(callee)
            .map(|id| ts_node_span(self.functions[&id].declaration, self.file));
        if function.is_some() || self.functions.contains_key(&pos) {
            evidence.local.insert(span);
        }
        let kind = binding.name.parent().map_or("", |p| p.kind());
        module
            .ext
            .js
            .get_or_insert_with(Default::default)
            .calls
            .push(JsCallBinding {
                call: ts_node_span(call, self.file),
                name,
                declaration: ts_node_span(binding.name, self.file),
                kind: kind.into(),
                scope: make_span(self.file, binding.scope.start, binding.scope.end),
                initializer: binding.value.map(|v| ts_node_span(v, self.file)),
                function,
            });
    }
}

pub(super) fn analyze(
    root: Node<'_>,
    src: &[u8],
    file: Symbol,
    module: &mut Module,
) -> (Evidence, Shadows) {
    let mut shadows = Shadows::new();
    let mut index = Index {
        src,
        file,
        declarations: BTreeMap::new(),
        writes: BTreeSet::new(),
        globals_written: BTreeSet::new(),
        properties_written: BTreeSet::new(),
        origins: BTreeMap::new(),
        functions: BTreeMap::new(),
        active: BTreeSet::new(),
        resolved: BTreeMap::new(),
        incomplete: BTreeSet::new(),
    };
    let mut nodes = vec![root];
    let mut writes = Vec::new();
    let mut calls = Vec::new();
    while let Some(node) = nodes.pop() {
        let mut cur = node.walk();
        nodes.extend(node.named_children(&mut cur));
        match node.kind() {
            "export_statement" if node.parent() == Some(root) => {
                exports(
                    node,
                    src,
                    file,
                    &mut module.ext.js.get_or_insert_with(Default::default).exports,
                );
            }
            "call_expression" => calls.push(node),
            "member_expression" if write_target(node) => {
                if let Some(path) = extract_dotted_path(node, src) {
                    index.properties_written.insert(path);
                }
            }
            "identifier" | "shorthand_property_identifier_pattern" => {
                let shadow = commonjs::shadow_scope(node, src);
                if let Some(scope) = &shadow {
                    shadows
                        .entry(text(node, src).to_owned())
                        .or_default()
                        .push((scope.clone(), node.start_byte()));
                }
                if write_target(node) {
                    writes.push(node);
                    if !node.parent().is_some_and(|p| {
                        p.kind() == "for_in_statement" && p.child_by_field_name("kind").is_some()
                    }) {
                        continue;
                    }
                }
                let Some(parent) = node.parent() else {
                    continue;
                };
                let scope = if import_binding(node) {
                    root.byte_range()
                } else if let Some(s) = shadow {
                    s
                } else {
                    continue;
                };
                let (value, immutable) = match parent.kind() {
                    "function_declaration" => (Some(parent), true),
                    "variable_declarator" => (
                        parent.child_by_field_name("value").map(unwrap_js_expr_node),
                        parent.parent().is_some_and(|p| token(p, "const")),
                    ),
                    _ => (None, false),
                };
                if let Some(f) = value.filter(|_| immutable).and_then(|v| function(node, v)) {
                    index.functions.insert(node.start_byte(), f);
                }
                index
                    .declarations
                    .entry(text(node, src))
                    .or_default()
                    .push(Binding {
                        name: node,
                        scope,
                        value,
                        immutable,
                    });
            }
            _ => {}
        }
    }
    let mut evidence = Evidence::default();
    for id in writes {
        let name = text(id, src);
        if let Some(binding) = index.declaration(name, id.start_byte()) {
            let declaration = binding.name.start_byte();
            evidence
                .writes
                .entry(declaration)
                .or_default()
                .push(id.byte_range());
            index.writes.insert(declaration);
        } else {
            index.globals_written.insert(name);
        }
    }
    for call in calls.into_iter().rev() {
        index.record(call, &mut evidence, module);
    }
    if let Some(js) = module.ext.js.as_mut() {
        js.exports.sort_by_key(|export| export.span.byte_start);
    }
    for (&id, f) in &index.functions {
        if index.writes.contains(&id) {
            continue;
        }
        let declaration = ts_node_span(f.declaration, file);
        if index.incomplete.contains(&id) {
            module.diagnostics.push(IrDiagnostic {
                level: DiagnosticLevel::Warning,
                code: IrDiagnosticCode::JsReceiverIncomplete,
                message: "Receiver summary stopped at a recursive call or analysis limit".into(),
                span: Some(declaration),
            });
        }
        let forwarded: Vec<_> = f
            .exits
            .iter()
            .filter_map(|exit| index.forwarding(f, exit))
            .collect();
        let receiver = index.resolved.get(&id).cloned().flatten();
        if receiver.is_some() || !forwarded.is_empty() {
            module
                .ext
                .js
                .get_or_insert_with(Default::default)
                .summaries
                .push(JsSummary {
                    declaration,
                    forwarded,
                    receiver,
                });
        }
    }
    (evidence, shadows)
}

/// Recognize assignments in opposite arms of a single if/else. Restrict
/// evidence to direct statements in the same enclosing block as the use.
fn assigned_pair<'t>(
    root: Node<'t>,
    writes: &[Range<usize>],
    call: Node<'t>,
) -> Option<[Node<'t>; 2]> {
    let [first, second] = writes else {
        return None;
    };
    let arm = |range: &Range<usize>| {
        let lhs = root.descendant_for_byte_range(range.start, range.end)?;
        let write = lhs.parent()?;
        if write.kind() != "assignment_expression" || write.child_by_field_name("left") != Some(lhs)
        {
            return None;
        }
        let expression = write.child_by_field_name("right")?;
        let mut branch = write.parent()?;
        if branch.kind() != "expression_statement" {
            return None;
        }
        if branch.parent()?.kind() == "statement_block" {
            branch = branch.parent()?;
        }
        if branch.parent()?.kind() == "else_clause" {
            branch = branch.parent()?;
        }
        let conditional = branch.parent()?;
        if conditional.kind() != "if_statement" || conditional.end_byte() > call.start_byte() {
            return None;
        }
        let block = conditional.parent()?;
        if !std::iter::successors(Some(call), |n| n.parent())
            .take_while(|n| {
                !matches!(
                    n.kind(),
                    "function_expression"
                        | "function_declaration"
                        | "arrow_function"
                        | "method_definition"
                )
            })
            .any(|n| n == block)
        {
            return None;
        }
        Some((conditional, branch, expression))
    };
    let (one, yes, a) = arm(first)?;
    let (two, no, b) = arm(second)?;
    (one == two && yes != no).then_some([a, b])
}

/// Strip a receiver-only bind while preserving the exact imported object.
/// Dynamic dispatch and partial application do not prove a callable.
fn candidate(ctx: &super::JsFileCtx<'_>, expression: Node<'_>, tail: &str) -> Option<String> {
    let mut expression = unwrap_js_expr_node(expression);
    if expression.kind() == "call_expression" {
        let method = expression.child_by_field_name("function")?;
        if text(method.child_by_field_name("property")?, ctx.src) != "bind" {
            return None;
        }
        let args = named(expression.child_by_field_name("arguments")?);
        let [receiver] = args.as_slice() else {
            return None;
        };
        expression = method.child_by_field_name("object")?;
        if extract_dotted_path(expression.child_by_field_name("object")?, ctx.src)?
            != extract_dotted_path(*receiver, ctx.src)?
        {
            return None;
        }
    }
    let raw = extract_dotted_path(expression, ctx.src)?;
    let head = raw.split('.').next()?;
    if ctx.shadowed(head, expression.start_byte()) {
        return None;
    }
    let full = if tail.is_empty() {
        raw.clone()
    } else {
        format!("{raw}.{tail}")
    };
    let symbol = ctx.resolve_js_callee_symbol(&full);
    if super::is_relative_module_specifier(&symbol) {
        return None;
    }
    // An unmodeled alternative can be named if an explicit import
    // establishes the path. Unbound identifiers remain unresolved.
    (ctx.aliases.contains_key(head)
        || ctx
            .kb_data
            .is_some_and(|data| data.callable_symbols.contains(&symbol)))
    .then_some(symbol)
}

/// Keep coverage open when a potential catalog call depends on which arm
/// produced the receiver or on ownership of a relative module. No alternative
/// constitutes an established target merely because it has a catalog entry.
pub(super) fn diagnose(ctx: &super::JsFileCtx<'_>, root: Node<'_>, module: &mut Module) {
    let Some(data) = ctx.kb_data else { return };
    let Some(js) = module.ext.js.as_ref() else {
        return;
    };
    for call in &js.calls {
        let (head, tail) = call.name.split_once('.').unwrap_or((&call.name, ""));
        let alternatives = if let Some(writes) = ctx
            .lexical
            .writes
            .get(&(call.declaration.byte_start as usize))
        {
            root.descendant_for_byte_range(
                call.call.byte_start as usize,
                call.call.byte_end as usize,
            )
            .and_then(|site| assigned_pair(root, writes, site))
        } else {
            call.initializer
                .and_then(|v| {
                    root.descendant_for_byte_range(v.byte_start as usize, v.byte_end as usize)
                })
                .filter(|n| n.kind() == "ternary_expression")
                .and_then(|value| {
                    Some([
                        value.child_by_field_name("consequence")?,
                        value.child_by_field_name("alternative")?,
                    ])
                })
        };
        let message = if let Some(values) = alternatives {
            let arms = values.map(|node| candidate(ctx, node, tail));
            if arms[0] == arms[1]
                || !arms
                    .iter()
                    .flatten()
                    .any(|s| data.callable_symbols.contains(s))
            {
                continue;
            }
            let [first, second] = arms.map(|arm| arm.unwrap_or_else(|| "unresolved".to_owned()));
            format!("Conditional binding could invoke {first} or {second}")
        } else if let Some(path) = ctx
            .aliases
            .get(head)
            .filter(|p| super::is_relative_module_specifier(p))
        {
            if call.kind != "import_specifier"
                || !path.rsplit_once('.').is_some_and(|(_, name)| {
                    let full = if tail.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{name}.{tail}")
                    };
                    data.callable_symbols.contains(&full)
                })
            {
                continue;
            }
            "Call through a relative import has unresolved module ownership".to_owned()
        } else {
            continue;
        };
        module.diagnostics.push(IrDiagnostic {
            level: DiagnosticLevel::Warning,
            code: IrDiagnosticCode::JsBindingIncomplete,
            message,
            span: Some(call.call),
        });
    }
}
