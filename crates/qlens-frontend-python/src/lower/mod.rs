// Breadcrumb: crates/qlens-frontend-python/src/lower/mod.rs — Python tree-sitter lowering entrypoints and shared types.
//! Python tree-sitter lowering to language-neutral `qIR`.

mod expr;
mod file_ctx;
mod fn_ctx;
mod helpers;

use file_ctx::{binding_scope, BindingSite, ModuleBindingWrite, SelectorBinding};
use fn_ctx::{ExtractedPythonParam, FnLowerCtx, LoweredClassFieldSummary};
use helpers::{
    canonical_union_key, collect_fn_hash_var_usage, combine_factory_refs,
    detect_polymorphic_loader_kind, eval_const_bytes_call, eval_const_bytes_initializer,
    eval_const_numeric_array_bytes, eval_const_python_int, filter_non_primitive_types,
    intersect_or_set_types, is_python_bytes_literal, is_python_ident_or_attr_chain,
    is_type_expr_node, leftmost_python_ident, merge_branch_var_type_sets, merge_factory_refs,
    merge_factory_vars, merge_nullable_var_types, merge_polymorphic_loader_vars,
    merge_selector_arg_vars, merge_var_dict_slots, merge_var_type_sets, normalize_type_expr,
    python_node_contains_kind, split_generic_wrapper, split_top_level_delim, strip_matching_quotes,
    strip_outer_parens, subtract_types,
};

pub use file_ctx::FileLowerCtx;
pub use helpers::{normalize_callee_name, strip_python_quotes, unwrap_python_parens};

use qlens_frontend_common::{lowering::ts_node_span, FrontendError};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use qlens_core::{ClassifiedFile, Span, Symbols};
use qlens_ir::{
    CallTarget, CallableMethodKind, Global, Import, IndexVec, IrDiagnostic, Language, Module,
    SymbolPath, VarKey,
};
use qlens_kb::Kb;
use tree_sitter::{Node, Parser};

/// Declaration node kinds for `tree-sitter-python`.
pub const PYTHON_DECL_KINDS: &[&str] = &[
    "function_definition",
    "class_definition",
    "decorated_definition",
];

use crate::declarations::{python_module_paths, PythonClassSummary};

/// Optional facts about external callable bindings within one compilation unit.
pub trait ExternalBindings: std::fmt::Debug + Send + Sync {
    /// Record a binding assignment, with both written and normalized expressions.
    fn assignment(&mut self, name: &str, rhs: &str, normalized: &str);
    /// Record a source import and its local spelling.
    fn import(&mut self, path: &str, local: &str, unaliased: bool);
    /// Resolve a direct call on a recognized binding.
    fn call_target(&self, callee: &str) -> Option<CallTarget>;
    /// Resolve a literal attribute lookup on a recognized binding.
    fn attribute_target(&self, owner: &str, key: &str) -> Option<(CallTarget, String)>;
    /// Report a computed attribute lookup on a recognized binding.
    fn dynamic_attribute(&self, owner: &str, expression: &str, span: Span) -> Option<IrDiagnostic>;
}

/// Dispatch on an external attribute with either a fixed name or an unresolved selector.
pub enum ExternalAttribute<'a> {
    /// A known target and its display key.
    Fixed(CallTarget, String),
    /// A computed selector, retained as evidence for dynamic dispatch.
    Computed(Node<'a>, IrDiagnostic),
}

/// Extra model-dependent facts supplied at class and receiver resolution sites.
pub trait PythonExtensions: std::fmt::Debug + Send + Sync {
    /// Create fresh file-scoped bindings.
    fn bindings(&self) -> Box<dyn ExternalBindings>;
    /// Infer receiver fields from class method bodies.
    fn infer_fields(&self, body: Node<'_>, src: &str, out: &mut BTreeMap<String, String>);
    /// Resolve a receiver using a tracked loader and argument hints.
    fn loaded_target(
        &self,
        kind: PolymorphicKeyKind,
        method: &str,
        args: &[String],
    ) -> Option<&str>;
    /// Resolve an untyped receiver from observed argument and field facts.
    fn untyped_target(&self, method: &str, args: &[String], field: bool) -> Option<&str>;
}

/// Names and a borrowed declaration for a class visible at a call.
pub type ClassView<'a> = (String, String, &'a PythonClassSummary);

/// Optional source and declaration lookups used during lowering.
pub trait ClassLookup: Send + Sync {
    /// Retrieve a previously prepared matching source for lowering, if available.
    fn take_source(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
    ) -> Option<Result<PythonSource, FrontendError>>;
    /// Resolve inherited declarations, optionally starting at the class itself.
    fn ancestors<'a>(
        &'a self,
        file: &'a FileLowerCtx<'_>,
        name: &str,
        include_self: bool,
    ) -> Vec<ClassView<'a>>;
    /// Resolve a declaration and any overriding subclasses.
    fn descendants<'a>(
        &'a self,
        file: &'a FileLowerCtx<'_>,
        name: &str,
    ) -> Vec<&'a PythonClassSummary>;
    /// Resolve the return types for a qualified name.
    fn fn_return_types_for(&self, stem: &str) -> Option<&[String]>;
}

/// Metadata for a Python module declaring KB factory `selector` entries.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct SelectorModuleHints {
    /// Required module name (`required_module` in the KB).
    pub(crate) module: String,
    /// Dotted prefix (`"{module}."`).
    pub(crate) module_dot: String,
    /// Member name of the argument-selected factory (`selector: { argument: N }`), if declared.
    pub(crate) arg_factory_member: Option<String>,
    /// Canonical qualified symbol of the argument-selected factory, if declared.
    pub(crate) arg_factory_symbol: Option<String>,
    /// Argument index carrying the dynamic selector, if declared.
    pub(crate) arg_factory_index: Option<usize>,
    /// Return type FQN produced by this module's selector factories.
    pub(crate) return_ty: Option<String>,
    /// Canonical member-name-selected factory symbols (`selector: { member_name: true }`).
    pub(crate) member_factories: BTreeSet<String>,
    /// Streaming update method names declared on [`Self::return_ty`].
    pub(crate) update_methods: BTreeSet<String>,
    /// Terminal method symbols on [`Self::return_ty`], keyed by Python method name.
    pub(crate) terminal_methods: BTreeMap<String, String>,
}

/// Compact Python KB hints passed from `PythonFrontend::with_kb` into CST lowering.
#[derive(Debug, Default, Clone)]
pub struct PythonKbHints {
    /// Canonical Python KB symbol stem -> return type FQN (`returns`, excluding placeholder roles).
    pub(crate) symbol_returns: BTreeMap<String, String>,
    /// Canonical Python KB symbol stem -> set of declared operation strings (`sign`, `verify`, ...).
    pub(crate) symbol_ops: BTreeMap<String, BTreeSet<String>>,
    /// All canonical Python KB symbol stems (including zero-return/unknown-role methods).
    pub(crate) known_symbols: BTreeSet<String>,
    /// Canonical Python KB symbols marked as `parameter_descriptor` roles/types.
    pub(crate) parameter_descriptor_symbols: BTreeSet<String>,
    /// Additional resolution policy, supplied by the caller.
    pub extensions: Option<Arc<dyn PythonExtensions>>,
    /// Modules whose original binding must remain visible to the model resolver.
    pub(crate) required_modules: BTreeSet<String>,
    /// Field types declared on Python KB types `(type_name, field_name) -> field_type_fqn`.
    pub(crate) type_field_types: BTreeMap<(String, String), String>,
    /// Factory-selector metadata keyed by KB `required_module`.
    pub(crate) selector_modules: BTreeMap<String, SelectorModuleHints>,
    /// Polymorphic key loader symbols -> `Private` / `Public`.
    pub polymorphic_loaders: BTreeMap<String, PolymorphicKeyKind>,
    /// Canonical KB union return types (`PrivateKeyTypes` / `PublicKeyTypes`) for polymorphic loaders.
    pub polymorphic_loader_returns: BTreeMap<PolymorphicKeyKind, String>,
    /// Short leaf names of polymorphic key loaders used to guard shadowed local functions.
    pub polymorphic_loader_short_names: BTreeSet<String>,
    /// Loaded KB handle used for sink lookups (`env_read` / `config_read`) during lowering.
    pub(crate) kb: Option<Kb>,
}

impl PythonKbHints {
    /// Returns the selector module metadata matching import `path`, if any.
    pub(super) fn selector_module_for_import(&self, path: &str) -> Option<&SelectorModuleHints> {
        self.selector_modules
            .values()
            .find(|m| m.module == path || path.starts_with(&m.module_dot))
    }

    /// Returns `true` when `path` belongs to any declared selector module.
    pub(super) fn is_selector_module_or_member(&self, path: &str) -> bool {
        self.selector_module_for_import(path).is_some()
    }

    /// Extracts `(module, member)` when `(path, member)` targets a declared selector module.
    pub(super) fn selector_member_of_import<'a>(
        &'a self,
        path: &'a str,
        member: Option<&'a str>,
    ) -> Option<(&'a SelectorModuleHints, &'a str)> {
        let info = self.selector_module_for_import(path)?;
        let sel = match member {
            Some(field) if info.module == path => field,
            None => path.strip_prefix(&info.module_dot)?,
            _ => return None,
        };
        Some((info, sel))
    }

    /// Returns `true` when `canonical` is a declared `selector: { member_name: true }` factory.
    pub(super) fn is_member_factory(&self, canonical: &str) -> bool {
        self.selector_modules
            .values()
            .any(|m| m.member_factories.contains(canonical))
    }

    /// Returns the first declared argument-selected factory symbol, if any.
    pub(super) fn arg_factory_symbol(&self) -> Option<&str> {
        self.selector_modules
            .values()
            .find_map(|m| m.arg_factory_symbol.as_deref())
    }

    /// Returns the return type FQN of a declared selector module, if any.
    pub(super) fn selector_return_ty(&self) -> Option<&str> {
        self.selector_modules
            .values()
            .find_map(|m| m.return_ty.as_deref())
    }

    /// Looks up a declared terminal method symbol on any selector module's return type.
    pub(super) fn selector_terminal_method(&self, method: &str) -> Option<&str> {
        self.selector_modules
            .values()
            .find_map(|m| m.terminal_methods.get(method).map(String::as_str))
    }
}

/// Narrowed cryptographic receiver loader origin for dynamic key deserializers (`load_pem_*`, etc.).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolymorphicKeyKind {
    /// Polymorphic private key deserializer result.
    Private,
    /// Polymorphic public key deserializer result.
    Public,
}

/// Factory callable origin tracked across class fields, local variables, and branch joins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum FactoryRef {
    /// Unambiguously bound to a single unrebound KB member-selected factory.
    Exact {
        raw_callee: String,
        canonical: String,
    },
    /// Closed union of multiple KB factory symbols across branches or writes.
    Union(BTreeSet<String>),
    /// Dynamic or caller-supplied factory (`getattr`, dict selector, untyped parameter).
    Dynamic,
}

impl FactoryRef {
    /// Converts this factory reference into a `qIR` [`CallTarget`], returning `None` when not exact.
    pub(super) fn to_factory_call_target(&self) -> Option<CallTarget> {
        match self {
            Self::Exact { raw_callee, .. } => (!raw_callee.is_empty())
                .then(|| CallTarget::Static(SymbolPath::new(raw_callee.clone()))),
            Self::Union(_) | Self::Dynamic => None,
        }
    }

    /// Returns sorted candidate symbols when this reference is a non-empty [`Self::Union`].
    pub(super) fn union_candidates(&self) -> Option<Vec<String>> {
        match self {
            Self::Union(cands) if !cands.is_empty() => Some(cands.iter().cloned().collect()),
            Self::Exact { .. } | Self::Union(_) | Self::Dynamic => None,
        }
    }
}

/// Parsed `(not) isinstance(var, Type | (T1, T2))` guard for branch narrowing.
#[derive(Clone, Debug)]
pub(super) struct IsinstanceCondition {
    pub(super) var_name: String,
    pub(super) self_field: Option<String>,
    pub(super) types: Vec<String>,
    pub(super) negated: bool,
}

/// Flow-sensitive per-variable state snapshotted across CFG branches.
#[derive(Clone, Debug)]
pub(super) struct BranchFlowState {
    pub(super) var_type_sets: BTreeMap<VarKey, Vec<String>>,
    pub(super) assigned_vars: BTreeSet<VarKey>,
    pub(super) none_literal_vars: BTreeSet<VarKey>,
    pub(super) nullable_var_types: BTreeMap<VarKey, Vec<String>>,
    pub(super) polymorphic_loader_vars: BTreeMap<VarKey, PolymorphicKeyKind>,
    pub(super) selector_arg_vars: BTreeSet<VarKey>,
    pub(super) conditional_param_fallbacks: BTreeSet<VarKey>,
    pub(super) factory_vars: BTreeMap<VarKey, FactoryRef>,
    pub(super) var_kb_callables: BTreeMap<VarKey, Vec<String>>,
    pub(super) var_dict_slots: BTreeMap<VarKey, BTreeMap<String, Vec<String>>>,
    pub(super) self_field_overrides: BTreeMap<String, Vec<String>>,
}

/// Lowers a Python source file to a `qIR` [`Module`].
///
/// # Errors
///
/// Returns [`FrontendError`] if `src` is not valid UTF-8, tree-sitter fails to parse, or `qIR`
/// construction fails.
pub fn lower_python_file(
    file: &ClassifiedFile,
    src: &[u8],
    symbols: &Symbols,
) -> Result<Module, FrontendError> {
    lower_with_context(file, src, symbols, None, None).map(|(module, _)| module)
}

/// Parses raw Python UTF-8 source bytes with tree-sitter.
pub(super) fn parse_python_source<'a>(
    file_path: &str,
    src: &'a [u8],
) -> Result<(&'a str, tree_sitter::Tree), FrontendError> {
    let text = std::str::from_utf8(src).map_err(|err| FrontendError::Parse {
        file: file_path.to_owned(),
        reason: format!("invalid UTF-8: {err}"),
    })?;

    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|err| FrontendError::Parse {
            file: file_path.to_owned(),
            reason: format!("failed to load tree-sitter-python grammar: {err}"),
        })?;

    let tree = parser
        .parse(text, None)
        .ok_or_else(|| FrontendError::Parse {
            file: file_path.to_owned(),
            reason: "tree-sitter parser returned no syntax tree".to_owned(),
        })?;
    Ok((text, tree))
}

/// A single parsed Python file together with the declarations collected from it.
#[derive(Debug)]
pub struct PythonSource {
    tree: tree_sitter::Tree,
    declarations: Declarations,
}

#[derive(Debug, Default)]
pub(super) struct Declarations {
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
    pub(super) fn_return_types: BTreeMap<String, Vec<String>>,
    pub(super) external_bindings: Option<Box<dyn ExternalBindings>>,
}

impl PythonSource {
    /// Parse once and let a caller inspect the same declarations that will be lowered.
    ///
    /// # Errors
    ///
    /// Returns a parse error for invalid UTF-8 or a parser failure.
    pub fn prepare<T>(
        file: &ClassifiedFile,
        src: &[u8],
        hints: Option<&PythonKbHints>,
        inspect: impl for<'a> FnOnce(&FileLowerCtx<'a>, Node<'a>) -> T,
    ) -> Result<(Self, T), FrontendError> {
        let (text, tree) = parse_python_source(file.path.as_str(), src)?;
        let symbols = Symbols::new();
        let declarations = Declarations {
            external_bindings: hints
                .and_then(|h| h.extensions.as_ref())
                .map(|ext| ext.bindings()),
            ..Default::default()
        };
        let mut ctx = FileLowerCtx::new(file, text, &symbols, hints, None, declarations);
        let root = tree.root_node();
        ctx.collect_imports_and_top_defs(root, false);
        ctx.collect_module_rebindings(root);
        ctx.collect_selector_module_dicts_and_class_summaries(root, None);
        ctx.collect_fn_return_types(root, None);
        let result = inspect(&ctx, root);
        let declarations = Declarations {
            imports: ctx.imports,
            seen_imports: ctx.seen_imports,
            selector_mod_names: ctx.selector_mod_names,
            bindings: ctx.bindings,
            member_writes: ctx.member_writes,
            top_level_fn_defs: ctx.top_level_fn_defs,
            top_level_class_defs: ctx.top_level_class_defs,
            type_aliases: ctx.type_aliases,
            globals: ctx.globals,
            module_rebindings: ctx.module_rebindings,
            selector_dicts: ctx.selector_dicts,
            class_summaries: ctx.class_summaries,
            fn_return_types: ctx.fn_return_types,
            external_bindings: ctx.external_bindings,
        };
        Ok((Self { tree, declarations }, result))
    }
}

impl<'a> FileLowerCtx<'a> {
    pub(super) fn new(
        file: &'a ClassifiedFile,
        text: &'a str,
        symbols: &'a Symbols,
        kb_hints: Option<&'a PythonKbHints>,
        class_index: Option<&'a dyn ClassLookup>,
        mut declarations: Declarations,
    ) -> Self {
        let file_sym = symbols.intern(file.path.as_str());
        // An index may have prepared the file with its own interner.
        for import in &mut declarations.imports {
            import.span.file = file_sym;
        }
        for global in &mut declarations.globals {
            global.span.file = file_sym;
        }
        for write in declarations.module_rebindings.values_mut().flatten() {
            write.span.file = file_sym;
        }
        let (module_path, _, is_init_pkg) = python_module_paths(file.path.as_str());
        Self {
            file: &file.path,
            file_sym,
            src: text,
            symbols,
            kb_hints,
            class_index,
            module_path,
            is_init_pkg,
            imports: declarations.imports,
            seen_imports: declarations.seen_imports,
            selector_mod_names: declarations.selector_mod_names,
            bindings: declarations.bindings,
            member_writes: declarations.member_writes,
            top_level_fn_defs: declarations.top_level_fn_defs,
            top_level_class_defs: declarations.top_level_class_defs,
            type_aliases: declarations.type_aliases,
            globals: declarations.globals,
            module_rebindings: declarations.module_rebindings,
            selector_dicts: declarations.selector_dicts,
            class_summaries: declarations.class_summaries,
            fn_return_types: declarations.fn_return_types,
            external_bindings: declarations.external_bindings,
            class_type_fields: BTreeMap::new(),
            class_untyped_fields: BTreeMap::new(),
            functions: IndexVec::new(),
            func_field_stores: BTreeMap::new(),
            types: Vec::new(),
            top_level_stmts: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    /// Local classes collected in this compilation unit.
    pub fn classes(&self) -> &BTreeMap<String, PythonClassSummary> {
        &self.class_summaries
    }

    /// Canonical, dotted module name.
    pub fn module_path(&self) -> &str {
        &self.module_path
    }

    /// True for package initializers.
    pub fn is_init_pkg(&self) -> bool {
        self.is_init_pkg
    }

    /// Source text indexed by tree-sitter byte offsets.
    pub fn source(&self) -> &'a str {
        self.src
    }

    /// Annotated local and method returns.
    pub fn returns(&self) -> &BTreeMap<String, Vec<String>> {
        &self.fn_return_types
    }

    /// Modeled return type of a canonical symbol.
    pub fn symbol_return(&self, name: &str) -> Option<&str> {
        self.kb_hints?.symbol_returns.get(name).map(String::as_str)
    }

    /// Resolve a source-level attribute access without altering an instruction.
    pub fn external_attribute(
        &self,
        call: Node<'a>,
        shadowed: impl Fn(&str) -> bool,
    ) -> Option<ExternalAttribute<'a>> {
        let bindings = self.external_bindings.as_deref()?;
        let function = call.child_by_field_name("function")?;
        if function.kind() != "identifier" || self.src[function.byte_range()] != *"getattr" {
            return None;
        }
        let args = call.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let mut positional = args
            .named_children(&mut cursor)
            .filter(|n| n.kind() != "comment");
        let owner = positional.next()?;
        let key = positional.next()?;
        if [owner, key].iter().any(|node| {
            matches!(
                node.kind(),
                "keyword_argument" | "list_splat" | "dictionary_splat"
            )
        }) {
            return None;
        }
        let owner = normalize_callee_name(&self.src[owner.byte_range()]);
        let root = owner.split('.').next()?;
        let in_module = binding_scope(call).is_some_and(|node| node.kind() == "module");
        if shadowed(root)
            || shadowed("getattr")
            || self.module_import_is_rebound(root, call, in_module)
            || self.module_import_is_rebound("getattr", call, in_module)
        {
            return None;
        }
        let text = self.src[key.byte_range()].trim();
        if key.kind() == "string" && !python_node_contains_kind(key, "interpolation") {
            return bindings
                .attribute_target(&owner, strip_python_quotes(text))
                .map(|(target, name)| ExternalAttribute::Fixed(target, name));
        }
        bindings
            .dynamic_attribute(&owner, text, ts_node_span(call, self.file_sym))
            .map(|diag| ExternalAttribute::Computed(key, diag))
    }

    /// Resolve a call against external bindings collected from imports and assignments.
    pub fn external_target(&self, name: &str) -> Option<CallTarget> {
        self.external_bindings.as_deref()?.call_target(name)
    }

    /// Resolve an imported symbol at a specific expression, retaining the
    /// original spelling for unmodeled workspace-local calls.
    pub fn call_spelling(&self, name: &str, expression: Node<'_>) -> String {
        if self.is_local_only_function(name) {
            return format!("local.{name}");
        }
        self.visible_reference(name, expression)
            .unwrap_or_else(|| name.to_owned())
    }

    /// True if the supplied KB declares this exact symbol.
    pub fn has_symbol(&self, name: &str) -> bool {
        self.kb_hints
            .is_some_and(|h| h.known_symbols.contains(name))
    }

    /// Resolve factory fields against class overrides using declared model semantics.
    pub fn factory_targets(&self, class_name: &str) -> BTreeMap<String, CallTarget> {
        self.resolve_class_hash_fields(class_name)
            .into_iter()
            .filter_map(|(field, kind)| {
                // Preserve the import used by a local declaration. An alias in
                // a parent file can be absent or refer to a different binding.
                let target = match kind {
                    FactoryRef::Exact {
                        raw_callee,
                        canonical,
                    } if self.resolve_imported_name(&raw_callee).as_deref()
                        != Some(canonical.as_str()) =>
                    {
                        CallTarget::Static(SymbolPath::new(canonical))
                    }
                    other => other.to_factory_call_target()?,
                };
                match target {
                    CallTarget::Static(ref sym) if sym.is_empty() => None,
                    _ => Some((field, target)),
                }
            })
            .collect()
    }

    /// Named parameters with their non-primitive type annotations.
    pub fn parameter_types(&self, parameters: Node<'a>) -> BTreeMap<String, Vec<String>> {
        self.extract_formal_params(parameters, false)
            .0
            .into_iter()
            .filter_map(|p| {
                let types = filter_non_primitive_types(&p.type_union);
                (!types.is_empty()).then_some((p.name, types))
            })
            .collect()
    }
}

pub(super) fn prepared_source<'a>(
    file: &ClassifiedFile,
    src: &'a [u8],
    kb_hints: Option<&PythonKbHints>,
    class_index: Option<&dyn ClassLookup>,
) -> Result<(PythonSource, &'a str), FrontendError> {
    let source = match class_index.and_then(|idx| idx.take_source(file, src)) {
        Some(result) => result?,
        None => PythonSource::prepare(file, src, kb_hints, |_, _| ())?.0,
    };
    let text = std::str::from_utf8(src).map_err(|err| FrontendError::Parse {
        file: file.path.as_str().to_owned(),
        reason: err.to_string(),
    })?;
    Ok((source, text))
}

/// Lower Python source with explicit model and class facts, returning syntax recovery status.
///
/// # Errors
///
/// Returns an error for invalid encoding, parser failure or invalid `qIR`.
pub fn lower_with_context(
    file: &ClassifiedFile,
    src: &[u8],
    symbols: &Symbols,
    kb_hints: Option<&PythonKbHints>,
    class_index: Option<&dyn ClassLookup>,
) -> Result<(Module, bool), FrontendError> {
    let (PythonSource { tree, declarations }, text) =
        prepared_source(file, src, kb_hints, class_index)?;
    let root = tree.root_node();
    let mut ctx = FileLowerCtx::new(file, text, symbols, kb_hints, class_index, declarations);
    lower_module(&mut ctx, root)
}

/// Lower only with the caller's direct hints, then expose immutable declarations
/// from a separate lookup context over the same syntax tree. Neither the
/// extensions nor the workspace index are visible to the direct lowerer.
pub(crate) fn lower_projected<T>(
    file: &ClassifiedFile,
    src: &[u8],
    symbols: &Symbols,
    direct: Option<&PythonKbHints>,
    hints: Option<&PythonKbHints>,
    index: &dyn ClassLookup,
    project: impl for<'a> FnOnce(&Module, &FileLowerCtx<'a>, Node<'a>) -> Result<T, FrontendError>,
) -> Result<(Module, T, bool), FrontendError> {
    let (PythonSource { tree, declarations }, text) =
        prepared_source(file, src, hints, Some(index))?;
    let root = tree.root_node();
    let mut lookup = FileLowerCtx::new(file, text, symbols, hints, Some(index), declarations);

    // Imports, lexical boundaries, literal globals and annotations depend on
    // syntax alone. Rebuild only the model-dependent parts using the base.
    let mut ctx = FileLowerCtx::new(
        file,
        text,
        symbols,
        direct,
        None,
        Declarations {
            seen_imports: lookup.seen_imports.clone(),
            imports: lookup.imports.clone(),
            bindings: lookup.bindings.clone(),
            member_writes: lookup.member_writes.clone(),
            top_level_fn_defs: lookup.top_level_fn_defs.clone(),
            top_level_class_defs: lookup.top_level_class_defs.clone(),
            type_aliases: lookup.type_aliases.clone(),
            globals: lookup.globals.clone(),
            module_rebindings: lookup.module_rebindings.clone(),
            fn_return_types: lookup.fn_return_types.clone(),
            ..Declarations::default()
        },
    );
    for import in &ctx.imports {
        if !import.is_wildcard
            && direct.is_some_and(|h| h.is_selector_module_or_member(&import.path))
        {
            let local = import
                .alias
                .as_deref()
                .unwrap_or_else(|| import.path.rsplit('.').next().unwrap_or(&import.path));
            ctx.selector_mod_names.insert(local.to_owned());
        }
    }
    ctx.collect_selector_module_dicts_and_class_summaries(root, None);
    let (module, errors) = lower_module(&mut ctx, root)?;
    // A field can receive an untyped value on a different assignment path.
    // The projection must keep that uncertainty even when another path
    // supplies a concrete constructor.
    lookup.class_untyped_fields = ctx.class_untyped_fields;
    let overlay = project(&module, &lookup, root)?;
    Ok((module, overlay, errors))
}

pub(super) fn lower_module<'a>(
    ctx: &mut FileLowerCtx<'a>,
    root: Node<'a>,
) -> Result<(Module, bool), FrontendError> {
    let mut module = Module::new(ctx.file.clone(), Language::Python);
    let file_sym = ctx.file_sym;
    let src = ctx.src.as_bytes();
    ctx.lower_node(root, None)?;

    if !ctx.top_level_stmts.is_empty() {
        let top_stmts = std::mem::take(&mut ctx.top_level_stmts);
        let mod_span = match (top_stmts.first(), top_stmts.last()) {
            (Some(&first), Some(&last)) => Span {
                file: file_sym,
                byte_start: ts_node_span(first, ctx.file_sym).byte_start,
                byte_end: ts_node_span(last, ctx.file_sym).byte_end,
            },
            _ => ts_node_span(root, ctx.file_sym),
        };
        let (func, _) = ctx.lower_stmt_list(
            "<module>",
            None,
            mod_span,
            &top_stmts,
            &[],
            CallableMethodKind::FreeFunction,
            None,
        )?;
        ctx.functions.push(func);
    }

    module.package = ctx.module_dotted_name();
    module.imports = std::mem::take(&mut ctx.imports);
    module.globals = std::mem::take(&mut ctx.globals);
    module.functions = std::mem::take(&mut ctx.functions);
    module.types = std::mem::take(&mut ctx.types);
    module.diagnostics = std::mem::take(&mut ctx.diagnostics);
    module.add_annotations(
        qlens_frontend_common::extract_tree_sitter_annotations_for_file(
            root,
            src,
            file_sym,
            PYTHON_DECL_KINDS,
            true,
        ),
    );
    qlens_frontend_common::assign_function_tiers_from_parse_tree(&mut module, root, file_sym);
    qlens_frontend_common::lowering::qualify_colliding_site_symbols(&mut module.functions.raw);
    // FunctionBuilder::finish validates each lowered function.
    Ok((module, root.has_error()))
}

/// Recognizes identity guards that dominate a call without relying on library names.
/// Only null-sentinel alternatives can be eliminated by this proof; arbitrary
/// callable replacements remain dynamic even under a non-null guard.
pub(super) fn non_null_module_guard(call: Node<'_>, name: &str, src: &str) -> bool {
    pub(super) fn condition_is_non_null(
        mut condition: Node<'_>,
        name: &str,
        src: &str,
    ) -> Option<bool> {
        while condition.kind() == "parenthesized_expression" {
            condition = condition.named_child(0)?;
        }
        if condition.kind() == "identifier" && src[condition.byte_range()] == *name {
            return Some(true);
        }
        if condition.kind() == "not_operator" {
            let argument = condition.child_by_field_name("argument")?;
            if argument.kind() == "identifier" && src[argument.byte_range()] == *name {
                return Some(false);
            }
        }
        if condition.kind() != "comparison_operator" || condition.named_child_count() != 2 {
            return None;
        }
        let left = condition.named_child(0)?;
        let right = condition.named_child(1)?;
        let matches = (left.kind() == "identifier"
            && src[left.byte_range()] == *name
            && right.kind() == "none")
            || (right.kind() == "identifier"
                && src[right.byte_range()] == *name
                && left.kind() == "none");
        if !matches {
            return None;
        }
        match condition.child_by_field_name("operators")?.kind() {
            "is" => Some(false),
            "is not" => Some(true),
            _ => None,
        }
    }
    let mut child = call;
    while let Some(parent) = child.parent() {
        if matches!(
            parent.kind(),
            "function_definition" | "lambda" | "class_definition"
        ) {
            break;
        }
        if parent.kind() == "if_statement"
            && parent.child_by_field_name("consequence") == Some(child)
            && parent
                .child_by_field_name("condition")
                .and_then(|c| condition_is_non_null(c, name, src))
                == Some(true)
        {
            return true;
        }
        if parent.kind() == "block" {
            let mut cursor = parent.walk();
            for preceding in parent.named_children(&mut cursor) {
                if preceding.start_byte() >= child.start_byte() {
                    break;
                }
                if preceding.kind() != "if_statement"
                    || preceding.child_by_field_name("alternative").is_some()
                {
                    continue;
                }
                if preceding
                    .child_by_field_name("condition")
                    .and_then(|c| condition_is_non_null(c, name, src))
                    != Some(false)
                {
                    continue;
                }
                if let Some(body) = preceding.child_by_field_name("consequence") {
                    let mut body_cursor = body.walk();
                    let last = body
                        .named_children(&mut body_cursor)
                        .filter(|n| n.kind() != "comment")
                        .last();
                    if last
                        .is_some_and(|n| matches!(n.kind(), "raise_statement" | "return_statement"))
                    {
                        return true;
                    }
                }
            }
        }
        child = parent;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use qlens_core::RepoPath;
    use qlens_ir::{Inst, Literal};

    /// Verifies parenthesis, quote, delimiter, and generic wrapper parsing helpers on Python type strings.
    #[test]
    fn type_expr_text_helpers_preserve_inner_unions_and_literals() {
        assert_eq!(strip_outer_parens("((A | B))"), "A | B");
        assert_eq!(strip_outer_parens("(A) | (B)"), "(A) | (B)");
        assert_eq!(strip_matching_quotes("'RSAPrivateKey'"), "RSAPrivateKey");
        assert_eq!(strip_matching_quotes("'A' | 'B'"), "'A' | 'B'");
        assert_eq!(
            split_top_level_delim("Union[A, B] | (C | D) | None", '|'),
            vec!["Union[A, B]", "(C | D)", "None"]
        );
        assert_eq!(
            split_generic_wrapper("Optional[Union[A, B]]"),
            Some(("Optional", "Union[A, B]"))
        );
        assert_eq!(split_generic_wrapper("list[int] | None"), None);
    }

    #[test]
    fn union_keys_are_sorted_after_primitive_filtering() {
        let filtered = filter_non_primitive_types(&[
            "str".to_owned(),
            "bytes".to_owned(),
            "cryptography.hazmat.primitives.asymmetric.ed448.Ed448PublicKey".to_owned(),
            "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey".to_owned(),
        ]);
        assert_eq!(
            canonical_union_key(&filtered).as_deref(),
            Some("cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey|cryptography.hazmat.primitives.asymmetric.ed448.Ed448PublicKey")
        );
    }

    #[test]
    fn factory_ref_merge_preserves_single_union_and_dynamic_candidates() {
        let exact = merge_factory_refs(&[
            ("sha256".to_owned(), "hashlib.sha256".to_owned()),
            ("sha256".to_owned(), "hashlib.sha256".to_owned()),
        ]);
        assert_eq!(
            exact,
            Some(FactoryRef::Exact {
                raw_callee: "sha256".to_owned(),
                canonical: "hashlib.sha256".to_owned(),
            })
        );
        let union = merge_factory_refs(&[
            ("sha256".to_owned(), "hashlib.sha256".to_owned()),
            ("sha384".to_owned(), "hashlib.sha384".to_owned()),
            ("sha512".to_owned(), "hashlib.sha512".to_owned()),
        ]);
        assert_eq!(
            union,
            Some(FactoryRef::Union(BTreeSet::from([
                "hashlib.sha256".to_owned(),
                "hashlib.sha384".to_owned(),
                "hashlib.sha512".to_owned(),
            ])))
        );
        let mixed = combine_factory_refs(&[
            &FactoryRef::Dynamic,
            &FactoryRef::Exact {
                raw_callee: "sha1".to_owned(),
                canonical: "hashlib.sha1".to_owned(),
            },
        ]);
        assert_eq!(mixed, FactoryRef::Dynamic);
    }

    #[test]
    fn keyword_expansion_preserves_unknown_mapping_and_argument_order() {
        use qlens_core::{FileKind, Origin};
        let src = b"from typing import cast\nmake('v', **cast(dict, {'flag': False}), name=key, **options)\n";
        let file = ClassifiedFile::new(
            RepoPath::new("caller.py").unwrap(),
            FileKind::Python,
            Origin::FirstParty,
            src,
        );
        let module = lower_python_file(&file, src, &Symbols::new()).unwrap();
        let body = module.functions.first().unwrap();
        let (args, kwargs) = body
            .values
            .iter()
            .find_map(|v| match &v.inst {
                Inst::Call {
                    target: CallTarget::Static(name),
                    args,
                    kwargs,
                    ..
                } if name.as_str() == "make" => Some((args, kwargs)),
                _ => None,
            })
            .unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(
            kwargs.as_slice(),
            [
                ("flag".to_owned(), args[1]),
                ("name".to_owned(), args[2]),
                ("**".to_owned(), args[3])
            ]
        );
        assert!(matches!(
            body.values[args[1]].inst,
            Inst::Const(Literal::Bool(false))
        ));
        assert!(
            matches!(&body.values[args[3]].inst, Inst::Opaque { kind: qlens_ir::OpaqueKind::Splat, args, .. } if args.len() == 1)
        );
    }

    #[test]
    fn unpacking_requires_plain_keys_and_a_visible_identity_cast() {
        use qlens_core::{FileKind, Origin};
        for (source, expected) in [
            ("make(**{'flag': value})", "flag"),
            (
                "import typing as t\nmake(**t.cast(dict, {'flag': value}))",
                "flag",
            ),
            (
                "from typing import cast as convert\nmake(**convert(dict, {'flag': value}))",
                "flag",
            ),
            (
                "from typing import cast\ndef f(cast): return make(**cast(dict, {'flag': value}))",
                "**",
            ),
            (
                "from typing import cast\ncast = other\nmake(**cast(dict, {'flag': value}))",
                "**",
            ),
            (
                "import typing\ntyping.cast = other\nmake(**typing.cast(dict, {'flag': value}))",
                "**",
            ),
            (
                "from other import cast\nmake(**cast(dict, {'flag': value}))",
                "**",
            ),
            ("make(**{'flag': one, 'flag': two})", "**"),
            ("make(**{b'flag': value})", "**"),
            ("make(**{name: value})", "**"),
            ("make(**{f'{key}': value})", "**"),
            ("make(**{'flag': value, **options})", "**"),
        ] {
            let file = ClassifiedFile::new(
                RepoPath::new("call.py").unwrap(),
                FileKind::Python,
                Origin::FirstParty,
                source.as_bytes(),
            );
            let module = lower_python_file(&file, source.as_bytes(), &Symbols::new()).unwrap();
            let keyword = module
                .functions
                .iter()
                .flat_map(|f| f.values.iter())
                .find_map(|v| match &v.inst {
                    Inst::Call {
                        target: CallTarget::Static(name),
                        kwargs,
                        ..
                    } if name.as_str() == "make" && kwargs.len() == 1 => Some(kwargs[0].0.as_str()),
                    _ => None,
                });
            assert_eq!(keyword, Some(expected), "{source}");
        }
    }

    #[test]
    fn modeled_unaliased_reexports_keep_their_spelling_without_promoting_aliases() {
        use qlens_core::{FileKind, Origin};
        let hints = PythonKbHints {
            known_symbols: BTreeSet::from([
                "service.run".to_owned(),
                "other.service.run".to_owned(),
            ]),
            ..Default::default()
        };
        for (import, expected) in [
            ("from compat import service", "service.run"),
            ("from other import service", "other.service.run"),
            (
                "from compat import replacement as service",
                "compat.replacement.run",
            ),
        ] {
            let src = format!("{import}\nservice.run()\n");
            let file = ClassifiedFile::new(
                RepoPath::new("caller.py").unwrap(),
                FileKind::Python,
                Origin::FirstParty,
                src.as_bytes(),
            );
            let (module, errors) =
                lower_with_context(&file, src.as_bytes(), &Symbols::new(), Some(&hints), None)
                    .unwrap();
            assert!(!errors);
            let body = module.functions.first().unwrap();
            let target = body.values.iter().find_map(|v| match &v.inst {
                Inst::Call {
                    target: CallTarget::Static(symbol),
                    ..
                } => Some(symbol.as_str()),
                _ => None,
            });
            assert_eq!(target, Some(expected));
        }
    }

    #[test]
    fn factory_call_target_returns_none_for_empty_union_and_dynamic() {
        let exact_empty = FactoryRef::Exact {
            raw_callee: String::new(),
            canonical: "hashlib.sha256".to_owned(),
        };
        assert_eq!(exact_empty.to_factory_call_target(), None);
        assert_eq!(
            FactoryRef::Union(BTreeSet::from(["hashlib.sha256".to_owned()]))
                .to_factory_call_target(),
            None
        );
        assert_eq!(FactoryRef::Dynamic.to_factory_call_target(), None);

        let exact = FactoryRef::Exact {
            raw_callee: "hashlib.sha256".to_owned(),
            canonical: "hashlib.sha256".to_owned(),
        };
        assert_eq!(
            exact.to_factory_call_target(),
            Some(CallTarget::Static(SymbolPath::new("hashlib.sha256")))
        );
    }

    #[test]
    fn factory_union_emits_encoded_dynamic_candidates_and_keeps_chained_methods_virtual() {
        use qlens_core::{FileKind, Origin};

        let mut hints = PythonKbHints::default();
        hints.selector_modules.insert(
            "digests".to_owned(),
            SelectorModuleHints {
                module: "digests".to_owned(),
                module_dot: "digests.".to_owned(),
                return_ty: Some("digests._Ctx".to_owned()),
                member_factories: BTreeSet::from([
                    "digests.alpha".to_owned(),
                    "digests.beta".to_owned(),
                ]),
                update_methods: BTreeSet::from(["update".to_owned()]),
                terminal_methods: BTreeMap::from([(
                    "digest".to_owned(),
                    "digests._Ctx.digest".to_owned(),
                )]),
                ..SelectorModuleHints::default()
            },
        );
        hints
            .symbol_returns
            .insert("digests.alpha".to_owned(), "digests._Ctx".to_owned());
        hints
            .symbol_returns
            .insert("digests.beta".to_owned(), "digests._Ctx".to_owned());
        hints.known_symbols.extend([
            "digests.alpha".to_owned(),
            "digests.beta".to_owned(),
            "digests._Ctx.update".to_owned(),
            "digests._Ctx.digest".to_owned(),
        ]);

        for src in [
            "import digests\ndef run(cond, data):\n    ctor = digests.alpha if cond else digests.beta\n    h = ctor()\n    h.update(data)\n    return h.digest()\n",
            "import digests\ndef run(cond, data):\n    if cond:\n        ctor = digests.alpha\n    else:\n        ctor = digests.beta\n    h = ctor()\n    h.update(data)\n    return h.digest()\n",
        ] {
            let file = ClassifiedFile::new(
                RepoPath::new("caller.py").unwrap(),
                FileKind::Python,
                Origin::FirstParty,
                src.as_bytes(),
            );
            let (module, errors) =
                lower_with_context(&file, src.as_bytes(), &Symbols::new(), Some(&hints), None)
                    .unwrap();
            assert!(!errors, "{src}");
            let func = module
                .functions
                .iter()
                .find(|f| f.name.as_str() == "run")
                .unwrap();
            let dyn_call = func.values.iter_enumerated().find_map(|(id, v)| {
                let Inst::Call {
                    target: CallTarget::Candidates(cands),
                    ..
                } = &v.inst
                else {
                    return None;
                };
                Some((
                    id,
                    cands.iter().map(SymbolPath::as_str).collect::<Vec<_>>(),
                ))
            });
            assert_eq!(
                dyn_call.as_ref().map(|(_, cands)| cands.as_slice()),
                Some(&["digests.alpha", "digests.beta"][..]),
                "{src}"
            );
            let h_call = dyn_call.unwrap().0;
            let methods: Vec<_> = func
                .values
                .iter()
                .filter_map(|v| match &v.inst {
                    Inst::Call { target, recv, .. } if *recv == Some(h_call) => Some(target),
                    _ => None,
                })
                .collect();
            assert_eq!(
                methods,
                [
                    &CallTarget::Virtual {
                        method: "update".to_owned()
                    },
                    &CallTarget::Virtual {
                        method: "digest".to_owned()
                    },
                ],
                "{src}"
            );
        }

        // Mixed factory and non-factory branch must not fabricate a closed union.
        let mixed = "import digests\ndef run(cond, other):\n    ctor = digests.alpha if cond else other\n    return ctor()\n";
        let file = ClassifiedFile::new(
            RepoPath::new("mixed.py").unwrap(),
            FileKind::Python,
            Origin::FirstParty,
            mixed.as_bytes(),
        );
        let (module, errors) =
            lower_with_context(&file, mixed.as_bytes(), &Symbols::new(), Some(&hints), None)
                .unwrap();
        assert!(!errors);
        assert!(module
            .functions
            .iter()
            .flat_map(|f| f.values.iter())
            .all(|v| !matches!(
                &v.inst,
                Inst::Call {
                    target: CallTarget::Candidates(_),
                    ..
                }
            )));
    }

    /// Verifies that attribute assignments (`self._lib = lib`, `cls._lib = lib`, and top-level
    /// `Holder.lib = lib`) invoke `ExternalBindings::assignment` without polluting `module.globals`.
    #[test]
    fn attribute_assignments_forward_to_external_bindings_without_polluting_globals() {
        use qlens_core::{FileKind, Origin};
        use std::sync::Mutex;

        /// Test recorder capturing all `ExternalBindings::assignment` calls.
        #[derive(Debug)]
        struct RecordingBindings {
            assignments: Arc<Mutex<Vec<(String, String, String)>>>,
        }

        impl ExternalBindings for RecordingBindings {
            /// Captures the assignment target and raw/normalized RHS strings.
            fn assignment(&mut self, name: &str, rhs: &str, normalized: &str) {
                self.assignments.lock().unwrap().push((
                    name.to_owned(),
                    rhs.to_owned(),
                    normalized.to_owned(),
                ));
            }
            /// Ignores imports in this unit test.
            fn import(&mut self, _path: &str, _local: &str, _unaliased: bool) {}
            /// Returns no synthetic call targets.
            fn call_target(&self, _callee: &str) -> Option<CallTarget> {
                None
            }
            /// Returns no synthetic attribute targets.
            fn attribute_target(&self, _owner: &str, _key: &str) -> Option<(CallTarget, String)> {
                None
            }
            /// Emits no synthetic dynamic attribute diagnostics.
            fn dynamic_attribute(
                &self,
                _owner: &str,
                _expression: &str,
                _span: Span,
            ) -> Option<IrDiagnostic> {
                None
            }
        }

        /// Test `PythonExtensions` factory sharing recorded assignments with the assertion scope.
        #[derive(Debug)]
        struct RecordingExtensions {
            assignments: Arc<Mutex<Vec<(String, String, String)>>>,
        }

        impl PythonExtensions for RecordingExtensions {
            /// Creates a recorder handle backed by the shared vector.
            fn bindings(&self) -> Box<dyn ExternalBindings> {
                Box::new(RecordingBindings {
                    assignments: Arc::clone(&self.assignments),
                })
            }
            /// Leaves inferred class fields empty.
            fn infer_fields(
                &self,
                _body: Node<'_>,
                _src: &str,
                _out: &mut BTreeMap<String, String>,
            ) {
            }
            /// Returns no loaded-receiver override.
            fn loaded_target(
                &self,
                _kind: PolymorphicKeyKind,
                _method: &str,
                _args: &[String],
            ) -> Option<&str> {
                None
            }
            /// Returns no untyped-receiver override.
            fn untyped_target(
                &self,
                _method: &str,
                _args: &[String],
                _field: bool,
            ) -> Option<&str> {
                None
            }
        }

        let src = "\
from pkg._binding import lib
TOP_CONST = 'value'
Holder.lib = lib
class Wrapper:
    def __init__(self):
        self._lib = lib
        local = lib
    @classmethod
    def bind(cls):
        cls._lib = lib
";
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let hints = PythonKbHints {
            extensions: Some(Arc::new(RecordingExtensions {
                assignments: Arc::clone(&recorded),
            })),
            ..PythonKbHints::default()
        };
        let file = ClassifiedFile::new(
            RepoPath::new("wrapper.py").unwrap(),
            FileKind::Python,
            Origin::FirstParty,
            src.as_bytes(),
        );
        let (module, errors) =
            lower_with_context(&file, src.as_bytes(), &Symbols::new(), Some(&hints), None).unwrap();
        assert!(!errors);
        assert_eq!(
            *recorded.lock().unwrap(),
            vec![
                (
                    "TOP_CONST".to_owned(),
                    "'value'".to_owned(),
                    "'value'".to_owned()
                ),
                ("Holder.lib".to_owned(), "lib".to_owned(), "lib".to_owned()),
                ("self._lib".to_owned(), "lib".to_owned(), "lib".to_owned()),
                ("cls._lib".to_owned(), "lib".to_owned(), "lib".to_owned()),
            ]
        );
        let global_names: Vec<_> = module.globals.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(global_names, vec!["TOP_CONST"]);
    }

    /// Verifies that union receivers whose candidate methods share identical non-empty
    /// `symbol_ops` emit encoded `py_callable_candidates:` without narrowing the receiver to a
    /// single candidate type, while preserving return types for chained calls and leaving
    /// disagreeing or mixed op/no-op candidates as untyped virtual calls.
    #[test]
    fn union_receiver_with_uniform_symbol_ops_emits_dynamic_candidates_without_narrowing() {
        use qlens_core::{FileKind, Origin};

        let make_hints = |alpha_op: Option<&str>, beta_op: Option<&str>| {
            let mut hints = PythonKbHints::default();
            for (ty, op, ret) in [
                ("pkg.Alpha", alpha_op, "pkg.AlphaOut"),
                ("pkg.Beta", beta_op, "pkg.BetaOut"),
            ] {
                let stem = format!("{ty}.derive");
                hints.known_symbols.insert(stem.clone());
                hints.symbol_returns.insert(stem.clone(), ret.to_owned());
                if let Some(op) = op {
                    hints
                        .symbol_ops
                        .insert(stem, BTreeSet::from([op.to_owned()]));
                }
            }
            for out_ty in ["pkg.AlphaOut", "pkg.BetaOut"] {
                let stem = format!("{out_ty}.use_out");
                hints.known_symbols.insert(stem.clone());
                hints
                    .symbol_ops
                    .insert(stem, BTreeSet::from(["use_op".to_owned()]));
            }
            hints
        };

        let src = "\
from pkg import Alpha, Beta
def run(key: Alpha | Beta):
    out = key.derive()
    return out.use_out()
";
        let file = ClassifiedFile::new(
            RepoPath::new("union_recv.py").unwrap(),
            FileKind::Python,
            Origin::FirstParty,
            src.as_bytes(),
        );

        let uniform_hints = make_hints(Some("key_load"), Some("key_load"));
        let (module, errors) = lower_with_context(
            &file,
            src.as_bytes(),
            &Symbols::new(),
            Some(&uniform_hints),
            None,
        )
        .unwrap();
        assert!(!errors);
        let func = module
            .functions
            .iter()
            .find(|f| f.name.as_str() == "run")
            .unwrap();
        let derive_call = func.values.iter_enumerated().find_map(|(id, v)| {
            let Inst::Call {
                target: CallTarget::Candidates(cands),
                recv,
                ..
            } = &v.inst
            else {
                return None;
            };
            Some((
                id,
                *recv,
                cands.iter().map(SymbolPath::as_str).collect::<Vec<_>>(),
            ))
        });
        let (derive_id, derive_recv, derive_cands) =
            derive_call.expect("expected dynamic candidate-set call for uniform symbol_ops");
        assert_eq!(derive_cands, vec!["pkg.Alpha.derive", "pkg.Beta.derive"]);
        if let Some(recv_id) = derive_recv {
            assert!(
                !matches!(&func.values[recv_id].inst, Inst::Cast { ty, .. } if ty.as_str() == "pkg.Alpha" || ty.as_str() == "pkg.Beta"),
                "receiver must not be narrowed to a single candidate type"
            );
        }
        // Chained call on the result preserves both return types as dynamic candidates too.
        let chained_cands = func.values.iter().find_map(|v| {
            let Inst::Call {
                target: CallTarget::Candidates(cands),
                recv,
                ..
            } = &v.inst
            else {
                return None;
            };
            if *recv != Some(derive_id) {
                return None;
            }
            Some(cands.iter().map(SymbolPath::as_str).collect::<Vec<_>>())
        });
        assert_eq!(
            chained_cands,
            Some(vec!["pkg.AlphaOut.use_out", "pkg.BetaOut.use_out"])
        );

        // Disagreeing operations and mixed op/no-op candidates must stay virtual.
        for (a_op, b_op) in [(Some("sign"), Some("verify")), (Some("key_load"), None)] {
            let hints = make_hints(a_op, b_op);
            let (module, errors) =
                lower_with_context(&file, src.as_bytes(), &Symbols::new(), Some(&hints), None)
                    .unwrap();
            assert!(!errors);
            let func = module
                .functions
                .iter()
                .find(|f| f.name.as_str() == "run")
                .unwrap();
            assert!(
                func.values.iter().all(|v| !matches!(
                    &v.inst,
                    Inst::Call {
                        target: CallTarget::Candidates(cands),
                        ..
                    } if cands.iter().any(|sym| sym.as_str().contains(".derive"))
                )),
                "unexpected candidate narrowing for ({a_op:?}, {b_op:?})"
            );
            assert!(
                func.values.iter().any(|v| matches!(
                    &v.inst,
                    Inst::Call {
                        target: CallTarget::Static(sym),
                        ..
                    } if sym.as_str() == "key.derive"
                )),
                "expected unresolved key.derive call for ({a_op:?}, {b_op:?})"
            );
            assert!(
                func.values.iter().all(|v| !matches!(
                    &v.inst,
                    Inst::Cast { ty, .. } if ty.as_str() == "pkg.Alpha" || ty.as_str() == "pkg.Beta"
                )),
                "unexpected receiver cast for ({a_op:?}, {b_op:?})"
            );
        }
    }
}
