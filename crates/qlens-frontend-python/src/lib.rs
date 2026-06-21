// Breadcrumb: crates/qlens-frontend-python/src/lib.rs
//! Python tree-sitter frontend lowering source files to language-neutral `qIR`.

#![deny(missing_docs)]

pub mod declarations;
/// Lowering logic.
pub mod lower;

use qlens_core::{ClassifiedFile, FileKind, Symbols};
use qlens_frontend_common::{Frontend, FrontendError, Lowered};
use qlens_ir::{Language, Module};
use qlens_kb::kb::is_placeholder_return_token as is_placeholder_return_type;
use qlens_kb::{Kb, ModelLanguage, ReturnSpec};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use lower::{PythonKbHints, SelectorModuleHints};

/// Tree-sitter-backed frontend that lowers Python compilation units into validated `qIR`.
#[derive(Debug, Default, Clone)]
pub struct PythonFrontend {
    kb_hints: Option<Arc<PythonKbHints>>,
}

/// Records an operation and non-conflicting return type hint for a canonical KB symbol stem.
fn record_python_kb_symbol_hint(
    sym: &str,
    ret: Option<&str>,
    op: Option<&str>,
    hints: &mut PythonKbHints,
    return_conflicts: &mut BTreeSet<String>,
) {
    let stem = sym.split('(').next().unwrap_or(sym).trim();
    if stem.is_empty() {
        return;
    }
    hints.known_symbols.insert(stem.to_owned());
    if let Some(op_name) = op.map(str::trim).filter(|s| !s.is_empty()) {
        hints
            .symbol_ops
            .entry(stem.to_owned())
            .or_default()
            .insert(op_name.to_owned());
    }
    if let Some(ret_ty) = ret
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_placeholder_return_type(s))
    {
        if return_conflicts.contains(stem) {
            return;
        }
        match hints.symbol_returns.get(stem) {
            Some(prev) if prev != ret_ty => {
                hints.symbol_returns.remove(stem);
                return_conflicts.insert(stem.to_owned());
            }
            Some(_) => {}
            None => {
                hints
                    .symbol_returns
                    .insert(stem.to_owned(), ret_ty.to_owned());
            }
        }
    }
}

/// Populates generic module selector metadata from Python KB `selector` declarations.
fn populate_selector_hints(kb: &Kb, hints: &mut PythonKbHints) {
    let mut modules: BTreeMap<String, SelectorModuleHints> = BTreeMap::new();
    for model in kb
        .all_models()
        .filter(|m| m.library.ecosystem == ModelLanguage::Python)
    {
        let Some(mod_name) = model.required_module.as_deref() else {
            continue;
        };
        let dot = format!("{mod_name}.");
        for fm in model.functions.values() {
            let Some(selector) = fm.selector else {
                continue;
            };
            let entry = modules
                .entry(mod_name.to_owned())
                .or_insert_with(|| SelectorModuleHints {
                    module: mod_name.to_owned(),
                    module_dot: dot.clone(),
                    ..SelectorModuleHints::default()
                });
            if entry.return_ty.is_none() {
                entry.return_ty = fm
                    .returns
                    .as_ref()
                    .and_then(ReturnSpec::as_fixed)
                    .map(str::to_owned);
            }
            if let Some(arg_idx) = selector.argument {
                if let Some(selector_sym) = fm.symbols.iter().find(|s| s.starts_with(&dot)) {
                    entry.arg_factory_symbol = Some(selector_sym.clone());
                    entry.arg_factory_member = selector_sym.strip_prefix(&dot).map(str::to_owned);
                    entry.arg_factory_index = Some(arg_idx);
                }
            }
            if selector.member_name {
                for sym in &fm.symbols {
                    let stem = sym.split('(').next().unwrap_or(sym).trim();
                    if stem.starts_with(&dot) {
                        entry.member_factories.insert(stem.to_owned());
                    }
                }
            }
        }
    }

    for entry in modules.values_mut() {
        let Some(ret_ty) = entry.return_ty.as_deref() else {
            continue;
        };
        for model in kb
            .all_models()
            .filter(|m| m.library.ecosystem == ModelLanguage::Python)
        {
            if let Some(tm) = model.types.get(ret_ty) {
                for mm in tm.methods.values() {
                    if mm.lifecycle == Some(qlens_kb::CallLifecycle::Update) {
                        entry.update_methods.extend(
                            mm.symbols
                                .iter()
                                .filter_map(|sym| sym.rsplit('.').next().map(str::to_owned)),
                        );
                    }
                    if mm.lifecycle == Some(qlens_kb::CallLifecycle::Terminal) {
                        for sym in &mm.symbols {
                            if let Some(method) = sym.rsplit('.').next() {
                                entry
                                    .terminal_methods
                                    .entry(method.to_owned())
                                    .or_insert_with(|| sym.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    hints.selector_modules = modules;
}

/// Adds symbol, type and operation facts from an explicitly supplied knowledge base.
#[must_use]
pub fn extract_python_kb_hints(kb: &Kb, mut hints: PythonKbHints) -> PythonKbHints {
    populate_selector_hints(kb, &mut hints);

    let mut return_conflicts = BTreeSet::new();
    for model in kb
        .all_models()
        .filter(|m| m.library.ecosystem == ModelLanguage::Python)
    {
        if let Some(required) = &model.required_module {
            hints.required_modules.insert(required.clone());
            for (alias, target) in &model.module_aliases {
                if qlens_kb::kb::is_required_module_alias(required, alias, target) {
                    hints.required_modules.insert(alias.clone());
                }
            }
        }
        for fm in model.functions.values() {
            let fixed_ret = fm.returns.as_ref().and_then(ReturnSpec::as_fixed);
            for sym in &fm.symbols {
                let stem = sym.split('(').next().unwrap_or(sym).trim();
                if fm.lifecycle == Some(qlens_kb::CallLifecycle::ParameterDescriptor)
                    && fm.operation.is_none()
                {
                    hints.parameter_descriptor_symbols.insert(stem.to_owned());
                }
                let ret = fixed_ret.filter(|_| !hints.polymorphic_loaders.contains_key(stem));
                record_python_kb_symbol_hint(
                    sym,
                    ret,
                    fm.operation.map(qlens_core::Operation::as_str),
                    &mut hints,
                    &mut return_conflicts,
                );
            }
        }
        for (type_name, tm) in &model.types {
            if tm.default_lifecycle == Some(qlens_kb::CallLifecycle::ParameterDescriptor) {
                hints.known_symbols.insert(type_name.clone());
            }
            for (fname, fspec) in &tm.fields {
                if let Some(kind) = fspec.type_name.as_deref() {
                    hints
                        .type_field_types
                        .insert((type_name.clone(), fname.clone()), kind.to_owned());
                }
            }
            let type_op = tm.operation.map(qlens_core::Operation::as_str);
            for fac in &tm.factory {
                let ret = fac
                    .returns
                    .as_ref()
                    .and_then(ReturnSpec::as_fixed)
                    .map(|r| if r == "this" { type_name.as_str() } else { r })
                    .or(Some(type_name.as_str()));
                record_python_kb_symbol_hint(
                    &fac.symbol,
                    ret,
                    type_op,
                    &mut hints,
                    &mut return_conflicts,
                );
            }
            for mm in tm.methods.values() {
                let ret = mm.returns.as_ref().and_then(ReturnSpec::as_fixed).map(|r| {
                    if r == "this" {
                        type_name.as_str()
                    } else {
                        r
                    }
                });
                let op = mm.operation.map(qlens_core::Operation::as_str).or(type_op);
                for sym in &mm.symbols {
                    record_python_kb_symbol_hint(sym, ret, op, &mut hints, &mut return_conflicts);
                }
            }
        }
    }
    let descriptor_type_syms: Vec<String> = hints
        .known_symbols
        .iter()
        .filter(|sym| kb.is_parameter_descriptor(sym, None))
        .cloned()
        .collect();
    hints
        .parameter_descriptor_symbols
        .extend(descriptor_type_syms);
    hints.kb = Some(kb.clone());
    hints
}

impl PythonFrontend {
    /// Creates a new stateless [`PythonFrontend`].
    #[must_use]
    pub const fn new() -> Self {
        Self { kb_hints: None }
    }

    /// Uses only the caller's knowledge base for symbol and type information.
    #[must_use]
    pub fn with_kb(kb: &Kb) -> Self {
        Self {
            kb_hints: Some(Arc::new(extract_python_kb_hints(
                kb,
                PythonKbHints::default(),
            ))),
        }
    }

    /// Lower the direct module and resolve additional facts against its
    /// immutable instructions, declarations and original syntax. The lookup
    /// may supply a previously parsed tree for these exact source bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid source, invalid IR or a failed projection.
    pub fn lower_with_projection<T>(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
        hints: Option<&PythonKbHints>,
        index: &dyn lower::ClassLookup,
        project: impl for<'a> FnOnce(
            &Module,
            &lower::FileLowerCtx<'a>,
            tree_sitter::Node<'a>,
        ) -> Result<T, FrontendError>,
    ) -> Result<(Module, T, bool), FrontendError> {
        lower::lower_projected(
            file,
            src,
            symbols,
            self.kb_hints.as_deref(),
            hints,
            index,
            project,
        )
    }

    /// Lowers recoverable syntax and reports whether the parser encountered errors.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid encoding, parser failure or invalid `qIR`.
    pub fn lower_with_status(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<(Module, bool), FrontendError> {
        lower::lower_with_context(file, src, symbols, self.kb_hints.as_deref(), None)
    }
}

impl Frontend for PythonFrontend {
    /// Returns [`Language::Python`].
    fn language(&self) -> Language {
        Language::Python
    }

    /// Returns `true` when `file.kind` is [`FileKind::Python`].
    fn accepts(&self, file: &ClassifiedFile) -> bool {
        matches!(file.kind, FileKind::Python)
    }

    /// Lowers a Python compilation unit into a validated [`Lowered`] `qIR` result.
    fn lower(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<Lowered, FrontendError> {
        let (module, has_errors) = self.lower_with_status(file, src, symbols)?;
        Ok(Lowered::plain(module, has_errors))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qlens_core::{Origin, RepoPath};
    use qlens_ir::{validate, CallTarget, Inst, Literal};

    fn lower(src: &str) -> (Module, bool) {
        let bytes = src.as_bytes();
        let file = ClassifiedFile::new(
            RepoPath::new("example.py").unwrap(),
            FileKind::Python,
            Origin::FirstParty,
            bytes,
        );
        PythonFrontend::new()
            .lower_with_status(&file, bytes, &Symbols::new())
            .unwrap()
    }

    #[test]
    fn resolves_named_and_module_imports_without_losing_shadowing() {
        let src = "import alpha as a\nfrom mod import f as g\na.f()\ndef child(a):\n    a.f()\n    g(name='test')\na = other\na.f()";
        let (module, errors) = lower(src);
        assert!(!errors);
        let mut calls: Vec<_> = module
            .functions
            .iter()
            .flat_map(|func| func.values.iter())
            .filter_map(|value| {
                let Inst::Call {
                    target: CallTarget::Static(name),
                    kwargs,
                    ..
                } = &value.inst
                else {
                    return None;
                };
                Some((value.span.byte_start, name.as_str(), kwargs))
            })
            .collect();
        calls.sort_by_key(|call| call.0);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].1, "alpha.f");
        assert_eq!(calls[1].1, "mod.f");
        assert_eq!(calls[1].2[0].0, "name");
        assert_eq!(calls[1].0 as usize, src.find("g(name='test')").unwrap());
        assert!(module
            .diagnostics
            .iter()
            .any(|d| d.code == qlens_ir::IrDiagnosticCode::PythonReboundModuleCall));
    }

    #[test]
    fn local_call_result_is_the_receiver_until_reassigned() {
        let (module, errors) =
            lower("import alpha as lib\nx = lib.build()\nx.finish()\nx = None\nx.finish()");
        assert!(!errors);
        let function = module.functions.first().unwrap();
        let calls: Vec<_> = function
            .values
            .iter_enumerated()
            .filter_map(|(id, v)| {
                let Inst::Call { recv, target, .. } = &v.inst else {
                    return None;
                };
                Some((id, *recv, target))
            })
            .collect();
        assert_eq!(calls.len(), 3);
        assert!(matches!(calls[0].2, CallTarget::Static(sym) if sym.as_str() == "alpha.build"));
        assert_eq!(calls[1].1, Some(calls[0].0));
        assert_eq!(
            function.values[calls[2].1.unwrap()].inst,
            Inst::Const(Literal::Null)
        );
    }

    #[test]
    fn strict_lowering_preserves_path_and_keywords_in_validated_ir() {
        let bytes = b"from p import f as g\nname = 'example'\ng(label=name)\n";
        let file = ClassifiedFile::new(
            RepoPath::new("lib/tool.py").unwrap(),
            FileKind::Python,
            Origin::FirstParty,
            bytes,
        );
        let symbols = Symbols::new();
        assert!(PythonFrontend::new().accepts(&file));
        let lowered = PythonFrontend::new().lower(&file, bytes, &symbols).unwrap();
        assert!(!lowered.recovered);
        let module = lowered.module;
        assert_eq!(module.file, file.path);
        assert_eq!(module.language, Language::Python);
        assert_eq!(module.imports[0].path.as_str(), "p.f");
        let body = module.functions.first().unwrap();
        validate(body).unwrap();
        let call = body
            .values
            .iter()
            .find(|value| matches!(value.inst, Inst::Call { .. }))
            .unwrap();
        assert_eq!(symbols.resolve(call.span.file), "lib/tool.py");
        let Inst::Call {
            target: CallTarget::Static(name),
            kwargs,
            ..
        } = &call.inst
        else {
            panic!("missing qualified function call");
        };
        assert_eq!(name.as_str(), "p.f");
        assert_eq!(kwargs.len(), 1);
        assert_eq!(kwargs[0].0, "label");
        assert_eq!(
            body.values[kwargs[0].1].inst,
            Inst::Const(Literal::Str("example".to_owned()))
        );
        assert!(
            PythonFrontend::new()
                .lower(&file, b"g(", &symbols)
                .unwrap()
                .recovered
        );
    }

    #[test]
    fn distinguishes_imported_arguments_from_lookalike_text() {
        let src = "from pkg import build as f\nrun(f, 'pkg.build', local.build, factory=f)";
        let (module, errors) = lower(src);
        assert!(!errors);
        let body = module.functions.first().unwrap();
        let (args, kwargs) = body
            .values
            .iter()
            .find_map(|v| match &v.inst {
                Inst::Call { args, kwargs, .. } => Some((args, kwargs)),
                _ => None,
            })
            .unwrap();
        let reference = &module.imports[0];
        assert_eq!(reference.alias.as_deref(), Some("f"));
        assert_eq!(reference.path.as_str(), "pkg.build");
        let written: Vec<_> = args
            .iter()
            .map(|&id| {
                let span = &body.values[id].span;
                &src[span.byte_start as usize..span.byte_end as usize]
            })
            .collect();
        assert_eq!(written, ["f", "'pkg.build'", "local.build", "f"]);
        assert_eq!(kwargs.as_slice(), [("factory".to_owned(), args[3])]);
        assert_eq!(
            body.values[args[0]].inst,
            Inst::GlobalRef(qlens_ir::GlobalTarget::Symbol(qlens_ir::SymbolPath::new(
                "pkg.build"
            )))
        );
        assert_eq!(
            body.values[args[1]].inst,
            Inst::Const(Literal::Str("pkg.build".to_owned()))
        );
        assert_eq!(
            body.values[args[2]].inst,
            Inst::Const(Literal::Str("local.build".to_owned()))
        );
        assert_eq!(
            body.values[args[3]].inst,
            Inst::GlobalRef(qlens_ir::GlobalTarget::Symbol(qlens_ir::SymbolPath::new(
                "pkg.build"
            )))
        );
    }

    #[test]
    fn unrebound_imported_references_emit_global_ref_and_respect_shadowing_and_rebinds() {
        let src = r#"
import hashlib
import hashlib as hmod
from pkg.sub import item as item_alias
import mod_r
import mod_m
mod_r = custom
mod_m.attr = custom
capture(hashlib.sha256, hmod.sha256, item_alias, mod_r.attr, mod_m.attr)

def shadowed(hashlib):
    return hashlib.sha256

class Holder:
    def fetch(self):
        return self.hashlib
"#;
        let (module, errors) = lower(src);
        assert!(!errors);
        let top = module
            .functions
            .iter()
            .find(|f| f.name.as_str() == "<module>")
            .unwrap();
        let args = top
            .values
            .iter()
            .find_map(|v| match &v.inst {
                Inst::Call {
                    target: CallTarget::Static(name),
                    args,
                    ..
                } if name.as_str() == "capture" => Some(args),
                _ => None,
            })
            .unwrap();
        assert_eq!(args.len(), 5);
        assert_eq!(
            top.values[args[0]].inst,
            Inst::GlobalRef(qlens_ir::GlobalTarget::Symbol(qlens_ir::SymbolPath::new(
                "hashlib.sha256"
            )))
        );
        assert_eq!(
            top.values[args[1]].inst,
            Inst::GlobalRef(qlens_ir::GlobalTarget::Symbol(qlens_ir::SymbolPath::new(
                "hashlib.sha256"
            )))
        );
        assert_eq!(
            top.values[args[2]].inst,
            Inst::GlobalRef(qlens_ir::GlobalTarget::Symbol(qlens_ir::SymbolPath::new(
                "pkg.sub.item"
            )))
        );
        assert_eq!(
            top.values[args[3]].inst,
            Inst::Const(Literal::Str("mod_r.attr".to_owned()))
        );
        assert_eq!(
            top.values[args[4]].inst,
            Inst::Const(Literal::Str("mod_m.attr".to_owned()))
        );

        let shadowed = module
            .functions
            .iter()
            .find(|f| f.name.as_str() == "shadowed")
            .unwrap();
        let shadowed_ret = shadowed
            .blocks
            .iter()
            .find_map(|b| match b.terminator {
                qlens_ir::Terminator::Return(Some(val)) => Some(val),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            shadowed.values[shadowed_ret].inst,
            Inst::Const(Literal::Str("hashlib.sha256".to_owned()))
        );

        let method = module.functions.iter().find(|f| f.attrs.is_method).unwrap();
        let method_ret = method
            .blocks
            .iter()
            .find_map(|b| match b.terminator {
                qlens_ir::Terminator::Return(Some(val)) => Some(val),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            method.values[method_ret].inst,
            Inst::Const(Literal::Str("self.hashlib".to_owned()))
        );
    }

    #[test]
    fn malformed_expression_preserves_partial_status() {
        assert!(lower("object.method(").1);
    }

    #[test]
    fn parameter_and_method_attrs_preserve_binding_metadata_without_marker_opaques() {
        use qlens_ir::{CallableMethodKind, ParamKind};

        let (module,errors) = lower("def plain(a):\n    return a\n\nclass Service:\n    @classmethod\n    def build(cls, a, /, b, *, c):\n        return a\n");
        assert!(!errors);
        let plain = module
            .functions
            .iter()
            .find(|f| f.params.len() == 1)
            .unwrap();
        assert_eq!(
            plain.attrs.method_kind,
            Some(CallableMethodKind::FreeFunction)
        );
        assert_eq!(plain.attrs.param_bindings.len(), 1);
        assert_eq!(
            plain.attrs.param_bindings[0].kind,
            ParamKind::PositionalOrKeyword
        );
        assert_eq!(plain.attrs.param_bindings[0].pos_slot, Some(0));

        let method = module
            .functions
            .iter()
            .find(|f| f.params.len() == 3)
            .unwrap();
        assert!(method
            .values
            .iter()
            .all(|v| !matches!(&v.inst, Inst::Opaque { .. })));
        assert_eq!(
            method.attrs.method_kind,
            Some(CallableMethodKind::ClassMethod)
        );
        assert_eq!(method.attrs.param_bindings.len(), 3);
        assert_eq!(
            method.attrs.param_bindings[0].kind,
            ParamKind::PositionalOnly
        );
        assert_eq!(method.attrs.param_bindings[0].pos_slot, Some(0));
        assert_eq!(
            method.attrs.param_bindings[1].kind,
            ParamKind::PositionalOrKeyword
        );
        assert_eq!(method.attrs.param_bindings[1].pos_slot, Some(1));
        assert_eq!(method.attrs.param_bindings[2].kind, ParamKind::KeywordOnly);
        assert_eq!(method.attrs.param_bindings[2].pos_slot, None);
    }

    #[test]
    fn chained_methods_do_not_reuse_a_shadowed_module_name() {
        let (module, errors) =
            lower("import alpha as lib\ndef call(lib):\n    return lib.build().finish()\n");
        assert!(!errors);
        let body = module.functions.first().unwrap();
        let calls: Vec<_> = body
            .values
            .iter_enumerated()
            .filter_map(|(id, value)| {
                let Inst::Call { target, recv, .. } = &value.inst else {
                    return None;
                };
                Some((id, target, *recv))
            })
            .collect();
        assert_eq!(calls.len(), 2);
        assert!(matches!(calls[0].1, CallTarget::Virtual{method} if method == "build"));
        assert!(matches!(calls[1].1, CallTarget::Virtual{method} if method == "finish"));
        assert_eq!(calls[1].2, Some(calls[0].0));
    }

    #[test]
    fn try_except_none_fallback_preserves_imported_module_across_methods() {
        let src = r#"
try:
    from pkg.sub import opt
except ImportError:
    opt = None

class Handler:
    def __init__(self):
        self.key = None

    def available(self):
        if opt is None:
            return False
        opt.Key.create()
        return True

    def start(self):
        self.key = opt.Key.create()
        return self.key.derive()

    def load(self, raw):
        peer = opt.Peer.from_bytes(raw)
        return peer.exchange()
"#;
        let (module, errors) = lower(src);
        assert!(!errors);
        assert!(
            module
                .diagnostics
                .iter()
                .all(|d| d.code != qlens_ir::IrDiagnosticCode::PythonReboundModuleCall),
            "{:?}",
            module.diagnostics
        );
        let static_calls: Vec<_> = module
            .functions
            .iter()
            .flat_map(|func| func.values.iter())
            .filter_map(|value| match &value.inst {
                Inst::Call {
                    target: CallTarget::Static(name),
                    ..
                } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert!(module
            .imports
            .iter()
            .any(|imp| imp.path.as_str() == "pkg.sub.opt"));
        assert_eq!(
            static_calls
                .iter()
                .filter(|&&name| name == "opt.Key.create")
                .count(),
            2
        );
        assert!(static_calls.contains(&"opt.Peer.from_bytes"));

        // Calls inside the except handler itself and modules later reassigned to a non-None value
        // remain dynamic.
        let rebound_src = r#"
try:
    from pkg.sub import opt
except ImportError:
    opt = None
    opt.Key.create()

try:
    from pkg.sub import other
except ImportError:
    other = None

def use_other():
    return other.Key.create()

other = replacement
"#;
        let (rebound_module, rebound_errors) = lower(rebound_src);
        assert!(!rebound_errors);
        let rebound_count = rebound_module
            .diagnostics
            .iter()
            .filter(|d| d.code == qlens_ir::IrDiagnosticCode::PythonReboundModuleCall)
            .count();
        assert_eq!(rebound_count, 2, "{:?}", rebound_module.diagnostics);
        assert!(rebound_module
            .functions
            .iter()
            .flat_map(|func| func.values.iter())
            .all(|value| !matches!(
                &value.inst,
                Inst::Call {
                    target: CallTarget::Static(name),
                    ..
                } if name.as_str() == "opt.Key.create" || name.as_str() == "other.Key.create"
            )));
    }

    #[test]
    fn bytes_literals_lower_to_bytes_instead_of_str() {
        let src = r#"
RAW_BYTES = b"256"
RAW_TEXT = "256"
run(a=b"256", b=B'256', c=rb"256", d="256", e=r"256")
"#;
        let (module, errors) = lower(src);
        assert!(!errors);
        let raw_bytes = module
            .globals
            .iter()
            .find(|g| g.name.as_str() == "RAW_BYTES")
            .unwrap();
        assert_eq!(raw_bytes.value, Some(Literal::Bytes(b"256".to_vec())));
        let raw_text = module
            .globals
            .iter()
            .find(|g| g.name.as_str() == "RAW_TEXT")
            .unwrap();
        assert_eq!(raw_text.value, Some(Literal::Str("256".to_owned())));

        let body = module.functions.first().unwrap();
        let kwargs = body
            .values
            .iter()
            .find_map(|v| match &v.inst {
                Inst::Call {
                    target: CallTarget::Static(name),
                    kwargs,
                    ..
                } if name.as_str() == "run" => Some(kwargs),
                _ => None,
            })
            .unwrap();
        let got: Vec<(&str, &Inst)> = kwargs
            .iter()
            .map(|(k, v)| (k.as_str(), &body.values[*v].inst))
            .collect();
        assert_eq!(
            got,
            [
                ("a", &Inst::Const(Literal::Bytes(b"256".to_vec()))),
                ("b", &Inst::Const(Literal::Bytes(b"256".to_vec()))),
                ("c", &Inst::Const(Literal::Bytes(b"256".to_vec()))),
                ("d", &Inst::Const(Literal::Str("256".to_owned()))),
                ("e", &Inst::Const(Literal::Str("256".to_owned()))),
            ]
        );
    }

    #[test]
    fn required_module_aliases_preserve_written_call_spelling() {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = TempDir(
            std::env::temp_dir().join(format!("qlens-py-mod-alias-test-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(dir.0.join("algorithms")).unwrap();
        std::fs::create_dir_all(dir.0.join("models/python")).unwrap();
        std::fs::write(
            dir.0.join("manifest.yaml"),
            "kb_version: 1.0.0\nschema_version: 1\nmin_schema_version: 1\ncreated: '2026-06-19T00:00:00Z'\nfiles:\n- algorithms/families.yaml\n- models/python/alias.yaml\n",
        )
        .unwrap();
        std::fs::write(
            dir.0.join("algorithms/families.yaml"),
            "- id: sha-256\n  family: SHA-2\n  primitive: hash\n  maturity: stable\n  operations: [hash]\n  classical_security: { fixed: 128 }\n  quantum: { status: grover_reduced, effective_bits: 85 }\n  refs: [FIPS 180-4]\n",
        )
        .unwrap();
        std::fs::write(
            dir.0.join("models/python/alias.yaml"),
            "- model: example-alpha\n  required_module: alpha_pkg\n  module_aliases:\n    beta_pkg: alpha_pkg\n    alpha_pkg: alpha_pkg\n    unrelated_leaf: other_pkg.leaf\n  library: { ecosystem: python, purl: pkg:pypi/alpha-example }\n  maturity: stable\n  functions:\n    alpha_pkg.sub.digest:\n      symbols: [alpha_pkg.sub.digest]\n      operation: hash\n      implies: sha-256\n      lifecycle: factory\n",
        )
        .unwrap();

        let kb = Kb::load_dir(&dir.0).unwrap();
        let hints = extract_python_kb_hints(&kb, PythonKbHints::default());
        assert!(hints.required_modules.contains("alpha_pkg"));
        assert!(hints.required_modules.contains("beta_pkg"));
        assert!(!hints.required_modules.contains("unrelated_leaf"));

        let src = b"from beta_pkg.sub import digest\nfrom beta_pkg_other.sub import other_call\ndigest(b'x')\nother_call(b'x')\n";
        let file = ClassifiedFile::new(
            RepoPath::new("alias_sample.py").unwrap(),
            FileKind::Python,
            qlens_core::Origin::FirstParty,
            src,
        );
        let frontend = PythonFrontend::with_kb(&kb);
        let module = frontend.lower(&file, src, &Symbols::new()).unwrap().module;
        let callees: Vec<&str> = module
            .functions
            .iter()
            .flat_map(|f| f.values.iter())
            .filter_map(|v| match &v.inst {
                Inst::Call {
                    target: CallTarget::Static(sym),
                    ..
                } => Some(sym.as_str()),
                _ => None,
            })
            .collect();
        assert!(callees.contains(&"digest"), "{callees:?}");
        assert!(
            callees.contains(&"beta_pkg_other.sub.other_call"),
            "{callees:?}"
        );
    }

    /// Verifies that rebound selector references and rebound module calls emit
    /// `OpaqueKind::SourceIdent` while module-level literal globals retain `GlobalTarget::Symbol`.
    #[test]
    fn rebound_references_use_source_ident_distinct_from_static_globals() {
        let mut hints = PythonKbHints::default();
        hints.selector_modules.insert(
            "mod_s".to_owned(),
            SelectorModuleHints {
                module: "mod_s".to_owned(),
                module_dot: "mod_s.".to_owned(),
                member_factories: BTreeSet::from(["mod_s.item".to_owned()]),
                ..SelectorModuleHints::default()
            },
        );
        let src = "\
import mod_s
import alpha as a
CONST_VAL = 'hello'
mod_s = custom
a = other
def read_all():
    x = mod_s.item
    y = mod_s
    z = CONST_VAL
    return (x, y, z, a.f())
";
        let file = ClassifiedFile::new(
            RepoPath::new("rebound.py").unwrap(),
            FileKind::Python,
            Origin::FirstParty,
            src.as_bytes(),
        );
        let (module, errors) =
            lower::lower_with_context(&file, src.as_bytes(), &Symbols::new(), Some(&hints), None)
                .unwrap();
        assert!(!errors);
        let func = module
            .functions
            .iter()
            .find(|f| f.name.as_str() == "read_all")
            .unwrap();

        let dyn_target = func
            .values
            .iter()
            .find_map(|v| match &v.inst {
                Inst::Call {
                    target: CallTarget::Dynamic(id),
                    ..
                } => Some(&func.values[*id].inst),
                _ => None,
            })
            .expect("expected dynamic call for rebound module");
        assert!(
            matches!(
                dyn_target,
                Inst::Opaque {
                    kind: qlens_ir::OpaqueKind::SourceIdent,
                    label: Some(lbl),
                    args,
                } if lbl == "a.f" && args.is_empty()
            ),
            "unexpected rebound call target: {dyn_target:?}"
        );

        let load_base = func
            .values
            .iter()
            .find_map(|v| match &v.inst {
                Inst::Load { base, field } if field.as_str() == "item" => {
                    Some(&func.values[*base].inst)
                }
                _ => None,
            })
            .expect("expected field load for rebound selector member");
        assert!(
            matches!(
                load_base,
                Inst::Opaque {
                    kind: qlens_ir::OpaqueKind::SourceIdent,
                    label: Some(lbl),
                    args,
                } if lbl == "mod_s" && args.is_empty()
            ),
            "unexpected rebound selector base: {load_base:?}"
        );

        let global_syms: Vec<&str> = func
            .values
            .iter()
            .filter_map(|v| match &v.inst {
                Inst::GlobalRef(qlens_ir::GlobalTarget::Symbol(sym)) => Some(sym.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(global_syms, vec!["CONST_VAL"]);
    }
}
