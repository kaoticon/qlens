// Breadcrumb: crates/qlens-frontend-js/src/lib.rs — JavaScript, TypeScript, and TSX language frontend lowering source files to qIR.
//! JavaScript, TypeScript, and TSX frontend lowering source files to language-neutral `qIR`

#![deny(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Tree-sitter CST-based multi-block SSA lowering of JavaScript and TypeScript to `qIR`.
pub mod lower;
/// Relative module syntax.
pub mod package;
/// Source locations in local JavaScript and TypeScript forwarding chains.
pub mod wrappers;

pub use lower::lower_js_file;

use qlens_core::RepoPath;
use qlens_core::{ClassifiedFile, FileKind, Symbols};
use qlens_frontend_common::{Frontend, FrontendError, Lowered};
use qlens_ir::{CallTarget, Language, Module};
use qlens_kb::{
    Kb, MethodModel, ModelLanguage, ParamMeaning, ReturnSpec, TypeModel, WhenArgRule, WhenArgValue,
};

/// Precomputed JavaScript/TypeScript Knowledge Base indices used to lower imports, aliases, and returns
/// without hardcoded library or API names in scanner code (see `docs/design/kb-boundary.md`).
#[derive(Debug, Clone)]
pub(crate) struct JsKbData {
    /// Loaded Knowledge Base handle.
    pub(crate) kb: Kb,
    /// Module specifier normalization table (`"crypto" -> "node:crypto"`, `"tls" -> "node:tls"`).
    pub(crate) module_specifier_aliases: BTreeMap<String, String>,
    /// Fully qualified owners of modeled package exports.
    pub(crate) callable_owners: BTreeSet<String>,
    /// Canonical root module namespaces (`"node:crypto"`, `"node:tls"`, ...) from `module_specifier_aliases`.
    pub(crate) root_module_namespaces: BTreeSet<String>,
    /// Package specifiers whose default export resolves directly to a modeled JS function symbol.
    pub(crate) default_export_targets: BTreeMap<String, String>,
    /// Global identifiers/paths seeded into every JS file alias table from the KB catalog.
    pub(crate) default_aliases: BTreeMap<String, String>,
    /// Dotted namespace/property prefixes mapped to canonical KB owners (`"node:crypto.webcrypto" -> "webcrypto"`, `"webcrypto.subtle" -> "webcrypto.SubtleCrypto"`, ...).
    pub(crate) dotted_prefix_aliases: BTreeMap<String, String>,
    /// Exact full-symbol aliases (`"node:crypto.getRandomValues" -> "webcrypto.getRandomValues"`).
    pub(crate) exact_symbol_aliases: BTreeMap<String, String>,
    /// Trailing multi-segment symbol suffixes mapped to canonical KB symbols (`".crypto.getRandomValues" -> "webcrypto.getRandomValues"`).
    pub(crate) wildcard_symbol_suffixes: BTreeMap<String, String>,
    /// Trailing prefix segments mapped to canonical owners (`".subtle" -> "webcrypto.SubtleCrypto"`, `".nodeCrypto" -> "node:crypto"`).
    pub(crate) wildcard_prefix_suffixes: BTreeMap<String, String>,
    /// Methods returning `this` with `ApiCallRole::Update` so fluent calls preserve the receiver SSA value.
    pub(crate) fluent_self_update_methods: BTreeSet<String>,
    /// Terminal type methods returning a non-type placeholder (`"data_out"`) so chaining stops inferring a handle type.
    pub(crate) terminal_non_this_methods: BTreeSet<String>,
    /// Array-of-usage `when_arg` algorithm hints: `symbol -> Vec<(arg_idx, match_scalar, alg_param_idx, implied_alg)>`.
    pub(crate) array_usage_arg_hints: BTreeMap<String, Vec<(usize, String, usize, String)>>,
    /// KB-declared option-object field path -> semantic meaning across all JS models.
    pub(crate) field_meanings: BTreeMap<String, ParamMeaning>,
    /// Callables declaring `returns: { copy_of: idx }`.
    pub(crate) copy_of_returns: BTreeMap<String, usize>,
    /// Callables declaring `returns: { merge_of: [idx, ...] }`.
    pub(crate) merge_of_returns: BTreeMap<String, Vec<usize>>,
    /// KB `when_arg` suppression rules (`role: unknown, operation: "none"`) evaluated cleanly during lowering.
    pub(crate) static_when_arg_suppressions: BTreeMap<String, Vec<WhenArgRule>>,
    /// Symbol stems in JS KB models with non-empty `returns` or factory declarations, fast-filtering `infer_js_return_type`.
    pub(crate) return_candidate_stems: HashSet<String>,
    /// Fast exact-alias lookup table mirroring [`Self::exact_symbol_aliases`] for zero-overhead per-call dispatch.
    pub(crate) exact_symbol_aliases_fast: HashMap<String, String>,
    /// Fast prefix-alias lookup table mirroring [`Self::dotted_prefix_aliases`].
    pub(crate) dotted_prefix_aliases_fast: HashMap<String, String>,
    /// Fast lookup set of modeled JS KB callable stems (`functions`, `factory`, and exact aliases).
    pub(crate) callable_symbols: HashSet<String>,
}

/// Priority rank for closed [`ParamMeaning`] variants when indexing option-object field meanings.
const fn field_meaning_priority(meaning: ParamMeaning) -> Option<u8> {
    match meaning {
        ParamMeaning::Algorithm => Some(0),
        ParamMeaning::Curve => Some(1),
        ParamMeaning::Hash => Some(2),
        ParamMeaning::KeySize => Some(3),
        ParamMeaning::MinProtocolVersion
        | ParamMeaning::MaxProtocolVersion
        | ParamMeaning::ProtocolVersion => Some(4),
        ParamMeaning::CipherSuites => Some(5),
        _ => None,
    }
}

/// Records a KB-declared option-object field path and meaning, retaining the highest-priority meaning.
fn record_field_meaning(
    out: &mut BTreeMap<String, ParamMeaning>,
    path: &str,
    meaning: ParamMeaning,
) {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return;
    }
    let next_rank = field_meaning_priority(meaning).unwrap_or(u8::MAX);
    match out.get(trimmed).copied() {
        Some(prev) if field_meaning_priority(prev).unwrap_or(u8::MAX) <= next_rank => {}
        _ => {
            out.insert(trimmed.to_owned(), meaning);
        }
    }
}

/// Records value-preserving return contracts (`copy_of` / `merge_of`) for a callable symbol.
fn record_value_preserving_return(
    sym: &str,
    ret: Option<&ReturnSpec>,
    copy_of: &mut BTreeMap<String, usize>,
    merge_of: &mut BTreeMap<String, Vec<usize>>,
) {
    let Some(spec) = ret else {
        return;
    };
    let stem = sym.split('(').next().unwrap_or(sym).trim();
    if stem.is_empty() {
        return;
    }
    if let Some(idx) = spec.copy_of() {
        copy_of.insert(stem.to_owned(), idx);
    } else if let Some(indices) = spec.merge_of() {
        merge_of.insert(stem.to_owned(), indices.to_vec());
    }
}

/// Intermediate symbol and contract tables accumulated while indexing JS Knowledge Base models.
#[derive(Default)]
struct JsKbSymbolTables {
    default_export_targets: BTreeMap<String, String>,
    dotted_prefix_aliases: BTreeMap<String, String>,
    exact_symbol_aliases: BTreeMap<String, String>,
    wildcard_symbol_suffixes: BTreeMap<String, String>,
    fluent_self_update_methods: BTreeSet<String>,
    terminal_non_this_methods: BTreeSet<String>,
    array_usage_arg_hints: BTreeMap<String, Vec<(usize, String, usize, String)>>,
    field_meanings: BTreeMap<String, ParamMeaning>,
    copy_of_returns: BTreeMap<String, usize>,
    merge_of_returns: BTreeMap<String, Vec<usize>>,
    static_when_arg_suppressions: BTreeMap<String, Vec<WhenArgRule>>,
    return_candidate_stems: HashSet<String>,
    callable_symbols: HashSet<String>,
}

/// Indexes a JS KB [`TypeModel`]'s fields, factories, and methods into `tables`.
fn index_js_type_model(tm: &TypeModel, tables: &mut JsKbSymbolTables) {
    for (fname, fspec) in &tm.fields {
        record_field_meaning(&mut tables.field_meanings, fname, fspec.meaning);
    }
    for fac in &tm.factory {
        for param in &fac.params {
            for binding in &param.fields {
                record_field_meaning(&mut tables.field_meanings, &binding.path, binding.meaning);
            }
        }
        let stem = fac.symbol.split('(').next().unwrap_or(&fac.symbol).trim();
        if !stem.is_empty() {
            tables.return_candidate_stems.insert(stem.to_owned());
            tables.callable_symbols.insert(stem.to_owned());
            record_value_preserving_return(
                stem,
                fac.returns.as_ref(),
                &mut tables.copy_of_returns,
                &mut tables.merge_of_returns,
            );
        }
    }
    for mm in tm.methods.values() {
        for param in &mm.params {
            for binding in &param.fields {
                record_field_meaning(&mut tables.field_meanings, &binding.path, binding.meaning);
            }
        }
        if mm.returns.is_some() {
            for sym in &mm.symbols {
                let stem = sym.split('(').next().unwrap_or(sym).trim();
                if !stem.is_empty() {
                    tables.return_candidate_stems.insert(stem.to_owned());
                    record_value_preserving_return(
                        stem,
                        mm.returns.as_ref(),
                        &mut tables.copy_of_returns,
                        &mut tables.merge_of_returns,
                    );
                }
            }
        }
        let is_self_ret = mm.returns.as_ref().and_then(|r| r.as_fixed()) == Some("this");
        if is_self_ret && mm.lifecycle == Some(qlens_kb::CallLifecycle::Update) {
            for sym in &mm.symbols {
                tables.fluent_self_update_methods.insert(sym.clone());
            }
        }
        if !is_self_ret && mm.lifecycle == Some(qlens_kb::CallLifecycle::Terminal) {
            for sym in &mm.symbols {
                tables.terminal_non_this_methods.insert(sym.clone());
            }
        }
    }
}

/// Indexes a JS KB top-level function [`MethodModel`] into `tables`.
fn index_js_function_model(
    fn_key: &str,
    fm: &MethodModel,
    root_module_namespaces: &BTreeSet<String>,
    tables: &mut JsKbSymbolTables,
) {
    for param in &fm.params {
        for binding in &param.fields {
            record_field_meaning(&mut tables.field_meanings, &binding.path, binding.meaning);
        }
    }
    let fn_stem = fn_key.split('(').next().unwrap_or(fn_key);
    if !fn_stem.is_empty() {
        tables.callable_symbols.insert(fn_stem.to_owned());
    }
    for sym in &fm.symbols {
        let stem = sym.split('(').next().unwrap_or(sym).trim();
        if !stem.is_empty() {
            tables.callable_symbols.insert(stem.to_owned());
            if fm.returns.is_some() {
                tables.return_candidate_stems.insert(stem.to_owned());
                record_value_preserving_return(
                    stem,
                    fm.returns.as_ref(),
                    &mut tables.copy_of_returns,
                    &mut tables.merge_of_returns,
                );
            }
        }
    }
    if let Some(default_sym) = fm.symbols.iter().find(|s| s.ends_with(".default")) {
        if let Some(pkg) = default_sym.strip_suffix(".default") {
            let prefix_dot = format!("{pkg}.");
            let target = fm
                .symbols
                .iter()
                .find(|s| s.starts_with(&prefix_dot) && !s.ends_with(".default"))
                .unwrap_or(default_sym);
            tables
                .default_export_targets
                .insert(pkg.to_owned(), target.clone());
        }
    }

    let suppress_rules: Vec<WhenArgRule> = fm
        .when_arg
        .iter()
        .filter(|rule| {
            rule.then.lifecycle == Some(qlens_kb::CallLifecycle::Unknown)
                && rule.then.clear.contains(&qlens_kb::ClearField::Operation)
        })
        .cloned()
        .collect();
    if !suppress_rules.is_empty() {
        for sym in &fm.symbols {
            tables
                .static_when_arg_suppressions
                .entry(sym.clone())
                .or_default()
                .extend(suppress_rules.iter().cloned());
        }
    }

    if let Some(alg_param_idx) = fm
        .params
        .iter()
        .find(|p| p.meaning == qlens_kb::ParamMeaning::Algorithm)
        .and_then(|p| p.index)
    {
        for rule in &fm.when_arg {
            if let (Some(rule_idx), Some(WhenArgValue::String(expected)), Some(implied_alg)) =
                (rule.index, &rule.equals, &rule.then.implies)
            {
                for sym in &fm.symbols {
                    tables
                        .array_usage_arg_hints
                        .entry(sym.clone())
                        .or_default()
                        .push((
                            rule_idx,
                            expected.clone(),
                            alg_param_idx,
                            implied_alg.as_str().to_owned(),
                        ));
                }
            }
        }
    }

    if let Some((canon_owner, canon_method)) = fn_stem.rsplit_once('.') {
        let method_suffix = format!(".{canon_method}");
        for sym in &fm.symbols {
            let sym_stem = sym.split('(').next().unwrap_or(sym);
            if sym_stem == fn_stem {
                continue;
            }
            if let Some(alt_owner) = sym_stem.strip_suffix(&method_suffix) {
                if alt_owner.starts_with("globalThis.") {
                    if let Some((_, rest)) = alt_owner.split_once('.') {
                        tables
                            .wildcard_symbol_suffixes
                            .insert(format!(".{rest}{method_suffix}"), fn_stem.to_owned());
                    }
                }
                if root_module_namespaces.contains(alt_owner) {
                    tables
                        .exact_symbol_aliases
                        .insert(sym_stem.to_owned(), fn_stem.to_owned());
                } else if !alt_owner.is_empty() && alt_owner != canon_owner {
                    tables
                        .dotted_prefix_aliases
                        .entry(alt_owner.to_owned())
                        .or_insert_with(|| canon_owner.to_owned());
                }
            }
        }
    }
}

/// Derives trailing owner-suffix alias mappings from `dotted_prefix_aliases`.
fn build_wildcard_prefix_suffixes(
    dotted_prefix_aliases: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut wildcard_prefix_suffixes = BTreeMap::new();
    for (k, v) in dotted_prefix_aliases {
        if matches!(k.split('.').next(), Some("globalThis" | "window" | "self")) {
            if let Some((_, tail)) = k.split_once('.') {
                wildcard_prefix_suffixes
                    .entry(format!(".{tail}."))
                    .or_insert_with(|| format!("{v}."));
            }
        }
    }
    let dotted_list: Vec<(String, String)> = dotted_prefix_aliases
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, v) in dotted_list {
        if let Some((_, tail)) = k.split_once('.') {
            if !tail.contains('.') {
                wildcard_prefix_suffixes
                    .entry(format!(".{tail}."))
                    .or_insert_with(|| format!("{v}."));
            }
        }
    }
    wildcard_prefix_suffixes
}

/// Extracts precomputed [`JsKbData`] indices from a loaded [`Kb`].
pub(crate) fn extract_js_kb_data(kb: &Kb) -> JsKbData {
    let mut module_specifier_aliases = BTreeMap::new();
    let mut default_aliases = kb.js_default_aliases();
    let mut dotted_prefix_aliases = BTreeMap::new();
    for model in kb
        .all_models()
        .filter(|m| m.library.ecosystem == ModelLanguage::Js)
    {
        for (short, target) in &model.module_aliases {
            if !short.contains('.') && !target.contains('.') {
                module_specifier_aliases.insert(short.clone(), target.clone());
                module_specifier_aliases.insert(target.clone(), target.clone());
            }
            if model.library.purl.starts_with("pkg:generic/") {
                default_aliases.insert(short.clone(), target.clone());
            }
            dotted_prefix_aliases.insert(short.clone(), target.clone());
        }
    }

    let root_module_namespaces: BTreeSet<String> = module_specifier_aliases
        .values()
        .filter(|ns| ns.contains(':') || !ns.contains('.'))
        .cloned()
        .collect();

    let mut tables = JsKbSymbolTables {
        dotted_prefix_aliases,
        ..JsKbSymbolTables::default()
    };
    for model in kb
        .all_models()
        .filter(|m| m.library.ecosystem == ModelLanguage::Js)
    {
        for tm in model.types.values() {
            index_js_type_model(tm, &mut tables);
        }
        for (fn_key, fm) in &model.functions {
            index_js_function_model(fn_key, fm, &root_module_namespaces, &mut tables);
        }
    }

    let wildcard_prefix_suffixes = build_wildcard_prefix_suffixes(&tables.dotted_prefix_aliases);
    let exact_symbol_aliases_fast: HashMap<String, String> = tables
        .exact_symbol_aliases
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for k in exact_symbol_aliases_fast.keys() {
        tables.callable_symbols.insert(k.clone());
    }
    let dotted_prefix_aliases_fast: HashMap<String, String> = tables
        .dotted_prefix_aliases
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    JsKbData {
        kb: kb.clone(),
        module_specifier_aliases,
        callable_owners: tables
            .callable_symbols
            .iter()
            .filter_map(|v| v.rsplit_once('.').map(|(owner, _)| owner.to_owned()))
            .collect(),
        root_module_namespaces,
        default_export_targets: tables.default_export_targets,
        default_aliases,
        dotted_prefix_aliases: tables.dotted_prefix_aliases,
        exact_symbol_aliases: tables.exact_symbol_aliases,
        wildcard_symbol_suffixes: tables.wildcard_symbol_suffixes,
        wildcard_prefix_suffixes,
        fluent_self_update_methods: tables.fluent_self_update_methods,
        terminal_non_this_methods: tables.terminal_non_this_methods,
        array_usage_arg_hints: tables.array_usage_arg_hints,
        field_meanings: tables.field_meanings,
        copy_of_returns: tables.copy_of_returns,
        merge_of_returns: tables.merge_of_returns,
        static_when_arg_suppressions: tables.static_when_arg_suppressions,
        return_candidate_stems: tables.return_candidate_stems,
        exact_symbol_aliases_fast,
        dotted_prefix_aliases_fast,
        callable_symbols: tables.callable_symbols,
    }
}

/// Optional resolution services used while lowering a source file.
/// All returned names must have evidence in the source or the supplied catalog.
pub trait JsResolution: Send + Sync {
    /// Find the owning module of a relative import.
    fn resolve_relative(&self, file: &RepoPath, specifier: &str) -> Option<&str>;
    /// Recognize additional module specifiers.
    fn resolve_module(&self, specifier: &str) -> Option<String>;
    /// Resolve a module loader expression using statically known arguments.
    fn load_target(
        &self,
        file: &RepoPath,
        callee: &str,
        arg: Option<&str>,
        options: &dyn Fn(&str) -> Option<String>,
    ) -> Option<String>;
    /// Recognize calls defining the current module's exports.
    fn defines_exports(&self, callee: &str) -> bool;
    /// Determine the namespace exported by a loader call.
    fn exports_target(&self, callee: &str, arg: &str) -> Option<String>;
    /// Resolve a loader-produced path to a module.
    fn path_target(&self, path: &str) -> Option<String>;
    /// Resolve an external symbol to its qIR target.
    fn foreign_target(&self, symbol: &str) -> Option<CallTarget>;
    /// Resolve type references against local declarations and imports.
    fn resolve_types(
        &self,
        refs: &[String],
        supers: &BTreeMap<String, Vec<String>>,
        aliases: &BTreeMap<String, String>,
        kb: &Kb,
    ) -> Vec<String>;
    /// Select a receiver type only if its method is unambiguous.
    fn choose_method(
        &self,
        cands: &[String],
        method_name: &str,
        kb: &Kb,
        is_callable: &dyn Fn(&str) -> bool,
    ) -> Option<String>;
    /// Select an unambiguous callable from resolved candidates.
    fn choose_callable(
        &self,
        cands: &[String],
        resolve: &dyn Fn(&str) -> String,
        is_callable: &dyn Fn(&str) -> bool,
    ) -> Option<String>;
    /// Locate a catalog option group produced by this factory.
    fn factory_option(&self, symbol: &str) -> Option<String>;
    /// Resolve an operation with a known option to a declared catalog target.
    fn operation_target(
        &self,
        method: &str,
        literal: Option<&str>,
        factory: Option<&str>,
    ) -> Option<&str>;
}

/// JavaScript, TypeScript, and TSX lowering with an optional explicit knowledge base.
#[derive(Debug, Default, Clone)]
pub struct JsFrontend {
    kb_data: Option<Arc<JsKbData>>,
}

impl JsFrontend {
    /// Create a frontend without external inputs.
    #[must_use]
    pub const fn new() -> Self {
        Self { kb_data: None }
    }

    /// Use the supplied catalog for symbol resolution.
    #[must_use]
    pub fn with_kb(kb: &Kb) -> Self {
        Self {
            kb_data: Some(Arc::new(extract_js_kb_data(kb))),
        }
    }

    /// Lower a file and report whether the syntax tree contains errors.
    ///
    /// # Errors
    /// Returns a parse or qIR diagnostic if lowering cannot finish.
    pub fn lower_with_status(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<(Module, bool), FrontendError> {
        self.lower_with_resolver(file, src, symbols, None)
    }

    /// Produce direct observations and optional workspace target changes from
    /// one parse and one lowering. Both views retain the original instructions.
    ///
    /// # Errors
    /// Returns a parse or qIR diagnostic if the shared lowering cannot finish.
    pub fn lower_pair(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
        overlay: &Self,
        resolver: &dyn JsResolution,
    ) -> Result<(Module, Option<Module>, bool), FrontendError> {
        let lowered = lower::lower_views(
            file,
            src,
            symbols,
            None,
            self.kb_data.as_deref(),
            Some((overlay.kb_data.as_deref(), resolver)),
        )?;
        Ok((lowered.module, lowered.enriched, lowered.recovered))
    }

    /// Lower using additional resolution services in the same syntax and qIR pass.
    ///
    /// # Errors
    /// Returns a parse or qIR diagnostic if lowering cannot finish.
    pub fn lower_with_resolver(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
        resolver: Option<&dyn JsResolution>,
    ) -> Result<(Module, bool), FrontendError> {
        lower::lower_js_file_with_kb(file, src, symbols, resolver, self.kb_data.as_deref())
    }
}
impl Frontend for JsFrontend {
    fn language(&self) -> Language {
        Language::JavaScript
    }

    fn accepts(&self, file: &ClassifiedFile) -> bool {
        matches!(file.kind, FileKind::JavaScript | FileKind::TypeScript)
    }

    fn lower(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<Lowered, FrontendError> {
        lower::lower_views(file, src, symbols, None, self.kb_data.as_deref(), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qlens_core::Origin;
    use qlens_ir::{Function, Inst, Literal, ValueIdx};

    fn lower(source: &str, path: &str) -> Module {
        let file = ClassifiedFile::new(
            RepoPath::new(path).unwrap(),
            FileKind::from_path(path),
            Origin::FirstParty,
            source.as_bytes(),
        );
        let lowered = JsFrontend::new()
            .lower(&file, source.as_bytes(), &Symbols::new())
            .unwrap();
        assert!(!lowered.recovered);
        lowered.module
    }

    struct Call<'a> {
        function: &'a Function,
        target: &'a str,
        value: ValueIdx,
        recv: Option<ValueIdx>,
        args: &'a [ValueIdx],
    }

    fn calls(module: &Module) -> Vec<Call<'_>> {
        module
            .functions
            .iter()
            .flat_map(|function| {
                function
                    .values
                    .iter_enumerated()
                    .filter_map(move |(value, data)| {
                        if let Inst::Call {
                            target: CallTarget::Static(symbol),
                            recv,
                            args,
                            ..
                        } = &data.inst
                        {
                            let target = symbol.as_str();
                            if target != "require" {
                                return Some(Call {
                                    function,
                                    target,
                                    value,
                                    recv: *recv,
                                    args,
                                });
                            }
                        }
                        None
                    })
            })
            .collect()
    }

    #[test]
    fn es_aliases_and_block_shadowing_are_resolved_locally() {
        let module = lower("import { use as work } from 'module'; work(1); { work(2); const work = local; } work(3);", "client.js");
        let calls = calls(&module);
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|c| c.target == "module.use"));
        assert!(module
            .imports
            .iter()
            .any(|import| import.path.as_str() == "module.use"
                && import.alias.as_deref() == Some("work")));
        assert_eq!(calls[1].args.len(), 1);
        assert_eq!(
            calls[1].function.values[calls[1].args[0]].inst,
            Inst::Const(Literal::Int(3))
        );
    }

    #[test]
    fn destructured_loader_aliases_retain_chained_receivers() {
        let module = lower(
            r#"const { make: m } = require("module"); m('arg').finish();"#,
            "client.js",
        );
        let calls = calls(&module);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].target, "module.make");
        assert_eq!(calls[1].target, "finish");
        assert_eq!(calls[1].recv, Some(calls[0].value));
        assert_eq!(
            calls[0].function.values[calls[0].args[0]].inst,
            Inst::Const(Literal::Str("arg".into()))
        );
    }

    #[test]
    fn typed_parameters_hide_the_namespace_only_in_the_function() {
        let source = "import * as alias from 'mod'; function hidden(alias: any) { alias.make(); } const x: string = alias.make();";
        let module = lower(source, "client.ts");
        let calls = calls(&module);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target, "mod.make");
        assert_eq!(module.language, Language::TypeScript);
        assert_eq!(
            lower("const view = <div />;", "test.tsx").language,
            Language::TypeScript
        );
        assert_eq!(
            lower("const view = 1;", "test.js").language,
            Language::JavaScript
        );
    }

    #[test]
    fn never_resolve_shadowed_module_loaders_as_imports() {
        let source = "function hidden(require) { const a = require('mod'); a.make(); }";
        let module = lower(source, "client.js");
        assert!(module.imports.is_empty());
        assert!(calls(&module).iter().all(|c| c.target != "mod.make"));
        assert!(module.functions.iter().flat_map(|f|f.values.iter()).any(|v|matches!(&v.inst,Inst::Call{target:CallTarget::Unknown{name,..},..} if name=="require")));
    }

    #[test]
    fn conditional_module_replacement_preserves_the_fallback_path() {
        let module = lower("let api = require('module'); try { api = alternate; } catch {} function invoke() { api.work(); }","fallback.js");
        assert!(calls(&module)
            .iter()
            .any(|call| call.target == "module.work"));
    }

    #[test]
    fn unconditional_replacement_hides_only_subsequent_import_calls() {
        let module = lower(
            "let api = require('module'); api.work(); api = alternate; api.work();",
            "replacement.js",
        );
        assert_eq!(
            calls(&module)
                .iter()
                .filter(|call| call.target == "module.work")
                .count(),
            1
        );
        assert!(module.functions.iter().flat_map(|f|f.values.iter()).any(|v|matches!(&v.inst,Inst::Call{target:CallTarget::Unknown{name,..},..} if name=="api.work")));
    }

    #[test]
    fn guarded_optional_member_survives_cast_alias_and_local_shadowing() {
        let source = r#"
            function pick(): typeof runtime.worker {
                const root = typeof globalThis === 'object' ? (globalThis as any).runtime : null;
                const obj = root?.worker;
                if (typeof obj === 'object' && obj != null) return obj;
                throw new Error();
            }
            const alias = pick;
            function use(input: string) {
                const runtime = alias();
                const active = runtime;
                active.run(input);
            }
        "#;
        let module = lower(source, "client.ts");
        let found = calls(&module);
        let call = found
            .iter()
            .find(|c| c.target == "globalThis.runtime.worker.run")
            .unwrap();
        assert!(call.recv.is_some());
        assert_eq!(call.args.len(), 1);
        let js = module.ext.js.as_ref().unwrap();
        let binding = js.calls.iter().find(|c| c.name == "alias").unwrap();
        let summary = js
            .summaries
            .iter()
            .find(|s| Some(s.declaration) == binding.function)
            .unwrap();
        assert_eq!(
            summary.receiver.as_deref(),
            Some("globalThis.runtime.worker")
        );
        assert_eq!(js.receivers.len(), 1);
        let proof = &js.receivers[0];
        assert_eq!(proof.declaration, summary.declaration);
        assert_eq!(
            &source[proof.call.byte_start as usize..proof.call.byte_end as usize],
            "active.run(input)"
        );
    }

    #[test]
    fn uncertain_returns_and_writes_cannot_establish_a_receiver() {
        for snippet in [
            "function pick(flag) {if(flag) return globalThis.engine;return other;}",
            "function pick(flag) {if(flag) return globalThis.engine;}",
            "function pick() {try {return globalThis.engine;} finally {return other;}}",
            "function pick() {const a = globalThis?.engine; return a;}",
            "function pick(globalThis) {return globalThis.engine;}",
            "function pick() {return globalThis.engine;} pick = replacement;",
            "function pick() {return globalThis.engine;} const globalThis = replacement;",
            "function pick() {return ref;} let ref = globalThis.engine;",
            "function pick() {let ref = globalThis.engine; if (flag) ref = other; return ref;}",
            "function pick() {return obj as typeof globalThis.engine;}",
            "async function pick() {return globalThis.engine;}",
            "function pick(flag){ if(flag){ const flag=globalThis?.engine;return flag; } throw new Error(); }",
            "function pick(){return globalThis.engine;} globalThis.engine=other;",
            "function pick(){return globalThis.engine;} globalThis.engine.run=other;",
        ] {
            let module = lower(&format!("{snippet} const obj = pick(); obj.run();"), "client.ts");
            assert!(calls(&module).iter().all(|c| c.target != "globalThis.engine.run"), "{snippet}");
        }
        let module = lower(
            "function pick(){return globalThis.engine;} let obj = pick(); obj = fallback; obj.run();",
            "client.js",
        );
        assert!(calls(&module)
            .iter()
            .all(|c| c.target != "globalThis.engine.run"));
    }

    #[test]
    fn joins_only_agreeing_returns_and_preserves_finally_override() {
        for snippet in [
            "function pick(flag) {if(flag) return globalThis.engine;return globalThis.engine;}",
            "function pick() {try {return other;} finally {return globalThis.engine;}}",
            "const pick=()=>globalThis.engine;",
            "function pick(){const value=globalThis?.engine;if (!value) throw new Error();return value;}",
        ] {
            let module = lower(&format!("{snippet} pick().run();"), "client.js");
            assert!(calls(&module).iter().any(|c| c.target == "globalThis.engine.run"), "{snippet}");
        }
    }

    #[test]
    fn receiver_recursion_is_diagnostic_and_keeps_local_calls() {
        let module = lower(
            "function one(){return two();} function two(){return one();} const selected=one(); selected.run();",
            "client.js",
        );
        assert!(module
            .diagnostics
            .iter()
            .any(|d| d.code == qlens_ir::IrDiagnosticCode::JsReceiverIncomplete));
        let js = module.ext.js.as_ref().unwrap();
        assert!(js.calls.iter().any(|c| c.name == "selected.run"));
        assert!(js.summaries.iter().all(|s| s.receiver.is_none()));
    }

    #[test]
    fn local_forwarder_tracks_reordered_parameters_imports_and_conditional_paths() {
        let src = r#"
            import { invoke as inner, fixed } from "./internal.ts";
            export function wrapper(a: string, b: string) {
                if (a) return inner(fixed,b,a,{size:4});
                throw new Error();
            }
            wrapper("x","y");
            function other(wrapper: any){ wrapper("ignored"); }
            { wrapper("shadow"); const wrapper = different; }
            export { wrapper as compose };
            export { raw as again, type Hint } from "./other.ts";
        "#;
        let module = lower(src, "client.ts");
        let js = module.ext.js.as_ref().unwrap();
        let summary = js
            .summaries
            .iter()
            .find(|s| s.forwarded.iter().any(|f| f.target == "inner"))
            .unwrap();
        let fact = &summary.forwarded[0];
        assert_eq!(fact.conditions.len(), 1);
        assert_eq!(
            fact.arguments
                .iter()
                .map(|arg| arg.parameter)
                .collect::<Vec<_>>(),
            [None, Some(1), Some(0), None]
        );
        let capture = fact.arguments[0].declaration.unwrap();
        assert_eq!(
            &src[capture.byte_start as usize..capture.byte_end as usize],
            "fixed"
        );
        let wrappers = crate::wrappers::wrapper_origins(&module, fact.call);
        assert_eq!(wrappers.len(), 1);
        assert_eq!(wrappers[0].callers.len(), 1);
        let [start, end] = wrappers[0].callers[0];
        assert_eq!(&src[start as usize..end as usize], r#"wrapper("x","y")"#);
        assert!(calls(&module)
            .iter()
            .any(|call| call.target == "./internal.ts.invoke"));
        assert_eq!(
            js.exports
                .iter()
                .map(|e| (e.name.as_str(), e.local.as_str(), e.source.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("wrapper", "wrapper", None),
                ("compose", "wrapper", None),
                ("again", "raw", Some("./other.ts"))
            ]
        );
    }

    #[test]
    fn conditional_namespace_and_callable_bindings_select_unique_kb_target() {
        let kb_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb");
        let kb = Kb::load_dir(&kb_dir).unwrap();
        let frontend = JsFrontend::with_kb(&kb);
        let lower_kb = |source: &str, path: &str| {
            let file = ClassifiedFile::new(
                RepoPath::new(path).unwrap(),
                FileKind::from_path(path),
                Origin::FirstParty,
                source.as_bytes(),
            );
            let lowered = frontend
                .lower(&file, source.as_bytes(), &Symbols::new())
                .unwrap();
            assert!(!lowered.recovered);
            lowered.module
        };

        let namespace_src = r#"
            import primary from 'node:crypto';
            import fallback from 'node:plain';
            function select(secure: boolean, data: string) {
                const mod = secure ? primary : fallback;
                return mod.createHash(data);
            }
        "#;
        let namespace_mod = lower_kb(namespace_src, "client.ts");
        assert!(calls(&namespace_mod)
            .iter()
            .any(|c| c.target == "node:crypto.createHash"));
        assert!(namespace_mod
            .diagnostics
            .iter()
            .any(|d| d.code == qlens_ir::IrDiagnosticCode::JsBindingIncomplete));

        let callable_src = r#"
            import primary from 'node:crypto';
            import fallback from 'node:plain';
            function select(secure: boolean, data: string) {
                const fnRef: (arg: string) => unknown = secure ? primary.createHash : fallback.createHash;
                return fnRef(data);
            }
        "#;
        let callable_mod = lower_kb(callable_src, "client.ts");
        assert!(calls(&callable_mod)
            .iter()
            .any(|c| c.target == "node:crypto.createHash"));

        let branch_bind_src = r#"
            import primary from 'node:crypto';
            import fallback from 'node:plain';
            function select(secure: boolean, data: string) {
                let fnRef: (arg: string) => unknown;
                if (secure) {
                    fnRef = primary.createHash.bind(primary);
                } else {
                    fnRef = fallback.createHash.bind(fallback);
                }
                return fnRef(data);
            }
        "#;
        let branch_bind_mod = lower_kb(branch_bind_src, "client.ts");
        assert!(calls(&branch_bind_mod)
            .iter()
            .any(|c| c.target == "node:crypto.createHash"));

        let ambiguous_src = r#"
            import primary from 'node:crypto';
            function select(flag: boolean, data: string) {
                const fnRef = flag ? primary.createHash : primary.subtle.digest;
                return fnRef(data);
            }
        "#;
        let ambiguous_mod = lower_kb(ambiguous_src, "client.ts");
        assert!(calls(&ambiguous_mod)
            .iter()
            .all(|c| c.target != "node:crypto.createHash"
                && c.target != "webcrypto.SubtleCrypto.digest"));
    }
}
