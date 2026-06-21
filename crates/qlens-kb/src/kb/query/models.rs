// Breadcrumb: crates/qlens-kb/src/kb/query/models.rs — API model, type, sink, and entry metadata queries.
//! API model, type hierarchy, sink, symbol lookup, and entry metadata queries on [`Kb`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;

use qlens_core::{KeyOrigin, SymbolPath};
use semver::{Version, VersionReq};

use crate::model::{
    ApiModel, CompanionOperationSpec, MacroValueKind, MethodModel, ModelCallKind, ModelEntry,
    ModelId, ModelLanguage, ParamMeaning, ReturnBinding, ReturnSpec, SelectorSpec, SinkDef,
    TypeModel, TypeParamSpec,
};

use super::super::index::symbols::wildcard_symbol_stem;
use super::super::index::types::{
    normalize_unversioned_purl, strip_descriptor_stem, strip_purl_version,
};
use super::super::Kb;

impl Kb {
    /// Returns explicitly declared argument-count contracts for a bare C ABI function.
    /// A normal typed signature or wildcard cannot satisfy this exact index lookup.
    #[must_use]
    pub fn c_functions_for_arity(&self, symbol: &SymbolPath, arity: usize) -> &[ModelEntry] {
        let key = format!("{}(arity={arity})", symbol.as_str());
        self.inner
            .models_by_symbol
            .get(&key)
            .map_or(&[], Vec::as_slice)
    }

    /// Returns indexed API model call entries matching `symbol` and optional library `version`
    #[must_use]
    pub fn models_for_symbol(
        &self,
        symbol: &SymbolPath,
        version: Option<&Version>,
    ) -> &[ModelEntry] {
        let entries = self.lookup_symbol_bucket(symbol.as_str());
        if entries.is_empty() {
            return &[];
        }
        let Some(ver) = version else {
            return entries;
        };

        // Find contiguous slice of version-matching entries (exact single-entry and all-match slices
        // return directly without allocation).
        let mut best: Option<(usize, usize)> = None;
        let mut cur_start: Option<usize> = None;
        for (idx, entry) in entries.iter().enumerate() {
            let ok = version_matches_opt(entry.library.versions.as_deref(), ver);
            match (ok, cur_start) {
                (true, None) => cur_start = Some(idx),
                (false, Some(start)) => {
                    let len = idx - start;
                    if best.is_none_or(|(b_start, b_end)| len > b_end - b_start) {
                        best = Some((start, idx));
                    }
                    cur_start = None;
                }
                _ => {}
            }
        }
        if let Some(start) = cur_start {
            let len = entries.len() - start;
            if best.is_none_or(|(b_start, b_end)| len > b_end - b_start) {
                best = Some((start, entries.len()));
            }
        }
        match best {
            Some((start, end)) => &entries[start..end],
            None => &[],
        }
    }

    /// Returns a full [`ApiModel`] definition by its [`ModelId`].
    #[must_use]
    pub fn model(&self, id: &ModelId) -> Option<&ApiModel> {
        self.inner.models.get(id)
    }

    /// Returns an iterator over all loaded API models in canonical ID order.
    pub fn all_models(&self) -> impl Iterator<Item = &ApiModel> {
        self.inner.models.values()
    }

    /// Returns whether any effective API model declares this exact type name.
    /// Empty type entries count, and lookup does not require a modeled method.
    #[must_use]
    pub fn has_type(&self, name: &str) -> bool {
        self.inner.model_type_names.contains(name)
    }

    /// Returns `true` when `owner` is a declared KB type or the owner qualifier of a modeled
    /// KB symbol or sink.
    #[must_use]
    pub fn has_static_owner_or_type(&self, owner: &str) -> bool {
        self.inner.static_symbol_owners.contains_key(owner)
    }

    /// Whether this owner has a type, sink, or API beyond neutral data
    /// forwarding. Unrelated members of a package that only forwards
    /// data need no cryptographic interpretation.
    #[must_use]
    pub fn has_direct_api_owner(&self, owner: &str) -> bool {
        self.inner.static_symbol_owners.get(owner) == Some(&true)
    }

    /// Returns all `(model, type_model)` pairs declaring `name` in canonical model order.
    #[must_use]
    pub fn type_models(&self, name: &str) -> Vec<(&ApiModel, &TypeModel)> {
        self.inner
            .models
            .values()
            .filter_map(|model| model.types.get(name).map(|tm| (model, tm)))
            .collect()
    }

    /// Returns `true` when `type_name` in `ecosystem` models at least one fluent `returns: this`
    /// builder/setter method.
    #[must_use]
    pub fn has_fluent_builder_methods(&self, ecosystem: ModelLanguage, type_name: &str) -> bool {
        self.type_models(type_name).into_iter().any(|(model, tm)| {
            model.library.ecosystem == ecosystem && tm.has_fluent_builder_methods()
        })
    }

    /// Resolves the canonical KB method symbol for `method_name` on `type_name` or any transitive
    /// `extends` base type declared in loaded API models.
    #[must_use]
    pub fn resolve_method_in_hierarchy(
        &self,
        type_name: &str,
        method_name: &str,
    ) -> Option<String> {
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        queue.push_back(type_name.to_owned());
        while let Some(current_ty) = queue.pop_front() {
            if !visited.insert(current_ty.clone()) {
                continue;
            }
            let direct_sym = format!("{current_ty}.{method_name}");
            if !self.lookup_symbol_bucket(&direct_sym).is_empty()
                || !self
                    .lookup_symbol_bucket(&format!("{direct_sym}(*)"))
                    .is_empty()
            {
                return Some(direct_sym);
            }
            for (_, tm) in self.type_models(&current_ty) {
                if let Some(method) = tm.methods.get(method_name) {
                    if let Some(sym) = method.symbols.first() {
                        return Some(sym.clone());
                    }
                }
                for base in &tm.extends {
                    if !visited.contains(base) {
                        queue.push_back(base.clone());
                    }
                }
            }
        }
        None
    }

    /// Returns indexed sink/source models matching `symbol`.
    #[must_use]
    pub fn sinks_for_symbol(&self, symbol: &SymbolPath) -> &[SinkDef] {
        let raw = symbol.as_str();
        if let Some(exact) = self.inner.sinks_by_symbol.get(raw) {
            return exact.as_slice();
        }
        if let Some(stem) = wildcard_symbol_stem(raw) {
            if let Some(matched) = self.inner.sinks_by_symbol.get(&stem) {
                return matched.as_slice();
            }
        }
        &[]
    }

    /// Returns all sink and source definitions loaded in the KB.
    #[must_use]
    pub fn all_sinks(&self) -> &[SinkDef] {
        &self.inner.sinks
    }

    /// Normalizes a PURL string into its unversioned lowercase form with decoded `@` scopes.
    #[must_use]
    pub fn normalize_provider_id(purl: &str) -> String {
        normalize_unversioned_purl(purl)
    }

    /// Queries an optional registered [`crate::ext::SymbolLookup`] extension for a constant mapping.
    #[must_use]
    pub fn constant_entry(
        &self,
        ecosystem: &str,
        pkg: &str,
        has_import: bool,
        member: &str,
    ) -> Option<crate::ext::SymbolConstant> {
        self.inner
            .symbol_lookup
            .as_ref()?
            .0
            .constant_entry(self, ecosystem, pkg, has_import, member)
    }

    /// Queries an optional registered constant mapping and parses its declared [`MacroValueKind`].
    #[must_use]
    pub fn constant_entry_typed(
        &self,
        ecosystem: &str,
        pkg: &str,
        has_import: bool,
        member: &str,
    ) -> Option<(MacroValueKind, String)> {
        let mapping = self.constant_entry(ecosystem, pkg, has_import, member)?;
        let kind = MacroValueKind::from_wire(&mapping.role)?;
        Some((kind, mapping.value))
    }

    /// Returns `true` when `type_name` in `ecosystem` declares `field_name` with `meaning`.
    #[must_use]
    pub fn type_has_field_meaning(
        &self,
        ecosystem: ModelLanguage,
        type_name: &str,
        field_name: &str,
        meaning: ParamMeaning,
    ) -> bool {
        self.models_for_symbol(&SymbolPath::new(type_name), None)
            .iter()
            .any(|entry| {
                entry.library.ecosystem == ecosystem
                    && entry.type_name.as_deref() == Some(type_name)
                    && self
                        .model(&entry.model_id)
                        .and_then(|m| m.types.get(type_name))
                        .and_then(|tm| tm.fields.get(field_name))
                        .is_some_and(|f| f.meaning == meaning)
            })
    }

    /// Returns `true` when `pkg` owns a modeled type in `ecosystem` containing a field with `meaning`.
    #[must_use]
    pub fn package_owns_field_meaning(
        &self,
        ecosystem: ModelLanguage,
        pkg: &str,
        has_import: bool,
        meaning: ParamMeaning,
    ) -> bool {
        let full_pkg = if has_import || pkg.contains('/') {
            pkg
        } else if ecosystem == ModelLanguage::Go {
            let Some(resolved) = self.go_package_for_short(pkg) else {
                return false;
            };
            resolved
        } else {
            pkg
        };
        self.all_models()
            .filter(|m| m.library.ecosystem == ecosystem)
            .any(|m| {
                m.types.iter().any(|(ty_name, tm)| {
                    ty_name
                        .strip_prefix(full_pkg)
                        .is_some_and(|rest| rest.starts_with('.') && !rest[1..].contains('.'))
                        && tm.fields.values().any(|f| f.meaning == meaning)
                })
            })
    }

    /// Resolves a language-specific short type identifier to all canonical KB type names.
    ///
    /// For [`ModelLanguage::Kotlin`], Kotlin and Java models are indexed together cleanly so JVM imports
    /// and standard JCA/JSSE types resolve identically.
    #[must_use]
    pub fn resolve_short_type(&self, lang: ModelLanguage, short: &str) -> &[String] {
        let key = short.trim();
        if key.is_empty() {
            return &[];
        }
        self.inner
            .model_index
            .short_types_by_lang
            .get(&lang)
            .and_then(|map| map.get(key))
            .map_or(&[], Vec::as_slice)
    }

    /// Resolves a short type identifier only when it maps to a single unique canonical type in `lang`.
    #[must_use]
    pub fn resolve_unambiguous_short_type(&self, lang: ModelLanguage, short: &str) -> Option<&str> {
        let candidates = self.resolve_short_type(lang, short);
        match candidates {
            [only] => Some(only.as_str()),
            _ => None,
        }
    }

    /// Returns the set of known simple type names inside wildcard-imported package `pkg` for `lang`.
    #[must_use]
    pub fn wildcard_package_types(
        &self,
        lang: ModelLanguage,
        pkg: &str,
    ) -> Option<&BTreeSet<String>> {
        let key = pkg.trim();
        if key.is_empty() {
            return None;
        }
        self.inner
            .model_index
            .wildcard_pkg_types_by_lang
            .get(&lang)
            .and_then(|map| map.get(key))
    }

    /// Returns `true` when `symbol` or `type_name` identifies a KB-modeled parameter descriptor type.
    #[must_use]
    pub fn is_parameter_descriptor(&self, symbol: &str, type_name: Option<&str>) -> bool {
        let check = |s: &str| {
            let base = strip_descriptor_stem(s);
            !base.is_empty()
                && self
                    .inner
                    .model_index
                    .parameter_descriptor_types
                    .contains(base)
        };
        check(symbol) || type_name.is_some_and(check)
    }

    /// Returns `true` when `import_path` shares a top-level namespace root with any KB-modeled parameter descriptor.
    #[must_use]
    pub fn is_parameter_descriptor_import_root(&self, import_path: &str) -> bool {
        let root = import_path.trim().split(['.', ':']).next().unwrap_or("");
        !root.is_empty()
            && self
                .inner
                .model_index
                .parameter_descriptor_roots
                .contains(root)
    }

    /// Returns the set of modeled lifecycle method names on `type_name` that materialize a handle.
    #[must_use]
    pub fn materializing_methods_for_type(&self, type_name: &str) -> Option<&BTreeSet<String>> {
        let trimmed = type_name.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.inner
            .model_index
            .materializing_methods_by_type
            .get(trimmed)
    }

    /// Resolves a non-conflicting modeled return type FQN for `symbol` in `lang`.
    ///
    /// Evaluates dynamic `returns: { from_arg, map, fallback }` contracts when `arg_values` are
    /// supplied, expands `"this"` to the entry's owning type name, and ignores placeholder role
    /// markers (`"data_out"`, `"key"`, `"reader"`, `"void"`, `"bool"`, `"int"`).
    #[must_use]
    pub fn return_type_for_symbol(
        &self,
        lang: ModelLanguage,
        symbol: &str,
        arg_values: Option<&[Option<&str>]>,
    ) -> Option<String> {
        let raw = symbol.trim();
        if raw.is_empty() {
            return None;
        }
        let stem = raw.split('(').next().unwrap_or(raw).trim();
        let mut seen_entries = Vec::new();
        for key in [raw, stem, &format!("{stem}(*)")] {
            for entry in self.models_for_symbol(&SymbolPath::new(key), None) {
                if !model_language_accepts(lang, entry.library.ecosystem) {
                    continue;
                }
                if !seen_entries.iter().any(|existing: &&ModelEntry| {
                    existing.model_id == entry.model_id
                        && existing.call_kind == entry.call_kind
                        && existing.call_name == entry.call_name
                        && existing.type_name == entry.type_name
                        && existing.symbol_pattern == entry.symbol_pattern
                }) {
                    seen_entries.push(entry);
                }
            }
        }

        let mut unique: Option<String> = None;
        for entry in seen_entries {
            let resolved_ret = resolve_entry_return_type(entry, arg_values);
            let Some(ret_ty) = resolved_ret
                .map(str::trim)
                .filter(|s| !s.is_empty() && !is_placeholder_return_token(s))
            else {
                continue;
            };
            match &unique {
                Some(prev) if prev != ret_ty => return None,
                Some(_) => {}
                None => unique = Some(ret_ty.to_owned()),
            }
        }
        unique
    }

    /// Returns the declared field type FQN for `field_name` on `type_name` (or its resolved
    /// short or `Ref`-stripped match) within `lang` when modeled under `types.<Type>.fields`.
    #[must_use]
    pub fn field_type_for_type(
        &self,
        lang: ModelLanguage,
        type_name: &str,
        field_name: &str,
    ) -> Option<String> {
        let raw = type_name.trim();
        let fld = field_name.trim();
        if raw.is_empty() || fld.is_empty() {
            return None;
        }
        let no_gen = raw.split('<').next().unwrap_or(raw).trim();
        let short = no_gen.rsplit("::").next().unwrap_or(no_gen);
        let mut candidates: Vec<String> = Vec::new();
        for cand in [Some(raw), Some(no_gen), no_gen.strip_suffix("Ref")]
            .into_iter()
            .flatten()
        {
            if !cand.is_empty() && !candidates.iter().any(|c| c == cand) {
                candidates.push(cand.to_owned());
            }
        }
        for cand_short in self.resolve_short_type(lang, short) {
            if !candidates.iter().any(|c| c == cand_short) {
                candidates.push(cand_short.clone());
            }
        }
        let mut unique: Option<String> = None;
        for model in self.all_models() {
            if !model_language_accepts(lang, model.library.ecosystem) {
                continue;
            }
            for cand in &candidates {
                if let Some(ft) = model
                    .types
                    .get(cand)
                    .and_then(|tm| tm.fields.get(fld))
                    .and_then(|fs| fs.type_name.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match &unique {
                        Some(prev) if prev != ft => return None,
                        Some(_) => {}
                        None => unique = Some(ft.to_owned()),
                    }
                }
            }
        }
        unique
    }

    /// Extracts `(ecosystem, package_name)` from a canonical `pkg:<ecosystem>/<name>[@version]` PURL.
    #[must_use]
    pub fn provider_ecosystem_and_package(purl: &str) -> Option<(&str, &str)> {
        let rest = purl.trim().strip_prefix("pkg:")?;
        let without_qual = rest.split(['?', '#']).next().unwrap_or(rest);
        let without_ver = strip_purl_version(without_qual);
        without_ver.split_once('/')
    }

    /// Resolves a short Go cryptographic package identifier (`"rsa"`, `"tls"`, `"chacha20poly1305"`)
    /// to its canonical import path (`"crypto/rsa"`, `"crypto/tls"`, `"golang.org/x/crypto/chacha20poly1305"`).
    #[must_use]
    pub fn go_package_for_short(&self, short: &str) -> Option<&str> {
        self.inner
            .model_index
            .go_pkg_by_short
            .get(short.trim())
            .map(String::as_str)
    }

    /// Resolves a short Python module or key-type identifier (`"ciphers"`, `"hashlib"`, `"crypto"`,
    /// `"Ed25519PrivateKey"`) to its canonical Python dotted module/type path.
    #[must_use]
    pub fn python_module_for_short(&self, short: &str) -> Option<&str> {
        self.inner
            .model_index
            .python_mod_by_short
            .get(short.trim())
            .map(String::as_str)
    }

    /// Rewrites a Python import or symbol path using the longest matching dotted prefix declared
    /// in KB models' `module_aliases` entries that target a model's `required_module`.
    #[must_use]
    pub fn canonicalize_python_module_paths(&self, path: &str) -> Vec<String> {
        let trimmed = path.trim();
        let mut candidate = trimmed;
        while !candidate.is_empty() {
            if let Some(targets) = self.inner.model_index.python_module_aliases.get(candidate) {
                let rest = &trimmed[candidate.len()..];
                return targets
                    .iter()
                    .map(|target| format!("{target}{rest}"))
                    .collect();
            }
            match candidate.rsplit_once('.') {
                Some((prefix, _)) => candidate = prefix,
                None => break,
            }
        }
        Vec::new()
    }

    /// Returns default JavaScript/TypeScript global module aliases derived from KB models and catalog.
    #[must_use]
    pub fn js_default_aliases(&self) -> BTreeMap<String, String> {
        self.inner.model_index.js_aliases.clone()
    }

    /// Returns the optional [`KeyOrigin`] (`Kms`, `Hsm`, `Negotiated`) declared on the API model
    /// entry backing `entry`.
    #[must_use]
    pub fn model_entry_key_origin(&self, entry: &ModelEntry) -> Option<KeyOrigin> {
        let model = self.inner.models.get(&entry.model_id)?;
        match entry.call_kind {
            ModelCallKind::Function => model.functions.get(&entry.call_name)?.key_origin,
            ModelCallKind::Method => {
                let type_name = entry.type_name.as_deref()?;
                model
                    .types
                    .get(type_name)?
                    .methods
                    .get(&entry.call_name)?
                    .key_origin
            }
            ModelCallKind::Factory => {
                let type_name = entry.type_name.as_deref()?;
                model
                    .types
                    .get(type_name)?
                    .factory
                    .iter()
                    .find(|fac| fac.symbol == entry.symbol_pattern)?
                    .key_origin
            }
        }
    }

    /// Returns the optional [`SelectorSpec`] declared on the API model entry backing `entry`.
    #[must_use]
    pub fn model_entry_selector(&self, entry: &ModelEntry) -> Option<&SelectorSpec> {
        if let Some(method) = self.model_entry_method(entry) {
            return method.selector.as_ref();
        }
        let model = self.inner.models.get(&entry.model_id)?;
        let type_name = entry.type_name.as_deref()?;
        model
            .types
            .get(type_name)
            .and_then(|tm| {
                tm.factory
                    .iter()
                    .find(|fac| fac.symbol == entry.symbol_pattern)
            })
            .and_then(|fac| fac.selector.as_ref())
    }

    /// Returns the backing [`MethodModel`] for `entry` when it corresponds to a modeled method or
    /// free function, or `None` for constructor/factory entries.
    #[must_use]
    pub fn model_entry_method(&self, entry: &ModelEntry) -> Option<&MethodModel> {
        let model = self.inner.models.get(&entry.model_id)?;
        match entry.call_kind {
            ModelCallKind::Function => model.functions.get(&entry.call_name),
            ModelCallKind::Method => entry
                .type_name
                .as_deref()
                .and_then(|tn| model.types.get(tn))
                .and_then(|tm| tm.methods.get(&entry.call_name)),
            ModelCallKind::Factory => None,
        }
    }

    /// Returns generic type parameter bindings applicable to `entry`, checking method-level
    /// `type_params` before falling back to the owning type's `type_params`.
    #[must_use]
    pub fn model_entry_type_params(&self, entry: &ModelEntry) -> &[TypeParamSpec] {
        if let Some(method) = self.model_entry_method(entry) {
            if !method.type_params.is_empty() {
                return &method.type_params;
            }
        }
        entry
            .type_name
            .as_deref()
            .and_then(|tn| self.inner.models.get(&entry.model_id)?.types.get(tn))
            .map_or(&[], |tm| tm.type_params.as_slice())
    }

    /// Returns companion cryptographic operation declarations attached to `entry`'s backing
    /// [`MethodModel`], if any.
    #[must_use]
    pub fn model_entry_companion_operations(
        &self,
        entry: &ModelEntry,
    ) -> &[CompanionOperationSpec] {
        self.model_entry_method(entry)
            .map_or(&[], |method| method.companion_operations.as_slice())
    }

    /// Returns `true` when `entry`'s backing [`MethodModel`] declares
    /// `inherit_factory_operation: true`.
    #[must_use]
    pub fn model_entry_inherits_factory_operation(&self, entry: &ModelEntry) -> bool {
        self.model_entry_method(entry)
            .is_some_and(|method| method.inherit_factory_operation)
    }

    /// Returns `true` if the API model entry backing `entry` is marked `implicit: true`.
    #[must_use]
    pub fn model_entry_is_implicit(&self, entry: &ModelEntry) -> bool {
        self.model_entry_method(entry)
            .is_some_and(|method| method.implicit)
    }

    /// Returns `true` when `entry` emits call-inventory records (the default unless its
    /// backing [`MethodModel`] sets `hints.call_inventory: false`).
    #[must_use]
    pub fn model_entry_call_inventory(&self, entry: &ModelEntry) -> bool {
        self.model_entry_method(entry)
            .is_none_or(MethodModel::call_inventory)
    }

    /// Returns the indexed model entries matching `raw` or its wildcard stem.
    pub(crate) fn lookup_symbol_bucket(&self, raw: &str) -> &[ModelEntry] {
        if let Some(exact) = self.inner.models_by_symbol.get(raw) {
            return exact.as_slice();
        }
        if let Some(stem) = wildcard_symbol_stem(raw) {
            if let Some(matched) = self.inner.models_by_symbol.get(&stem) {
                return matched.as_slice();
            }
        }
        &[]
    }
}

/// Returns whether a KB return token describes an abstract [`ReturnBinding`] instead of a concrete type.
#[must_use]
pub fn is_placeholder_return_token(ret: &str) -> bool {
    ReturnBinding::from_str(ret).is_ok()
}

/// Returns whether a model in `model_eco` applies to queries for `requested`.
fn model_language_accepts(requested: ModelLanguage, model_eco: ModelLanguage) -> bool {
    if requested == model_eco {
        return true;
    }
    matches!(
        (requested, model_eco),
        (ModelLanguage::Kotlin, ModelLanguage::Java)
            | (ModelLanguage::CSharp, ModelLanguage::Dotnet)
            | (ModelLanguage::Dotnet, ModelLanguage::CSharp)
    )
}

/// Resolves the return type string for `entry`, expanding dynamic specs and `"this"`.
fn resolve_entry_return_type<'a>(
    entry: &'a ModelEntry,
    arg_values: Option<&[Option<&str>]>,
) -> Option<&'a str> {
    let resolved = if let Some(spec) = &entry.returns_spec {
        let arg_val = match spec {
            ReturnSpec::Dynamic(dyn_spec) => arg_values
                .and_then(|args| args.get(dyn_spec.from_arg))
                .copied()
                .flatten(),
            ReturnSpec::Type(_)
            | ReturnSpec::Binds(_)
            | ReturnSpec::CopyOf(_)
            | ReturnSpec::MergeOf(_) => None,
        };
        spec.resolve(arg_val)
    } else {
        entry.returns.as_deref()
    };
    let candidate = resolved.or_else(|| {
        (entry.call_kind == ModelCallKind::Factory)
            .then_some(entry.type_name.as_deref())
            .flatten()
    })?;
    if candidate == "this" {
        entry.type_name.as_deref()
    } else {
        Some(candidate)
    }
}

/// Returns whether `ver` satisfies an optional semver requirement string.
fn version_matches_opt(req_opt: Option<&str>, ver: &Version) -> bool {
    let Some(req_str) = req_opt else {
        return true;
    };
    VersionReq::parse(req_str).is_ok_and(|req| req.matches(ver))
}
