// Breadcrumb: crates/qlens-kb/src/kb/index/types.rs — Language-specific type, package, and descriptor symbol index.
//! Builds language-specific short-type, package, alias, and descriptor indexes from API models.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use qlens_core::ApiCallRole;

use crate::model::{
    ApiModel, CallLifecycle, ModelCallKind, ModelEntry, ModelId, ModelLanguage, ReturnSpec,
    TypeModel,
};

use super::FixedHashBuilder;

/// Strips argument lists and JVM/C++ `<init>` suffixes from a symbol or type name.
pub(in crate::kb) fn strip_descriptor_stem(raw: &str) -> &str {
    raw.trim()
        .split('(')
        .next()
        .unwrap_or(raw)
        .trim_end_matches(".<init>")
        .trim_end_matches("::<init>")
}

/// Language-specific short-type, package, and lifecycle indexes derived from loaded API models.
#[derive(Debug, Clone, Default)]
pub(in crate::kb) struct ModelSymbolIndex {
    /// Map from `(language, short_type)` to sorted unique canonical type names.
    pub(in crate::kb) short_types_by_lang: BTreeMap<ModelLanguage, BTreeMap<String, Vec<String>>>,
    /// Map from `(language, package)` to simple type names belonging to that package.
    pub(in crate::kb) wildcard_pkg_types_by_lang:
        BTreeMap<ModelLanguage, BTreeMap<String, BTreeSet<String>>>,
    /// C# / .NET KB-modeled owner types and namespace prefixes for IL/AST prefiltering.
    csharp_owner_prefixes: BTreeSet<String>,
    /// Qualified dot-terminated C# / .NET cryptographic namespace prefixes (`System.Net.`, etc.).
    csharp_qualified_prefixes: BTreeSet<String>,
    /// Known C# / .NET cryptographic short type names.
    csharp_short_names: BTreeSet<String>,
    /// JVM owner class names (both `$` and `.` variants) for bytecode prefiltering.
    jvm_owner_types: BTreeSet<String>,
    /// Recognized Rust cryptographic crate/module root identifiers.
    rust_crypto_roots: BTreeSet<String>,
    /// Short Rust type/symbol identifier -> canonical crate-qualified path.
    rust_short_symbols: BTreeMap<String, String>,
    /// Pairs of `(crate_ident, short_owner)` for Rust KB types and function owners.
    rust_own_crate_owners: BTreeSet<(String, String)>,
    /// Short Go cryptographic package identifier -> canonical import path.
    pub(in crate::kb) go_pkg_by_short: BTreeMap<String, String>,
    /// Short Python module or key-type identifier -> canonical Python dotted path.
    pub(in crate::kb) python_mod_by_short: BTreeMap<String, String>,
    /// Python `module_aliases` prefix -> canonical target prefixes (only entries targeting a
    /// model's `required_module` or a dotted submodule beneath it).
    pub(in crate::kb) python_module_aliases: BTreeMap<String, BTreeSet<String>>,
    /// Default JavaScript/TypeScript global/shorthand module aliases.
    pub(in crate::kb) js_aliases: BTreeMap<String, String>,
    /// Canonical type/factory stems declared with `parameter_descriptor` role.
    pub(in crate::kb) parameter_descriptor_types: HashSet<String, FixedHashBuilder>,
    /// Top-level import namespace roots shared by KB parameter descriptor types.
    pub(in crate::kb) parameter_descriptor_roots: BTreeSet<String>,
    /// Modeled lifecycle method names keyed by owning type name.
    pub(in crate::kb) materializing_methods_by_type: BTreeMap<String, BTreeSet<String>>,
}

/// Strips trailing `@version` from a PURL without removing scoped `@scope/` segments.
pub(in crate::kb) fn strip_purl_version(purl: &str) -> &str {
    match purl.rsplit_once('@') {
        Some((prefix, suffix)) if !suffix.contains('/') => prefix,
        _ => purl,
    }
}

/// Normalizes a PURL to lowercased, unversioned canonical form (`%40` decoded to `@`).
pub(in crate::kb) fn normalize_unversioned_purl(purl: &str) -> String {
    strip_purl_version(purl.trim())
        .to_ascii_lowercase()
        .replace("%40", "@")
}

/// Strips an optional Go `vendor/` prefix from a Go package path.
#[must_use]
pub fn strip_go_vendor_prefix(pkg: &str) -> &str {
    if let Some((_, after)) = pkg.split_once("/vendor/") {
        after
    } else {
        pkg.strip_prefix("vendor/").unwrap_or(pkg)
    }
}

/// Extracts the owning JVM class name from a modeled method or constructor symbol.
fn jvm_owner_from_symbol(sym: &str) -> Option<&str> {
    let head = sym.split('(').next().unwrap_or(sym).trim();
    let head = head.split('#').next().unwrap_or(head).trim();
    let (owner, member) = head.rsplit_once('.')?;
    if owner.is_empty() || member.is_empty() {
        return None;
    }
    Some(owner)
}

/// Inserts a JVM owner class name along with its `$`-to-`.` normalized variant.
fn insert_jvm_owner_variants(set: &mut BTreeSet<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    set.insert(trimmed.to_owned());
    if trimmed.contains('$') {
        set.insert(trimmed.replace('$', "."));
    }
}

/// Records a canonical `(lang, short_name) -> canonical_fqn` entry cleanly sorted & deduplicated.
fn record_short_type(
    map: &mut BTreeMap<ModelLanguage, BTreeMap<String, Vec<String>>>,
    lang: ModelLanguage,
    short: &str,
    canonical: &str,
) {
    let s = short.trim();
    let c = canonical.trim();
    if s.is_empty() || c.is_empty() {
        return;
    }
    let vec = map
        .entry(lang)
        .or_default()
        .entry(s.to_owned())
        .or_default();
    if !vec.iter().any(|existing| existing == c) {
        vec.push(c.to_owned());
        vec.sort();
    }
}

/// Records all short-type and wildcard-package projections for a canonical language type name.
fn index_canonical_type_path(
    short_map: &mut BTreeMap<ModelLanguage, BTreeMap<String, Vec<String>>>,
    pkg_map: &mut BTreeMap<ModelLanguage, BTreeMap<String, BTreeSet<String>>>,
    lang: ModelLanguage,
    ty: &str,
) {
    let clean = ty.trim();
    if clean.is_empty() {
        return;
    }
    if let Some((pkg, simple)) = clean.rsplit_once("::") {
        record_short_type(short_map, lang, simple, clean);
        pkg_map
            .entry(lang)
            .or_default()
            .entry(pkg.to_owned())
            .or_default()
            .insert(simple.to_owned());
        return;
    }
    if let Some((pkg, simple)) = clean.rsplit_once('.') {
        record_short_type(short_map, lang, simple, clean);
        pkg_map
            .entry(lang)
            .or_default()
            .entry(pkg.to_owned())
            .or_default()
            .insert(simple.to_owned());
        if simple.contains('$') {
            let dotted_simple = simple.replace('$', ".");
            record_short_type(short_map, lang, &dotted_simple, clean);
            pkg_map
                .entry(lang)
                .or_default()
                .entry(pkg.to_owned())
                .or_default()
                .insert(dotted_simple);
            if let Some((outer, inner)) = simple.rsplit_once('$') {
                record_short_type(short_map, lang, inner, clean);
                if !outer.is_empty() {
                    pkg_map
                        .entry(lang)
                        .or_default()
                        .entry(pkg.to_owned())
                        .or_default()
                        .insert(outer.to_owned());
                }
            }
        }
    } else {
        record_short_type(short_map, lang, clean, clean);
    }
}

/// Records one API model type, its descriptor stems, materializing methods, and owner prefixes.
fn index_model_type_entry(
    model: &ApiModel,
    lang: ModelLanguage,
    ty_name: &str,
    tm: &TypeModel,
    idx: &mut ModelSymbolIndex,
    go_pkg_precedence: &mut BTreeMap<String, i32>,
) {
    index_canonical_type_path(
        &mut idx.short_types_by_lang,
        &mut idx.wildcard_pkg_types_by_lang,
        lang,
        ty_name,
    );
    if tm.default_lifecycle == Some(CallLifecycle::ParameterDescriptor) {
        let stem = strip_descriptor_stem(ty_name);
        if !stem.is_empty() {
            idx.parameter_descriptor_types.insert(stem.to_owned());
            if let Some(root) = stem.split(['.', ':']).next().filter(|s| !s.is_empty()) {
                idx.parameter_descriptor_roots.insert(root.to_owned());
            }
        }
        for fac in &tm.factory {
            let fac_stem = strip_descriptor_stem(&fac.symbol);
            if !fac_stem.is_empty() && fac_stem.starts_with(stem) {
                idx.parameter_descriptor_types.insert(fac_stem.to_owned());
            }
        }
    }
    for (mname, mm) in &tm.methods {
        let probe = ModelEntry {
            model_id: model.model.clone(),
            library: model.library.clone(),
            type_name: Some(ty_name.to_owned()),
            call_name: mname.clone(),
            call_kind: ModelCallKind::Method,
            symbol_pattern: String::new(),
            params: Vec::new(),
            returns: mm
                .returns
                .as_ref()
                .and_then(ReturnSpec::as_fixed)
                .map(str::to_owned),
            returns_spec: mm.returns.clone(),
            selector: mm.selector,
            operation: mm.operation,
            implies: None,
            implies_any: Vec::new(),
            lifecycle: mm.lifecycle,
            when_arg: Vec::new(),
            anchor_kind: None,
            stored_format: mm
                .stored_format
                .or(tm.stored_format)
                .or(model.stored_format),
            registration_callback: false,
            keyset_mutator: false,
            consolidate_kind: mm.consolidate_kind.or(tm.consolidate_kind),
            spawns_child_handle: mm.spawns_child_handle,
            inherits_receiver_algorithm: mm.inherits_receiver_algorithm,
            config_consumer: mm.config_consumer || tm.config_consumer,
            hints: mm.hints.clone(),
        };
        if matches!(
            probe.derive_call_role(Some(tm)),
            ApiCallRole::Configure
                | ApiCallRole::Terminal
                | ApiCallRole::KeyGeneration
                | ApiCallRole::KeyLoad
                | ApiCallRole::Factory
                | ApiCallRole::OneShot
        ) {
            idx.materializing_methods_by_type
                .entry(ty_name.to_owned())
                .or_default()
                .insert(mname.clone());
        }
    }
    match lang {
        ModelLanguage::Java | ModelLanguage::Kotlin => {
            insert_jvm_owner_variants(&mut idx.jvm_owner_types, ty_name);
            for fac in &tm.factory {
                if let Some(owner) = jvm_owner_from_symbol(&fac.symbol) {
                    insert_jvm_owner_variants(&mut idx.jvm_owner_types, owner);
                }
            }
            for mm in tm.methods.values() {
                for sym in &mm.symbols {
                    if let Some(owner) = jvm_owner_from_symbol(sym) {
                        insert_jvm_owner_variants(&mut idx.jvm_owner_types, owner);
                    }
                }
            }
        }
        ModelLanguage::CSharp | ModelLanguage::Dotnet => {
            idx.csharp_owner_prefixes.insert(ty_name.to_owned());
            if let Some(short) = ty_name.rsplit('.').next() {
                if !short.is_empty() {
                    idx.csharp_short_names.insert(short.to_owned());
                }
            }
        }
        ModelLanguage::Rust => {
            if let Some((root, _)) = ty_name.split_once("::") {
                if root.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                    && root.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    idx.rust_crypto_roots.insert(root.to_owned());
                }
            }
        }
        ModelLanguage::Go => {
            if let Some(pkg) = extract_go_package_from_symbol(ty_name) {
                if let Some(short) = pkg.rsplit('/').next() {
                    insert_go_package(
                        &mut idx.go_pkg_by_short,
                        go_pkg_precedence,
                        short,
                        pkg,
                        model.precedence,
                    );
                }
            }
        }
        ModelLanguage::Js => {
            if let Some(root) = js_root_module(ty_name) {
                idx.js_aliases.entry(root.clone()).or_insert(root);
            }
        }
        ModelLanguage::Python => {
            if let Some((mod_path, _)) = ty_name.rsplit_once('.') {
                if let Some(short) = mod_path.rsplit('.').next() {
                    if !short.is_empty() && mod_path.contains('.') {
                        idx.python_mod_by_short
                            .entry(short.to_owned())
                            .or_insert_with(|| mod_path.to_owned());
                    }
                }
            }
        }
        ModelLanguage::C => {}
    }
}

/// Records one top-level function symbol into language-specific owner and package indexes.
fn index_model_function_symbol(
    model: &ApiModel,
    lang: ModelLanguage,
    sym: &str,
    idx: &mut ModelSymbolIndex,
    go_pkg_precedence: &mut BTreeMap<String, i32>,
) {
    match lang {
        ModelLanguage::Java | ModelLanguage::Kotlin => {
            if sym.contains('(') {
                if let Some(owner) = jvm_owner_from_symbol(sym) {
                    insert_jvm_owner_variants(&mut idx.jvm_owner_types, owner);
                    if owner.contains('.') {
                        index_canonical_type_path(
                            &mut idx.short_types_by_lang,
                            &mut idx.wildcard_pkg_types_by_lang,
                            lang,
                            owner,
                        );
                    }
                }
            } else {
                insert_jvm_owner_variants(&mut idx.jvm_owner_types, sym);
                if let Some((owner, member)) = sym.rsplit_once('.') {
                    insert_jvm_owner_variants(&mut idx.jvm_owner_types, owner);
                    if owner.contains('.') && !member.chars().next().is_some_and(char::is_uppercase)
                    {
                        index_canonical_type_path(
                            &mut idx.short_types_by_lang,
                            &mut idx.wildcard_pkg_types_by_lang,
                            lang,
                            owner,
                        );
                    }
                }
            }
        }
        ModelLanguage::CSharp | ModelLanguage::Dotnet => {
            let clean = sym.split('(').next().unwrap_or(sym);
            if let Some((owner, _)) = clean.rsplit_once('.') {
                idx.csharp_owner_prefixes.insert(owner.to_owned());
                if let Some(short) = owner.rsplit('.').next() {
                    if short.chars().next().is_some_and(char::is_uppercase) {
                        idx.csharp_short_names.insert(short.to_owned());
                    }
                }
            } else {
                idx.csharp_owner_prefixes.insert(clean.to_owned());
            }
        }
        ModelLanguage::Go => {
            if let Some(pkg) = extract_go_package_from_symbol(sym) {
                if let Some(short) = pkg.rsplit('/').next() {
                    insert_go_package(
                        &mut idx.go_pkg_by_short,
                        go_pkg_precedence,
                        short,
                        pkg,
                        model.precedence,
                    );
                }
            }
        }
        ModelLanguage::Js => {
            if let Some(root) = js_root_module(sym) {
                idx.js_aliases.entry(root.clone()).or_insert(root);
            }
        }
        _ => {}
    }
}

/// Records Rust/Go/Python/JS/C#/JVM model symbols into language-specific convenience indexes.
fn index_model_into_symbol_index(
    model: &ApiModel,
    idx: &mut ModelSymbolIndex,
    go_pkg_precedence: &mut BTreeMap<String, i32>,
) {
    let lang = model.library.ecosystem;
    if lang == ModelLanguage::Js {
        if let Some(root) = &model.module_root {
            idx.js_aliases
                .entry(root.clone())
                .or_insert_with(|| root.clone());
        }
    }

    for (ty_name, tm) in &model.types {
        index_model_type_entry(model, lang, ty_name, tm, idx, go_pkg_precedence);
    }

    for fm in model.functions.values() {
        for sym in &fm.symbols {
            index_model_function_symbol(model, lang, sym, idx, go_pkg_precedence);
        }
    }

    if lang == ModelLanguage::Rust {
        let base_purl = normalize_unversioned_purl(&model.library.purl);
        if let Some(crate_name) = base_purl.strip_prefix("pkg:cargo/") {
            let ident = crate_name.replace('-', "_");
            if !ident.is_empty() {
                idx.rust_crypto_roots.insert(ident);
            }
        }
    }
    if lang == ModelLanguage::Python {
        if let Some(required) = model.required_module.as_deref() {
            for (alias, target) in &model.module_aliases {
                if is_required_module_alias(required, alias, target) {
                    idx.python_module_aliases
                        .entry(alias.clone())
                        .or_default()
                        .insert(target.clone());
                }
            }
        }
    }
    for (short, target) in &model.module_aliases {
        match lang {
            ModelLanguage::Go => {
                idx.go_pkg_by_short.insert(short.clone(), target.clone());
            }
            ModelLanguage::Python => {
                idx.python_mod_by_short
                    .insert(short.clone(), target.clone());
            }
            ModelLanguage::Js => {
                idx.js_aliases.insert(short.clone(), target.clone());
            }
            ModelLanguage::Rust => {
                idx.rust_short_symbols.insert(short.clone(), target.clone());
            }
            ModelLanguage::Kotlin => {
                record_short_type(
                    &mut idx.short_types_by_lang,
                    ModelLanguage::Kotlin,
                    short,
                    target,
                );
            }
            _ => {}
        }
    }
}

/// Returns `true` when `(alias, target)` is a distinct Python module-prefix alias whose target
/// equals `required_module` or names a dotted submodule beneath it.
#[must_use]
pub fn is_required_module_alias(required_module: &str, alias: &str, target: &str) -> bool {
    let required = required_module.trim();
    let alias = alias.trim();
    let target = target.trim();
    !required.is_empty()
        && !alias.is_empty()
        && !target.is_empty()
        && alias != target
        && (target == required
            || target
                .strip_prefix(required)
                .is_some_and(|rest| rest.starts_with('.')))
}

/// Rewrites `path` using the longest matching entry in `module_aliases` that targets
/// `required_module` (or a dotted submodule beneath it).
#[must_use]
pub fn canonicalize_required_module_path(
    path: &str,
    required_module: &str,
    module_aliases: &BTreeMap<String, String>,
) -> Option<String> {
    let trimmed = path.trim();
    let mut candidate = trimmed;
    while !candidate.is_empty() {
        if let Some(target) = module_aliases.get(candidate) {
            if is_required_module_alias(required_module, candidate, target) {
                let rest = &trimmed[candidate.len()..];
                return Some(format!("{target}{rest}"));
            }
        }
        match candidate.rsplit_once('.') {
            Some((prefix, _)) => candidate = prefix,
            None => break,
        }
    }
    None
}

/// Extracts a Go import package path from a slash-qualified symbol using Go syntax only:
/// strips leading pointer/receiver delimiters, then returns the prefix up to the first `.`
/// after the final `/`.
pub(in crate::kb) fn extract_go_package_from_symbol(sym: &str) -> Option<&str> {
    let trimmed = sym.trim().trim_start_matches(['*', '(']);
    let last_slash = trimmed.rfind('/')?;
    let after_slash = &trimmed[last_slash..];
    let dot_in_tail = after_slash.find('.')?;
    let pkg = &trimmed[..last_slash + dot_in_tail];
    let short = pkg.rsplit('/').next()?;
    (!pkg.is_empty() && !short.is_empty()).then_some(pkg)
}

/// Inserts a Go package path under `short`, preferring the higher model `precedence` value
/// when multiple models declare the same short package name.
fn insert_go_package(
    map: &mut BTreeMap<String, String>,
    precedence_map: &mut BTreeMap<String, i32>,
    short: &str,
    pkg: &str,
    precedence: i32,
) {
    match precedence_map.get(short).copied() {
        Some(existing_prec) if existing_prec >= precedence => {}
        _ => {
            precedence_map.insert(short.to_owned(), precedence);
            map.insert(short.to_owned(), pkg.to_owned());
        }
    }
}

/// Extracts the root module specifier from a JS/TS model symbol using module syntax only.
fn js_root_module(sym: &str) -> Option<String> {
    let clean = sym.split('(').next().unwrap_or(sym).trim();
    if clean.starts_with('@') {
        let mut parts = clean.split('/');
        let scope = parts.next()?;
        let rest = parts.next()?;
        let pkg = rest.split('.').next()?;
        return Some(format!("{scope}/{pkg}"));
    }
    clean.split('.').next().map(ToOwned::to_owned)
}

/// Merges Java type and wildcard-package indexes into Kotlin cleanly (`Kotlin` reuses JCA/JDK types).
fn merge_java_types_into_kotlin(idx: &mut ModelSymbolIndex) {
    if let Some(java_shorts) = idx.short_types_by_lang.get(&ModelLanguage::Java).cloned() {
        for (short, fqns) in java_shorts {
            for fqn in fqns {
                record_short_type(
                    &mut idx.short_types_by_lang,
                    ModelLanguage::Kotlin,
                    &short,
                    &fqn,
                );
            }
        }
    }
    if let Some(java_pkgs) = idx
        .wildcard_pkg_types_by_lang
        .get(&ModelLanguage::Java)
        .cloned()
    {
        let kotlin_pkgs = idx
            .wildcard_pkg_types_by_lang
            .entry(ModelLanguage::Kotlin)
            .or_default();
        for (pkg, names) in java_pkgs {
            kotlin_pkgs.entry(pkg).or_default().extend(names);
        }
    }
}

/// Builds the full [`ModelSymbolIndex`] from loaded API models.
pub(in crate::kb) fn build_model_symbol_index(
    models: &BTreeMap<ModelId, ApiModel>,
) -> ModelSymbolIndex {
    let mut idx = ModelSymbolIndex::default();
    let mut go_pkg_precedence = BTreeMap::new();

    for model in models.values() {
        index_model_into_symbol_index(model, &mut idx, &mut go_pkg_precedence);
        if model.library.ecosystem == ModelLanguage::Rust {
            let pkg = model
                .library
                .purl
                .rsplit('/')
                .next()
                .map(|s| s.split('@').next().unwrap_or(s).replace('-', "_"));
            let mut register_owner = |crate_seg: &str, owner: &str| {
                let short = owner.split('<').next().unwrap_or(owner).trim();
                let short_tail = short.rsplit("::").next().unwrap_or(short);
                if !crate_seg.is_empty() && !short_tail.is_empty() {
                    idx.rust_own_crate_owners
                        .insert((crate_seg.to_owned(), short_tail.to_owned()));
                }
            };
            for (ty_name, tm) in &model.types {
                if let Some(ref p) = pkg {
                    register_owner(p, ty_name);
                }
                if let Some(root) = ty_name.split("::").next() {
                    register_owner(root, ty_name);
                }
                for fe in &tm.factory {
                    if let Some((owner, _)) = fe.symbol.rsplit_once("::") {
                        if let Some(ref p) = pkg {
                            register_owner(p, owner);
                        }
                        if let Some(root) = owner.split("::").next() {
                            register_owner(root, owner);
                        }
                    }
                }
                for mm in tm.methods.values() {
                    for sym in &mm.symbols {
                        if let Some((owner, _)) = sym.rsplit_once("::") {
                            if let Some(ref p) = pkg {
                                register_owner(p, owner);
                            }
                            if let Some(root) = owner.split("::").next() {
                                register_owner(root, owner);
                            }
                        }
                    }
                }
            }
            for fm in model.functions.values() {
                for sym in &fm.symbols {
                    if let Some((owner, _)) = sym.rsplit_once("::") {
                        if let Some(ref p) = pkg {
                            register_owner(p, owner);
                        }
                        if let Some(root) = owner.split("::").next() {
                            register_owner(root, owner);
                        }
                    }
                }
            }
        }
    }

    // Seed unambiguous Rust model type short names before catalog disambiguation overrides.
    if let Some(rust_shorts) = idx.short_types_by_lang.get(&ModelLanguage::Rust) {
        for (short, candidates) in rust_shorts {
            if let [only] = candidates.as_slice() {
                idx.rust_short_symbols.insert(short.clone(), only.clone());
            }
        }
    }

    merge_java_types_into_kotlin(&mut idx);

    // Ensure every C# owner prefix is also represented cleanly as a dot-terminated prefix.
    let extra_dot_prefixes: Vec<String> = idx
        .csharp_owner_prefixes
        .iter()
        .filter(|p| !p.contains('`'))
        .map(|p| format!("{p}."))
        .collect();
    for pfx in extra_dot_prefixes {
        // Only register namespace-style roots (roots without generic markers or lowercase leaf members).
        if let Some(first_seg) = pfx.split('.').next() {
            if idx
                .csharp_owner_prefixes
                .iter()
                .any(|root| root == first_seg || pfx.starts_with(&format!("{root}.")))
            {
                idx.csharp_qualified_prefixes.insert(pfx);
            }
        }
    }

    idx
}
