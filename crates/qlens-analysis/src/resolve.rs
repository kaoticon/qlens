// Breadcrumb: crates/qlens-analysis/src/resolve.rs — KB-driven call and constructor matching.
//! Resolve a lowered call to ranked model candidates using imports, receiver type and arguments.

use crate::binding::{get_binding, language_matches_model_ecosystem, strip_generic_args};
use crate::kb_index::KbAnalysisIndex;
use qlens_core::RepoPath;
use qlens_ir::{CallTarget, ForeignAbi, Import, Language, SymbolPath};
use qlens_kb::{Kb, ModelCallKind, ModelEntry};

/// Extracted KB model match for a single `qIR` call or allocation instruction.
#[derive(Debug, Clone)]
pub struct ResolvedModelCall {
    /// KB model entry (contains `model_id`, `type_name`, `call_name`, `call_kind`, `params`, etc.).
    pub entry: ModelEntry,
    /// Full canonical symbol string used for evidence details.
    pub resolved_symbol: String,
    /// Extracted generic type arguments (`<T1, T2>`) from the call target or `TypeRef`, if any.
    pub generic_args: Vec<String>,
    /// Whether this call was resolved using an externally supplied symbol.
    pub from_tier2: bool,
}

/// A resolved KB model candidate paired with its normalized selection weight.
#[derive(Debug, Clone)]
pub struct ModelCandidate {
    /// Resolved model call details.
    pub call: ResolvedModelCall,
    /// Normalized candidate weight in `(0.0, 1.0]`.
    pub weight: f32,
}

/// Multi-candidate resolution result for a `qIR` call or allocation instruction.
#[derive(Debug, Clone, Default)]
pub struct ResolvedCall {
    /// Ranked model candidates with normalized weights summing to `1.0` when non-empty.
    pub candidates: Vec<ModelCandidate>,
}

/// Coverage issue for an invocation with no valid argument binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallIssue {
    /// Recognized the call, but its arguments did not satisfy the model.
    UnsupportedArguments,
    /// A known type or package had no matching member.
    UnmodeledMember,
}

impl CallIssue {
    /// Stable coverage diagnostic for this invocation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedArguments => "Unsupported argument list",
            Self::UnmodeledMember => "Unmodeled member of a known API",
        }
    }
}

/// Candidates and coverage information for binding one invocation.
#[derive(Clone, Debug, Default)]
pub struct InvocationMatch {
    /// Ranked candidates compatible with the presence or absence of a receiver.
    pub candidates: Vec<ModelCandidate>,
    /// Canonical member for a possible modeled return consumer when no candidate matched.
    pub member: Option<String>,
    /// Report this issue only if neither argument binding nor a return consumer succeeds.
    pub unbound_issue: Option<CallIssue>,
}

impl ResolvedCall {
    /// Filter by receiver and preserve coverage for unsupported arguments or missing members.
    #[must_use]
    pub fn for_invocation(
        mut self,
        target: Option<&CallTarget>,
        recv_type: Option<&str>,
        imports: &[Import],
        kb: &Kb,
        language: Language,
    ) -> InvocationMatch {
        self.candidates.retain(|candidate| {
            (candidate.call.entry.call_kind == ModelCallKind::Method) == recv_type.is_some()
        });
        if self.is_some() {
            let total = self
                .candidates
                .iter()
                .map(|candidate| candidate.weight)
                .sum::<f32>();
            for candidate in &mut self.candidates {
                candidate.weight /= total;
            }
            return InvocationMatch {
                candidates: self.candidates,
                member: None,
                unbound_issue: Some(CallIssue::UnsupportedArguments),
            };
        }
        let raw = match target {
            Some(CallTarget::Virtual { method }) => method.as_str(),
            Some(CallTarget::Static(symbol)) => symbol.as_str(),
            _ => return InvocationMatch::default(),
        };
        let (owner, member) = if let Some(receiver) = recv_type {
            (receiver.to_owned(), raw.rsplit('.').next().unwrap_or(raw))
        } else if let Some((owner, member)) = raw.rsplit_once('.') {
            let resolved =
                get_binding(language).and_then(|binding| binding.resolve_type(owner, imports, kb));
            (resolved.unwrap_or_else(|| owner.to_owned()), member)
        } else {
            return InvocationMatch::default();
        };
        InvocationMatch {
            candidates: self.candidates,
            member: Some(format!("{owner}.{member}")),
            unbound_issue: (recv_type.is_some() && kb.has_static_owner_or_type(&owner)
                || kb.has_direct_api_owner(&owner))
            .then_some(CallIssue::UnmodeledMember),
        }
    }

    /// Wraps a single [`ResolvedModelCall`] with weight `1.0`.
    #[must_use]
    pub fn single(call: ResolvedModelCall) -> Self {
        Self {
            candidates: vec![ModelCandidate { call, weight: 1.0 }],
        }
    }

    /// Returns `true` if at least one model candidate matched.
    #[must_use]
    pub fn is_some(&self) -> bool {
        !self.candidates.is_empty()
    }

    /// Returns `true` if no model candidate matched.
    #[must_use]
    pub fn is_none(&self) -> bool {
        self.candidates.is_empty()
    }

    /// Borrows the highest-weight (first) resolved model call, if any.
    #[must_use]
    pub fn primary(&self) -> Option<&ResolvedModelCall> {
        self.candidates.first().map(|c| &c.call)
    }

    /// Consumes `self` and returns the highest-weight (first) resolved model call, if any.
    #[must_use]
    pub fn into_primary(mut self) -> Option<ResolvedModelCall> {
        if self.candidates.is_empty() {
            None
        } else {
            Some(self.candidates.swap_remove(0).call)
        }
    }
}

/// Returns `true` when `file` resides in a test or example directory or matches standard test file naming.
#[must_use]
pub fn module_is_test_or_example(file: &RepoPath) -> bool {
    qlens_frontend_common::is_test_or_example_path(file.as_str())
}

/// Returns the trimmed module package for self-dispatch model suppression when `is_test` is
/// `false` and `file` does not lie under a test or example path.
#[doc(hidden)]
#[must_use]
pub fn self_dispatch_package<'a>(
    file: &RepoPath,
    module_package: Option<&'a str>,
    is_test: bool,
) -> Option<&'a str> {
    if is_test || module_is_test_or_example(file) {
        None
    } else {
        module_package.map(str::trim).filter(|p| !p.is_empty())
    }
}

/// Checks whether a KB library selector matches `language` and is not excluded as a self-dispatch
/// library for `self_pkg_filter`.
#[doc(hidden)]
#[must_use]
pub fn library_matches_scope(
    language: Language,
    library: &qlens_kb::LibrarySelector,
    self_pkg_filter: Option<&str>,
) -> bool {
    language_matches_model_ecosystem(language, library.ecosystem)
        && !self_pkg_filter.is_some_and(|pkg| library.contains_package(pkg))
}

/// Inputs for scoped model lookup. Bindings can augment type resolution without
/// introducing a dependency on a frontend or analysis engine.
pub struct ResolutionScope<'a> {
    /// Imports visible at this call.
    pub imports: &'a [Import],
    /// Package to try for unqualified member references, if supported.
    pub module_package: Option<&'a str>,
    /// Exclude internal dispatch within this library.
    pub self_pkg_filter: Option<&'a str>,
    /// Verified KB supplying model entries.
    pub kb: &'a Kb,
    /// Optional precomputed index of the same KB.
    pub kb_index: Option<&'a KbAnalysisIndex<'a>>,
    /// Language used to select compatible models.
    pub language: Language,
    /// Map a short or aliased type to a canonical name.
    pub resolve_type: &'a dyn Fn(&str) -> Option<String>,
    /// Additional type assignability for overload ranking.
    pub compatible: fn(&str, &str) -> bool,
    /// Optional scalar-type predicate for overload ranking; falls back to the built-in language binding when `None`.
    pub is_scalar: Option<fn(&str) -> bool>,
}

pub(crate) fn with_local_scope(
    imports: &[Import],
    kb: &Kb,
    language: Language,
    self_pkg_filter: Option<&str>,
    lookup: impl FnOnce(ResolutionScope<'_>) -> ResolvedCall,
) -> ResolvedCall {
    let Some(binding) = get_binding(language) else {
        return ResolvedCall::default();
    };
    lookup(ResolutionScope {
        imports,
        kb,
        language,
        kb_index: None,
        module_package: None,
        self_pkg_filter,
        resolve_type: &|name| {
            binding.resolve_type(
                name.trim().trim_start_matches(['*', '&']).trim(),
                imports,
                kb,
            )
        },
        compatible: |_, _| false,
        is_scalar: None,
    })
}

/// Matches a `qIR` `CallTarget` and optional receiver type against KB API models.
#[must_use]
pub fn resolve_call_models(
    target: &CallTarget,
    recv_type: Option<&str>,
    arg_types: &[Option<String>],
    imports: &[Import],
    kb: &Kb,
    language: Language,
) -> ResolvedCall {
    with_local_scope(imports, kb, language, None, |scope| {
        scope.resolve_call(target, recv_type, arg_types, Vec::new())
    })
}

/// Resolves a constructor or `TypeRef` allocation `Inst::New { ty, args }` if it matches a KB
/// factory or a [`qlens_kb::TypeModel`] with `implies` or `type_params`.
#[must_use]
pub fn resolve_new_model(
    ty: &str,
    imports: &[Import],
    kb: &Kb,
    language: Language,
) -> ResolvedCall {
    resolve_new_model_with_args(ty, imports, kb, language, &[])
}

/// Resolve a constructor with known arity and optional argument types.
#[must_use]
pub fn resolve_new_model_with_args(
    ty: &str,
    imports: &[Import],
    kb: &Kb,
    language: Language,
    arg_types: &[Option<String>],
) -> ResolvedCall {
    with_local_scope(imports, kb, language, None, |scope| {
        scope.resolve_new(ty, arg_types)
    })
}

impl ResolutionScope<'_> {
    /// Returns whether `ty` counts as a scalar type in this scope, preferring an explicit hook.
    fn is_scalar_type(&self, ty: &str) -> bool {
        if let Some(hook) = self.is_scalar {
            return hook(ty);
        }
        get_binding(self.language).is_some_and(|binding| binding.is_scalar_type(ty))
    }

    /// Resolve a lowered call, trying any more specific receiver symbols first.
    #[must_use]
    pub fn resolve_call(
        &self,
        target: &CallTarget,
        recv_type: Option<&str>,
        arg_types: &[Option<String>],
        candidate_stems: Vec<String>,
    ) -> ResolvedCall {
        self.resolve_call_with_kb(
            target,
            recv_type,
            arg_types,
            candidate_stems,
            |_, actual, expected| {
                (self.compatible)(short_type_name(actual), short_type_name(expected))
            },
        )
    }

    /// Collects candidate lookup stems for a [`CallTarget::Static`] symbol using receiver and package context.
    fn collect_static_candidate_stems(
        &self,
        sym: &SymbolPath,
        receiver: Option<&str>,
        candidate_stems: &mut Vec<String>,
        strip_target: &mut impl FnMut(&str) -> String,
    ) {
        let raw = sym.as_str();
        let stripped_raw = strip_target(raw);
        let clean = stripped_raw.split('(').next().unwrap_or(&stripped_raw);
        let allow_overload_wildcard = matches!(
            self.language,
            Language::Java | Language::Kotlin | Language::CSharp
        );
        let clean_pos = candidate_stems.len();
        if stripped_raw.contains('(') {
            candidate_stems.push(stripped_raw.clone());
        }
        candidate_stems.push(clean.to_owned());
        if allow_overload_wildcard && !stripped_raw.contains('(') {
            candidate_stems.push(format!("{clean}(*)"));
        }

        if let Some((owner, mname)) = clean.rsplit_once("::") {
            if let Some(fqn) = (self.resolve_type)(owner) {
                candidate_stems.push(format!("{fqn}::{mname}"));
            }
            if let Some(fqn) = receiver {
                candidate_stems.push(format!("{fqn}::{mname}"));
            }
        } else if let Some((owner, mname)) = clean.rsplit_once('.') {
            if let Some(fqn) = (self.resolve_type)(owner) {
                let fqn_stem = format!("{fqn}.{mname}");
                if self.language == Language::Go && fqn_stem != clean {
                    candidate_stems.insert(clean_pos, fqn_stem.clone());
                } else {
                    candidate_stems.push(fqn_stem.clone());
                }
                if allow_overload_wildcard {
                    candidate_stems.push(format!("{fqn_stem}(*)"));
                }
            }
            if let Some(pkg) = self.module_package.map(str::trim).filter(|p| !p.is_empty()) {
                if owner != pkg && !owner.starts_with(&format!("{pkg}.")) {
                    let pkg_stem = format!("{pkg}.{owner}.{mname}");
                    let pkg_wildcard = format!("{pkg_stem}(*)");
                    if !self
                        .kb
                        .models_for_symbol(&SymbolPath::new(&pkg_stem), None)
                        .is_empty()
                    {
                        candidate_stems.push(pkg_stem);
                    } else if !self
                        .kb
                        .models_for_symbol(&SymbolPath::new(&pkg_wildcard), None)
                        .is_empty()
                    {
                        candidate_stems.push(pkg_wildcard);
                    }
                }
            }
            if let Some(fqn) = receiver {
                let rt_stem = format!("{fqn}.{mname}");
                candidate_stems.push(rt_stem.clone());
                if allow_overload_wildcard {
                    candidate_stems.push(format!("{rt_stem}(*)"));
                }
            }
        } else {
            if let Some(fqn) = (self.resolve_type)(clean) {
                candidate_stems.push(fqn);
            }
            if let Some(fqn) = receiver {
                let sep = if matches!(self.language, Language::Rust | Language::C | Language::Cpp) {
                    "::"
                } else {
                    "."
                };
                candidate_stems.push(format!("{fqn}{sep}{clean}"));
            }
        }
    }

    /// Walks KB `extends` edges from `fqn` to build virtual-method candidate stems for supertypes.
    fn collect_virtual_supertype_stems(
        &self,
        fqn: &str,
        method: &str,
        arg_count: usize,
    ) -> Vec<String> {
        let (clean_method, _) = strip_generic_args(method);
        let mut queue = std::collections::VecDeque::new();
        let mut visited = std::collections::BTreeSet::new();
        visited.insert(fqn.to_owned());
        for owner in nested_class_owner_spellings(fqn) {
            for (_, tm) in self.kb.type_models(&owner) {
                for base in &tm.extends {
                    if visited.insert(base.clone()) {
                        queue.push_back(base.clone());
                    }
                }
            }
        }
        let mut super_stems = Vec::new();
        while let Some(super_ty) = queue.pop_front() {
            push_virtual_member_stems(
                &mut super_stems,
                &super_ty,
                &clean_method,
                self.language,
                arg_count,
            );
            for owner in nested_class_owner_spellings(&super_ty) {
                for (_, tm) in self.kb.type_models(&owner) {
                    for base in &tm.extends {
                        if visited.insert(base.clone()) {
                            queue.push_back(base.clone());
                        }
                    }
                }
            }
        }
        super_stems
    }

    /// Resolve a lowered call using a KB-aware overload type-compatibility predicate.
    ///
    /// The predicate receives `(&self.kb, actual_type, expected_type)` with full type names
    /// whenever exact and short-name equality fail, replacing `self.compatible` for this call.
    #[must_use]
    pub fn resolve_call_with_kb(
        &self,
        target: &CallTarget,
        recv_type: Option<&str>,
        arg_types: &[Option<String>],
        mut candidate_stems: Vec<String>,
        compatible_with_kb: impl Fn(&Kb, &str, &str) -> bool,
    ) -> ResolvedCall {
        let effective_language = self.language;
        let kb = self.kb;
        let resolve_ty = self.resolve_type;
        let mut extracted_generics = Vec::new();

        let receiver = recv_type.map(|rt| {
            let (base, args) = strip_generic_args(rt);
            extracted_generics.extend(args);
            let clean = base.trim().trim_start_matches(['*', '&']).trim();
            resolve_ty(clean).unwrap_or_else(|| clean.to_owned())
        });
        let mut strip_target = |raw: &str| {
            let (clean, args) = strip_generic_args(raw);
            for arg in args {
                if !extracted_generics.contains(&arg) {
                    extracted_generics.push(arg);
                }
            }
            clean
        };

        match target {
            CallTarget::Static(sym) => {
                self.collect_static_candidate_stems(
                    sym,
                    receiver.as_deref(),
                    &mut candidate_stems,
                    &mut strip_target,
                );
            }
            CallTarget::Foreign { abi, symbol } => {
                let raw = symbol.as_str();
                let stripped_raw = strip_target(raw);
                let clean = stripped_raw.split('(').next().unwrap_or(&stripped_raw);
                if stripped_raw.contains('(') {
                    candidate_stems.push(stripped_raw.clone());
                }
                candidate_stems.push(clean.to_owned());
                if *abi == ForeignAbi::C {
                    if let Some((_, mname)) =
                        clean.rsplit_once("::").or_else(|| clean.rsplit_once('.'))
                    {
                        candidate_stems.push(mname.to_owned());
                    }
                }
            }
            CallTarget::Virtual { method } => {
                let clean_method = strip_target(method);
                if let Some(fqn) = receiver.as_deref() {
                    push_virtual_member_stems(
                        &mut candidate_stems,
                        fqn,
                        &clean_method,
                        effective_language,
                        arg_types.len(),
                    );
                }
            }
            CallTarget::Dynamic(_) | CallTarget::Candidates(_) | CallTarget::Unknown { .. } => {
                return ResolvedCall::default();
            }
        }

        if effective_language == Language::Python {
            let mut expanded = Vec::new();
            for stem in &candidate_stems {
                expanded.extend(kb.canonicalize_python_module_paths(stem));
            }
            candidate_stems.extend(expanded);
        }

        if let Some(resolved) = self.resolve_candidate_stems(
            &mut candidate_stems,
            target,
            arg_types,
            &extracted_generics,
            &compatible_with_kb,
        ) {
            return resolved;
        }

        if let (CallTarget::Virtual { method }, Some(fqn)) = (target, receiver) {
            if matches!(
                effective_language,
                Language::Java | Language::Kotlin | Language::CSharp
            ) {
                let mut super_stems =
                    self.collect_virtual_supertype_stems(&fqn, method.as_str(), arg_types.len());
                if let Some(resolved) = self.resolve_candidate_stems(
                    &mut super_stems,
                    target,
                    arg_types,
                    &extracted_generics,
                    &compatible_with_kb,
                ) {
                    return resolved;
                }
            }
        }

        ResolvedCall::default()
    }

    /// Resolves the first matching KB candidate from `candidate_stems` while preserving arity,
    /// module/library scoping, and generic arguments.
    fn resolve_candidate_stems(
        &self,
        candidate_stems: &mut Vec<String>,
        target: &CallTarget,
        arg_types: &[Option<String>],
        extracted_generics: &[String],
        compatible_with_kb: &impl Fn(&Kb, &str, &str) -> bool,
    ) -> Option<ResolvedCall> {
        let kb = self.kb;
        let kb_index = self.kb_index;
        let effective_language = self.language;
        let imports = self.imports;
        let self_pkg_filter = self.self_pkg_filter;
        candidate_stems.dedup();
        for stem in candidate_stems.iter() {
            let lookup_path = SymbolPath::new(stem.as_str());
            let explicit = if matches!(effective_language, Language::C | Language::Cpp) {
                kb.c_functions_for_arity(&lookup_path, arg_types.len())
            } else {
                &[]
            };
            let mut eligible = explicit.iter().filter(|entry| {
                entry.call_kind == ModelCallKind::Function
                    && entry.symbol_pattern == *stem
                    && library_matches_scope(effective_language, &entry.library, self_pkg_filter)
            });
            let entries = if let Some(entry) = eligible.next() {
                // Operand count alone cannot distinguish two declarations with the same name and arity.
                if eligible.next().is_some() {
                    return Some(ResolvedCall::default());
                }
                std::slice::from_ref(entry)
            } else {
                kb.models_for_symbol(&lookup_path, None)
            };
            let direct = entries
                .iter()
                .filter(|e| library_matches_scope(effective_language, &e.library, self_pkg_filter))
                .filter(|entry| {
                    if effective_language != Language::Python {
                        return true;
                    }
                    let Some(model) = kb.model(&entry.model_id) else {
                        return false;
                    };
                    let Some(module) = model.required_module.as_deref() else {
                        return true;
                    };
                    let CallTarget::Static(raw) = target else {
                        return false;
                    };
                    crate::binding::matches_required_module(
                        raw.as_str(),
                        imports,
                        module,
                        &model.module_aliases,
                        stem,
                    )
                });
            let is_scalar = |ty: &str| self.is_scalar_type(ty);
            let compatible =
                |actual: &str, expected: &str| compatible_with_kb(kb, actual, expected);
            let mut resolved = pick_best_model_entries(direct, arg_types, compatible, is_scalar);
            if resolved.is_none() {
                resolved = scan_kb_type_stem(
                    kb,
                    kb_index,
                    stem,
                    arg_types,
                    effective_language,
                    self_pkg_filter,
                    compatible,
                    is_scalar,
                );
            }
            if resolved.is_some() {
                for cand in &mut resolved.candidates {
                    cand.call.generic_args = extracted_generics.to_vec();
                }
                return Some(resolved);
            }
        }
        None
    }

    /// Resolve a constructor or allocation in this scope.
    #[must_use]
    pub fn resolve_new(&self, ty: &str, arg_types: &[Option<String>]) -> ResolvedCall {
        self.resolve_new_with_kb(ty, arg_types, |_, actual, expected| {
            (self.compatible)(short_type_name(actual), short_type_name(expected))
        })
    }

    /// Resolve a constructor or allocation using a KB-aware overload type-compatibility predicate.
    ///
    /// The predicate receives `(&self.kb, actual_type, expected_type)` with full type names
    /// whenever exact and short-name equality fail, replacing `self.compatible` for this call.
    #[must_use]
    pub fn resolve_new_with_kb(
        &self,
        ty: &str,
        arg_types: &[Option<String>],
        compatible_with_kb: impl Fn(&Kb, &str, &str) -> bool,
    ) -> ResolvedCall {
        let kb = self.kb;
        let kb_index = self.kb_index;
        let language = self.language;
        let self_pkg_filter = self.self_pkg_filter;
        let (base_ty, generic_args) = strip_generic_args(ty);

        let fqn = (self.resolve_type)(&base_ty).unwrap_or_else(|| base_ty.clone());

        for candidate in [
            format!("{fqn}.<init>(*)"),
            format!("{fqn}.<init>"),
            fqn.clone(),
            format!("{base_ty}.<init>(*)"),
            format!("{base_ty}.<init>"),
            base_ty.clone(),
        ] {
            let direct: Vec<&ModelEntry> = kb
                .models_for_symbol(&SymbolPath::new(&candidate), None)
                .iter()
                .filter(|e| library_matches_scope(language, &e.library, self_pkg_filter))
                .collect();
            if !direct.is_empty() {
                let is_scalar = |ty: &str| self.is_scalar_type(ty);
                let mut resolved = pick_best_model_entries(
                    direct,
                    arg_types,
                    |actual, expected| compatible_with_kb(kb, actual, expected),
                    is_scalar,
                );
                if resolved.candidates.is_empty() {
                    continue;
                }
                for cand in &mut resolved.candidates {
                    cand.call.resolved_symbol.clone_from(&candidate);
                    cand.call.generic_args.clone_from(&generic_args);
                }
                return resolved;
            }
        }

        if !kb.has_type(&fqn) && !kb.has_type(&base_ty) {
            return ResolvedCall::default();
        }

        let build_entry_for_match =
            |model: &qlens_kb::ApiModel, matched_ty: &str, tm: &qlens_kb::TypeModel| {
                let entry = ModelEntry::for_type_constructor(model, matched_ty, tm);
                ResolvedCall::single(ResolvedModelCall {
                    entry,
                    resolved_symbol: matched_ty.to_owned(),
                    generic_args: generic_args.clone(),
                    from_tier2: false,
                })
            };
        let is_constructible = |tm: &qlens_kb::TypeModel| {
            tm.implies.is_some() || !tm.type_params.is_empty() || !tm.factory.is_empty()
        };

        if let Some(idx) = kb_index {
            let best_fqn = idx.type_models(&fqn).iter().copied().find(|(m, tm)| {
                library_matches_scope(language, &m.library, self_pkg_filter) && is_constructible(tm)
            });
            let best_base = if fqn != base_ty {
                idx.type_models(&base_ty).iter().copied().find(|(m, tm)| {
                    library_matches_scope(language, &m.library, self_pkg_filter)
                        && is_constructible(tm)
                })
            } else {
                None
            };
            let chosen = match (best_fqn, best_base) {
                (Some((mf, tf)), Some((mb, tb))) => {
                    if mf.model <= mb.model {
                        Some((mf, fqn.as_str(), tf))
                    } else {
                        Some((mb, base_ty.as_str(), tb))
                    }
                }
                (Some((mf, tf)), None) => Some((mf, fqn.as_str(), tf)),
                (None, Some((mb, tb))) => Some((mb, base_ty.as_str(), tb)),
                (None, None) => None,
            };
            if let Some((model, matched_ty, tm)) = chosen {
                return build_entry_for_match(model, matched_ty, tm);
            }
            return ResolvedCall::default();
        }

        for model in kb.all_models() {
            if !library_matches_scope(language, &model.library, self_pkg_filter) {
                continue;
            }
            if let Some((matched_ty, tm)) = model
                .types
                .get_key_value(&fqn)
                .or_else(|| model.types.get_key_value(&base_ty))
            {
                if is_constructible(tm) {
                    return build_entry_for_match(model, matched_ty, tm);
                }
            }
        }

        ResolvedCall::default()
    }
}
/// Returns `.` and `$` inner-class spellings for a qualified type owner.
fn nested_class_owner_spellings(owner: &str) -> Vec<String> {
    let mut out = vec![owner.to_owned()];
    if let Some((lhs, rhs)) = owner.rsplit_once('.') {
        if lhs
            .rsplit('.')
            .next()
            .is_some_and(|seg| seg.chars().next().is_some_and(char::is_uppercase))
            && rhs.chars().next().is_some_and(char::is_uppercase)
        {
            out.push(format!("{lhs}${rhs}"));
        }
    }
    if owner.contains('$') {
        let dotted = owner.replace('$', ".");
        if dotted != owner {
            out.push(dotted);
        }
    }
    out
}

/// Appends candidate KB method stems for `owner.method`, including `.` / `$` inner-class forms
/// and `()` / `(*)` JVM/CLR signatures when applicable.
fn push_virtual_member_stems(
    out: &mut Vec<String>,
    owner: &str,
    method: &str,
    effective_language: Language,
    arg_count: usize,
) {
    let with_paren_variants = matches!(
        effective_language,
        Language::Java | Language::Kotlin | Language::CSharp
    );
    for spelling in nested_class_owner_spellings(owner) {
        out.push(format!("{spelling}.{method}"));
        if with_paren_variants {
            if arg_count == 0 {
                out.push(format!("{spelling}.{method}()"));
            }
            out.push(format!("{spelling}.{method}(*)"));
        }
        out.push(format!("{spelling}::{method}"));
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Type-stem matcher takes index, language, package filter, and two predicate closures directly to avoid single-use context boilerplate."
)]
fn scan_kb_type_stem(
    kb: &Kb,
    kb_index: Option<&KbAnalysisIndex<'_>>,
    stem: &str,
    arg_types: &[Option<String>],
    language: Language,
    self_pkg_filter: Option<&str>,
    compatible: impl Fn(&str, &str) -> bool,
    is_scalar: impl Fn(&str) -> bool,
) -> ResolvedCall {
    let Some((owner_type, call_name)) = stem.rsplit_once("::").or_else(|| stem.rsplit_once('.'))
    else {
        return ResolvedCall::default();
    };
    // A JVM model can describe a nested receiver's methods in its enclosing
    // type's lifecycle. Look up the declared overloads by their actual owner.
    if matches!(language, Language::Java | Language::Kotlin) && owner_type.contains('$') {
        let overloads = kb.models_for_symbol(&SymbolPath::new(format!("{stem}(*)")), None);
        let resolved = pick_best_model_entries(
            overloads
                .iter()
                .filter(|entry| library_matches_scope(language, &entry.library, self_pkg_filter)),
            arg_types,
            &compatible,
            &is_scalar,
        );
        if resolved.is_some() {
            return resolved;
        }
    }
    // The fallback below can only match an exact modeled owner or its Rust
    // prefix. Avoid scanning every model for all other application/library calls.
    if !kb.has_type(owner_type)
        && !owner_type
            .rsplit_once("::")
            .is_some_and(|(prefix, _)| kb.has_type(prefix))
    {
        return ResolvedCall::default();
    }
    let mut matches: Vec<ModelEntry> = Vec::new();
    let collect_from_model =
        |matches: &mut Vec<ModelEntry>, model: &qlens_kb::ApiModel, tm: &qlens_kb::TypeModel| {
            for fac in &tm.factory {
                let fac_sym = &fac.symbol;
                let fac_stem = fac_sym.split('(').next().unwrap_or(fac_sym);
                if fac_stem == stem {
                    matches.push(ModelEntry::for_type_factory(
                        model, owner_type, call_name, tm, fac,
                    ));
                }
            }
            for (mkey, mm) in &tm.methods {
                for sym in &mm.symbols {
                    let s_stem = sym.split('(').next().unwrap_or(sym);
                    if s_stem == stem {
                        matches.push(ModelEntry::for_type_method(
                            model, owner_type, mkey, tm, mm, sym,
                        ));
                    }
                }
            }
        };

    if let Some(idx) = kb_index {
        let mut combined: Vec<(&qlens_kb::ApiModel, &qlens_kb::TypeModel)> = Vec::new();
        for &(m, tm) in idx.type_models(owner_type) {
            if library_matches_scope(language, &m.library, self_pkg_filter) {
                combined.push((m, tm));
            }
        }
        if let Some((prefix, _)) = owner_type.rsplit_once("::") {
            for &(m, tm) in idx.type_models(prefix) {
                if library_matches_scope(language, &m.library, self_pkg_filter)
                    && !m.types.contains_key(owner_type)
                {
                    combined.push((m, tm));
                }
            }
        }
        combined.sort_by(|a, b| a.0.model.cmp(&b.0.model));
        for (m, tm) in combined {
            collect_from_model(&mut matches, m, tm);
        }
    } else {
        for model in kb.all_models() {
            if !library_matches_scope(language, &model.library, self_pkg_filter) {
                continue;
            }
            let Some(tm) = model.types.get(owner_type).or_else(|| {
                owner_type
                    .rsplit_once("::")
                    .and_then(|(prefix, _)| model.types.get(prefix))
            }) else {
                continue;
            };
            collect_from_model(&mut matches, model, tm);
        }
    }
    if matches!(
        language,
        Language::Java | Language::Kotlin | Language::CSharp
    ) {
        // A typed receiver or static call can invoke a concrete-signature `functions` entry
        // alongside `types.factory`/`methods`.
        let overload_path = SymbolPath::new(format!("{stem}(*)"));
        for entry in kb.models_for_symbol(&overload_path, None) {
            if entry.call_kind == ModelCallKind::Function
                && library_matches_scope(language, &entry.library, self_pkg_filter)
            {
                matches.push(entry.clone());
            }
        }
    }
    pick_best_model_entries(&matches, arg_types, compatible, is_scalar)
}

/// Rank compatible arities and parameter types with a language-provided scalar predicate,
/// keeping all equally good distinct matches.
#[doc(hidden)]
#[must_use]
pub fn pick_best_model_entries_with_scalar<'a>(
    entries: impl IntoIterator<Item = &'a ModelEntry>,
    arg_types: &[Option<String>],
    compatible: fn(&str, &str) -> bool,
    is_scalar: impl Fn(&str) -> bool,
) -> ResolvedCall {
    pick_best_model_entries(
        entries,
        arg_types,
        |actual, expected| compatible(short_type_name(actual), short_type_name(expected)),
        is_scalar,
    )
}

/// Rank compatible arities and parameter types with closure-based full-type compatibility and
/// scalar predicates, keeping all equally good distinct matches.
#[doc(hidden)]
#[must_use]
pub fn pick_best_model_entries<'a>(
    entries: impl IntoIterator<Item = &'a ModelEntry>,
    arg_types: &[Option<String>],
    compatible: impl Fn(&str, &str) -> bool,
    is_scalar: impl Fn(&str) -> bool,
) -> ResolvedCall {
    let argc = arg_types.len();
    let mut scored: Vec<(i32, &ModelEntry)> = Vec::new();
    for entry in entries {
        let pat = &entry.symbol_pattern;
        let Some((_, raw_sig)) = pat.split_once('(') else {
            scored.push((0, entry));
            continue;
        };
        let sig = raw_sig.strip_suffix(')').unwrap_or(raw_sig);
        if sig == "*" {
            scored.push((5, entry));
            continue;
        }
        let sig_params: Vec<&str> = if sig.is_empty() {
            Vec::new()
        } else {
            sig.split(',').map(str::trim).collect()
        };
        if sig_params.len() != argc {
            continue;
        }
        let mut score = 20i32;
        for (i, expected_ty) in sig_params.iter().enumerate() {
            if let Some(Some(actual_ty)) = arg_types.get(i) {
                if types_compatible(actual_ty, expected_ty, &compatible) {
                    score += 10;
                } else if is_scalar(expected_ty) && !is_scalar(actual_ty) {
                    score -= 10;
                } else {
                    score -= 3;
                }
            }
        }
        scored.push((score, entry));
    }

    // Every parenthesized signature missed the call arity. Do not bind `entries[0]`.
    let Some(max_score) = scored.iter().map(|(s, _)| *s).max() else {
        return ResolvedCall::default();
    };
    let picked_entries: Vec<&ModelEntry> = scored
        .into_iter()
        .filter_map(|(s, e)| (s == max_score).then_some(e))
        .collect();

    let mut deduped: Vec<&ModelEntry> = Vec::new();
    for entry in picked_entries {
        let already = deduped.iter().any(|existing| {
            existing.model_id == entry.model_id
                && existing.type_name == entry.type_name
                && existing.call_name == entry.call_name
                && existing.call_kind == entry.call_kind
                && existing.operation == entry.operation
                && existing.implies == entry.implies
                && existing.params == entry.params
        });
        if !already {
            deduped.push(entry);
        }
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "Ambiguous candidate tie count is small in practice and converted to f32 solely as a relative weight."
    )]
    let weight = 1.0 / (deduped.len().max(1) as f32);
    let candidates = deduped
        .into_iter()
        .map(|picked| ModelCandidate {
            call: ResolvedModelCall {
                entry: picked.clone(),
                resolved_symbol: picked.symbol_pattern.clone(),
                generic_args: Vec::new(),
                from_tier2: false,
            },
            weight,
        })
        .collect();

    ResolvedCall { candidates }
}

/// Returns the trailing unqualified segment of a `.`- or `:`-delimited type name.
fn short_type_name(ty: &str) -> &str {
    ty.rsplit(['.', ':']).find(|s| !s.is_empty()).unwrap_or(ty)
}

/// Checks whether `actual` matches `expected` by exact name, short name, or `compatible`.
fn types_compatible(actual: &str, expected: &str, compatible: impl Fn(&str, &str) -> bool) -> bool {
    if actual == expected {
        return true;
    }
    if short_type_name(actual) == short_type_name(expected) {
        return true;
    }

    compatible(actual, expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::OnceLock;

    fn kb() -> &'static Kb {
        static CATALOG: OnceLock<Kb> = OnceLock::new();
        CATALOG.get_or_init(|| {
            Kb::load_dir(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"),
            )
            .unwrap()
        })
    }

    fn import(name: &str, alias: Option<&str>) -> Import {
        Import {
            path: SymbolPath::new(name),
            alias: alias.map(str::to_owned),
            is_wildcard: false,
            span: qlens_core::Span {
                file: qlens_core::Symbol::default(),
                byte_start: 0,
                byte_end: 0,
            },
        }
    }

    #[test]
    fn python_required_module_needs_an_import_or_a_typed_receiver() {
        let imports = [import("hashlib", Some("h"))];
        let resolve = |name: &str| {
            resolve_call_models(
                &CallTarget::Static(SymbolPath::new(name)),
                None,
                &[None],
                &imports,
                kb(),
                Language::Python,
            )
        };
        let resolved = resolve("h.sha1").into_primary().unwrap();
        assert_eq!(resolved.resolved_symbol, "hashlib.sha1");
        assert!(resolve("hashlib.sha1").is_none());
        assert_eq!(
            crate::binding::resolve_imported_symbol("h.sha1", &imports).as_deref(),
            Some("hashlib.sha1")
        );
        assert!(crate::binding::resolve_imported_symbol("hashlib.sha1", &imports).is_none());
        let conflicting = [import("hashlib", Some("h")), import("other", Some("h"))];
        assert!(crate::binding::resolve_imported_symbol("h.sha1", &conflicting).is_none());
        let recv = resolved.entry.returns.as_deref();
        let target = CallTarget::Virtual {
            method: "digest".into(),
        };
        let terminal = resolve_call_models(&target, recv, &[], &imports, kb(), Language::Python);
        assert_eq!(
            terminal.primary().unwrap().resolved_symbol,
            "hashlib._Hash.digest"
        );
        assert!(
            resolve_call_models(&target, None, &[], &imports, kb(), Language::Python).is_none()
        );
    }

    #[test]
    fn unbound_coverage_distinguishes_arguments_from_missing_members() {
        let imports = [import("hashlib", Some("h"))];
        let resolve = |name: &str| {
            let target = CallTarget::Static(SymbolPath::new(name));
            resolve_call_models(&target, None, &[None], &imports, kb(), Language::Python)
                .for_invocation(Some(&target), None, &imports, kb(), Language::Python)
        };
        let known = resolve("h.sha1");
        assert!(known.member.is_none());
        assert_eq!(known.unbound_issue, Some(CallIssue::UnsupportedArguments));
        let absent = resolve("h.sha512");
        assert!(absent.candidates.is_empty());
        assert_eq!(absent.member.as_deref(), Some("hashlib.sha512"));
        assert_eq!(absent.unbound_issue, Some(CallIssue::UnmodeledMember));
        assert!(resolve("other.sha512").unbound_issue.is_none());
    }

    #[test]
    fn go_owner_and_alias_resolve_to_the_imported_package() {
        let binding = get_binding(Language::Go).unwrap();
        for (alias, short) in [(None, "sha256"), (Some("d"), "d")] {
            let imports = [import("crypto/sha256", alias)];
            let raw = format!("{short}.Sum256");
            assert_eq!(
                binding.resolve_type(short, &imports, kb()).as_deref(),
                Some("crypto/sha256")
            );
            assert_eq!(
                binding.resolve_type(&raw, &imports, kb()).as_deref(),
                Some("crypto/sha256.Sum256")
            );
            let call = resolve_call_models(
                &CallTarget::Static(SymbolPath::new(raw)),
                None,
                &[None],
                &imports,
                kb(),
                Language::Go,
            );
            assert_eq!(
                call.primary().unwrap().resolved_symbol,
                "crypto/sha256.Sum256"
            );
        }
    }

    #[test]
    fn javascript_globals_and_named_imports_use_catalog_symbols() {
        for language in [Language::JavaScript, Language::TypeScript] {
            for (raw, imports, argc) in [
                ("crypto.subtle.digest", vec![], 2),
                (
                    "createHash",
                    vec![import("node:crypto.createHash", None)],
                    1,
                ),
                ("c.createHash", vec![import("node:crypto", Some("c"))], 1),
            ] {
                let call = resolve_call_models(
                    &CallTarget::Static(SymbolPath::new(raw)),
                    None,
                    &vec![None; argc],
                    &imports,
                    kb(),
                    language,
                );
                assert!(call.is_some(), "{language:?}: {raw}");
            }
        }
    }

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "qlens-resolve-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("system clock")
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn synthesized_constructor_does_not_leak_first_factory_fields() {
        let dir = TempDir::new("no-template-leak");
        let dst = dir.path();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb");
        fn copy_dir_all(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let target = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_dir_all(&entry.path(), &target);
                } else {
                    std::fs::copy(entry.path(), target).unwrap();
                }
            }
        }
        copy_dir_all(&src, dst);
        let node_model_path = dst.join("models/js/node-crypto.yaml");
        let original = std::fs::read_to_string(&node_model_path).unwrap();
        let mutated = original.replacen(
            "      operation: hash\n      lifecycle: factory\n",
            "      operation: hash\n      lifecycle: factory\n      anchor_kind: composite_literal\n      when_arg:\n      - index: 0\n        equals: sha256\n        then:\n          implies: sha-256\n",
            1,
        );
        assert_ne!(original, mutated, "expected factory block in fixture model");
        std::fs::write(&node_model_path, mutated).unwrap();

        let kb = Kb::load_dir(dst).expect("load mutated fixture KB");
        let idx = KbAnalysisIndex::new(&kb);
        let resolve_type = |_: &str| None;
        let scope = ResolutionScope {
            imports: &[],
            module_package: None,
            kb: &kb,
            kb_index: Some(&idx),
            language: Language::JavaScript,
            self_pkg_filter: None,
            resolve_type: &resolve_type,
            compatible: |_, _| false,
            is_scalar: None,
        };
        let resolved = scope.resolve_new("node:crypto.Hash", &[]);
        let entry = &resolved
            .primary()
            .expect("synthesized constructor entry")
            .entry;
        assert_eq!(entry.call_name, "<init>");
        assert!(entry.when_arg.is_empty(), "when_arg leaked from template");
        assert!(
            entry.anchor_kind.is_none(),
            "anchor_kind leaked from template"
        );
        assert_eq!(
            entry.returns_spec,
            Some(qlens_kb::ReturnSpec::binding(qlens_kb::ReturnBinding::This)),
            "synthesized constructor should bind return to self, not leak factory returns"
        );
        assert!(
            entry.implies_any.is_empty(),
            "implies_any leaked from template"
        );
    }

    #[test]
    fn resolve_new_works_when_kb_has_no_factories_or_functions() {
        let dir = TempDir::new("no-factories");
        let kb_dir = dir.path();
        std::fs::create_dir_all(kb_dir.join("models/js")).unwrap();
        std::fs::write(
            kb_dir.join("models/js/minimal.yaml"),
            r#"model: js.minimal.ctor
library:
  ecosystem: js
  purl: pkg:npm/minimal
maturity: stable
types:
  minimal.Cipher:
    operation: encrypt
    type_params:
      - position: 0
        meaning: algorithm
"#,
        )
        .unwrap();
        std::fs::write(
            kb_dir.join("manifest.yaml"),
            r#"kb_version: 1.0.0
schema_version: 1
min_schema_version: 1
created: '2026-06-17T00:00:00Z'
files:
  - models/js/minimal.yaml
"#,
        )
        .unwrap();
        let kb = Kb::load_dir(kb_dir).expect("load minimal KB");
        let idx = KbAnalysisIndex::new(&kb);
        let resolve_type = |_: &str| None;
        let scope = ResolutionScope {
            imports: &[],
            module_package: None,
            kb: &kb,
            kb_index: Some(&idx),
            language: Language::JavaScript,
            self_pkg_filter: None,
            resolve_type: &resolve_type,
            compatible: |_, _| false,
            is_scalar: None,
        };
        let resolved = scope.resolve_new("minimal.Cipher", &[]);
        let entry = &resolved
            .primary()
            .expect("constructor resolves without template")
            .entry;
        assert_eq!(entry.call_name, "<init>");
        assert_eq!(entry.type_name.as_deref(), Some("minimal.Cipher"));
        assert!(entry.when_arg.is_empty());
        assert!(entry.anchor_kind.is_none());
    }

    #[test]
    fn resolution_scope_is_scalar_hook_overrides_default_binding() {
        let dir = TempDir::new("is-scalar-hook");
        let kb_dir = dir.path();
        std::fs::create_dir_all(kb_dir.join("models/java")).unwrap();
        std::fs::write(
            kb_dir.join("models/java/overload.yaml"),
            r#"model: java.overload.scalar
library:
  ecosystem: java
  purl: pkg:maven/example/overload
maturity: stable
functions:
  scalar_fn:
    symbols:
      - "overload.pick(CustomScalar)"
    operation: hash
  object_fn:
    symbols:
      - "overload.pick(CustomObject)"
    operation: encrypt
"#,
        )
        .unwrap();
        std::fs::write(
            kb_dir.join("manifest.yaml"),
            r#"kb_version: 1.0.0
schema_version: 1
min_schema_version: 1
created: '2026-06-17T00:00:00Z'
files:
  - models/java/overload.yaml
"#,
        )
        .unwrap();
        let kb = Kb::load_dir(kb_dir).expect("load overload KB");
        let resolve_type = |_: &str| None;
        let only_custom_scalar = |ty: &str| ty == "CustomScalar";
        let default_scope = ResolutionScope {
            imports: &[],
            module_package: None,
            self_pkg_filter: None,
            kb: &kb,
            kb_index: None,
            language: Language::Java,
            resolve_type: &resolve_type,
            compatible: |_, _| false,
            is_scalar: None,
        };
        let tied = default_scope.resolve_call(
            &CallTarget::Static(SymbolPath::new("overload.pick")),
            None,
            &[Some("NonScalarArg".to_owned())],
            Vec::new(),
        );
        assert_eq!(tied.candidates.len(), 2);

        let override_scope = ResolutionScope {
            imports: &[],
            module_package: None,
            self_pkg_filter: None,
            kb: &kb,
            kb_index: None,
            language: Language::Java,
            resolve_type: &resolve_type,
            compatible: |_, _| false,
            is_scalar: Some(only_custom_scalar),
        };
        let picked = override_scope.resolve_call(
            &CallTarget::Static(SymbolPath::new("overload.pick")),
            None,
            &[Some("NonScalarArg".to_owned())],
            Vec::new(),
        );
        assert_eq!(picked.candidates.len(), 1);
        assert_eq!(
            picked.primary().expect("ranked overload").resolved_symbol,
            "overload.pick(CustomObject)"
        );

        let default_js = ResolutionScope {
            imports: &[],
            module_package: None,
            self_pkg_filter: None,
            kb: &kb,
            kb_index: None,
            language: Language::JavaScript,
            resolve_type: &resolve_type,
            compatible: |_, _| false,
            is_scalar: None,
        };
        let override_js = ResolutionScope {
            imports: &[],
            module_package: None,
            self_pkg_filter: None,
            kb: &kb,
            kb_index: None,
            language: Language::JavaScript,
            resolve_type: &resolve_type,
            compatible: |_, _| false,
            is_scalar: Some(|_| false),
        };
        assert!(default_js.is_scalar_type("string"));
        assert!(!override_js.is_scalar_type("string"));
    }

    #[test]
    fn kb_aware_compat_hook_receives_full_names_and_kb_hierarchy() {
        let dir = TempDir::new("kb-compat-hook");
        let kb_dir = dir.path();
        std::fs::create_dir_all(kb_dir.join("models/java")).unwrap();
        std::fs::write(
            kb_dir.join("models/java/compat.yaml"),
            r#"model: java.compat.hierarchy
library:
  ecosystem: java
  purl: pkg:maven/example/compat
maturity: stable
functions:
  base_fn:
    symbols:
      - "example.Api.init(example.BaseParam)"
    operation: encrypt
  other_fn:
    symbols:
      - "example.Api.init(example.OtherParam)"
    operation: hash
  base_ctor:
    symbols:
      - "example.Box.<init>(example.BaseParam)"
    operation: encrypt
  other_ctor:
    symbols:
      - "example.Box.<init>(example.OtherParam)"
    operation: hash
types:
  example.SubParam:
    extends:
      - example.BaseParam
"#,
        )
        .unwrap();
        std::fs::write(
            kb_dir.join("manifest.yaml"),
            r#"kb_version: 1.0.0
schema_version: 1
min_schema_version: 1
created: '2026-06-17T00:00:00Z'
files:
  - models/java/compat.yaml
"#,
        )
        .unwrap();
        let kb = Kb::load_dir(kb_dir).expect("load compat KB");
        let resolve_type = |_: &str| None;
        let scope = ResolutionScope {
            imports: &[],
            module_package: None,
            self_pkg_filter: None,
            kb: &kb,
            kb_index: None,
            language: Language::Java,
            resolve_type: &resolve_type,
            compatible: |_, _| false,
            is_scalar: None,
        };
        let kb_extends = |catalog: &Kb, actual: &str, expected: &str| {
            catalog
                .type_models(actual)
                .iter()
                .any(|(_, tm)| tm.extends.iter().any(|base| base == expected))
        };
        let args = [Some("example.SubParam".to_owned())];
        assert_eq!(
            scope
                .resolve_call(
                    &CallTarget::Static(SymbolPath::new("example.Api.init")),
                    None,
                    &args,
                    Vec::new(),
                )
                .candidates
                .len(),
            2
        );
        let picked_call = scope.resolve_call_with_kb(
            &CallTarget::Static(SymbolPath::new("example.Api.init")),
            None,
            &args,
            Vec::new(),
            kb_extends,
        );
        assert_eq!(picked_call.candidates.len(), 1);
        assert_eq!(
            picked_call.primary().expect("ranked call").resolved_symbol,
            "example.Api.init(example.BaseParam)"
        );
        let picked_ctor = scope.resolve_new_with_kb("example.Box", &args, kb_extends);
        assert_eq!(picked_ctor.candidates.len(), 1);
        assert_eq!(
            picked_ctor
                .primary()
                .expect("ranked ctor")
                .entry
                .symbol_pattern,
            "example.Box.<init>(example.BaseParam)"
        );
        let seen_short = ResolutionScope {
            compatible: |actual, expected| actual == "SubParam" && expected == "BaseParam",
            ..scope
        };
        assert_eq!(
            seen_short
                .resolve_new("example.Box", &args)
                .primary()
                .expect("short-name compat preserved")
                .entry
                .symbol_pattern,
            "example.Box.<init>(example.BaseParam)"
        );
    }

    /// Verifies that an explicit Go import path outranks a colliding unqualified short alias and
    /// that callee candidates retain both the full import path and the short package spelling.
    #[test]
    fn go_explicit_import_path_beats_colliding_short_symbol_and_shortens_candidates() {
        let dir = TempDir::new("go-import-priority");
        let kb_dir = dir.path();
        std::fs::create_dir_all(kb_dir.join("models/go")).unwrap();
        std::fs::write(
            kb_dir.join("models/go/base_pkg.yaml"),
            r#"model: go-base-pkg
library:
  ecosystem: go
  purl: pkg:golang/stdlib
maturity: stable
functions:
  base/pkg.Func:
    symbols:
      - base/pkg.Func
      - pkg.Func
    operation: verify
"#,
        )
        .unwrap();
        std::fs::write(
            kb_dir.join("models/go/vendor_pkg.yaml"),
            r#"model: go-vendor-pkg
library:
  ecosystem: go
  purl: pkg:golang/example.com/vendor
maturity: stable
functions:
  example.com/vendor/pkg.Func:
    symbols:
      - example.com/vendor/pkg.Func
    operation: verify
"#,
        )
        .unwrap();
        std::fs::write(
            kb_dir.join("manifest.yaml"),
            r#"kb_version: 1.0.0
schema_version: 1
min_schema_version: 1
created: '2026-06-19T00:00:00Z'
files:
  - models/go/base_pkg.yaml
  - models/go/vendor_pkg.yaml
"#,
        )
        .unwrap();
        let catalog = Kb::load_dir(kb_dir).expect("load synthetic Go KB");
        let vendor_imports = [import("example.com/vendor/pkg", None)];
        for target_sym in ["example.com/vendor/pkg.Func", "pkg.Func"] {
            let resolved = resolve_call_models(
                &CallTarget::Static(SymbolPath::new(target_sym)),
                None,
                &[],
                &vendor_imports,
                &catalog,
                Language::Go,
            )
            .into_primary()
            .expect("vendor match");
            assert_eq!(resolved.entry.model_id.as_str(), "go-vendor-pkg");
            assert_eq!(resolved.resolved_symbol, "example.com/vendor/pkg.Func");
            assert_eq!(
                crate::site_emit::build_callee_candidates(&resolved, &[], None),
                ["example.com/vendor/pkg.Func", "pkg.Func", "Func"]
            );
        }

        let mut method_call = resolve_call_models(
            &CallTarget::Static(SymbolPath::new("example.com/vendor/pkg.Func")),
            None,
            &[],
            &vendor_imports,
            &catalog,
            Language::Go,
        )
        .into_primary()
        .expect("method sample base");
        method_call.resolved_symbol = "example.com/vendor/pkg.Client.Send".to_owned();
        method_call.entry.call_name = "example.com/vendor/pkg.Client.Send".to_owned();
        assert_eq!(
            crate::site_emit::build_callee_candidates(&method_call, &[], None),
            ["example.com/vendor/pkg.Client.Send", "Client.Send", "Send"]
        );

        let base_imports = [import("base/pkg", None)];
        let base_match = resolve_call_models(
            &CallTarget::Static(SymbolPath::new("base/pkg.Func")),
            None,
            &[],
            &base_imports,
            &catalog,
            Language::Go,
        )
        .into_primary()
        .expect("base match");
        assert_eq!(base_match.entry.model_id.as_str(), "go-base-pkg");
        assert_eq!(
            crate::site_emit::build_callee_candidates(&base_match, &[], None),
            ["base/pkg.Func", "pkg.Func", "Func"]
        );
    }
}
