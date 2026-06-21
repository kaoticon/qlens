// Breadcrumb: crates/qlens-analysis/src/when_arg.rs — Schema-v9 argument-conditioned overrides (`when_arg`) and dynamic `returns` evaluation.
//! Generic schema-driven evaluation of KB `when_arg` predicates and dynamic `ReturnSpec` contracts.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use qlens_core::{Calg, ParamValue};
use qlens_ir::{Function, Inst, Language, Literal, ValueIdx};
use qlens_kb::{
    AliasResolution, Kb, ModelEntry, ModelLanguage, ModelParamSpec, ReturnSpec, TypeModel,
    WhenArgFieldEquals, WhenArgRule, WhenArgValue,
};

use crate::site_emit::resolve_spelling_for_language;

/// Additional facts about a lowered argument, independent of their source.
pub trait ArgumentFacts {
    /// Continue to inspect the literal when no fact is available. Break with
    /// None for an explicitly unresolved input or with a known singleton.
    fn scalar(&self, _value: ValueIdx) -> ControlFlow<Option<WhenArgValue>> {
        ControlFlow::Continue(())
    }
    /// Return constrained strings for prefix or substring checks.
    fn texts(&self, _value: ValueIdx) -> Option<ArgTextConstraint> {
        None
    }
    /// Return an inferred argument type, when available.
    fn declared_type(&self, _value: ValueIdx) -> Option<&str> {
        None
    }
    /// Check whether the argument or its unwrapped source is known to be integral.
    fn is_integer(&self, _value: ValueIdx, _root: ValueIdx) -> bool {
        false
    }
}

impl ArgumentFacts for () {}

/// Resolves the model's owning [`TypeModel`] from `kb`, if this entry belongs to a modeled type.
#[must_use]
pub fn lookup_type_model<'a>(kb: &'a Kb, entry: &ModelEntry) -> Option<&'a TypeModel> {
    let model = kb.model(&entry.model_id)?;
    let type_name = entry.type_name.as_deref()?;
    model.types.get(type_name)
}

/// Evaluates `entry.when_arg` rules (first-match-wins) and resolves any dynamic `ReturnSpec`,
/// updating `entry` in place when an override applies or dynamic return type converges.
pub fn refine_model_entry(
    entry: &mut ModelEntry,
    args: &[ValueIdx],
    kwargs: &[(String, ValueIdx)],
    arg_types: &[Option<String>],
    func: &Function,
    kb: &Kb,
) {
    refine_when_arg(entry, args, kwargs, arg_types, func, &(), None, None, kb);
    refine_return(entry, args, func, &());
}

/// Apply the first matching argument rule. Returns false when no rule matched.
#[expect(
    clippy::too_many_arguments,
    reason = "Public argument-refinement entry point keeps call-site fact inputs explicit for external callers."
)]
pub fn refine_when_arg(
    entry: &mut ModelEntry,
    args: &[ValueIdx],
    kwargs: &[(String, ValueIdx)],
    arg_types: &[Option<String>],
    func: &Function,
    env: &dyn ArgumentFacts,
    field_stores: Option<&BTreeMap<ValueIdx, Vec<(String, ValueIdx)>>>,
    resolve_roots: Option<&dyn Fn(ValueIdx) -> Vec<ValueIdx>>,
    kb: &Kb,
) -> bool {
    if !entry.when_arg.is_empty() {
        let type_model = lookup_type_model(kb, entry);
        let call_ctx = CallArgContext {
            args,
            kwargs,
            arg_types,
            func,
            env,
            field_stores,
            resolve_roots,
            params: &entry.params,
            alias_ctx: model_language_to_ir(entry.library.ecosystem)
                .map(|lang| AliasMatchCtx { kb, lang }),
        };
        let matched_then = entry
            .when_arg
            .iter()
            .find(|rule| evaluate_rule(rule, &call_ctx))
            .map(|rule| rule.then.clone());
        if let Some(then) = matched_then {
            apply_then(entry, &then, type_model);
            return true;
        }
    }
    false
}

/// Update a dynamic return after any argument-dependent model changes.
pub fn refine_return(
    entry: &mut ModelEntry,
    args: &[ValueIdx],
    func: &Function,
    env: &dyn ArgumentFacts,
) {
    if let Some(ReturnSpec::Dynamic(_)) = &entry.returns_spec {
        if let Some(resolved_ret) = resolve_raw_return_spec(entry, args, func, env) {
            entry.returns = Some(resolved_ret);
        }
    }
}

/// Determine the return type using only the call and its literal arguments.
#[must_use]
pub fn resolve_entry_return_type(
    entry: &ModelEntry,
    args: &[ValueIdx],
    func: &Function,
) -> Option<String> {
    resolve_entry_return_type_with_facts(entry, args, func, &())
}

/// Evaluates `entry.returns_spec` (or `entry.returns`) against call arguments and expands `"this"`
/// to the entry's owning type name when present.
#[doc(hidden)]
#[must_use]
pub fn resolve_entry_return_type_with_facts(
    entry: &ModelEntry,
    args: &[ValueIdx],
    func: &Function,
    env: &dyn ArgumentFacts,
) -> Option<String> {
    let raw = resolve_raw_return_spec(entry, args, func, env)?;
    if raw == "this" {
        return entry.type_name.clone().or(Some(raw));
    }
    Some(raw)
}

fn resolve_raw_return_spec(
    entry: &ModelEntry,
    args: &[ValueIdx],
    func: &Function,
    env: &dyn ArgumentFacts,
) -> Option<String> {
    let Some(spec) = &entry.returns_spec else {
        return entry.returns.clone();
    };
    let arg_str = match spec {
        ReturnSpec::Type(_)
        | ReturnSpec::Binds(_)
        | ReturnSpec::CopyOf(_)
        | ReturnSpec::MergeOf(_) => None,
        ReturnSpec::Dynamic(dyn_spec) => args
            .get(dyn_spec.from_arg)
            .and_then(|&v| extract_scalar_with_facts(v, func, env))
            .map(scalar_as_lookup_key),
    };
    spec.resolve(arg_str.as_deref()).map(str::to_owned)
}

fn scalar_as_lookup_key(val: WhenArgValue) -> String {
    match val {
        WhenArgValue::Null => "null".to_owned(),
        WhenArgValue::Bool(b) => b.to_string(),
        WhenArgValue::Int(i) => i.to_string(),
        WhenArgValue::String(s) => s,
    }
}

fn unwrap_cast_chain(mut val: ValueIdx, func: &Function) -> ValueIdx {
    for _ in 0..8 {
        if let Some(data) = func.values.get(val) {
            if let Inst::Cast { value, .. } = data.inst {
                val = value;
                continue;
            }
        }
        break;
    }
    val
}

/// Read a scalar from an argument, looking through qIR casts.
#[must_use]
pub fn extract_arg_scalar(val: ValueIdx, func: &Function) -> Option<WhenArgValue> {
    extract_scalar_with_facts(val, func, &())
}

fn extract_scalar_with_facts(
    val: ValueIdx,
    func: &Function,
    env: &dyn ArgumentFacts,
) -> Option<WhenArgValue> {
    if let ControlFlow::Break(value) = env.scalar(val) {
        return value;
    }
    let root = unwrap_cast_chain(val, func);
    match &func.values.get(root)?.inst {
        Inst::Const(Literal::Null) => Some(WhenArgValue::Null),
        Inst::Const(Literal::Bool(b)) => Some(WhenArgValue::Bool(*b)),
        Inst::Const(Literal::Int(i)) => i64::try_from(*i).ok().map(WhenArgValue::Int),
        Inst::Const(Literal::Str(s)) => Some(WhenArgValue::String(s.clone())),
        _ => None,
    }
}

/// Resolved argument text representation for string-predicate checks (`starts_with_any` /
/// `contains_any`), supporting both closed string sets and widened prefix/segment patterns.
pub enum ArgTextConstraint {
    /// Closed set of possible concrete string values; predicates must hold for every element.
    Exact(Vec<String>),
    /// Widened wildcard pattern where `*` stands for unknown dynamic substrings.
    Pattern(String),
}

/// Extracts unambiguous text representations (string literals, closed string sets,
/// widened concatenation patterns, or unresolved global symbol names) for substring/prefix predicates.
/// Formal parameters without a resolved concrete value produce no text constraint.
fn extract_arg_texts(
    val: ValueIdx,
    func: &Function,
    env: &dyn ArgumentFacts,
) -> Option<ArgTextConstraint> {
    if let Some(texts) = env.texts(val) {
        return Some(texts);
    }
    let root = unwrap_cast_chain(val, func);
    match &func.values.get(root)?.inst {
        Inst::Const(Literal::Str(s)) => Some(ArgTextConstraint::Exact(vec![s.clone()])),
        Inst::GlobalRef(qlens_ir::GlobalTarget::Symbol(sym)) => {
            Some(ArgTextConstraint::Exact(vec![sym.as_str().to_owned()]))
        }
        _ => None,
    }
}

/// Evaluates whether a single retained/set item `text` (exact string or wildcard pattern with `*`)
/// satisfies the text/value predicates (`equals`, `in`, `contains_any`, `starts_with_any`) of `rule`.
#[doc(hidden)]
pub fn text_item_matches_rule(text: &str, rule: &WhenArgRule) -> bool {
    let is_pattern = text.contains('*');
    if let Some(expected) = &rule.equals {
        if is_pattern || *expected != WhenArgValue::String(text.to_owned()) {
            return false;
        }
    }
    if let Some(allowed) = &rule.in_values {
        if is_pattern || !allowed.contains(&WhenArgValue::String(text.to_owned())) {
            return false;
        }
    }
    let constraint = if is_pattern {
        ArgTextConstraint::Pattern(text.to_owned())
    } else {
        ArgTextConstraint::Exact(vec![text.to_owned()])
    };
    if let Some(needles) = &rule.contains_any {
        if !arg_texts_contain_any(&constraint, needles) {
            return false;
        }
    }
    if let Some(prefixes) = &rule.starts_with_any {
        if !arg_texts_starts_with_any(&constraint, prefixes) {
            return false;
        }
    }
    true
}

/// KB alias lookup context derived from the owning model's ecosystem.
#[derive(Clone, Copy)]
struct AliasMatchCtx<'a> {
    kb: &'a Kb,
    lang: Language,
}

/// Maps a KB [`ModelLanguage`] to its representative [`Language`] for alias table lookup.
const fn model_language_to_ir(ecosystem: ModelLanguage) -> Option<Language> {
    match ecosystem {
        ModelLanguage::Java => Some(Language::Java),
        ModelLanguage::Kotlin => Some(Language::Kotlin),
        ModelLanguage::Python => Some(Language::Python),
        ModelLanguage::Go => Some(Language::Go),
        ModelLanguage::C => Some(Language::C),
        ModelLanguage::Js => Some(Language::JavaScript),
        ModelLanguage::Dotnet | ModelLanguage::CSharp => Some(Language::CSharp),
        ModelLanguage::Rust => Some(Language::Rust),
        _ => None,
    }
}

/// Resolves a string spelling through the language's KB alias tables or canonical algorithm IDs.
///
/// Source values (`from_model == false`) reject `Calg` URI schemes so untrusted inputs cannot forge
/// canonical identifiers. Ambiguous [`AliasResolution::Pattern`] matches return `None` so partial
/// spellings never satisfy concrete equality predicates.
fn resolve_canonical_spelling(
    ctx: AliasMatchCtx<'_>,
    raw: &str,
    from_model: bool,
) -> Option<(Calg, BTreeMap<String, ParamValue>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || (!from_model && Calg::has_scheme(trimmed)) {
        return None;
    }
    match resolve_spelling_for_language(ctx.lang, trimmed, ctx.kb) {
        AliasResolution::Resolved { calg, params, .. } => {
            ctx.kb.algorithm(calg.registry_id())?;
            Some((calg, params))
        }
        AliasResolution::Pattern { .. } => None,
        AliasResolution::Unknown => ctx
            .kb
            .algorithm(trimmed)
            .and_then(|def| Calg::from_id(&def.id).ok())
            .map(|calg| (calg, BTreeMap::new())),
    }
}

/// Compares a resolved argument value against a rule value using exact equality first, then
/// matching canonical KB alias resolution (including resolved parameters) when both values are
/// strings and alias context is available.
fn values_match(
    actual: &WhenArgValue,
    expected: &WhenArgValue,
    alias_ctx: Option<AliasMatchCtx<'_>>,
) -> bool {
    if actual == expected {
        return true;
    }
    let (WhenArgValue::String(actual_raw), WhenArgValue::String(expected_raw), Some(ctx)) =
        (actual, expected, alias_ctx)
    else {
        return false;
    };
    let Some(actual_resolved) = resolve_canonical_spelling(ctx, actual_raw, false) else {
        return false;
    };
    let Some(expected_resolved) = resolve_canonical_spelling(ctx, expected_raw, true) else {
        return false;
    };
    actual_resolved == expected_resolved
}

/// Evaluates whether `rule`'s non-text predicates (`omitted`, `arg_type_in`, `field_equals`) pass
/// for `(pos_idx, arg_val)`.
#[expect(
    clippy::too_many_arguments,
    reason = "Public non-text predicate evaluator preserves its explicit parameter list for callers."
)]
pub fn evaluate_rule_non_text(
    rule: &WhenArgRule,
    pos_idx: Option<usize>,
    arg_val: ValueIdx,
    arg_types: &[Option<String>],
    func: &Function,
    env: &dyn ArgumentFacts,
    field_stores: Option<&BTreeMap<ValueIdx, Vec<(String, ValueIdx)>>>,
    resolve_roots: Option<&dyn Fn(ValueIdx) -> Vec<ValueIdx>>,
) -> bool {
    evaluate_rule_non_text_inner(
        rule,
        pos_idx,
        arg_val,
        arg_types,
        func,
        env,
        field_stores,
        resolve_roots,
        &[],
        None,
    )
}

/// Evaluates non-text predicates with optional KB-declared self-meaning field names and alias
/// resolution context.
#[expect(
    clippy::too_many_arguments,
    reason = "Internal predicate evaluator passes call-site facts, self-fields, and alias context without extra wrapper allocation."
)]
fn evaluate_rule_non_text_inner(
    rule: &WhenArgRule,
    pos_idx: Option<usize>,
    arg_val: ValueIdx,
    arg_types: &[Option<String>],
    func: &Function,
    env: &dyn ArgumentFacts,
    field_stores: Option<&BTreeMap<ValueIdx, Vec<(String, ValueIdx)>>>,
    resolve_roots: Option<&dyn Fn(ValueIdx) -> Vec<ValueIdx>>,
    self_fields: &[&str],
    alias_ctx: Option<AliasMatchCtx<'_>>,
) -> bool {
    if rule.omitted == Some(true) {
        return false;
    }
    if let Some(allowed_types) = &rule.arg_type_in {
        let Some(ty) = resolve_arg_type(arg_val, pos_idx, arg_types, func, env) else {
            return false;
        };
        let stripped = ty.split('<').next().unwrap_or(ty).trim();
        if !allowed_types
            .iter()
            .any(|cand| cand == ty || cand == stripped)
        {
            return false;
        }
    }
    if let Some(field_pred) = &rule.field_equals {
        if !eval_field_equals(
            field_pred,
            arg_val,
            func,
            env,
            field_stores,
            resolve_roots,
            self_fields,
            alias_ctx,
        ) {
            return false;
        }
    }
    true
}

/// Returns `true` when every concrete value represented by `constraint` contains at least one
/// needle in `needles` (case-insensitive).
fn arg_texts_contain_any(constraint: &ArgTextConstraint, needles: &[String]) -> bool {
    match constraint {
        ArgTextConstraint::Exact(texts) => texts.iter().all(|text| {
            let lower = text.to_ascii_lowercase();
            needles
                .iter()
                .any(|needle| lower.contains(&needle.to_ascii_lowercase()))
        }),
        ArgTextConstraint::Pattern(pat) => {
            let lower_segments: Vec<String> = pat
                .split('*')
                .filter(|seg| !seg.is_empty())
                .map(str::to_ascii_lowercase)
                .collect();
            needles.iter().any(|needle| {
                let needle_lower = needle.to_ascii_lowercase();
                lower_segments.iter().any(|seg| seg.contains(&needle_lower))
            })
        }
    }
}

/// Returns `true` when every concrete value represented by `constraint` starts with at least one
/// prefix in `prefixes` (case-insensitive).
fn arg_texts_starts_with_any(constraint: &ArgTextConstraint, prefixes: &[String]) -> bool {
    match constraint {
        ArgTextConstraint::Exact(texts) => texts.iter().all(|text| {
            let lower = text.to_ascii_lowercase();
            prefixes
                .iter()
                .any(|prefix| lower.starts_with(&prefix.to_ascii_lowercase()))
        }),
        ArgTextConstraint::Pattern(pat) => {
            let literal_prefix = pat.split('*').next().unwrap_or("").to_ascii_lowercase();
            prefixes
                .iter()
                .any(|prefix| literal_prefix.starts_with(&prefix.to_ascii_lowercase()))
        }
    }
}

/// Shared call-site inputs for evaluating `when_arg` predicates.
struct CallArgContext<'a> {
    args: &'a [ValueIdx],
    kwargs: &'a [(String, ValueIdx)],
    arg_types: &'a [Option<String>],
    func: &'a Function,
    env: &'a dyn ArgumentFacts,
    field_stores: Option<&'a BTreeMap<ValueIdx, Vec<(String, ValueIdx)>>>,
    resolve_roots: Option<&'a dyn Fn(ValueIdx) -> Vec<ValueIdx>>,
    params: &'a [ModelParamSpec],
    alias_ctx: Option<AliasMatchCtx<'a>>,
}

/// Finds the KB parameter specification bound to the argument selected by `rule`.
fn find_param_spec<'a>(
    params: &'a [ModelParamSpec],
    rule: &WhenArgRule,
    pos_idx: Option<usize>,
) -> Option<&'a ModelParamSpec> {
    if let Some(kw) = rule.keyword.as_deref() {
        if let Some(spec) = params.iter().find(|p| p.keyword.as_deref() == Some(kw)) {
            return Some(spec);
        }
    }
    let idx = pos_idx.or(rule.index)?;
    params.iter().find(|p| p.index == Some(idx))
}

/// Returns top-level KB-declared property names on `spec` whose meaning matches `spec.meaning`.
///
/// Allows scalar predicates (`equals`, `in`, `contains_any`, `starts_with_any`) and matching
/// `field_equals` rules to treat a bare argument and its KB-declared identity property uniformly
/// without hardcoding property names in scanner code.
fn self_meaning_fields(spec: &ModelParamSpec) -> Vec<&str> {
    spec.fields
        .iter()
        .filter(|binding| binding.meaning == spec.meaning && !binding.path.contains('.'))
        .map(|binding| binding.path.as_str())
        .collect()
}

/// Collects values stored under any top-level KB-declared self-meaning field on `arg_val`.
fn collect_self_meaning_field_values(
    self_fields: &[&str],
    arg_val: ValueIdx,
    ctx: &CallArgContext<'_>,
) -> Vec<ValueIdx> {
    let mut stored = Vec::new();
    for field_name in self_fields {
        stored.extend(collect_field_values(
            field_name,
            arg_val,
            ctx.func,
            ctx.field_stores,
            ctx.resolve_roots,
        ));
    }
    stored
}

/// Extracts scalar candidates directly from `arg_val` or, when `arg_val` is not a scalar, from
/// every value stored in its KB-declared self-meaning fields.
///
/// Returns `None` if no candidate source exists or if any stored field value is unresolved.
fn extract_candidate_scalars(
    arg_val: ValueIdx,
    self_fields: &[&str],
    ctx: &CallArgContext<'_>,
) -> Option<Vec<WhenArgValue>> {
    if let Some(scalar) = extract_scalar_with_facts(arg_val, ctx.func, ctx.env) {
        return Some(vec![scalar]);
    }
    let stored = collect_self_meaning_field_values(self_fields, arg_val, ctx);
    if stored.is_empty() {
        return None;
    }
    stored
        .into_iter()
        .map(|val| extract_scalar_with_facts(val, ctx.func, ctx.env))
        .collect()
}

/// Extracts text constraints directly from `arg_val` or, when `arg_val` has no direct text value,
/// from every value stored in its KB-declared self-meaning fields.
///
/// Returns `None` if no candidate source exists or if any stored field value lacks text evidence.
fn extract_candidate_texts(
    arg_val: ValueIdx,
    self_fields: &[&str],
    ctx: &CallArgContext<'_>,
) -> Option<Vec<ArgTextConstraint>> {
    if let Some(constraint) = extract_arg_texts(arg_val, ctx.func, ctx.env) {
        return Some(vec![constraint]);
    }
    let stored = collect_self_meaning_field_values(self_fields, arg_val, ctx);
    if stored.is_empty() {
        return None;
    }
    stored
        .into_iter()
        .map(|val| extract_arg_texts(val, ctx.func, ctx.env))
        .collect()
}

/// Evaluates whether a single `when_arg` rule matches the call-site context.
fn evaluate_rule(rule: &WhenArgRule, ctx: &CallArgContext<'_>) -> bool {
    let selected = select_argument(rule, ctx.args, ctx.kwargs);
    if let Some(expect_omitted) = rule.omitted {
        if selected.is_none() != expect_omitted {
            return false;
        }
    }

    let needs_value = rule.equals.is_some()
        || rule.in_values.is_some()
        || rule.contains_any.is_some()
        || rule.starts_with_any.is_some()
        || rule.arg_type_in.is_some()
        || rule.field_equals.is_some();
    if !needs_value {
        return rule.omitted.is_some();
    }
    let Some((pos_idx, arg_val)) = selected else {
        return false;
    };

    let self_fields = find_param_spec(ctx.params, rule, pos_idx)
        .map(self_meaning_fields)
        .unwrap_or_default();

    if let Some(expected) = &rule.equals {
        let Some(scalars) = extract_candidate_scalars(arg_val, &self_fields, ctx) else {
            return false;
        };
        if !scalars
            .iter()
            .all(|actual| values_match(actual, expected, ctx.alias_ctx))
        {
            return false;
        }
    }
    if let Some(allowed) = &rule.in_values {
        let Some(scalars) = extract_candidate_scalars(arg_val, &self_fields, ctx) else {
            return false;
        };
        if !scalars.iter().all(|actual| {
            allowed
                .iter()
                .any(|cand| values_match(actual, cand, ctx.alias_ctx))
        }) {
            return false;
        }
    }
    if let Some(needles) = &rule.contains_any {
        let Some(constraints) = extract_candidate_texts(arg_val, &self_fields, ctx) else {
            return false;
        };
        if !constraints
            .iter()
            .all(|constraint| arg_texts_contain_any(constraint, needles))
        {
            return false;
        }
    }
    if let Some(prefixes) = &rule.starts_with_any {
        let Some(constraints) = extract_candidate_texts(arg_val, &self_fields, ctx) else {
            return false;
        };
        if !constraints
            .iter()
            .all(|constraint| arg_texts_starts_with_any(constraint, prefixes))
        {
            return false;
        }
    }

    evaluate_rule_non_text_inner(
        rule,
        pos_idx,
        arg_val,
        ctx.arg_types,
        ctx.func,
        ctx.env,
        ctx.field_stores,
        ctx.resolve_roots,
        &self_fields,
        ctx.alias_ctx,
    )
}

/// Find the argument selected by a keyword or by positional index.
#[doc(hidden)]
pub fn select_argument(
    rule: &WhenArgRule,
    args: &[ValueIdx],
    kwargs: &[(String, ValueIdx)],
) -> Option<(Option<usize>, ValueIdx)> {
    if let Some(kw) = rule.keyword.as_deref() {
        if let Some(&(_, val)) = kwargs.iter().find(|(name, _)| name == kw) {
            return Some((None, val));
        }
    }
    rule.index
        .and_then(|idx| args.get(idx).copied().map(|val| (Some(idx), val)))
}

/// Resolves the type name of `arg_val` from call-site metadata, `env`, casts, parameters,
/// integer literals, or abstract integer facts.
fn resolve_arg_type<'a>(
    arg_val: ValueIdx,
    pos_idx: Option<usize>,
    arg_types: &'a [Option<String>],
    func: &'a Function,
    env: &'a dyn ArgumentFacts,
) -> Option<&'a str> {
    if let Some(ty) = pos_idx.and_then(|i| arg_types.get(i).and_then(Option::as_deref)) {
        return Some(ty);
    }

    if let Some(ty) = env.declared_type(arg_val) {
        return Some(ty);
    }
    if let Some(Inst::Cast { ty, .. }) = func.values.get(arg_val).map(|v| &v.inst) {
        if !ty.is_empty() {
            return Some(ty.as_str());
        }
    }
    let root = unwrap_cast_chain(arg_val, func);
    match &func.values.get(root)?.inst {
        Inst::New { ty, .. } | Inst::Cast { ty, .. } => Some(ty.as_str()),
        Inst::Param(idx) => func
            .params
            .get(*idx as usize)
            .and_then(|p| p.ty.as_ref())
            .map(qlens_ir::TypeRef::as_str),
        Inst::Const(Literal::Int(_)) => Some("int"),

        _ => env.is_integer(arg_val, root).then_some("int"),
    }
}

/// Collects all values stored into `field_name` on `arg_val` or any resolved root alias.
fn collect_field_values(
    field_name: &str,
    arg_val: ValueIdx,
    func: &Function,
    field_stores: Option<&BTreeMap<ValueIdx, Vec<(String, ValueIdx)>>>,
    resolve_roots: Option<&dyn Fn(ValueIdx) -> Vec<ValueIdx>>,
) -> Vec<ValueIdx> {
    let mut stored_values: Vec<ValueIdx> = Vec::new();
    let targets = resolve_roots.map_or_else(
        || vec![arg_val, unwrap_cast_chain(arg_val, func)],
        |resolver| resolver(arg_val),
    );
    if let Some(map) = field_stores {
        for base in &targets {
            if let Some(props) = map.get(base) {
                for (field, stored_val) in props {
                    if field_matches_name(field, field_name) {
                        stored_values.push(*stored_val);
                    }
                }
            }
        }
    } else {
        for vdata in func.values.iter() {
            if let Inst::Store { base, field, value } = &vdata.inst {
                let unwrapped_base = unwrap_cast_chain(*base, func);
                if (targets.contains(base) || targets.contains(&unwrapped_base))
                    && field_matches_name(field.as_str(), field_name)
                {
                    stored_values.push(*value);
                }
            }
        }
    }
    stored_values
}

/// Evaluates a `field_equals` predicate against stored fields on `arg_val`, matching scalar values
/// through `alias_ctx` when available.
///
/// When no store exists for `pred.field`, non-wildcard predicates fall back to checking `arg_val`
/// directly only when `pred.match_scalar` is set and `pred.field` is declared in `self_fields`
/// (KB-declared same-meaning property).
#[expect(
    clippy::too_many_arguments,
    reason = "Field predicate evaluator takes value, store, root-resolver, self-fields, and alias context directly."
)]
fn eval_field_equals(
    pred: &WhenArgFieldEquals,
    arg_val: ValueIdx,
    func: &Function,
    env: &dyn ArgumentFacts,
    field_stores: Option<&BTreeMap<ValueIdx, Vec<(String, ValueIdx)>>>,
    resolve_roots: Option<&dyn Fn(ValueIdx) -> Vec<ValueIdx>>,
    self_fields: &[&str],
    alias_ctx: Option<AliasMatchCtx<'_>>,
) -> bool {
    let is_wildcard = matches!(&pred.value, WhenArgValue::String(s) if s == "*");
    let stored_values =
        collect_field_values(&pred.field, arg_val, func, field_stores, resolve_roots);
    if stored_values.is_empty() {
        if is_wildcard || !pred.match_scalar || !self_fields.contains(&pred.field.as_str()) {
            return false;
        }
        return extract_scalar_with_facts(arg_val, func, env)
            .is_some_and(|actual| values_match(&actual, &pred.value, alias_ctx));
    }
    is_wildcard
        || stored_values.into_iter().all(|v| {
            extract_scalar_with_facts(v, func, env)
                .is_some_and(|actual| values_match(&actual, &pred.value, alias_ctx))
        })
}

fn field_matches_name(stored_field: &str, expected_field: &str) -> bool {
    stored_field == expected_field || stored_field.rsplit('.').next() == Some(expected_field)
}

fn apply_then(
    entry: &mut ModelEntry,
    then: &qlens_kb::WhenArgThen,
    type_model: Option<&TypeModel>,
) {
    if then.clear.contains(&qlens_kb::ClearField::Operation) {
        entry.operation = None;
    } else if let Some(op) = then.operation {
        entry.operation = Some(op);
    } else if matches!(
        then.lifecycle,
        Some(
            qlens_kb::CallLifecycle::Unknown
                | qlens_kb::CallLifecycle::ParameterDescriptor
                | qlens_kb::CallLifecycle::Configure
                | qlens_kb::CallLifecycle::Factory
        )
    ) {
        entry.operation = None;
    }
    if then.clear.contains(&qlens_kb::ClearField::Implies) {
        entry.implies = None;
        entry.implies_any.clear();
    } else if let Some(alg) = &then.implies {
        entry.implies = Some(alg.clone());
        entry.implies_any.clear();
    } else if !then.implies_any.is_empty() {
        entry.implies_any = then.implies_any.clone();
        entry.implies = None;
    }
    if let Some(ret) = &then.returns {
        entry.returns = ret.as_fixed().map(str::to_owned);
        entry.returns_spec = Some(ret.clone());
    }
    if let Some(params) = &then.params {
        entry.params = params.clone();
    }
    if let Some(lifecycle) = then.lifecycle {
        entry.lifecycle = Some(lifecycle);
    } else if entry.lifecycle.is_none() {
        entry.lifecycle = Some(entry.derive_call_role(type_model).into());
    }
}
