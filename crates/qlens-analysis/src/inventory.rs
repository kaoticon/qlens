// Breadcrumb: crates/qlens-analysis/src/inventory.rs — Direct qIR inventory.
//! Track a modeled receiver and its immediate consumers within one function.
//! Only values linked by qIR and explicit fluent returns share state.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use qlens_core::{
    ApiCallRole, Calg, ComponentId, Confidence, EvidenceId, Operation, ParamRole, Reachability,
    SiteId, Span, Tier, UnresolvedReason, Value,
};
use qlens_ir::{
    CallTarget, FuncIdx, Function, GlobalTarget, Inst, IrDiagnosticCode, Language, Module, ValueIdx,
};
use qlens_kb::Kb;

use crate::arg_bind::{bind, Arguments, Binding};
use crate::engine::{upsert_site_preferring_excerpt, FactBatch};
use crate::resolve::{self_dispatch_package, with_local_scope, ResolvedModelCall};
use crate::site_emit::{
    call_record, configuration, direct_evidence, direct_site, usage, Observed, SourceLineIndex,
};
use crate::when_arg::{lookup_type_model, refine_model_entry, resolve_entry_return_type};
use crate::AnalysisError;

mod wrappers;

type Assets = BTreeMap<Calg, BTreeSet<SiteId>>;

#[derive(Default)]
pub(super) struct Counts {
    pub calls: u64,
    pub operations: u64,
    pub configurations: u64,
    pub issues: BTreeSet<&'static str>,
}

struct Receiver {
    /// A reinitializing configure method can select a direction that
    /// overrides a shared terminal's type default.
    direction: Option<Operation>,
    name: String,
    span: Span,
    factory: ResolvedModelCall,
    algorithm: Option<Value<Calg>>,
    params: Arguments,
    sites: Vec<SiteId>,
    evidence: Vec<EvidenceId>,
}

/// The JavaScript frontend locates a chained call at its final member.
/// Present the complete expression when that member directly follows the
/// modeled receiver. A variable referencing an earlier call starts a new
/// expression. Keep the instruction itself unchanged for stable identity.
fn presentation_span(
    language: Language,
    receiver: Option<&Receiver>,
    member: Span,
    lines: &SourceLineIndex<'_>,
) -> Span {
    let Some(receiver) = receiver else {
        return member;
    };
    if matches!(language, Language::JavaScript | Language::TypeScript)
        && receiver.span.byte_end < member.byte_start
    {
        let gap = Span {
            byte_start: receiver.span.byte_end,
            byte_end: member.byte_start,
            ..member
        };
        if matches!(lines.slice_at(gap).map(str::trim), Some("." | "?.")) {
            return Span {
                byte_start: receiver.span.byte_start,
                ..member
            };
        }
    }
    member
}

struct Matched {
    resolved: ResolvedModelCall,
    role: ApiCallRole,
    operation: Option<Operation>,
    pure_descriptor: bool,
    binding: Binding,
}

/// Returns `true` when a call represents a parameter descriptor or a pure factory for a
/// descriptor-default type without operation, typestate, or implied algorithm semantics.
fn is_pure_parameter_descriptor(
    role: ApiCallRole,
    entry: &qlens_kb::ModelEntry,
    ty: Option<&qlens_kb::TypeModel>,
    operation: Option<Operation>,
) -> bool {
    if role == ApiCallRole::ParameterDescriptor {
        return true;
    }
    role == ApiCallRole::Factory
        && operation.is_none()
        && entry.operation.is_none()
        && entry.implies.is_none()
        && entry.implies_any.is_empty()
        && ty.is_some_and(|tm| {
            tm.default_lifecycle == Some(qlens_kb::CallLifecycle::ParameterDescriptor)
                && tm.typestate().is_none()
                && tm.operation.is_none()
                && tm.implies.is_none()
                && tm.implies_any.is_empty()
        })
}

#[derive(Clone, Copy)]
enum Callee<'a> {
    Call(&'a CallTarget),
    Construct(&'a str),
}

struct Invocation<'a> {
    self_package: Option<&'a str>,
    has_recv: bool,
    receiver: Option<&'a Receiver>,
    declared_type: Option<&'a str>,
    callee: Callee<'a>,
    args: &'a [ValueIdx],
    kwargs: &'a [(String, ValueIdx)],
    arg_types: Vec<Option<String>>,
}

/// Resolves candidate models and unresolved targets for one invocation.
struct CandidateSet {
    matched: Vec<Matched>,
    unresolved_targets: Vec<String>,
    multi_target: bool,
}

/// Resolves candidate callable symbols when `callee` is a [`CallTarget::Candidates`] call or a
/// receiver-free [`CallTarget::Dynamic`] call whose SSA provenance closes strictly over
/// non-global [`GlobalTarget::Symbol`] leaves matching ecosystem-compatible KB callables.
fn callable_candidates(
    module: &Module,
    func: &Function,
    kb: &Kb,
    callee: Callee<'_>,
    has_recv: bool,
) -> Option<Vec<String>> {
    match callee {
        Callee::Call(CallTarget::Candidates(cands)) => {
            Some(cands.iter().map(|sym| sym.as_str().to_owned()).collect())
        }
        Callee::Call(CallTarget::Dynamic(target_val)) if !has_recv => {
            resolve_dynamic_global_candidates(module, func, kb, *target_val)
        }
        _ => None,
    }
}

/// Walks `Inst::Cast` and non-empty `Inst::Phi` edges from `target_val` and returns sorted unique
/// symbol names only when every leaf is a non-global [`GlobalTarget::Symbol`] matching a
/// non-method, non-literal KB model entry for `module.language`.
fn resolve_dynamic_global_candidates(
    module: &Module,
    func: &Function,
    kb: &Kb,
    target_val: ValueIdx,
) -> Option<Vec<String>> {
    let mut worklist = vec![target_val];
    let mut visited = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    while let Some(val) = worklist.pop() {
        if !visited.insert(val) {
            continue;
        }
        match &func.values.get(val)?.inst {
            Inst::Cast { value, .. } => worklist.push(*value),
            Inst::Phi(ops) if !ops.is_empty() => {
                worklist.extend(ops.iter().map(|&(_, operand)| operand));
            }
            Inst::GlobalRef(GlobalTarget::Symbol(sym)) => {
                if module.globals.iter().any(|g| g.name == *sym) {
                    return None;
                }
                let known_callable = kb.models_for_symbol(sym, None).iter().any(|entry| {
                    crate::binding::language_matches_model_ecosystem(
                        module.language,
                        entry.library.ecosystem,
                    ) && entry.call_kind != qlens_kb::ModelCallKind::Method
                        && entry.anchor_kind
                            != Some(qlens_core::ConfigurationAnchorKind::CompositeLiteral)
                });
                if !known_callable {
                    return None;
                }
                symbols.insert(sym.as_str().to_owned());
            }
            _ => return None,
        }
    }
    (!symbols.is_empty()).then(|| symbols.into_iter().collect())
}

impl Invocation<'_> {
    /// Resolves and binds all KB model candidates for a single target invocation.
    fn bind_target(
        &self,
        kb: &Kb,
        module: &Module,
        func: &Function,
        lines: &SourceLineIndex<'_>,
        callee: Callee<'_>,
        counts: &mut Counts,
    ) -> Vec<Matched> {
        let recv_type = self
            .receiver
            .map(|r| r.name.as_str())
            .or(self.declared_type);
        let target = match callee {
            Callee::Call(target) => Some(target),
            Callee::Construct(_) => None,
        };
        let resolved = with_local_scope(
            &module.imports,
            kb,
            module.language,
            self.self_package,
            |scope| match callee {
                Callee::Call(target) => {
                    scope.resolve_call(target, recv_type, &self.arg_types, Vec::new())
                }
                Callee::Construct(ty) => scope.resolve_new(ty, &self.arg_types),
            },
        );
        let mut candidates =
            resolved.for_invocation(target, recv_type, &module.imports, kb, module.language);
        // An exact internal binding was intentionally excluded. A genuinely
        // unknown member of that same package still requires coverage.
        if let (Some(package), Some(member), Some(_)) = (
            self.self_package,
            candidates.member.as_deref(),
            candidates.unbound_issue,
        ) {
            let entries = kb.models_for_symbol(&qlens_ir::SymbolPath::new(member), None);
            if !entries.is_empty()
                && entries.iter().all(|entry| {
                    crate::binding::language_matches_model_ecosystem(
                        module.language,
                        entry.library.ecosystem,
                    ) && entry.library.contains_package(package)
                })
            {
                candidates.unbound_issue = None;
            }
        }
        let mut valid = vec![];
        for candidate in candidates.candidates {
            let mut resolved = candidate.call;
            let entry = &mut resolved.entry;
            // A lowered literal can share a factory's qIR shape. Keep its
            // instruction identity, but never invent an API invocation.
            if entry.anchor_kind == Some(qlens_core::ConfigurationAnchorKind::CompositeLiteral) {
                continue;
            }
            refine_model_entry(entry, self.args, self.kwargs, &self.arg_types, func, kb);
            if let Some(binding) = bind(kb, module, func, lines, entry, self.args, self.kwargs) {
                let ty = lookup_type_model(kb, entry);
                // Type-owned entries already have their lifecycle resolved from
                // explicit declarations before `default_lifecycle` in the index.
                // Only free-function entries need the descriptor-type fallback so
                // explicit factory/method lifecycles are never overridden.
                let role = if entry.type_name.is_none()
                    && kb.is_parameter_descriptor(&resolved.resolved_symbol, None)
                {
                    ApiCallRole::ParameterDescriptor
                } else {
                    entry.derive_call_role(ty)
                };
                let operation = entry
                    .operation
                    .or_else(|| ty.and_then(|t| t.operation))
                    .filter(|op| *op != Operation::Unknown);
                let pure_descriptor = is_pure_parameter_descriptor(role, entry, ty, operation);
                valid.push(Matched {
                    role,
                    operation,
                    pure_descriptor,
                    resolved,
                    binding,
                });
            }
        }
        if let (Some(previous), Some(target)) = (self.receiver, candidates.member) {
            if let Some(consumer) = kb
                .model_entry_method(&previous.factory.entry)
                .and_then(|method| method.return_consumers.get(&target))
                .filter(|item| item.argument.is_none())
            {
                let mut resolved = previous.factory.clone();
                resolved.resolved_symbol = target;
                let role = consumer
                    .lifecycle
                    .map_or(ApiCallRole::Terminal, ApiCallRole::from);
                valid.push(Matched {
                    resolved,
                    role,
                    operation: Some(consumer.operation),
                    pure_descriptor: role == ApiCallRole::ParameterDescriptor,
                    binding: Binding::default(),
                });
            }
        }
        if valid.is_empty() {
            if let Some(issue) = candidates.unbound_issue {
                counts.issues.insert(issue.as_str());
            }
        }
        valid
    }

    /// Resolves KB candidates for this invocation, expanding dynamic candidate markers and closed
    /// `GlobalTarget::Symbol` phi provenance when present.
    fn bind_candidates(
        &self,
        kb: &Kb,
        module: &Module,
        func: &Function,
        lines: &SourceLineIndex<'_>,
        counts: &mut Counts,
    ) -> CandidateSet {
        let Some(cands) = callable_candidates(module, func, kb, self.callee, self.has_recv) else {
            return CandidateSet {
                matched: self.bind_target(kb, module, func, lines, self.callee, counts),
                unresolved_targets: Vec::new(),
                multi_target: false,
            };
        };
        let multi_target = cands.len() > 1;
        let mut matched = Vec::new();
        let mut unresolved_targets = Vec::new();
        for sym in cands {
            let static_target = CallTarget::Static(qlens_ir::SymbolPath::new(sym.clone()));
            let bound = self.bind_target(
                kb,
                module,
                func,
                lines,
                Callee::Call(&static_target),
                counts,
            );
            if bound.is_empty() {
                unresolved_targets.push(sym);
            } else {
                matched.extend(bound);
            }
        }
        CandidateSet {
            matched,
            unresolved_targets,
            multi_target,
        }
    }
}

/// Shared module-level state mutated while collecting direct facts.
struct CollectCtx<'a, 's> {
    kb: &'a Kb,
    module: &'a Module,
    component: ComponentId,
    lines: &'a SourceLineIndex<'s>,
    assets: &'a mut Assets,
    matched_sites: &'a mut BTreeMap<(FuncIdx, ValueIdx), SiteId>,
    counts: Counts,
    batch: FactBatch,
    pending: BTreeMap<SiteId, qlens_core::ConfigurationRecord>,
}

/// Per-function tracking tables for receivers, aliases, descriptors, tags, and shape hashes.
#[derive(Default)]
struct FuncState {
    shapes: HashMap<qlens_ir::InstIdx, [u8; 32]>,
    receivers: BTreeMap<ValueIdx, Receiver>,
    // A type alone is not evidence of a cryptographic setup call.
    return_types: BTreeMap<ValueIdx, String>,
    aliases: BTreeMap<ValueIdx, ValueIdx>,
    descriptors: BTreeMap<ValueIdx, (SiteId, EvidenceId, Value<Calg>)>,
    tags: BTreeMap<ValueIdx, (EvidenceId, Value<Calg>)>,
}

impl FuncState {
    /// Follows recorded cast/fluent-return aliases one hop from `v`.
    fn root(&self, v: ValueIdx) -> ValueIdx {
        self.aliases.get(&v).copied().unwrap_or(v)
    }
}

/// Call-site metadata shared across role-specific recording helpers.
struct CallSiteCtx<'a> {
    index: ValueIdx,
    func: &'a Function,
    recv: Option<ValueIdx>,
    args: &'a [ValueIdx],
    span: Span,
    evidence_id: EvidenceId,
    model: qlens_core::ModelRef,
}

/// Resolved evidence, parameter, and site state accumulated for a matched direct call.
struct MatchedCallState {
    params: Arguments,
    member_sites: Vec<SiteId>,
    evidence: Vec<EvidenceId>,
    algorithm: Option<Value<Calg>>,
    reinitializes: bool,
    direction: Option<Operation>,
    operation: Option<Operation>,
}

/// Returns `true` when an unresolved dynamic receiver lacks positive lexical proof.
fn lacks_dynamic_receiver_proof(
    module: &Module,
    func: &Function,
    recv: Option<ValueIdx>,
    callee: Callee<'_>,
    data_span: Span,
) -> bool {
    recv.is_some_and(|value| match &func.values[value].inst {
        Inst::Param(_) => true,
        Inst::Call {
            target:
                CallTarget::Dynamic(_)
                | CallTarget::Candidates(_)
                | CallTarget::Unknown { .. }
                | CallTarget::Virtual { .. },
            ..
        } => {
            !matches!(callee, Callee::Call(CallTarget::Static(_)))
                || wrappers::receiver(module, data_span).is_none()
        }
        _ => false,
    })
}

/// Records an ambiguous multi-candidate call site and its candidate evidence entries.
fn record_ambiguous_call(
    ctx: &mut CollectCtx<'_, '_>,
    mut site: qlens_qlg::Site,
    data_span: Span,
    found: &[Matched],
    unresolved_targets: Vec<String>,
) {
    let mut candidates: BTreeSet<String> = unresolved_targets.into_iter().collect();
    let mut evidence = BTreeSet::new();
    for candidate in found {
        let resolved = &candidate.resolved;
        let mut item = direct_evidence(ctx.kb, site.id, resolved, Tier::Tier1);
        wrappers::attach(ctx.module, data_span, &mut item);
        candidates.insert(format!(
            "{}:{}",
            resolved.entry.model_id.as_str(),
            resolved.resolved_symbol
        ));
        evidence.insert(item.id);
        ctx.batch.evidence.insert(item.id, item);
    }
    site.api_call = Some(call_record(
        ApiCallRole::Unknown,
        None,
        candidates.into_iter().collect(),
        None,
        evidence.into_iter().collect(),
        Reachability::Unknown,
    ));
    ctx.counts.issues.insert("Multiple candidate models");
    upsert_site_preferring_excerpt(&mut ctx.batch.sites, site);
}

/// Links parameter-descriptor provenance and validates required tag-comparison producers.
/// Returns `false` when a tag comparison lacks producer proof and should stop at the call record.
fn apply_descriptor_and_tag_proof(
    ctx: &mut CollectCtx<'_, '_>,
    state: &FuncState,
    matched: &Matched,
    args: &[ValueIdx],
    call_state: &mut MatchedCallState,
) -> bool {
    if let Some((id, proof, value)) = matched
        .binding
        .descriptor
        .and_then(|arg| state.descriptors.get(&state.root(arg)))
    {
        call_state.member_sites.insert(0, *id);
        call_state.evidence.insert(0, *proof);
        call_state.algorithm = Some(value.clone());
        if let Some(calg) = value.known() {
            if let Some((_, param)) = call_state
                .params
                .iter_mut()
                .find(|(k, _)| k.as_str() == ParamRole::ALGORITHM)
            {
                *param = Value::Resolved {
                    value: qlens_core::ParamValue::String(calg.to_canonical()),
                    flows: vec![],
                };
            }
        }
    }
    if crate::site_emit::requires_tag_proof(&matched.resolved.entry) {
        // A comparison has many non-cryptographic uses. Require
        // producer evidence before claiming a tag verification.
        let mut producers = args
            .iter()
            .filter_map(|arg| state.tags.get(&state.root(*arg)));
        let Some((producer, first)) = producers.next() else {
            ctx.counts.issues.insert("Unproven tag comparison");
            return false;
        };
        call_state.evidence.push(*producer);
        call_state.algorithm = Some(if producers.all(|(_, next)| next == first) {
            first.clone()
        } else {
            Value::Unresolved {
                reason: UnresolvedReason::MultipleValues,
                candidates: vec![],
            }
        });
    }
    true
}

/// Emits the usage, configuration, descriptor, and receiver updates for a single matched call.
fn record_matched_role(
    ctx: &mut CollectCtx<'_, '_>,
    state: &mut FuncState,
    site: &qlens_qlg::Site,
    matched: &Matched,
    call: CallSiteCtx<'_>,
    mut call_state: MatchedCallState,
) -> Result<(), AnalysisError> {
    let entry = &matched.resolved.entry;
    match matched.role {
        ApiCallRole::OneShot
        | ApiCallRole::Terminal
        | ApiCallRole::KeyGeneration
        | ApiCallRole::KeyLoad => {
            let Some(operation) = call_state.operation else {
                ctx.counts.issues.insert("Missing operation");
                return Ok(());
            };
            let algorithm = call_state.algorithm.unwrap_or_else(|| {
                ctx.counts.issues.insert("Unresolved algorithm");
                Value::Unresolved {
                    reason: UnresolvedReason::NotProvided,
                    candidates: vec![],
                }
            });
            for id in &call_state.member_sites {
                ctx.pending.remove(id);
            }
            if operation == Operation::Mac {
                state
                    .tags
                    .insert(call.index, (call.evidence_id, algorithm.clone()));
            }
            let mut observed = usage(
                ctx.kb,
                site,
                Observed {
                    operation,
                    algorithm,
                    model: call.model,
                    params: call_state.params,
                    member_sites: call_state.member_sites,
                    evidence: call_state.evidence,
                },
            )?;
            qlens_purpose::infer_local(&mut observed, ctx.kb);
            ctx.batch.usages.insert(observed.id, observed);
        }
        ApiCallRole::Factory
        | ApiCallRole::Configure
        | ApiCallRole::Update
        | ApiCallRole::ParameterDescriptor => {
            if !matched.pure_descriptor {
                for id in &call_state.member_sites {
                    ctx.pending.remove(id);
                }
                ctx.pending.insert(
                    site.id,
                    configuration(
                        ctx.kb,
                        site.id,
                        call_state.operation,
                        call_state.algorithm.clone(),
                        call_state.params.clone(),
                        call_state.member_sites.clone(),
                        call_state.evidence.clone(),
                    )?,
                );
            }
            if matched.role == ApiCallRole::ParameterDescriptor {
                // A descriptor may also return a typed receiver with
                // declared consumers, so retain both links.
                if let Some(value) = &call_state.algorithm {
                    state
                        .descriptors
                        .insert(call.index, (site.id, call.evidence_id, value.clone()));
                }
            }
            let (has_recv, recv_name, recv_factory) =
                match call.recv.and_then(|r| state.receivers.get(&r)) {
                    Some(r) => (true, Some(r.name.clone()), Some(r.factory.clone())),
                    None => (false, None, None),
                };
            let name = recv_name
                .or_else(|| resolve_entry_return_type(entry, call.args, call.func))
                .or_else(|| entry.type_name.clone());
            if let Some(name) = name {
                let factory = recv_factory.unwrap_or_else(|| matched.resolved.clone());
                // A directional reinitializer can return a fresh
                // context of the same type. Inherit the factory's
                // evidence without mutating it or sibling contexts.
                let returns_this = entry.returns.as_deref() == Some("this");
                let derived_context =
                    call_state.reinitializes && call_state.direction.is_some() && returns_this;
                let location = call
                    .recv
                    .filter(|_| has_recv && !derived_context)
                    .unwrap_or(call.index);
                if location != call.index && returns_this {
                    state.aliases.insert(call.index, location);
                }
                state.receivers.insert(
                    location,
                    Receiver {
                        direction: call_state.direction,
                        name,
                        span: call.span,
                        factory,
                        algorithm: call_state.algorithm.take(),
                        params: call_state.params,
                        sites: call_state.member_sites,
                        evidence: call_state.evidence,
                    },
                );
            }
        }
        ApiCallRole::Unknown => {
            ctx.counts.issues.insert("Unresolved call semantics");
        }
    }
    Ok(())
}

/// Records evidence and the syntactic [`qlens_core::ApiCallRecord`] for a single matched call.
/// Returns `Some((evidence_id, model_ref))` when full typestate/operation emission should proceed,
/// or `None` for `api_call_only` sites.
fn record_single_api_call(
    ctx: &mut CollectCtx<'_, '_>,
    site: &mut qlens_qlg::Site,
    data_span: Span,
    matched: &Matched,
    ordinal: u32,
    api_call_only: bool,
) -> Result<Option<(EvidenceId, qlens_core::ModelRef)>, AnalysisError> {
    let mut item = direct_evidence(ctx.kb, site.id, &matched.resolved, Tier::Tier1);
    wrappers::attach(ctx.module, data_span, &mut item);
    let model = item
        .model
        .clone()
        .ok_or_else(|| AnalysisError::Invariant("Missing model reference".to_owned()))?;
    let evidence_id = item.id;
    ctx.batch.evidence.insert(evidence_id, item);
    let mut record = call_record(
        matched.role,
        Some(matched.resolved.resolved_symbol.clone()),
        vec![],
        Some(model.clone()),
        vec![evidence_id],
        Reachability::Unknown,
    );
    record.ordinal = Some(ordinal);
    record.confidence = Some(Confidence::new(1.0)?);
    record.tier = Some(Tier::Tier1);
    if !api_call_only
        && matched
            .binding
            .params
            .iter()
            .any(|(name, value)| name.as_str() == ParamRole::HASH && value.is_unresolved())
    {
        ctx.counts.issues.insert("Unresolved hash selection");
    }
    record.arguments = matched.binding.params.clone();
    site.api_call = Some(record);
    if api_call_only {
        return Ok(None);
    }
    Ok(Some((evidence_id, model)))
}

/// Initializes parameter, provenance, algorithm, and direction state for a matched call.
/// Returns `Ok(None)` when the binding represents a known invalid selector configuration.
fn init_matched_call_state(
    ctx: &mut CollectCtx<'_, '_>,
    site_id: SiteId,
    receiver: Option<&Receiver>,
    matched: &Matched,
    evidence_id: EvidenceId,
) -> Result<Option<MatchedCallState>, AnalysisError> {
    let mut params = receiver.map(|r| r.params.clone()).unwrap_or_default();
    params.extend(matched.binding.params.clone());
    let mut member_sites = receiver.map(|r| r.sites.clone()).unwrap_or_default();
    member_sites.push(site_id);
    let mut evidence = receiver.map(|r| r.evidence.clone()).unwrap_or_default();
    evidence.push(evidence_id);
    let entry = &matched.resolved.entry;
    let algorithm = matched
        .binding
        .algorithm
        .clone()
        .or_else(|| receiver.and_then(|r| r.algorithm.clone()));
    if matched.binding.invalid_selector {
        let mut invalid = configuration(
            ctx.kb,
            site_id,
            matched.operation,
            algorithm,
            params,
            member_sites,
            evidence,
        )?;
        invalid.disposition = qlens_core::ConfigurationDisposition::KnownInvalidAttempt;
        ctx.pending.insert(site_id, invalid);
        return Ok(None);
    }
    let reinitializes = matched.role == ApiCallRole::Configure
        && ctx
            .kb
            .model_entry_method(entry)
            .is_some_and(|method| method.reinitializes);
    let direction = if reinitializes {
        matched.operation
    } else {
        receiver.and_then(|r| r.direction)
    };
    Ok(Some(MatchedCallState {
        params,
        member_sites,
        evidence,
        algorithm,
        reinitializes,
        direction,
        operation: direction.or(matched.operation),
    }))
}

/// Preserve an unambiguous return type from a non-inventory helper without
/// linking its arguments, site or evidence to a subsequent operation.
fn type_only_return(
    kb: &Kb,
    candidates: &CandidateSet,
    args: &[ValueIdx],
    func: &Function,
) -> Option<String> {
    let [matched] = candidates.matched.as_slice() else {
        return None;
    };
    let entry = &matched.resolved.entry;
    if candidates.multi_target
        || matched.operation.is_some()
        || matched.role != ApiCallRole::Unknown
        || matched.binding.invalid_selector
        || matched.binding.algorithm.is_some()
        || kb.model_entry_call_inventory(entry)
    {
        return None;
    }
    resolve_entry_return_type(entry, args, func).filter(|name| kb.has_type(name))
}

/// A Go field selector can carry its declared type on a cast. Only the
/// actual load operand supplies proof, never an untyped name or parameter.
fn field_receiver_type<'a>(
    module: &Module,
    func: &'a Function,
    instruction: &Inst,
    kb: &Kb,
) -> Option<&'a str> {
    if module.language != Language::Go {
        return None;
    }
    let Inst::Call {
        recv: Some(value), ..
    } = instruction
    else {
        return None;
    };
    let Inst::Cast { value, ty } = &func.values[*value].inst else {
        return None;
    };
    (matches!(func.values[*value].inst, Inst::Load { .. }) && kb.has_type(ty.as_str()))
        .then_some(ty.as_str())
}

/// Processes all call and construction instructions inside a single function.
fn collect_function(
    ctx: &mut CollectCtx<'_, '_>,
    func_idx: FuncIdx,
    func: &Function,
) -> Result<(), AnalysisError> {
    let self_package = self_dispatch_package(
        &ctx.module.file,
        ctx.module.package.as_deref(),
        func.attrs.is_test,
    );
    let mut state = FuncState::default();
    for (index, data) in func.values.iter_enumerated() {
        let (callee, recv, args, kwargs) = match &data.inst {
            Inst::Cast { value, .. } => {
                state.aliases.insert(index, state.root(*value));
                continue;
            }
            Inst::Call {
                target,
                recv,
                args,
                kwargs,
            } => (
                Callee::Call(target),
                recv.map(|r| state.root(r)),
                args,
                kwargs.as_slice(),
            ),
            Inst::New { ty, args } => (Callee::Construct(ty.as_str()), None, args, &[][..]),
            _ => continue,
        };
        let receiver = recv.and_then(|r| state.receivers.get(&r));
        // A dynamic receiver needs positive lexical proof before a
        // static spelling can establish a model. Parameters never
        // acquire that proof merely by sharing an imported name.
        if receiver.is_none()
            && lacks_dynamic_receiver_proof(ctx.module, func, recv, callee, data.span)
        {
            continue;
        }
        let arg_types = args
            .iter()
            .map(|&arg| match &func.values[arg].inst {
                Inst::New { ty, .. } | Inst::Cast { ty, .. } => Some(ty.to_string()),
                _ => state
                    .receivers
                    .get(&state.root(arg))
                    .map(|r| r.name.clone()),
            })
            .collect::<Vec<_>>();
        let call = Invocation {
            self_package,
            has_recv: recv.is_some(),
            receiver,
            declared_type: recv
                .and_then(|r| state.return_types.get(&r).map(String::as_str))
                .or_else(|| field_receiver_type(ctx.module, func, &data.inst, ctx.kb)),
            callee,
            args,
            kwargs,
            arg_types,
        };
        let candidate_set =
            call.bind_candidates(ctx.kb, ctx.module, func, ctx.lines, &mut ctx.counts);
        if let Some(name) = type_only_return(ctx.kb, &candidate_set, args, func) {
            state.return_types.insert(index, name);
            continue;
        }
        let found = candidate_set.matched;
        if found.is_empty() {
            continue;
        }

        let span = presentation_span(ctx.module.language, receiver, data.span, ctx.lines);
        let (mut site, ordinal) = direct_site(
            ctx.module,
            func,
            index.to_inst(),
            span,
            ctx.component,
            ctx.lines,
            &mut state.shapes,
        )?;
        ctx.matched_sites.insert((func_idx, index), site.id);
        let matched = match found.as_slice() {
            [single] if !candidate_set.multi_target => single,
            _ => {
                record_ambiguous_call(
                    ctx,
                    site,
                    data.span,
                    &found,
                    candidate_set.unresolved_targets,
                );
                continue;
            }
        };
        let api_call_only = func.attrs.api_call_only_vals.contains(&index);
        let Some((evidence_id, model)) =
            record_single_api_call(ctx, &mut site, data.span, matched, ordinal, api_call_only)?
        else {
            upsert_site_preferring_excerpt(&mut ctx.batch.sites, site);
            continue;
        };

        let Some(mut call_state) =
            init_matched_call_state(ctx, site.id, receiver, matched, evidence_id)?
        else {
            upsert_site_preferring_excerpt(&mut ctx.batch.sites, site);
            continue;
        };
        if !apply_descriptor_and_tag_proof(ctx, &state, matched, args, &mut call_state) {
            upsert_site_preferring_excerpt(&mut ctx.batch.sites, site);
            continue;
        }
        if call_state
            .algorithm
            .as_ref()
            .is_some_and(Value::is_unresolved)
        {
            ctx.counts.issues.insert("Unresolved algorithm");
        }
        if let Some(id) = call_state.algorithm.as_ref().and_then(Value::known) {
            ctx.assets.entry(id.clone()).or_default().insert(site.id);
        }
        record_matched_role(
            ctx,
            &mut state,
            &site,
            matched,
            CallSiteCtx {
                index,
                func,
                recv,
                args,
                span,
                evidence_id,
                model,
            },
            call_state,
        )?;
        upsert_site_preferring_excerpt(&mut ctx.batch.sites, site);
    }
    Ok(())
}

/// Collects direct API call records, configurations, usages, evidence, and known
/// algorithm assets for every function in `module`. Values listed in
/// `func.attrs.api_call_only_vals` retain their syntactic [`qlens_core::ApiCallRecord`]
/// while skipping typestate state updates, configuration/usage emission, and asset links.
pub(super) fn collect(
    kb: &Kb,
    module: &Module,
    component: ComponentId,
    lines: &SourceLineIndex<'_>,
    assets: &mut Assets,
    matched_sites: &mut BTreeMap<(FuncIdx, ValueIdx), SiteId>,
) -> Result<(FactBatch, Counts), AnalysisError> {
    let mut ctx = CollectCtx {
        kb,
        module,
        component,
        lines,
        assets,
        matched_sites,
        counts: Counts::default(),
        batch: FactBatch::default(),
        pending: BTreeMap::new(),
    };
    for (func_idx, func) in module.functions.iter_enumerated() {
        collect_function(&mut ctx, func_idx, func)?;
    }
    if module
        .diagnostics
        .iter()
        .any(|d| d.code == IrDiagnosticCode::JsReceiverIncomplete)
    {
        ctx.counts
            .issues
            .insert("Incomplete local receiver analysis");
    }
    if module
        .diagnostics
        .iter()
        .any(|d| d.code == IrDiagnosticCode::JsBindingIncomplete)
    {
        ctx.counts.issues.insert("Unresolved imported binding");
    }
    ctx.counts.calls = ctx.batch.sites.len() as u64;
    ctx.counts.operations = ctx.batch.usages.len() as u64;
    ctx.counts.configurations = ctx.pending.len() as u64;
    for (id, config) in ctx.pending {
        ctx.batch
            .sites
            .get_mut(&id)
            .ok_or_else(|| AnalysisError::Invariant("Unmatched configuration anchor".to_owned()))?
            .configurations
            .push(config);
    }
    Ok((ctx.batch, ctx.counts))
}
