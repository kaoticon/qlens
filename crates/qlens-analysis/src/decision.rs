// Breadcrumb: crates/qlens-analysis/src/decision.rs — Reconcile direct and workspace observations.
//! Preserve direct claims when a workspace solver adds context.
//!
//! Only original instruction handles establish correspondence. The collector
//! has already bound every invocation. This step joins evidence and membership
//! before graph insertion, without running model resolution again.

use crate::direct::{DirectModule, InstructionHandle};
use crate::engine::{merge_asset_into_map, FactBatch};
use crate::site_emit::build_code_algorithm_asset;
use crate::AnalysisError;
use qlens_core::{
    ApiCallRecord, ApiCallRole, Calg, CalleeResolution, ConfigId, ConfigurationRecord, DetailValue,
    Digest, EvidenceId, Operation, ParamRole, ParamValue, SiteId, UsageId, Value,
};
use qlens_ir::{Language, SymbolPath};
use qlens_kb::{AliasResolution, Kb, Primitive};
use qlens_qlg::analysis::{AnalysisReport, Assertion, Decision, Reason};
use qlens_qlg::{Asset, Site, Usage};
use std::collections::{BTreeMap, BTreeSet};

enum Fact<'a> {
    Call(&'a ApiCallRecord),
    Usage(&'a Usage),
    Configuration(&'a ConfigurationRecord),
}

struct Original<'a> {
    anchor: SiteId,
    handle: Digest,
    prior: Assertion,
    fact: Fact<'a>,
}

// The local collector never emits source text. Exclude presentation choices,
// component IDs, confidence and release identifiers from cross-product identity.
fn claims(module: &DirectModule) -> Result<Vec<Original<'_>>, AnalysisError> {
    let mut rows = Vec::new();
    let handle = |id: &SiteId| {
        module
            .handles()
            .get(id)
            .map(InstructionHandle::digest)
            .ok_or_else(|| AnalysisError::Invariant("missing direct instruction handle".to_owned()))
    };
    for site in module.facts().sites.values() {
        let source = handle(&site.id)?;
        let call = site
            .api_call
            .as_ref()
            .ok_or_else(|| AnalysisError::Invariant("missing direct call".to_owned()))?;
        rows.push(Original {
            anchor: site.id,
            handle: source,
            prior: Assertion::call(source, call)?,
            fact: Fact::Call(call),
        });
        for cfg in &site.configurations {
            let members = cfg
                .member_sites
                .iter()
                .map(handle)
                .collect::<Result<Vec<_>, AnalysisError>>()?;
            rows.push(Original {
                anchor: site.id,
                handle: source,
                prior: Assertion::configuration(source, cfg, members)?,
                fact: Fact::Configuration(cfg),
            });
        }
    }
    for usage in module.facts().usages.values() {
        let source = handle(&usage.site)?;
        let members = usage
            .call_sites
            .iter()
            .map(handle)
            .collect::<Result<Vec<_>, AnalysisError>>()?;
        rows.push(Original {
            anchor: usage.site,
            handle: source,
            prior: Assertion::usage(source, usage, members)?,
            fact: Fact::Usage(usage),
        });
    }
    Ok(rows)
}

fn ordered<'a>(
    direct: impl IntoIterator<Item = &'a DirectModule>,
) -> Result<BTreeMap<Digest, &'a DirectModule>, AnalysisError> {
    let mut modules = BTreeMap::new();
    let mut paths = BTreeSet::new();
    for module in direct {
        if !paths.insert(module.file()) || modules.insert(module.input_digest(), module).is_some() {
            return Err(AnalysisError::Invariant(format!(
                "duplicate direct module {}",
                module.file()
            )));
        }
    }
    Ok(modules)
}

/// Returns all direct assertions for independent verification in claim order.
///
/// # Errors
/// Rejects duplicate inputs, missing handles and ambiguous claims.
pub fn direct_assertions<'a>(
    direct: impl IntoIterator<Item = &'a DirectModule>,
) -> Result<Vec<(Digest, Assertion)>, AnalysisError> {
    let mut rows = Vec::new();
    for module in ordered(direct)?.values() {
        rows.extend(claims(module)?.into_iter().map(|r| (r.handle, r.prior)));
    }
    rows.sort_by_key(|(_, prior)| prior.claim);
    if !rows.windows(2).all(|w| w[0].1.claim != w[1].1.claim) {
        return Err(AnalysisError::Invariant(
            "duplicate direct claim".to_owned(),
        ));
    }
    Ok(rows)
}

fn fingerprint<'a>(items: impl Iterator<Item = &'a Digest>) -> Digest {
    let mut hash = blake3::Hasher::new();
    for item in items {
        hash.update(&item.bytes);
    }
    Digest::from_blake3(*hash.finalize().as_bytes())
}

/// Computes the input digest, observation digest and direct fact count.
///
/// # Errors
/// Rejects duplicate inputs, missing handles and ambiguous claims.
pub fn direct_summary<'a>(
    direct: impl IntoIterator<Item = &'a DirectModule>,
) -> Result<(Digest, Digest, u64), AnalysisError> {
    let modules = ordered(direct)?;
    let rows = direct_assertions(modules.values().copied())?;
    Ok((
        fingerprint(modules.keys()),
        fingerprint(rows.iter().map(|(_, r)| &r.claim)),
        rows.len() as u64,
    ))
}

// Map the direct projection into the workspace site namespace. A changed
// qualification must leave all workspace site references intact.
struct Projection {
    sites: BTreeMap<SiteId, SiteId>,
    proof: BTreeMap<EvidenceId, EvidenceId>,
}

impl Projection {
    fn new(
        module: &DirectModule,
        workspace: &mut FactBatch,
        by_handle: &BTreeMap<&InstructionHandle, SiteId>,
    ) -> Result<Self, AnalysisError> {
        let mut sites = BTreeMap::new();
        for id in module.facts().sites.keys() {
            let handle = module.handles().get(id).ok_or_else(|| {
                AnalysisError::Invariant("missing direct source handle".to_owned())
            })?;
            let target = by_handle.get(handle).copied().unwrap_or(*id);
            if sites.insert(*id, target).is_some() {
                return Err(AnalysisError::Invariant("duplicate direct site".to_owned()));
            }
        }
        let mut proof = BTreeMap::new();
        for original in module.facts().evidence.values() {
            let mut ev = original.clone();
            let anchor = ev.site.ok_or_else(|| {
                AnalysisError::Invariant("direct evidence has no site".to_owned())
            })?;
            let target = sites.get(&anchor).copied().ok_or_else(|| {
                AnalysisError::Invariant("missing direct evidence site".to_owned())
            })?;
            if anchor != target {
                ev.site = Some(target);
                ev.id = crate::site_emit::api_evidence_id(
                    target,
                    &ev.model
                        .as_ref()
                        .ok_or_else(|| {
                            AnalysisError::Invariant("unbound direct evidence".to_owned())
                        })?
                        .id,
                    ev.detail
                        .get("symbol")
                        .and_then(DetailValue::as_str)
                        .ok_or_else(|| {
                            AnalysisError::Invariant("missing binding symbol".to_owned())
                        })?,
                );
            }
            proof.insert(original.id, ev.id);
            if let Some(existing) = workspace.evidence.get_mut(&ev.id) {
                // API evidence identity excludes KB release and resolution tier.
                if !(existing.kind == ev.kind
                    && existing.site == ev.site
                    && existing.model.as_ref().map(|m| &m.id) == ev.model.as_ref().map(|m| &m.id)
                    && existing.detail.get("symbol") == ev.detail.get("symbol"))
                {
                    return Err(AnalysisError::Invariant(format!(
                        "conflicting direct evidence {}",
                        ev.id
                    )));
                }
                for (key, value) in ev.detail {
                    if key == "local_wrappers"
                        && existing
                            .detail
                            .get(&key)
                            .is_some_and(|prior| prior != &value)
                    {
                        return Err(AnalysisError::Invariant(
                            "conflicting wrapper evidence".to_owned(),
                        ));
                    }
                    existing.detail.entry(key).or_insert(value);
                }
            } else {
                workspace.evidence.insert(ev.id, ev);
            }
        }
        Ok(Self { sites, proof })
    }

    fn sites(&self, members: &[SiteId]) -> Result<Vec<SiteId>, AnalysisError> {
        members
            .iter()
            .map(|s| {
                self.sites
                    .get(s)
                    .copied()
                    .ok_or_else(|| AnalysisError::Invariant("missing direct member".to_owned()))
            })
            .collect()
    }

    fn proof(&self, original: &[EvidenceId]) -> Result<Vec<EvidenceId>, AnalysisError> {
        original
            .iter()
            .map(|id| {
                self.proof
                    .get(id)
                    .copied()
                    .ok_or_else(|| AnalysisError::Invariant("missing direct proof".to_owned()))
            })
            .collect()
    }
}

fn join<T: Copy + Ord>(target: &mut Vec<T>, extra: &[T]) {
    target.extend_from_slice(extra);
    target.sort_unstable();
    target.dedup();
}

type Params = BTreeMap<ParamRole, Value<ParamValue>>;

#[derive(Clone, Copy)]
struct Vocabulary<'a> {
    kb: &'a Kb,
    language: Language,
}

impl Vocabulary<'_> {
    fn algorithm(self, raw: &str) -> Option<Calg> {
        let id = match crate::site_emit::resolve_spelling_for_language(self.language, raw, self.kb)
        {
            AliasResolution::Resolved { calg, .. } => calg,
            AliasResolution::Unknown => Calg::from_id(&self.kb.algorithm(raw)?.id).ok()?,
            AliasResolution::Pattern { .. } => return None,
        };
        self.kb.algorithm(id.registry_id()).map(|_| id)
    }

    fn same_binding(self, a: &str, b: &str, owner: &str) -> bool {
        if a == b
            || crate::site_emit::canonical_callee_symbol(a)
                == crate::site_emit::canonical_callee_symbol(b)
        {
            return true;
        }
        let left = self.kb.models_for_symbol(&SymbolPath::new(a), None);
        let right = self.kb.models_for_symbol(&SymbolPath::new(b), None);
        left.iter().any(|l| {
            l.model_id.as_str() == owner
                && right.iter().any(|r| {
                    r.model_id == l.model_id
                        && r.call_kind == l.call_kind
                        && r.call_name == l.call_name
                        && r.type_name == l.type_name
                })
        })
    }

    fn extends(self, base: &Calg, candidate: &Calg) -> bool {
        base.registry_id() == candidate.registry_id()
            && (base.parameter_set().is_none() || base.parameter_set() == candidate.parameter_set())
    }

    // Some modeled constructors accept the constituent hash as the algorithm
    // argument. Its identity must survive in the corresponding parameter of the
    // composite algorithm, and both uses must be permitted by the registry.
    fn compatible_algorithm(self, direct: &Usage, active: &Usage) -> bool {
        let Some(base) = direct.algorithm.known() else {
            return true;
        };
        if let Value::Unresolved { candidates, .. } = &active.algorithm {
            return !candidates.is_empty() && candidates.iter().all(|c| self.extends(base, c));
        }
        let Some(new) = active.algorithm.known() else {
            return false;
        };
        if self.extends(base, new) {
            return true;
        }
        let Some(ParamValue::String(name)) = active
            .params
            .iter()
            .find(|(role, _)| role.as_str() == ParamRole::HASH)
            .and_then(|(_, val)| val.known())
        else {
            return false;
        };
        self.kb
            .algorithm(base.registry_id())
            .is_some_and(|d| d.operations.contains(&Operation::Hash))
            && self
                .kb
                .algorithm(new.registry_id())
                .is_some_and(|d| d.operations.contains(&direct.operation))
            && self.algorithm(name).is_some_and(|c| self.extends(base, &c))
    }

    /// Returns `true` when `active` refines a `Sign`/`Verify` observation into
    /// `Mac`/`MacVerify` for a KB algorithm strictly classified as a MAC.
    fn refines_to_mac(self, direct: &Usage, active: &Usage) -> bool {
        if !matches!(
            (direct.operation, active.operation),
            (Operation::Sign, Operation::Mac) | (Operation::Verify, Operation::MacVerify)
        ) || !self.compatible_algorithm(direct, active)
        {
            return false;
        }
        let Some(alg) = active.algorithm.known() else {
            return false;
        };
        self.kb.algorithm(alg.registry_id()).is_some_and(|def| {
            def.primitive == Primitive::Mac
                && def.operations.contains(&active.operation)
                && !def.operations.contains(&direct.operation)
        })
    }

    fn argument(self, key: &ParamRole, raw: &str) -> Option<Calg> {
        if let Some(id) = self.algorithm(raw) {
            return Some(id);
        }
        // Go's function-valued arguments can be displayed as the original
        // package selector. Compare this only against an independently proven
        // hash argument, never as authority to add a new binding.
        if key.as_str() != ParamRole::HASH || self.language != Language::Go {
            return None;
        }
        let (package, name) = raw.rsplit_once('.')?;
        let package = self.kb.go_package_for_short(package).unwrap_or(package);
        let selector = SymbolPath::new(format!("{package}.{name}"));
        let id =
            crate::site_emit::hash_constructor(self.kb, &selector, qlens_kb::ModelLanguage::Go)?;
        self.algorithm(id)
    }

    fn equivalent(self, key: &ParamRole, a: &ParamValue, b: &ParamValue) -> bool {
        if a == b {
            return true;
        }
        if matches!(
            key.as_str(),
            ParamRole::ALGORITHM | ParamRole::TRANSFORMATION | ParamRole::HASH
        ) {
            if let (ParamValue::String(a), ParamValue::String(b)) = (a, b) {
                return self
                    .argument(key, a)
                    .zip(self.argument(key, b))
                    .is_some_and(|(a, b)| a == b);
            }
        }
        false
    }
}

// Unknown fields contribute no negative evidence. Keep a proven direct value
// where the second pass left a hole. Record incompatible positive assertions.
fn parameters(vocab: Vocabulary<'_>, active: &mut Params, direct: &Params) -> Reason {
    let mut reason = Reason::Unchanged;
    for (key, value) in direct {
        match active.get(key) {
            Some(current)
                if current
                    .known()
                    .zip(value.known())
                    .is_some_and(|(a, b)| !vocab.equivalent(key, a, b)) =>
            {
                reason = Reason::Conflict;
            }
            Some(Value::Unresolved { .. }) if value.is_unresolved() => {}
            None | Some(Value::Unresolved { .. }) => {
                active.insert(key.clone(), value.clone());
            }
            _ => {}
        }
    }
    if reason == Reason::Unchanged && active != direct {
        Reason::AdditionalEvidence
    } else {
        reason
    }
}

fn call(vocab: Vocabulary<'_>, active: &mut ApiCallRecord, direct: &ApiCallRecord) -> Reason {
    let mut reason = parameters(vocab, &mut active.arguments, &direct.arguments);
    if active.resolution.is_unresolved() && direct.resolution.is_resolved() {
        active.resolution = direct.resolution.clone();
        active.model.clone_from(&direct.model);
    }
    if active.role == ApiCallRole::Unknown {
        active.role = direct.role;
    }
    active.ordinal = active.ordinal.or(direct.ordinal);
    let qualified = |short: &str, long: &str| {
        long.strip_suffix(short).is_some_and(|prefix| {
            prefix.ends_with('.') || prefix.ends_with("::") || prefix.ends_with('/')
        })
    };
    let same_model = active.model.as_ref().map(|m| &m.id) == direct.model.as_ref().map(|m| &m.id);
    let compatible = match (&direct.resolution, &active.resolution) {
        (CalleeResolution::Resolved { callee: a }, CalleeResolution::Resolved { callee: b }) => {
            same_model
                && (a == b
                    || direct
                        .model
                        .as_ref()
                        .is_some_and(|m| vocab.same_binding(a, b, &m.id)))
        }
        (CalleeResolution::Unresolved { .. }, CalleeResolution::Resolved { .. }) => true,
        (
            CalleeResolution::CandidateSet { candidates },
            CalleeResolution::Resolved { callee: b },
        ) => candidates
            .iter()
            .any(|name| name == b || name.split_once(':').is_some_and(|(_, n)| n == b)),
        (
            CalleeResolution::CandidateSet { candidates: a },
            CalleeResolution::CandidateSet { candidates: b },
        ) => a == b,
        (CalleeResolution::Unresolved { .. }, CalleeResolution::Unresolved { .. }) => true,
        (CalleeResolution::Resolved { .. }, _) => false,
        _ => false,
    };
    if !compatible || (direct.role != ApiCallRole::Unknown && active.role != direct.role) {
        return Reason::Conflict;
    }
    if let (CalleeResolution::Resolved { callee: a }, CalleeResolution::Resolved { callee: b }) =
        (&direct.resolution, &active.resolution)
    {
        if qualified(b, a) {
            active.resolution = direct.resolution.clone();
        }
    }
    if reason == Reason::Unchanged
        && (active.resolution != direct.resolution
            || active.model.as_ref().map(|m| &m.id) != direct.model.as_ref().map(|m| &m.id)
            || active.role != direct.role
            || active.ordinal != direct.ordinal
            || active.library != direct.library)
    {
        reason = Reason::AdditionalEvidence;
    }
    reason
}

type Consumers = BTreeMap<SiteId, BTreeSet<UsageId>>;

fn operation_id(usage: &Usage) -> UsageId {
    crate::site_emit::operation_id(
        &usage.site,
        usage.operation,
        &usage.via,
        usage.env_profile.as_deref(),
        usage.condition.as_deref(),
    )
}

// Consumers are indexed once by proposal ID. Wait until all modules have
// contributed before changing keys or references to a recovered algorithm.
fn remap_operations(batch: &mut FactBatch, rows: &mut [Decision]) -> Result<(), AnalysisError> {
    let remap = batch
        .usages
        .iter()
        .filter_map(|(id, usage)| (*id != usage.id).then_some((*id, usage.id)))
        .collect::<BTreeMap<_, _>>();
    if remap.is_empty() {
        return Ok(());
    }
    for (old, new) in &remap {
        if batch.usages.contains_key(new) {
            return Err(AnalysisError::Invariant(format!(
                "ambiguous recovered operation {new}"
            )));
        }
        let usage = batch
            .usages
            .remove(old)
            .ok_or_else(|| AnalysisError::Invariant("missing operation proposal".to_owned()))?;
        batch.usages.insert(*new, usage);
    }
    let update = |ids: &mut Vec<UsageId>| {
        for id in ids.iter_mut() {
            if let Some(new) = remap.get(id) {
                *id = *new;
            }
        }
        ids.sort_unstable();
        ids.dedup();
    };
    for row in rows {
        update(&mut row.usages);
    }
    for usage in batch.usages.values_mut() {
        update(&mut usage.exposure_basis);
        if let Some(c) = &mut usage.contingent {
            update(&mut c.basis);
        }
        for step in &mut usage.derivation {
            if step.kind == qlens_core::DerivationKind::Fact {
                if let Ok(id) = UsageId::parse(&step.reference) {
                    if let Some(new) = remap.get(&id) {
                        step.reference = new.to_canonical_string();
                    }
                }
            }
        }
    }
    Ok(())
}

fn operation(
    vocab: Vocabulary<'_>,
    workspace: &mut FactBatch,
    consumers: &Consumers,
    direct: &Usage,
    site: SiteId,
    row: &mut Decision,
) -> Result<Reason, AnalysisError> {
    let mut reason = Reason::Unchanged;
    let direct_proof = row.proof.clone();
    for id in consumers.get(&site).into_iter().flatten() {
        let active = workspace
            .usages
            .get_mut(id)
            .ok_or_else(|| AnalysisError::Invariant("missing usage proposal".to_owned()))?;
        if active.operation != direct.operation && !vocab.refines_to_mac(direct, active) {
            continue;
        }
        if !row.sites.iter().all(|s| active.call_sites.contains(s)) {
            // A terminal shared by both passes owns its setup and update calls.
            // Preserve a lifecycle order already known to either pass.
            if active.site != site {
                continue;
            }
            for (index, member) in row.sites.iter().enumerate() {
                if !active.call_sites.contains(member) {
                    let pos = active
                        .call_sites
                        .iter()
                        .position(|m| row.sites[index + 1..].contains(m))
                        .unwrap_or(active.call_sites.len());
                    active.call_sites.insert(pos, *member);
                }
            }
        }
        let params = parameters(vocab, &mut active.params, &direct.params);
        // A workspace solver can lack support for an argument whose literal
        // is already bound. Absence of candidates supplies no contrary proof.
        // Caller-specific witness records belong to a distinct attribution
        // and must retain their original owner.
        if params != Reason::Conflict
            && matches!(&active.algorithm, Value::Unresolved {reason: qlens_core::UnresolvedReason::UnsupportedConstruct, candidates} if candidates.is_empty())
            && matches!(&direct.algorithm, Value::Resolved { .. })
            && active.evidence.iter().any(|id| direct_proof.contains(id))
            && !active.evidence.iter().any(|id| {
                workspace
                    .evidence
                    .get(id)
                    .is_some_and(qlens_qlg::is_caller_witness_evidence)
            })
        {
            active.algorithm.clone_from(&direct.algorithm);
            active.quantum.clone_from(&direct.quantum);
            active.classical_bits = direct.classical_bits;
            active.id = operation_id(active);
        }
        if params == Reason::Conflict || !vocab.compatible_algorithm(direct, active) {
            reason = Reason::Conflict;
        } else if reason != Reason::Conflict
            && (params == Reason::AdditionalEvidence
                || active.operation != direct.operation
                || active.algorithm != direct.algorithm
                || active.call_sites != row.sites
                || active.site != site)
        {
            reason = Reason::AdditionalEvidence;
        }
        join(&mut active.evidence, &direct_proof);
        join(&mut row.proof, &active.evidence);
        row.usages.push(*id);
    }
    if row.usages.is_empty() {
        let mut usage = direct.clone();
        if site != direct.site {
            usage.site = site;
            usage.id = operation_id(&usage);
            // Local exposure can name the operation itself as supporting proof.
            // Recompute with the final anchor so no provisional ID escapes.
            (usage.exposure, usage.exposure_basis) =
                qlens_purpose::local_exposure(&usage, vocab.kb);
        }
        usage.call_sites.clone_from(&row.sites);
        usage.evidence.clone_from(&row.proof);
        row.usages.push(usage.id);
        if workspace.usages.contains_key(&usage.id) {
            return Err(AnalysisError::Invariant(
                "ambiguous direct operation".to_owned(),
            ));
        }
        workspace.usages.insert(usage.id, usage);
        if consumers.contains_key(&site) {
            reason = Reason::Conflict;
        }
    }
    Ok(reason)
}

fn setup(
    vocab: Vocabulary<'_>,
    workspace: &mut FactBatch,
    consumers: &Consumers,
    direct: &ConfigurationRecord,
    site: SiteId,
    row: &mut Decision,
) -> Result<Reason, AnalysisError> {
    for id in consumers.get(&site).into_iter().flatten() {
        let usage = workspace
            .usages
            .get_mut(id)
            .ok_or_else(|| AnalysisError::Invariant("missing configuration consumer".to_owned()))?;
        if row.sites.iter().all(|m| usage.call_sites.contains(m)) {
            row.usages.push(*id);
            join(&mut usage.evidence, &row.proof);
        }
    }
    if !row.usages.is_empty() {
        return Ok(Reason::Consumer);
    }
    let target = workspace
        .sites
        .get_mut(&site)
        .ok_or_else(|| AnalysisError::Invariant("missing setup anchor".to_owned()))?;
    let id = ConfigId::derive_from_parts(&site, 0, direct.condition.as_deref());
    let mut reason = Reason::Unchanged;
    let mut matched = false;
    for cfg in &mut target.configurations {
        if cfg.id != id && !row.sites.iter().all(|s| cfg.member_sites.contains(s)) {
            continue;
        }
        matched = true;
        let params = parameters(vocab, &mut cfg.params, &direct.params);
        if cfg.algorithm.is_none() && direct.algorithm.is_some() {
            cfg.algorithm.clone_from(&direct.algorithm);
            cfg.family.clone_from(&direct.family);
            cfg.primitive.clone_from(&direct.primitive);
            cfg.quantum.clone_from(&direct.quantum);
            cfg.classical_bits = direct.classical_bits;
        }
        if cfg.operation.is_none() {
            cfg.operation = direct.operation;
        }
        if params == Reason::Conflict
            || direct.operation.is_some() && direct.operation != cfg.operation
            || direct
                .algorithm
                .as_ref()
                .and_then(Value::known)
                .is_some_and(|known| cfg.algorithm.as_ref().and_then(Value::known) != Some(known))
        {
            reason = Reason::Conflict;
        } else if reason != Reason::Conflict
            && (params == Reason::AdditionalEvidence
                || cfg.disposition != direct.disposition
                || cfg.operation != direct.operation
                || cfg.algorithm != direct.algorithm
                || cfg.member_sites != row.sites)
        {
            reason = Reason::AdditionalEvidence;
        }
        for member in &row.sites {
            if !cfg.member_sites.contains(member) {
                cfg.member_sites.push(*member);
            }
        }
        join(&mut cfg.evidence, &row.proof);
    }
    if !matched {
        let mut cfg = direct.clone();
        cfg.id = id;
        cfg.member_sites.clone_from(&row.sites);
        cfg.evidence.clone_from(&row.proof);
        target.configurations.push(cfg);
        target.configurations.sort_by_key(|a| a.id);
    }
    Ok(reason)
}

fn check_dependencies(batch: &FactBatch, kb: &Kb) -> Result<(), AnalysisError> {
    let mut dependents = BTreeMap::<UsageId, Vec<UsageId>>::new();
    let mut pending = BTreeMap::<UsageId, usize>::new();
    let mut roots = Vec::new();
    for (id, u) in &batch.usages {
        if *id != u.id || !batch.sites.contains_key(&u.site) {
            return Err(AnalysisError::Invariant(format!(
                "invalid operation anchor {id}"
            )));
        }
        if !u.evidence.iter().all(|e| batch.evidence.contains_key(e)) {
            return Err(AnalysisError::Invariant(format!(
                "dangling operation evidence {id}"
            )));
        }
        if !u
            .call_sites
            .iter()
            .all(|s| batch.sites.get(s).is_some_and(|s| s.api_call.is_some()))
        {
            return Err(AnalysisError::Invariant(format!(
                "dangling operation member {id}"
            )));
        }
        // A locally established exposure is a root, not an edge to another
        // operation. Verify the whole basis against its algorithm and catalog.
        let local_basis = u.exposure_basis.as_slice() == [*id]
            && u.algorithm.known().is_some_and(|alg| {
                let known = crate::site_emit::known_param_map(&u.params);
                kb.quantum_status_with_params(alg, &known) == u.quantum
            })
            && qlens_purpose::local_exposure(u, kb) == (u.exposure, vec![*id]);
        let mut count = 0;
        for dependency in u
            .exposure_basis
            .iter()
            .filter(|_| !local_basis)
            .chain(u.contingent.iter().flat_map(|c| &c.basis))
            .copied()
            .chain(
                u.derivation
                    .iter()
                    .filter(|step| step.kind == qlens_core::DerivationKind::Fact)
                    .filter_map(|step| UsageId::parse(&step.reference).ok()),
            )
        {
            if !batch.usages.contains_key(&dependency) {
                return Err(AnalysisError::Invariant(format!(
                    "dangling usage dependency {dependency}"
                )));
            }
            dependents.entry(dependency).or_default().push(*id);
            count += 1;
        }
        if count == 0 {
            roots.push(*id);
        } else {
            pending.insert(*id, count);
        }
    }
    while let Some(id) = roots.pop() {
        for dependent in dependents.get(&id).into_iter().flatten() {
            let n = pending.get_mut(dependent).ok_or_else(|| {
                AnalysisError::Invariant("duplicate dependency decision".to_owned())
            })?;
            *n -= 1;
            if *n == 0 {
                pending.remove(dependent);
                roots.push(*dependent);
            }
        }
    }
    if !pending.is_empty() {
        return Err(AnalysisError::Invariant(
            "cyclic usage dependencies".to_owned(),
        ));
    }
    Ok(())
}

fn merge_call(
    vocab: Vocabulary<'_>,
    target: &mut Site,
    direct: &ApiCallRecord,
    row: &mut Decision,
) -> Reason {
    if let Some(active) = &mut target.api_call {
        let reason = call(vocab, active, direct);
        join(&mut active.evidence, &row.proof);
        row.proof.clone_from(&active.evidence);
        reason
    } else {
        let mut direct = direct.clone();
        direct.evidence.clone_from(&row.proof);
        target.api_call = Some(direct);
        Reason::Unchanged
    }
}

fn declaration_proofs(
    workspace: &FactBatch,
) -> Result<BTreeMap<SiteId, EvidenceId>, AnalysisError> {
    let bindings = workspace.evidence.values().filter_map(|ev| {
        let occurrence = ev.site?;
        let source = workspace.sites.get(&occurrence)?;
        let target = qlens_qlg::analysis::declaration_site(ev.kind, &ev.detail, occurrence)?;
        let declaration = workspace.sites.get(&target)?;
        (source.api_call.is_none()
            && source.component == declaration.component
            && declaration
                .symbol
                .as_ref()
                .is_some_and(|name| !name.is_empty()))
        .then_some((occurrence, ev.id))
    });
    let mut declarations = BTreeMap::new();
    for (site, proof) in bindings {
        if declarations.insert(site, proof).is_some() {
            return Err(AnalysisError::Invariant(format!(
                "ambiguous local declaration for {site}"
            )));
        }
    }
    Ok(declarations)
}

fn reconcile_module(
    kb: &Kb,
    module: &DirectModule,
    workspace: &mut FactBatch,
    mapping: &Projection,
    consumers: &Consumers,
    declarations: &BTreeMap<SiteId, EvidenceId>,
    rows: &mut Vec<Decision>,
) -> Result<(), AnalysisError> {
    let vocab = Vocabulary {
        kb,
        language: module.language(),
    };
    let mut originals = claims(module)?;
    // Materialize calls first. Operation and setup references can now be checked
    // regardless of the presentation order or the order in the source map.
    originals.sort_by_key(|r| match r.fact {
        Fact::Call(_) => 0,
        Fact::Usage(_) => 1,
        Fact::Configuration(_) => 2,
    });
    for original in originals {
        let anchor = mapping
            .sites
            .get(&original.anchor)
            .copied()
            .ok_or_else(|| AnalysisError::Invariant("missing mapped anchor".to_owned()))?;
        let (members, proof) = match &original.fact {
            Fact::Call(c) => (vec![anchor], &c.evidence),
            Fact::Usage(u) => (mapping.sites(&u.call_sites)?, &u.evidence),
            Fact::Configuration(c) => (mapping.sites(&c.member_sites)?, &c.evidence),
        };
        let mut proof = mapping.proof(proof)?;
        proof.sort_unstable();
        proof.dedup();
        let mut row = Decision {
            prior: original.prior,
            handle: original.handle,
            reason: Reason::Unchanged,
            outcome: Reason::Unchanged.outcome(),
            proof,
            sites: members,
            usages: vec![],
        };
        row.reason = if let Some(ev) = row.sites.iter().find_map(|s| declarations.get(s)) {
            join(&mut row.proof, &[*ev]);
            Reason::LocalDeclaration
        } else if row.has_composite_proof(
            |id| {
                let site = workspace.sites.get(id)?;
                site.api_call
                    .is_none()
                    .then_some(site.configurations.as_slice())
            },
            |id| workspace.evidence.get(id)?.site,
        ) {
            // A dependent setup may be anchored on a later method. The
            // composite owns the calls and must never become a call itself.
            Reason::CompositeLiteral
        } else {
            match original.fact {
                Fact::Call(c) => {
                    let source = &module.facts().sites[&original.anchor];
                    let target = workspace.sites.entry(anchor).or_insert_with(|| {
                        let mut site = source.clone();
                        site.id = anchor;
                        site.configurations.clear();
                        site.api_call = None;
                        site
                    });
                    if target.file != source.file || target.component != source.component {
                        return Err(AnalysisError::Invariant(format!(
                            "mismatched workspace input {}",
                            source.file
                        )));
                    }
                    if target.range == source.range {
                        target.bytes = target.bytes.or(source.bytes);
                    }
                    let reason = merge_call(vocab, target, c, &mut row);
                    if reason == Reason::Unchanged
                        && (target.range != source.range
                            || target.bytes != source.bytes
                            || target.symbol != source.symbol)
                    {
                        Reason::AdditionalEvidence
                    } else {
                        reason
                    }
                }
                Fact::Usage(u) => operation(vocab, workspace, consumers, u, anchor, &mut row)?,
                Fact::Configuration(c) => setup(vocab, workspace, consumers, c, anchor, &mut row)?,
            }
        };
        row.outcome = row.reason.outcome();
        if !row
            .proof
            .iter()
            .all(|id| workspace.evidence.contains_key(id))
        {
            return Err(AnalysisError::Invariant(
                "missing supporting evidence".to_owned(),
            ));
        }
        rows.push(row);
    }
    Ok(())
}

/// Combines a complete set of direct modules with workspace proposals before
/// graph insertion. The workspace IDs supplied by [DirectModule::workspace_handles]
/// must refer to the same instructions after any target qualification. An empty
/// mapping is appropriate for an unchanged intermediate representation.
///
/// Attach the returned ledger with [AnalysisReport::attach] after linking and
/// mark coverage partial for [AnalysisReport::unresolved] outcomes.
///
/// # Errors
/// Rejects ambiguous identity, duplicate claims, invalid membership and missing
/// or cyclic dependencies. Discard the pending batch on error.
pub fn reconcile<'a>(
    direct: impl IntoIterator<Item = &'a DirectModule>,
    workspace: &mut FactBatch,
    kb: &Kb,
    handles: &BTreeMap<SiteId, InstructionHandle>,
) -> Result<AnalysisReport, AnalysisError> {
    let modules = ordered(direct)?;
    let by_handle = handles
        .iter()
        .map(|(id, h)| (h, *id))
        .collect::<BTreeMap<_, _>>();
    if by_handle.len() != handles.len() {
        return Err(AnalysisError::Invariant(
            "ambiguous workspace handle".to_owned(),
        ));
    }
    let mut consumers = Consumers::new();
    for (id, usage) in &workspace.usages {
        if *id != usage.id {
            return Err(AnalysisError::Invariant(
                "mismatched operation ID".to_owned(),
            ));
        }
        for member in usage.call_sites.iter().chain([&usage.site]) {
            consumers.entry(*member).or_default().insert(usage.id);
        }
    }
    let declarations = declaration_proofs(workspace)?;
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    let mut expected = 0;
    for module in modules.values() {
        let direct = module.facts();
        expected += direct.sites.len()
            + direct.usages.len()
            + direct
                .sites
                .values()
                .map(|s| s.configurations.len())
                .sum::<usize>();
        let mapping = Projection::new(module, workspace, &by_handle)?;
        if !mapping.sites.values().all(|s| seen.insert(*s)) {
            return Err(AnalysisError::Invariant(
                "ambiguous instruction mapping".to_owned(),
            ));
        }
        reconcile_module(
            kb,
            module,
            workspace,
            &mapping,
            &consumers,
            &declarations,
            &mut rows,
        )?;
        for (alg, members) in module.assets() {
            let mut asset = build_code_algorithm_asset(alg, kb);
            asset.sites = members
                .iter()
                .map(|s| {
                    mapping.sites.get(s).copied().ok_or_else(|| {
                        AnalysisError::Invariant("unknown algorithm site".to_owned())
                    })
                })
                .collect::<Result<Vec<_>, AnalysisError>>()?;
            asset.sites.retain(|s| !declarations.contains_key(s));
            asset.sites.sort_unstable();
            if !asset.sites.is_empty() {
                merge_asset_into_map(&mut workspace.assets, Asset::Algorithm(asset));
            }
        }
    }
    remap_operations(workspace, &mut rows)?;
    check_dependencies(workspace, kb)?;
    let claims = rows.iter().map(|r| r.prior.claim).collect::<BTreeSet<_>>();
    let observation = fingerprint(claims.iter());
    Ok(AnalysisReport::new(
        fingerprint(modules.keys()),
        observation,
        expected as u64,
        rows,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qlens_core::{ComponentId, RepoPath};
    use qlens_qlg::analysis::Outcome;
    use std::path::Path;
    use std::sync::OnceLock;

    const CHECKSUM_GO: &[u8] = include_bytes!("../tests/fixtures/checksums/checksum.go");

    /// Loads the checked-in analysis fixture KB once for reconciliation unit tests.
    fn fixture_kb() -> &'static Kb {
        static KB: OnceLock<Kb> = OnceLock::new();
        KB.get_or_init(|| {
            Kb::load_dir(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"),
            )
            .unwrap()
        })
    }

    /// Derives a single-site `FactBatch`, `Consumers` index, direct `Usage`, and `Decision`
    /// row from a real collected fixture module, specializing operation, algorithm, and params.
    fn single_site_fixture(
        kb: &Kb,
        direct_op: Operation,
        direct_alg: &str,
        active_op: Operation,
        active_alg: &str,
    ) -> (SiteId, FactBatch, Consumers, Usage, Decision) {
        let path = RepoPath::new("check.go".to_owned()).unwrap();
        let (ir, errors) = crate::direct::Frontends::new(kb)
            .lower(&path, CHECKSUM_GO)
            .unwrap();
        assert!(!errors);
        let lines = crate::site_emit::SourceLineIndex::from_bytes(CHECKSUM_GO).unwrap();
        let module =
            crate::direct::collect(kb, &ir, ComponentId::from_bytes([1; 16]), &lines).unwrap();
        let mut batch = FactBatch::default();
        reconcile([&module], &mut batch, kb, &BTreeMap::new()).unwrap();
        let template = batch.usages.values().next().unwrap().clone();
        let site = template.site;
        batch.usages.clear();

        let specialize = |op: Operation, alg_str: &str| {
            let mut usage = template.clone();
            let (id, params) = match alg_str.split_once('?') {
                Some((id, query)) => {
                    let params = query
                        .split('&')
                        .map(|pair| {
                            let (k, v) = pair.split_once('=').unwrap();
                            (
                                ParamRole::new(k).unwrap(),
                                Value::Resolved {
                                    value: ParamValue::String(v.to_owned()),
                                    flows: vec![],
                                },
                            )
                        })
                        .collect();
                    (id, params)
                }
                None => (alg_str, BTreeMap::new()),
            };
            usage.operation = op;
            usage.algorithm = Value::Resolved {
                value: Calg::from_id(id).unwrap(),
                flows: vec![],
            };
            usage.params = params;
            usage.id = operation_id(&usage);
            usage.exposure_basis = vec![usage.id];
            usage
        };
        let direct = specialize(direct_op, direct_alg);
        let active = specialize(active_op, active_alg);
        let ev = active.evidence.clone();
        batch.usages.insert(active.id, active.clone());
        let consumers = Consumers::from([(site, BTreeSet::from([active.id]))]);
        let handle = module.handles()[&site].digest();
        let row = Decision {
            prior: Assertion::usage(handle, &direct, vec![handle]).unwrap(),
            handle,
            reason: Reason::Unchanged,
            outcome: Reason::Unchanged.outcome(),
            proof: ev,
            sites: vec![site],
            usages: vec![],
        };
        (site, batch, consumers, direct, row)
    }

    /// Confirms a direct `Sign` using `hmac` (`hash=sha-256`) is absorbed by a refined `Mac`
    /// using `hmac` (`hash=sha-256`) (strictly `Primitive::Mac`), with no conflict and a refined
    /// QLG decision.
    #[test]
    fn sign_is_absorbed_by_refined_strict_mac() {
        let kb = fixture_kb();
        let vocab = Vocabulary {
            kb,
            language: Language::JavaScript,
        };
        let (site, mut batch, consumers, direct, mut row) = single_site_fixture(
            kb,
            Operation::Sign,
            "hmac?hash=sha-256",
            Operation::Mac,
            "hmac?hash=sha-256",
        );
        let active_id = *batch.usages.keys().next().unwrap();
        let reason = operation(vocab, &mut batch, &consumers, &direct, site, &mut row).unwrap();
        assert_eq!(reason, Reason::AdditionalEvidence);
        assert_eq!(reason.outcome(), Outcome::Refined);
        assert_eq!(batch.usages.len(), 1);
        assert_eq!(row.usages, [active_id]);
        assert_eq!(batch.usages[&active_id].operation, Operation::Mac);
        row.reason = reason;
        row.outcome = reason.outcome();

        let mut graph = qlens_qlg::FactGraph::new();
        graph
            .insert_component(crate::engine::application_component("."))
            .unwrap();
        let errs = batch.insert(&mut graph);
        assert!(errs.is_empty(), "{errs:?}");
        let mut doc =
            qlens_qlg::Document::from_graph(&graph, crate::scan(&[], kb).unwrap().header).unwrap();
        let report = AnalysisReport::new(
            Digest::blake3_of(b"input"),
            Digest::blake3_of(&row.prior.claim.bytes),
            1,
            vec![row],
        )
        .unwrap();
        report.attach(&mut doc).unwrap();
        assert_eq!(
            AnalysisReport::read(&doc).unwrap().unwrap().counts.refined,
            1
        );
    }

    /// Confirms a direct `Verify` is absorbed by a refined `MacVerify` for a strict `Primitive::Mac` algorithm.
    #[test]
    fn verify_is_absorbed_by_refined_strict_mac_verify() {
        let kb = fixture_kb();
        let vocab = Vocabulary {
            kb,
            language: Language::JavaScript,
        };
        let (site, mut batch, consumers, direct, mut row) = single_site_fixture(
            kb,
            Operation::Verify,
            "hmac",
            Operation::MacVerify,
            "hmac?hash=sha-256",
        );
        let active_id = *batch.usages.keys().next().unwrap();
        let reason = operation(vocab, &mut batch, &consumers, &direct, site, &mut row).unwrap();
        assert_eq!(reason, Reason::AdditionalEvidence);
        assert_eq!(batch.usages.len(), 1);
        assert_eq!(row.usages, [active_id]);
        assert_eq!(batch.usages[&active_id].operation, Operation::MacVerify);
    }

    /// Confirms `Sign` is NOT absorbed by `Mac` when the algorithm is not strictly `Primitive::Mac`
    /// or when the direct and refined algorithms are incompatible.
    #[test]
    fn non_mac_or_incompatible_sign_vs_mac_conflicts() {
        let kb = fixture_kb();
        let vocab = Vocabulary {
            kb,
            language: Language::JavaScript,
        };
        for (direct_alg, active_alg) in [("ed25519", "ed25519"), ("ed25519", "hmac")] {
            let (site, mut batch, consumers, direct, mut row) =
                single_site_fixture(kb, Operation::Sign, direct_alg, Operation::Mac, active_alg);
            let reason = operation(vocab, &mut batch, &consumers, &direct, site, &mut row).unwrap();
            assert_eq!(
                reason,
                Reason::Conflict,
                "expected conflict for {direct_alg} vs {active_alg}"
            );
            assert_eq!(batch.usages.len(), 2);
            assert_eq!(row.usages, [direct.id]);
        }
    }
}
