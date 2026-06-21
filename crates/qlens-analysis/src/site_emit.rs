// Breadcrumb: crates/qlens-analysis/src/site_emit.rs — Source coordinates, model argument binding, site identities, and evidence emission.
//! Source coordinates, model argument binding, site identities, and evidence emission.
use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU32;

use qlens_core::{
    Agility, AgilityBinding, ApiCallRecord, ApiCallRole, ByteSpan, Calg, Classified, ComponentId,
    Confidence, ConfigId, ConfigurationAnchorKind, ConfigurationDisposition, ConfigurationRecord,
    DerivationKind, DerivationStep, DetailValue, Digest, EvidenceId, EvidenceKind, Exposure,
    FlowId, IdInput, Implementation, KeyBinding, ModelRef, Observation, Operation, Origin,
    ParamRole, ParamValue, Position, Purpose, QuantumStatus, QuantumStatusKind, Range,
    Reachability, SiteId, Span, Tier, UnresolvedReason, UsageId, Value,
};
use qlens_ir::{
    statement_shape_hash, top_level_shape_matches, Function, InstIdx, Module, SymbolPath, ValueIdx,
};
use qlens_kb::{AliasResolution, Kb, ModelCallKind, ModelEntry, ModelLanguage};
use qlens_qlg::{AlgorithmAsset, Evidence, Site, Usage};

use crate::resolve::{ModelCandidate, ResolvedModelCall};

/// Returns `true` when `entry` is a KB free-function constant-time MAC tag comparison
/// (`mac_verify` with two `data_in` operands, no fixed algorithm, and no `algorithm` parameter).
#[doc(hidden)]
#[must_use]
pub fn is_tag_comparison_entry(entry: &ModelEntry, expected: ModelLanguage) -> bool {
    entry.library.ecosystem == expected && requires_tag_proof(entry)
}

pub(crate) fn requires_tag_proof(entry: &ModelEntry) -> bool {
    entry.call_kind == ModelCallKind::Function
        && entry.operation == Some(Operation::MacVerify)
        && entry.implies.is_none()
        && entry.implies_any.is_empty()
        && !entry
            .params
            .iter()
            .any(|p| p.meaning == qlens_kb::ParamMeaning::Algorithm)
        && entry
            .params
            .iter()
            .filter(|p| p.meaning == qlens_kb::ParamMeaning::DataIn)
            .count()
            == 2
}

/// Per-file line index mapping UTF-8 byte offsets to 1-based line and Unicode scalar columns.
#[derive(Debug, Clone)]
pub struct SourceLineIndex<'a> {
    src: &'a str,
    line_starts: Vec<usize>,
    // Each continuation byte contributes one byte but no additional Unicode scalar.
    utf8_continuations: Vec<usize>,
}

impl<'a> SourceLineIndex<'a> {
    /// Builds a line table from raw source bytes when valid UTF-8.
    #[must_use]
    pub fn from_bytes(bytes: &'a [u8]) -> Option<Self> {
        let src = std::str::from_utf8(bytes).ok()?;
        let mut line_starts = vec![0usize];
        let mut utf8_continuations = Vec::new();
        for (idx, b) in src.bytes().enumerate() {
            if b & 0xc0 == 0x80 {
                utf8_continuations.push(idx);
            }
            if b == b'\n' && idx < src.len() {
                line_starts.push(idx + 1);
            }
        }
        Some(Self {
            src,
            line_starts,
            utf8_continuations,
        })
    }

    /// Returns the raw UTF-8 source text indexed by this table.
    #[must_use]
    pub const fn source(&self) -> &'a str {
        self.src
    }

    /// Converts a byte span to a source range without allocating an excerpt or hashing source.
    ///
    /// # Panics
    /// Panics only if internal 1-based line or column invariants fail.
    #[must_use]
    pub fn range(&self, span: Span) -> Range {
        let start_b = (span.byte_start as usize).min(self.src.len());
        let end_b = (span.byte_end as usize).clamp(start_b, self.src.len());
        let start_pos = self.pos_at(start_b);
        let end_pos = self.pos_at(end_b);
        Range::new(start_pos, end_pos).unwrap_or_else(|_| Range::new(start_pos, start_pos).unwrap())
    }

    /// Converts a byte `Span` into a 1-based [`Range`], untrimmed raw line slice, and BLAKE3 digest.
    fn range_line_and_hash(&self, span: Span) -> (Range, &'a str, Digest) {
        let start_b = (span.byte_start as usize).min(self.src.len());
        let end_b = (span.byte_end as usize).clamp(start_b, self.src.len());

        let range = self.range(span);
        let line_idx = (range.start.line as usize).saturating_sub(1);
        let l_start = self.line_starts.get(line_idx).copied().unwrap_or(0);
        let l_end = self
            .line_starts
            .get(line_idx + 1)
            .copied()
            .unwrap_or(self.src.len());
        let raw_line = self.src[l_start..l_end].trim_end_matches(['\r', '\n']);
        let slice = &self.src.as_bytes()[start_b..end_b];
        let hash_bytes = if slice.is_empty() {
            raw_line.as_bytes()
        } else {
            slice
        };
        (range, raw_line, Digest::blake3_of(hash_bytes))
    }

    /// Converts a byte `Span` into a 1-based [`Range`] and single-line trimmed excerpt.
    ///
    /// # Panics
    ///
    /// Panics only if internal 1-based line or column invariants fail.
    #[must_use]
    pub fn range_and_excerpt(&self, span: Span) -> (Range, String, Digest) {
        let (range, raw_line, digest) = self.range_line_and_hash(span);
        (range, raw_line.trim().to_owned(), digest)
    }

    /// Converts a byte `Span` into a 1-based [`Range`] and BLAKE3 digest without copying the line excerpt.
    #[must_use]
    pub fn range_and_hash(&self, span: Span) -> (Range, Digest) {
        let (range, _, digest) = self.range_line_and_hash(span);
        (range, digest)
    }

    /// Returns the raw UTF-8 source slice covered by `span` when non-empty and on valid char boundaries.
    #[must_use]
    pub fn slice_at(&self, span: Span) -> Option<&'a str> {
        let start_b = (span.byte_start as usize).min(self.src.len());
        let end_b = (span.byte_end as usize).clamp(start_b, self.src.len());
        if end_b > start_b && self.src.is_char_boundary(start_b) && self.src.is_char_boundary(end_b)
        {
            Some(&self.src[start_b..end_b])
        } else {
            None
        }
    }

    fn pos_at(&self, byte_off: usize) -> Position {
        let line_idx = match self.line_starts.binary_search(&byte_off) {
            Ok(i) => i,
            Err(ins) => ins.saturating_sub(1),
        };
        let line_start = self.line_starts[line_idx];
        let clamped_end = self.src.floor_char_boundary(byte_off);
        let continuations = self
            .utf8_continuations
            .partition_point(|&offset| offset < clamped_end)
            - self
                .utf8_continuations
                .partition_point(|&offset| offset < line_start);
        let col = u32::try_from(clamped_end - line_start - continuations + 1).unwrap_or(u32::MAX);
        let line = u32::try_from(line_idx + 1).unwrap_or(u32::MAX);
        Position::new(line.max(1), col.max(1)).expect("1-based position")
    }
}

/// Resolves the [`ValueIdx`] supplied for model parameter `ps` using keyword, index, or positional fallback.
#[must_use]
pub fn resolve_call_param_arg(
    args: &[ValueIdx],
    kwargs: &[(String, ValueIdx)],
    ps: &qlens_kb::ModelParamSpec,
    pos_idx: usize,
) -> Option<ValueIdx> {
    let positional_arg = |index: usize| {
        args.get(index)
            .copied()
            .filter(|_| ps.keyword.is_none() || index < args.len().saturating_sub(kwargs.len()))
    };
    if let Some(kw) = ps.keyword.as_ref() {
        if let Some((_, val)) = kwargs.iter().find(|(k, _)| k == kw) {
            return Some(*val);
        }
    }
    if let Some(idx) = ps.index {
        positional_arg(idx)
    } else if ps.keyword.is_some() {
        positional_arg(pos_idx)
    } else {
        None
    }
}

/// Strips any `(ParamTypes...)` signature or `.<init>` constructor suffix from a symbol for canonical callee display.
#[must_use]
pub fn canonical_callee_symbol(raw: &str) -> String {
    let without_sig = raw.split('(').next().unwrap_or(raw).trim();
    without_sig
        .strip_suffix(".<init>")
        .or_else(|| without_sig.strip_suffix("::<init>"))
        .unwrap_or(without_sig)
        .to_owned()
}

/// Builds the supported callee spellings recorded at a modeled call site, preserving the full
/// canonical path first and shortening both `/` package paths and `.`/`::` owners.
#[must_use]
pub fn build_callee_candidates(
    resolved: &ResolvedModelCall,
    tied: &[ModelCandidate],
    direct_native: Option<&str>,
) -> Vec<String> {
    if let Some(target) = direct_native {
        // A native model can group several independently callable provider functions.
        // Its entry name adds no callee evidence to a direct call or a named C ABI import.
        return vec![canonical_callee_symbol(target)];
    }
    let mut out = Vec::new();
    let mut push_unique = |s: String| {
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };
    let primary_canon = canonical_callee_symbol(&resolved.resolved_symbol);
    push_unique(primary_canon.clone());
    if let Some((owner, method)) = primary_canon
        .rsplit_once("::")
        .or_else(|| primary_canon.rsplit_once('.'))
    {
        let short_owner = owner
            .rsplit("::")
            .next()
            .and_then(|s| s.rsplit('/').next())
            .and_then(|s| s.rsplit('.').next())
            .unwrap_or(owner);
        if !short_owner.is_empty() {
            push_unique(format!("{short_owner}.{method}"));
        }
        push_unique(method.to_owned());
    }
    push_unique(resolved.entry.call_name.clone());
    push_unique(resolved.resolved_symbol.clone());
    for cand in tied {
        let c_canon = canonical_callee_symbol(&cand.call.resolved_symbol);
        push_unique(c_canon);
        push_unique(cand.call.resolved_symbol.clone());
    }
    out
}

/// Returns whether equally ranked candidates identify different model calls.
#[doc(hidden)]
#[must_use]
pub fn tied_models_disagree(tied: &[ModelCandidate]) -> bool {
    let Some(first) = tied.first() else {
        return false;
    };
    tied.iter().skip(1).any(|c| {
        c.call.entry.model_id != first.call.entry.model_id
            || c.call.entry.type_name != first.call.entry.type_name
            || c.call.entry.call_name != first.call.entry.call_name
    })
}

/// Builds a canonical [`AlgorithmAsset`] for code usages enriched from `kb`.
#[doc(hidden)]
#[must_use]
pub fn build_code_algorithm_asset(calg: &Calg, kb: &Kb) -> AlgorithmAsset {
    AlgorithmAsset::from_descriptor(kb.algorithm_asset(calg), Vec::new())
}

/// Computes the 0-based ordinal of `target_inst` among instructions in `func` that share
/// `target_shape`, using a prefilter and optional per-function shape-hash cache.
pub fn same_shape_ordinal_cached(
    func: &Function,
    target_inst: InstIdx,
    target_shape: &[u8; 32],
    shape_cache: Option<&mut HashMap<InstIdx, [u8; 32]>>,
) -> u32 {
    let Some(target_data) = func.values.get(target_inst.to_value()) else {
        return 0;
    };
    let mut cache = shape_cache;
    let mut ord: u32 = 0;
    for b_data in func.blocks.iter() {
        for &inst_idx in &b_data.insts {
            if inst_idx == target_inst {
                return ord;
            }
            let Some(cand_data) = func.values.get(inst_idx.to_value()) else {
                continue;
            };
            if !top_level_shape_matches(&target_data.inst, &cand_data.inst) {
                continue;
            }
            let matches = if let Some(ref mut map) = cache {
                let h = map
                    .entry(inst_idx)
                    .or_insert_with(|| statement_shape_hash(func, inst_idx));
                h == target_shape
            } else {
                &statement_shape_hash(func, inst_idx) == target_shape
            };
            if matches {
                ord = ord.saturating_add(1);
            }
        }
    }
    ord
}

/// Computes the 0-based ordinal of `target_inst` among instructions in `func` that share the same
/// normalized statement shape hash.
#[must_use]
pub fn same_shape_ordinal(func: &Function, target_inst: InstIdx, target_shape: &[u8; 32]) -> u32 {
    same_shape_ordinal_cached(func, target_inst, target_shape, None)
}

pub(crate) fn cached_shape_and_ordinal(
    func: &Function,
    inst_idx: InstIdx,
    shape_cache: &mut HashMap<InstIdx, [u8; 32]>,
) -> ([u8; 32], u32) {
    let shape_hash = *shape_cache
        .entry(inst_idx)
        .or_insert_with(|| statement_shape_hash(func, inst_idx));
    let ordinal = same_shape_ordinal_cached(func, inst_idx, &shape_hash, Some(shape_cache));
    (shape_hash, ordinal)
}

/// Builds a [`Site`] for `inst_idx` using a shared per-function shape-hash cache.
#[doc(hidden)]
#[expect(
    clippy::too_many_arguments,
    reason = "Public cached site-construction helper preserves its direct argument list for callers."
)]
pub fn make_site_for_inst_cached(
    module: &Module,
    func: &Function,
    inst_idx: InstIdx,
    span: Span,
    component: ComponentId,
    line_index: Option<&SourceLineIndex<'_>>,
    excerpt_override: Option<String>,
    shape_cache: &mut HashMap<InstIdx, [u8; 32]>,
) -> Site {
    let (shape_hash, ordinal) = cached_shape_and_ordinal(func, inst_idx, shape_cache);
    make_site_with_hash_and_ordinal(
        module,
        func,
        span,
        component,
        line_index,
        excerpt_override,
        shape_hash,
        ordinal,
    )
}

/// Builds a deterministic [`Site`] for `inst_idx` in `func`.
#[doc(hidden)]
#[must_use]
pub fn make_site_for_inst(
    module: &Module,
    func: &Function,
    inst_idx: InstIdx,
    span: Span,
    component: ComponentId,
    line_index: Option<&SourceLineIndex<'_>>,
    excerpt_override: Option<String>,
) -> Site {
    let shape_hash = statement_shape_hash(func, inst_idx);
    let ordinal = same_shape_ordinal(func, inst_idx, &shape_hash);
    make_site_with_hash_and_ordinal(
        module,
        func,
        span,
        component,
        line_index,
        excerpt_override,
        shape_hash,
        ordinal,
    )
}

/// Builds a site from an already computed statement shape and occurrence index.
///
/// # Panics
/// Panics if the fallback range violates the one-based coordinate invariant.
#[doc(hidden)]
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "Public site-construction helper preserves its direct argument list for callers."
)]
pub fn make_site_with_hash_and_ordinal(
    module: &Module,
    func: &Function,
    span: Span,
    component: ComponentId,
    line_index: Option<&SourceLineIndex<'_>>,
    excerpt_override: Option<String>,
    shape_hash: [u8; 32],
    ordinal: u32,
) -> Site {
    let (range, excerpt, digest) = source_location(span, line_index, excerpt_override, &shape_hash);
    build_site(
        module,
        func,
        component,
        SitePlacement {
            shape_hash,
            ordinal,
            range,
            excerpt,
            snippet_hash: Some(digest),
        },
    )
}

/// Converts a source span to a location, preferring an explicit redacted excerpt.
/// Without source text, the statement shape supplies a deterministic digest.
///
/// # Panics
/// Panics if the fallback range violates the one-based coordinate invariant.
#[doc(hidden)]
#[must_use]
pub fn source_location(
    span: Span,
    line_index: Option<&SourceLineIndex<'_>>,
    excerpt_override: Option<String>,
    shape_hash: &[u8; 32],
) -> (Range, Option<String>, Digest) {
    if let Some(index) = line_index {
        if excerpt_override.is_some() {
            let (range, digest) = index.range_and_hash(span);
            return (range, excerpt_override, digest);
        }
        let (range, excerpt, digest) = index.range_and_excerpt(span);
        return (range, Some(excerpt), digest);
    }
    let start_col = span.byte_start.saturating_add(1);
    let end_col = span.byte_end.max(span.byte_start).saturating_add(1);
    let range = Range::new(
        Position::new(1, start_col).unwrap(),
        Position::new(1, end_col).unwrap(),
    )
    .unwrap();
    (range, excerpt_override, Digest::blake3_of(shape_hash))
}

/// Builds an instruction site with byte offsets and no source text or source digest.
///
/// # Errors
/// Returns an error for a span whose end precedes its start.
pub fn direct_site(
    module: &Module,
    func: &Function,
    inst_idx: InstIdx,
    span: Span,
    component: ComponentId,
    line_index: &SourceLineIndex<'_>,
    shape_cache: &mut HashMap<InstIdx, [u8; 32]>,
) -> Result<(Site, u32), crate::AnalysisError> {
    let bytes = ByteSpan::new(u64::from(span.byte_start), u64::from(span.byte_end))?;
    let (shape_hash, ordinal) = cached_shape_and_ordinal(func, inst_idx, shape_cache);
    let mut site = build_site(
        module,
        func,
        component,
        SitePlacement {
            shape_hash,
            ordinal,
            range: line_index.range(span),
            excerpt: None,
            snippet_hash: None,
        },
    );
    site.bytes = Some(bytes);
    Ok((site, ordinal))
}

/// Source placement and deterministic identity inputs for constructing a [`Site`].
struct SitePlacement {
    shape_hash: [u8; 32],
    ordinal: u32,
    range: Range,
    excerpt: Option<String>,
    snippet_hash: Option<Digest>,
}

/// Builds a [`Site`] record from a lowered function instruction and [`SitePlacement`].
fn build_site(
    module: &Module,
    func: &Function,
    component: ComponentId,
    placement: SitePlacement,
) -> Site {
    let sym = Some(func.name.as_str().to_owned());
    // Break ties between structurally identical statements inside one function by same-shape ordinal.
    let id = SiteId::derive_from_parts(
        &component,
        module.file.as_str(),
        Some(func.site_symbol()),
        &placement.shape_hash,
        placement.ordinal,
    );

    Site {
        id,
        component,
        file: module.file.clone(),
        range: placement.range,
        bytes: None,
        symbol: sym,
        origin: if func.attrs.is_test {
            Origin::Test
        } else {
            Origin::FirstParty
        },
        excerpt: placement.excerpt,
        snippet_hash: placement.snippet_hash,
        excerpt_highlight: None,
        api_call: None,
        configurations: Vec::new(),
        extra: BTreeMap::new(),
    }
}

/// Constructs evidence referencing the installed knowledge base version.
#[must_use]
pub fn direct_evidence(
    kb: &Kb,
    site_id: SiteId,
    resolved: &ResolvedModelCall,
    tier: Tier,
) -> Evidence {
    api_evidence(kb.version(), site_id, resolved, tier)
}

/// Constructs evidence using the default API model format version.
#[must_use]
pub fn make_api_evidence(site_id: SiteId, resolved: &ResolvedModelCall, tier: Tier) -> Evidence {
    api_evidence("1.0.0", site_id, resolved, tier)
}

pub(crate) fn api_evidence_id(site: SiteId, model: &str, symbol: &str) -> EvidenceId {
    let mut input = IdInput::new();
    input
        .with_field_str("evidence")
        .with_field_str("api_match")
        .with_field_bytes(site.as_bytes())
        .with_field_str(model)
        .with_field_str(symbol);
    EvidenceId::derive(&input)
}

fn api_evidence(
    version: &str,
    site_id: SiteId,
    resolved: &ResolvedModelCall,
    tier: Tier,
) -> Evidence {
    let mut detail = BTreeMap::new();
    if resolved
        .entry
        .params
        .iter()
        .any(|param| param.meaning == qlens_kb::ParamMeaning::Algorithm)
    {
        detail.insert("algorithm_selection".to_owned(), DetailValue::Bool(true));
    }
    detail.insert(
        "symbol".to_owned(),
        DetailValue::String(resolved.resolved_symbol.clone()),
    );
    detail.insert(
        "tier".to_owned(),
        DetailValue::Uint(u64::from(tier.as_u8())),
    );
    Evidence {
        id: api_evidence_id(
            site_id,
            resolved.entry.model_id.as_str(),
            &resolved.resolved_symbol,
        ),
        kind: EvidenceKind::ApiMatch,
        site: Some(site_id),
        model: Some(ModelRef {
            id: resolved.entry.model_id.to_string(),
            version: version.to_owned(),
        }),
        detail,
        extra: BTreeMap::new(),
    }
}

/// Constructs a resolved or ambiguous call with its supporting evidence.
#[must_use]
pub fn call_record(
    role: ApiCallRole,
    callee: Option<String>,
    candidates: Vec<String>,
    model: Option<ModelRef>,
    evidence: Vec<EvidenceId>,
    reachability: Reachability,
) -> ApiCallRecord {
    let mut call = if let Some(name) = callee {
        ApiCallRecord::resolved(role, name, reachability)
    } else if !candidates.is_empty() {
        ApiCallRecord::candidate_set(role, candidates, reachability)
    } else {
        ApiCallRecord::unresolved(role, UnresolvedReason::MultipleValues, reachability)
    };
    call.model = model;
    call.evidence = evidence;
    call
}

/// Resolves algorithm identifiers and aliases in language-specific precedence order.
#[doc(hidden)]
#[must_use]
pub fn resolve_spelling_for_language(
    lang: qlens_ir::Language,
    raw_spelling: &str,
    kb: &Kb,
) -> AliasResolution {
    let trimmed = raw_spelling.trim();
    if Calg::has_scheme(trimmed) {
        if let Ok(imp) =
            qlens_kb::Implies::parse(Calg::strip_scheme(trimmed), "resolve_spelling", "")
        {
            return AliasResolution::Resolved {
                calg: imp.calg().clone(),
                params: imp.params().clone(),
                defaulted: BTreeMap::new(),
            };
        }
    }
    for eco in kb.alias_ecosystems(lang.as_str()) {
        let res = kb.resolve_alias(eco, trimmed);
        if !matches!(res, AliasResolution::Unknown) {
            return res;
        }
    }
    AliasResolution::Unknown
}

/// Returns `true` when `entry` is a keyless `Factory` function whose `return_consumers`
/// exclusively model `Operation::Hash`.
#[doc(hidden)]
#[must_use]
pub fn is_unkeyed_hash_return_consumer_factory(entry: &qlens_kb::ModelEntry, kb: &Kb) -> bool {
    entry.call_kind == ModelCallKind::Function
        && entry.lifecycle == Some(qlens_kb::CallLifecycle::Factory)
        && kb
            .model(&entry.model_id)
            .and_then(|m| m.functions.get(&entry.call_name))
            .is_some_and(|fn_spec| {
                fn_spec.params.is_empty()
                    && !fn_spec.return_consumers.is_empty()
                    && fn_spec
                        .return_consumers
                        .values()
                        .all(|rc| rc.operation == Operation::Hash)
            })
}

/// Returns the hash-producing model entries for a resolved symbol, in KB order.
#[doc(hidden)]
pub fn hash_models<'a>(kb: &'a Kb, symbol: &SymbolPath) -> impl Iterator<Item = &'a ModelEntry> {
    kb.models_for_symbol(symbol, None)
        .iter()
        .filter(move |entry| {
            entry.operation == Some(Operation::Hash)
                || is_unkeyed_hash_return_consumer_factory(entry, kb)
        })
}

/// Identifies a unique modeled hash constructor in the calling language.
#[doc(hidden)]
#[must_use]
pub fn hash_constructor<'a>(
    kb: &'a Kb,
    symbol: &SymbolPath,
    language: ModelLanguage,
) -> Option<&'a str> {
    let mut matches = hash_models(kb, symbol).filter(|entry| {
        entry.library.ecosystem == language
            && entry.lifecycle == Some(qlens_kb::CallLifecycle::Factory)
    });
    let entry = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    entry.implies.as_ref().map(qlens_kb::Implies::as_str)
}

/// Values and provenance shared by operation and configuration facts.
pub struct Emission {
    /// Arguments bound by the model.
    pub params: BTreeMap<ParamRole, Value<ParamValue>>,
    /// Source calls contributing to the record.
    pub member_sites: Vec<SiteId>,
    /// Evidence supporting the record.
    pub evidence: Vec<EvidenceId>,
    /// Analysis tier.
    pub tier: Tier,
    /// Reachability of the anchor.
    pub reachability: Reachability,
    /// Confidence in the match.
    pub confidence: Confidence,
    /// Optional source path condition.
    pub condition: Option<String>,
    /// Observations at the member sites.
    pub observations: Vec<Observation>,
    /// Associated key, if identified.
    pub key: Option<KeyBinding>,
    /// Supporting flows.
    pub flows: Vec<FlowId>,
}

/// Extracts known scalar/list parameters from a fact parameter map.
pub(crate) fn known_param_map(
    params: &BTreeMap<ParamRole, Value<ParamValue>>,
) -> BTreeMap<String, ParamValue> {
    params
        .iter()
        .filter_map(|(k, v)| v.known().map(|pv| (k.as_str().to_owned(), pv.clone())))
        .collect()
}

/// Derives the canonical [`UsageId`] for an operation emitted at `site`.
#[must_use]
pub(crate) fn operation_id(
    site: &SiteId,
    operation: Operation,
    via: &[SiteId],
    env_profile: Option<&str>,
    condition: Option<&str>,
) -> UsageId {
    UsageId::derive_from_parts_with_condition(site, operation.as_str(), via, env_profile, condition)
}

fn security_strength(
    kb: &Kb,
    algorithm: &Value<Calg>,
    params: &BTreeMap<ParamRole, Value<ParamValue>>,
) -> (QuantumStatus, Option<u16>) {
    if let Some(calg) = algorithm.known() {
        let known = known_param_map(params);
        let qs = kb.quantum_status_with_params(calg, &known);
        let cb = kb.classical_bits_with_params(calg, &known);
        (qs, cb)
    } else {
        (
            QuantumStatus {
                status: QuantumStatusKind::Unknown,
                effective_bits: None,
                pq_assumptions: Vec::new(),
            },
            None,
        )
    }
}

impl Emission {
    /// Creates a usage with a stable identity and registry-derived security properties.
    ///
    /// # Panics
    /// Panics if the call chain exceeds the maximum representable length.
    #[expect(
        clippy::too_many_arguments,
        reason = "Usage builder entry point keeps all provenance and resolution fields explicit at call sites."
    )]
    #[must_use]
    pub fn operation(
        self,
        kb: &Kb,
        site: SiteId,
        origin: Origin,
        operation: Operation,
        algorithm: Value<Calg>,
        purpose: Classified<Purpose>,
        via: Vec<SiteId>,
        env_profile: Option<String>,
        derivation: Vec<DerivationStep>,
    ) -> Usage {
        let id = operation_id(
            &site,
            operation,
            &via,
            env_profile.as_deref(),
            self.condition.as_deref(),
        );
        let (quantum, classical_bits) = security_strength(kb, &algorithm, &self.params);
        Usage {
            id,
            operation,
            algorithm,
            params: self.params,
            key: self.key,
            purpose,
            quantum,
            classical_bits,
            exposure: Exposure::Unknown,
            exposure_basis: Vec::new(),
            contingent: None,
            agility: Agility {
                binding: AgilityBinding::Unknown,
                blast_radius: NonZeroU32::MIN,
                migration_point: None,
            },
            transition_posture: None,
            negotiation_floor: None,
            stored_format: None,
            reachability: self.reachability,
            origin,
            implementation: Implementation::Library,
            library: None,
            site,
            call_sites: self.member_sites,
            via,
            flows: self.flows,
            observations: self.observations,
            env_profile,
            condition: self.condition,
            baseline: None,
            tier: self.tier,
            confidence: self.confidence,
            derivation,
            evidence: self.evidence,
            extra: BTreeMap::new(),
        }
    }

    /// Creates a configuration keyed by its site, ordinal and path condition.
    #[must_use]
    pub fn configuration(
        self,
        kb: &Kb,
        site: SiteId,
        ordinal: u32,
        disposition: ConfigurationDisposition,
        operation: Option<Operation>,
        algorithm: Option<Value<Calg>>,
    ) -> ConfigurationRecord {
        let (family, primitive) = algorithm
            .as_ref()
            .and_then(Value::known)
            .and_then(|c| kb.algorithm(c.registry_id()))
            .map_or((None, None), |def| {
                (
                    Some(def.family.clone()),
                    Some(def.primitive.as_str().to_owned()),
                )
            });
        let (quantum, classical_bits) = algorithm.as_ref().map_or((None, None), |value| {
            let (status, bits) = security_strength(kb, value, &self.params);
            (Some(status), bits)
        });
        ConfigurationRecord {
            id: ConfigId::derive_from_parts(&site, ordinal, self.condition.as_deref()),
            anchor_kind: ConfigurationAnchorKind::Call,
            disposition,
            operation,
            family,
            primitive,
            algorithm,
            params: self.params,
            key: self.key,
            quantum,
            classical_bits,
            observations: self.observations,
            member_sites: self.member_sites,
            condition: self.condition,
            reachability: Some(self.reachability),
            tier: Some(self.tier),
            confidence: Some(self.confidence),
            flows: self.flows,
            evidence: self.evidence,
        }
    }

    fn direct(
        params: BTreeMap<ParamRole, Value<ParamValue>>,
        member_sites: Vec<SiteId>,
        evidence: Vec<EvidenceId>,
    ) -> Result<Self, crate::AnalysisError> {
        Ok(Self {
            params,
            member_sites,
            evidence,
            tier: Tier::Tier1,
            reachability: Reachability::Unknown,
            confidence: Confidence::new(1.0)?,
            condition: None,
            observations: Vec::new(),
            key: None,
            flows: Vec::new(),
        })
    }
}

pub(crate) struct Observed {
    pub operation: Operation,
    pub algorithm: Value<Calg>,
    pub model: ModelRef,
    pub params: BTreeMap<ParamRole, Value<ParamValue>>,
    pub member_sites: Vec<SiteId>,
    pub evidence: Vec<EvidenceId>,
}

pub(crate) fn usage(
    kb: &Kb,
    site: &Site,
    observed: Observed,
) -> Result<Usage, crate::AnalysisError> {
    let input = Emission::direct(observed.params, observed.member_sites, observed.evidence)?;
    let purpose = Classified {
        value: Purpose::Unknown,
        confidence: Confidence::new(0.0)?,
        target: None,
        alternatives: Vec::new(),
    };
    let derivation = vec![DerivationStep {
        kind: DerivationKind::Model,
        reference: observed.model.id,
        version: Some(observed.model.version),
    }];
    Ok(input.operation(
        kb,
        site.id,
        site.origin,
        observed.operation,
        observed.algorithm,
        purpose,
        Vec::new(),
        None,
        derivation,
    ))
}

pub(crate) fn configuration(
    kb: &Kb,
    site_id: SiteId,
    operation: Option<Operation>,
    algorithm: Option<Value<Calg>>,
    params: BTreeMap<ParamRole, Value<ParamValue>>,
    member_sites: Vec<SiteId>,
    evidence: Vec<EvidenceId>,
) -> Result<ConfigurationRecord, crate::AnalysisError> {
    let input = Emission::direct(params, member_sites, evidence)?;
    let mut config = input.configuration(
        kb,
        site_id,
        0,
        ConfigurationDisposition::UnresolvedConsumer,
        operation,
        algorithm,
    );
    if config.algorithm.as_ref().and_then(Value::known).is_none() {
        config.quantum = None;
    }
    Ok(config)
}

#[cfg(test)]
mod source_line_index_tests {
    use super::*;

    #[test]
    fn repeated_calls_share_site_identity_across_excerpt_policies() {
        use qlens_core::{RepoPath, Symbols};
        use qlens_ir::{CallTarget, FunctionBuilder, Inst, Language, QualifiedName};

        let module = Module::new(RepoPath::new("sample.py").unwrap(), Language::Python);
        let component = ComponentId::derive_root("sample");
        let lines = SourceLineIndex::from_bytes(b"f()\nf()").unwrap();
        let symbols = Symbols::new();
        let file = symbols.intern(module.file.as_str());
        let first = Span {
            file,
            byte_start: 0,
            byte_end: 3,
        };
        let second = Span {
            file,
            byte_start: 4,
            byte_end: 7,
        };
        let mut builder = FunctionBuilder::new(
            QualifiedName::new("sample"),
            Span {
                file,
                byte_start: 0,
                byte_end: 7,
            },
        );
        let entry = builder.entry_block();
        builder.switch_to(entry);
        let call = || Inst::Call {
            target: CallTarget::Static(SymbolPath::new("f")),
            recv: None,
            args: Vec::new(),
            kwargs: Vec::new(),
        };
        let a = builder.emit(call(), first);
        let b = builder.emit(call(), second);
        builder.ret(Some(b));
        builder.seal_block(entry);
        let func = builder.finish().unwrap();
        let mut cache = HashMap::new();
        let (left, first_ordinal) = direct_site(
            &module,
            &func,
            a.to_inst(),
            first,
            component,
            &lines,
            &mut cache,
        )
        .unwrap();
        let (right, second_ordinal) = direct_site(
            &module,
            &func,
            b.to_inst(),
            second,
            component,
            &lines,
            &mut cache,
        )
        .unwrap();
        assert_eq!((first_ordinal, second_ordinal), (0, 1));
        assert_ne!(left.id, right.id);
        assert_eq!(right.bytes, Some(ByteSpan::new(4, 7).unwrap()));
        assert!(right.excerpt.is_none());
        assert!(right.snippet_hash.is_none());
        let redacted = make_site_for_inst_cached(
            &module,
            &func,
            b.to_inst(),
            second,
            component,
            Some(&lines),
            Some("[REDACTED]".into()),
            &mut HashMap::new(),
        );
        assert_eq!(right.id, redacted.id);
        assert_eq!(right.range, redacted.range);
        assert_eq!(redacted.excerpt.as_deref(), Some("[REDACTED]"));
        assert_eq!(redacted.snippet_hash, Some(Digest::blake3_of(b"f()")));
    }

    #[test]
    fn indexed_columns_preserve_unicode_scalar_positions_at_every_byte() {
        let source = "αβ🙂x\nplainé\n";
        let index = SourceLineIndex::from_bytes(source.as_bytes()).unwrap();
        for offset in 0..=source.len() {
            let end = source.floor_char_boundary(offset);
            let prefix = &source[..end];
            let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
            let column = prefix.rsplit('\n').next().unwrap().chars().count() + 1;
            assert_eq!(
                index.pos_at(offset),
                Position::new(u32::try_from(line).unwrap(), u32::try_from(column).unwrap())
                    .unwrap()
            );
        }
    }

    #[test]
    fn range_only_preserves_full_excerpt_and_hash_behavior() {
        let source = "x".repeat(262144);
        let index = SourceLineIndex::from_bytes(source.as_bytes()).unwrap();
        let symbols = qlens_core::Symbols::new();
        let span = Span {
            file: symbols.intern("minified.js"),
            byte_start: 200000,
            byte_end: 200005,
        };
        let range = index.range(span);
        assert_eq!(range.start, Position::new(1, 200001).unwrap());
        assert_eq!(range.end, Position::new(1, 200006).unwrap());
        let (with_excerpt, excerpt, hash) = index.range_and_excerpt(span);
        assert_eq!(with_excerpt, range);
        assert_eq!(excerpt, source);
        assert_eq!(hash, Digest::blake3_of(b"xxxxx"));
        assert_eq!(index.range_and_hash(span), (range, hash));
    }
}
