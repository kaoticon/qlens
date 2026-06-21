// Breadcrumb: crates/qlens-analysis/src/direct.rs — Shared direct source observations.
//! Collect facts once from the original lowered module. Keep source coordinates
//! independent of the component, resolved target, and rendered call range.
//! Callers retain the module, including argument expressions and lexical bindings.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use qlens_core::{
    ByteSpan, Calg, ClassifiedFile, ComponentId, Digest, FileKind, IdInput, Origin, RepoPath,
    SiteId, Span, Symbols,
};
use qlens_frontend_common::{is_test_path, Frontend};
use qlens_frontend_go::GoFrontend;
use qlens_frontend_js::JsFrontend;
use qlens_frontend_python::PythonFrontend;
use qlens_ir::{FuncIdx, Inst, Language, Module, ValueIdx};
use qlens_kb::Kb;
use qlens_qlg::{FactGraph, Site};

use crate::engine::FactBatch;
use crate::inventory::{self, Counts};
use crate::site_emit::{cached_shape_and_ordinal, SourceLineIndex};
use crate::AnalysisError;

/// Lazily initialized direct frontends bound to one immutable knowledge base.
pub struct Frontends<'a> {
    kb: &'a Kb,
    go: OnceCell<GoFrontend>,
    python: OnceCell<PythonFrontend>,
    js: OnceCell<JsFrontend>,
}

impl<'a> Frontends<'a> {
    /// Prepare to lower common sources with the supplied base declarations.
    #[must_use]
    pub fn new(kb: &'a Kb) -> Self {
        Self {
            kb,
            go: OnceCell::new(),
            python: OnceCell::new(),
            js: OnceCell::new(),
        }
    }

    /// Select the configured [`Frontend`] matching `file`, if supported.
    fn select(&self, file: &ClassifiedFile) -> Option<&dyn Frontend> {
        let go = self.go.get_or_init(|| GoFrontend::with_kb(self.kb));
        if go.accepts(file) {
            return Some(go);
        }
        let python = self.python.get_or_init(|| PythonFrontend::with_kb(self.kb));
        if python.accepts(file) {
            return Some(python);
        }
        let js = self.js.get_or_init(|| JsFrontend::with_kb(self.kb));
        if js.accepts(file) {
            return Some(js);
        }
        None
    }

    /// Lower a direct input, reporting recovered syntax errors in the second field.
    ///
    /// # Errors
    /// Returns a diagnostic for unsupported or invalid input and invalid qIR.
    pub fn lower(&self, path: &RepoPath, bytes: &[u8]) -> Result<(Module, bool), AnalysisError> {
        let origin = if is_test_path(path.as_str()) {
            Origin::Test
        } else {
            Origin::FirstParty
        };
        let file = ClassifiedFile::new(
            path.clone(),
            FileKind::from_path(path.as_str()),
            origin,
            bytes,
        );
        let symbols = Symbols::new();
        if u32::try_from(bytes.len()).is_err() {
            return Err(AnalysisError::Invariant(
                "Source exceeds representable qIR offsets".to_owned(),
            ));
        }
        let frontend = self
            .select(&file)
            .ok_or(AnalysisError::UnsupportedLanguage)?;
        let lowered = frontend.lower(&file, bytes, &symbols)?;
        Ok((lowered.module, lowered.recovered))
    }
}

fn validate(module: &Module) -> Result<(), AnalysisError> {
    for function in &module.functions {
        qlens_ir::validate(function).map_err(|errors| {
            AnalysisError::IrValidation(format!("Invalid qIR in {}: {errors:?}", module.file))
        })?;
    }
    Ok(())
}

// Symbols are process-local. Use repository-relative source coordinates even
// when adjacent modules happened to intern their path with the same symbol.
type Offsets = (u32, u32);

fn offsets(span: Span) -> Offsets {
    (span.byte_start, span.byte_end)
}

fn byte_span((start, end): Offsets) -> ByteSpan {
    ByteSpan {
        start: u64::from(start),
        end: u64::from(end),
    }
}

// Stable wire-independent tags. New instruction variants require a new tag.
// In particular, qualifying a target does not change an invocation's tag.
fn kind(inst: &Inst) -> u8 {
    match inst {
        Inst::Const(_) => 0,
        Inst::Param(_) => 1,
        Inst::This => 2,
        Inst::Load { .. } => 3,
        Inst::Store { .. } => 4,
        Inst::Index { .. } => 5,
        Inst::IndexStore { .. } => 6,
        Inst::Concat(_) => 7,
        Inst::New { .. } => 8,
        Inst::Call { .. } => 9,
        Inst::Phi(_) => 10,
        Inst::Cast { .. } => 11,
        Inst::TypeTest { .. } => 12,
        Inst::Lambda { .. } => 13,
        Inst::GlobalRef(_) => 14,
        Inst::Opaque { .. } => 15,
        Inst::Undef => 16,
        Inst::BinOp { .. } => 17,
        Inst::UnOp { .. } => 18,
        Inst::Slice { .. } => 19,
        Inst::IterNext { .. } => 20,
        Inst::TryEdge { .. } => 21,
        Inst::CatchMatch { .. } => 22,
        Inst::ExceptionValue => 23,
        Inst::Rethrow => 24,
    }
}

#[derive(Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct Declaration {
    input: [u8; 32],
    span: Offsets,
}

/// Stable identity of an instruction within one input snapshot. No source text,
/// resolved symbol or component-specific graph identifier is retained.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct InstructionHandle {
    declaration: Arc<Declaration>,
    span: Offsets,
    occurrence: u32,
    kind: u8,
}

impl InstructionHandle {
    /// Raw half-open byte range before any presentation adjustment.
    #[must_use]
    pub fn span(&self) -> ByteSpan {
        byte_span(self.span)
    }

    /// Original enclosing function or module body.
    #[must_use]
    pub fn declaration(&self) -> ByteSpan {
        byte_span(self.declaration.span)
    }

    /// Zero-based occurrence of this instruction kind at these coordinates.
    #[must_use]
    pub fn occurrence(&self) -> u32 {
        self.occurrence
    }

    /// Canonical handle for comparing independent runs over the same source.
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut id = IdInput::new();
        id.with_field_str("qlens:instruction:v1")
            .with_field_bytes(&self.declaration.input)
            .with_field_u32(self.declaration.span.0)
            .with_field_u32(self.declaration.span.1)
            .with_field_u32(self.span.0)
            .with_field_u32(self.span.1)
            .with_field_u32(u32::from(self.kind))
            .with_field_u32(self.occurrence);
        Digest::blake3_of(id.as_bytes())
    }
}

type Assets = BTreeMap<Calg, BTreeSet<SiteId>>;

/// Read-only direct observations for one module, including its unmatched
/// instructions. The caller may enrich the qIR after collection.
pub struct DirectModule {
    file: RepoPath,
    language: Language,
    input: Digest,
    instructions: Vec<InstructionHandle>,
    // Adjacent offsets bound each function's range in the dense instruction
    // arena. Keep reverse lookups sparse: only modeled calls have a wire ID.
    starts: Vec<usize>,
    matched: BTreeMap<(FuncIdx, ValueIdx), SiteId>,
    handles: BTreeMap<SiteId, InstructionHandle>,
    facts: FactBatch,
    assets: Assets,
    counts: Counts,
}

impl DirectModule {
    /// Repository-relative file name.
    #[must_use]
    pub fn file(&self) -> &RepoPath {
        &self.file
    }

    /// Source language used when resolving the original bindings.
    #[must_use]
    pub fn language(&self) -> Language {
        self.language
    }

    /// Digest of the logical input, including language, path and exact bytes.
    #[must_use]
    pub fn input_digest(&self) -> Digest {
        self.input
    }

    /// All instructions in original function and value arena order.
    #[must_use]
    pub fn instructions(&self) -> &[InstructionHandle] {
        &self.instructions
    }

    /// Locate an instruction by its indices in the original module.
    #[must_use]
    pub fn instruction(&self, function: FuncIdx, value: ValueIdx) -> Option<&InstructionHandle> {
        let start = *self.starts.get(function.index())?;
        let end = *self.starts.get(function.index() + 1)?;
        self.instructions[start..end].get(value.index())
    }

    /// Look up the public binding, including modeled arguments and alternatives.
    #[must_use]
    pub fn site(&self, function: FuncIdx, value: ValueIdx) -> Option<&Site> {
        self.facts.sites.get(self.matched.get(&(function, value))?)
    }

    /// Functions with at least one direct match, in original qIR index order.
    pub fn matched_functions(&self) -> impl Iterator<Item = FuncIdx> + '_ {
        let mut previous = None;
        self.matched
            .keys()
            .filter_map(move |&(idx, _)| (previous.replace(idx) != Some(idx)).then_some(idx))
    }

    /// Direct call sites keyed by the graph identity used at collection time.
    #[must_use]
    pub fn handles(&self) -> &BTreeMap<SiteId, InstructionHandle> {
        &self.handles
    }

    /// Recompute the graph IDs of matched calls after target qualification.
    /// Source handles remain unchanged. This inspects only matched functions
    /// and their arguments and never repeats model lookup or inference.
    ///
    /// # Errors
    /// Returns an error if an overlay moved an original call or collapsed two
    /// distinct direct observations under one site identifier.
    pub fn workspace_handles(
        &self,
        module: &Module,
        component: ComponentId,
    ) -> Result<BTreeMap<SiteId, InstructionHandle>, AnalysisError> {
        if self.file != module.file || self.language != module.language {
            return Err(AnalysisError::Invariant(format!(
                "Workspace module does not match the direct input {}",
                self.file
            )));
        }
        // An overlay may introduce unrelated SSA values or change target
        // qualification. Join by original coordinates and occurrence, never
        // by an arena index from a different module.
        let mut handles = BTreeMap::new();
        if self.handles.is_empty() {
            return Ok(handles);
        }
        let mut declarations = BTreeSet::new();
        let mut expected = BTreeMap::new();
        let mut matches = BTreeMap::new();
        for handle in self.handles.values() {
            let declaration = handle.declaration.span;
            declarations.insert(declaration);
            let key = (declaration, handle.span, handle.kind);
            expected.insert(key, (0usize, 0usize));
            matches.insert((key, handle.occurrence), handle);
        }
        // A change in multiplicity would make the same occurrence number
        // ambiguous, even if one of the candidates was originally unmodeled.
        for handle in &self.instructions {
            let key = (handle.declaration.span, handle.span, handle.kind);
            if let Some((before, _)) = expected.get_mut(&key) {
                *before += 1;
            }
        }
        for func in &module.functions {
            let declaration = offsets(func.span);
            if !declarations.contains(&declaration) {
                continue;
            }
            let mut shapes = HashMap::new();
            for (value, data) in func.values.iter_enumerated() {
                let key = (declaration, offsets(data.span), kind(&data.inst));
                let Some((_, after)) = expected.get_mut(&key) else {
                    continue;
                };
                let occurrence = u32::try_from(*after)?;
                *after += 1;
                let Some(&handle) = matches.get(&(key, occurrence)) else {
                    continue;
                };
                let (shape, ordinal) = cached_shape_and_ordinal(func, value.to_inst(), &mut shapes);
                let workspace_id = SiteId::derive_from_parts(
                    &component,
                    self.file.as_str(),
                    Some(func.site_symbol()),
                    &shape,
                    ordinal,
                );
                if handles.insert(workspace_id, handle.clone()).is_some() {
                    return Err(AnalysisError::Invariant(format!(
                        "Ambiguous workspace identity at {:?} in {}",
                        handle.span, self.file
                    )));
                }
            }
        }
        if handles.len() != self.handles.len()
            || !expected.values().all(|(before, after)| before == after)
        {
            return Err(AnalysisError::Invariant(format!(
                "Workspace changed direct instruction coordinates or multiplicity in {}",
                self.file
            )));
        }
        Ok(handles)
    }

    /// Direct calls, configurations, usages, membership links and model evidence.
    #[must_use]
    pub fn facts(&self) -> &FactBatch {
        &self.facts
    }

    /// Known algorithms and corresponding source sites for final asset creation.
    #[must_use]
    pub fn assets(&self) -> &BTreeMap<Calg, BTreeSet<SiteId>> {
        &self.assets
    }

    /// Distinct unresolved binding and model diagnostics in stable order.
    #[must_use]
    pub fn issues(&self) -> &BTreeSet<&'static str> {
        &self.counts.issues
    }

    pub(super) fn insert(
        self,
        graph: &mut FactGraph,
        assets: &mut Assets,
    ) -> Result<Counts, AnalysisError> {
        let errors = self.facts.insert(graph);
        if !errors.is_empty() {
            return Err(AnalysisError::GraphValidation(format!(
                "Invalid direct facts: {errors:?}"
            )));
        }
        for (algorithm, sites) in self.assets {
            assets.entry(algorithm).or_default().extend(sites);
        }
        Ok(self.counts)
    }
}

/// Collect one already lowered module using the same base and source that
/// supplied the frontend hints. No graph is modified by this operation.
///
/// # Errors
/// Rejects invalid qIR, inconsistent positions, ambiguous site identities,
/// and model or evidence construction errors.
pub fn collect(
    kb: &Kb,
    module: &Module,
    component: ComponentId,
    lines: &SourceLineIndex<'_>,
) -> Result<DirectModule, AnalysisError> {
    validate(module)?;
    collect_validated(kb, module, component, lines)
}

pub(super) fn collect_validated(
    kb: &Kb,
    module: &Module,
    component: ComponentId,
    lines: &SourceLineIndex<'_>,
) -> Result<DirectModule, AnalysisError> {
    let source = lines.source();
    let mut identity = IdInput::new();
    identity
        .with_field_str("qlens:direct-input:v1")
        .with_field_str(module.file.as_str())
        .with_field_str(module.language.as_str())
        .with_field_bytes(blake3::hash(source.as_bytes()).as_bytes());
    let input = Digest::blake3_of(identity.as_bytes());
    let mut instructions =
        Vec::with_capacity(module.functions.iter().map(|f| f.values.len()).sum());
    let mut starts = Vec::with_capacity(module.functions.len() + 1);
    let mut occurrences = HashMap::new();
    for function in &module.functions {
        starts.push(instructions.len());
        let span = offsets(function.span);
        if source.get(span.0 as usize..span.1 as usize).is_none() {
            return Err(AnalysisError::Invariant(format!(
                "Invalid function span {:?} in {}",
                span, module.file
            )));
        }
        let declaration = Arc::new(Declaration {
            input: input.bytes,
            span,
        });
        for data in &function.values {
            let position = offsets(data.span);
            let tag = kind(&data.inst);
            if source
                .get(position.0 as usize..position.1 as usize)
                .is_none()
            {
                return Err(AnalysisError::Invariant(format!(
                    "Invalid instruction span {:?} in {}",
                    position, module.file
                )));
            }
            let next = occurrences.entry((span, position, tag)).or_insert(0u32);
            instructions.push(InstructionHandle {
                declaration: Arc::clone(&declaration),
                span: position,
                occurrence: *next,
                kind: tag,
            });
            *next = next.checked_add(1).ok_or_else(|| {
                AnalysisError::Invariant("Instruction occurrence overflow".to_owned())
            })?;
        }
    }
    starts.push(instructions.len());
    drop(occurrences);
    let mut assets = BTreeMap::new();
    let mut matched = BTreeMap::new();
    let (facts, counts) =
        inventory::collect(kb, module, component, lines, &mut assets, &mut matched)?;
    let mut handles = BTreeMap::new();
    for (&(function, value), &id) in &matched {
        let handle = &instructions[starts[function.index()] + value.index()];
        if handles.insert(id, handle.clone()).is_some() {
            return Err(AnalysisError::Invariant(format!(
                "Ambiguous direct site {id} in {}",
                module.file
            )));
        }
    }
    Ok(DirectModule {
        file: module.file.clone(),
        language: module.language,
        input,
        instructions,
        starts,
        matched,
        handles,
        facts,
        assets,
        counts,
    })
}
