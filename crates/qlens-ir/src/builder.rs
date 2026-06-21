// Breadcrumb: crates/qlens-ir/src/builder.rs — Braun et al. (CC 2013) SSA builder for qIR functions.
//! Braun et al. (CC 2013) SSA builder for `qIR` functions.
//!
//! Implements direct AST-to-SSA construction (`write_var` / `read_var` /
//! `seal_block`) with on-demand trivial-phi elimination.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

use qlens_core::{Span, Symbol, Symbols};
use serde::{Deserialize, Serialize};

use crate::ir::{
    Block, BlockIdx, ConditionalTag, FuncAttrs, Function, IndexVec, Inst, InstData, InstIdx,
    IrError, LocalBinding, Param, QualifiedName, SwitchCase, Terminator, TypeRef, ValueIdx,
};
use crate::validate::validate;

/// Maximum distinct write blocks tracked per variable for `Multi` write-free dominator jumps.
const MAX_TRACKED_WRITE_BLOCKS: usize = 32;

/// Maximum Cooper-Harvey-Kennedy passes when reconciling dominator metadata across closed loops.
const MAX_DOM_RECONCILE_PASSES: usize = 16;

/// Incremental dominator tree metadata for a sealed CFG block using skew-binary jump pointers.
#[derive(Copy, Clone, Debug)]
struct DomNode {
    /// Immediate dominator within this block's sealed root component (`u32::MAX` at a component root).
    parent: u32,
    /// Skew-binary ancestor skip pointer (`u32::MAX` at a component root).
    jump: u32,
    /// Depth from this block's component root (`0` at a component root).
    depth: u32,
    /// Root block index of this dominator component (`u32::MAX` when uninitialized).
    root: u32,
}

impl Default for DomNode {
    fn default() -> Self {
        Self {
            parent: u32::MAX,
            jump: u32::MAX,
            depth: 0,
            root: u32::MAX,
        }
    }
}

/// Compact per-variable write tracking to short-circuit dominated reads without CFG walking.
#[derive(Clone, Debug)]
enum VarWriteState {
    /// Observed a `read_var` before any `write_var`; must walk CFG predecessors normally.
    ReadUnwritten,
    /// Written exclusively in a single basic block without prior unwritten reads.
    Single {
        /// Sole defining basic block.
        block: BlockIdx,
        /// Latest canonical value written to `var` in `block`.
        value: ValueIdx,
    },
    /// Written in multiple basic blocks without prior unwritten reads.
    Multi {
        /// Distinct blocks containing writes (empty/ignored once `capped` is set).
        blocks: Vec<BlockIdx>,
        /// Set once distinct write blocks exceed [`MAX_TRACKED_WRITE_BLOCKS`].
        capped: bool,
    },
}

/// Suspended predecessor walk for a join. Uniform inputs normally need no operand allocation.
struct PendingPhi {
    block: BlockIdx,
    phi: ValueIdx,
    next_pred: usize,
    trail_start: usize,
    same: Option<ValueIdx>,
    operands: Option<Vec<(BlockIdx, ValueIdx)>>,
}

impl PendingPhi {
    fn record_operand(&mut self, preds: &[BlockIdx], op: ValueIdx) {
        let index = self.next_pred;
        self.next_pred += 1;
        if let Some(operands) = self.operands.as_mut() {
            operands.push((preds[index], op));
        } else if let Some(first) = self.same {
            if first != op {
                let mut operands = Vec::with_capacity(preds.len());
                operands.extend(preds[..index].iter().map(|&pred| (pred, first)));
                operands.push((preds[index], op));
                self.operands = Some(operands);
            }
        } else {
            self.same = Some(op);
        }
    }
}

/// Stable source-variable key passed to [`FunctionBuilder::write_var`] and
/// [`FunctionBuilder::read_var`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VarKey(pub u32);

impl VarKey {
    /// Constructs a variable key from a raw `u32` identifier.
    #[must_use]
    #[inline]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// Returns the raw `u32` identifier wrapped by this key.
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for VarKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "var{}", self.0)
    }
}

impl From<u32> for VarKey {
    #[inline]
    fn from(id: u32) -> Self {
        Self(id)
    }
}

impl From<usize> for VarKey {
    /// Converts a `usize` slot index into a [`VarKey`].
    ///
    /// # Panics
    ///
    /// Panics if `id` exceeds `u32::MAX as usize`.
    #[inline]
    fn from(id: usize) -> Self {
        Self(u32::try_from(id).expect("VarKey overflowed u32"))
    }
}

impl From<Symbol> for VarKey {
    #[inline]
    fn from(sym: Symbol) -> Self {
        Self(sym.into_inner().get())
    }
}

/// Incremental SSA builder for constructing a validated [`Function`].
#[derive(Debug)]
pub struct FunctionBuilder<'a> {
    func: Function,
    symbols: Option<&'a Symbols>,
    current_block: Option<BlockIdx>,
    default_conditional: Option<u32>,
    current_def: HashMap<VarKey, HashMap<BlockIdx, ValueIdx>>,
    var_writes: HashMap<VarKey, VarWriteState>,
    has_post_term_write: bool,
    incomplete_phis: BTreeMap<BlockIdx, Vec<(VarKey, ValueIdx)>>,
    sealed_blocks: HashSet<BlockIdx>,
    terminated_unsealed: BTreeSet<BlockIdx>,
    dom_nodes: Vec<DomNode>,
    pending_dom_blocks: Vec<BlockIdx>,
    pending_dom_region_start: Option<u32>,
    dom_non_convergent: Option<(usize, usize)>,
    trivial_aliases: HashMap<ValueIdx, ValueIdx>,
    live_phis: BTreeMap<ValueIdx, BlockIdx>,
    // Reverse operand index: only actual phi users need revisiting after an alias changes.
    phi_users: BTreeMap<ValueIdx, BTreeSet<ValueIdx>>,
    // Active placeholder phis in `populate_phi_operands`, paired with whether another lookup observed them.
    active_phi_refs: Vec<(ValueIdx, bool)>,
    // O(1) lookup table from active placeholder Phi `ValueIdx` to its stack slot in `active_phi_refs`.
    active_phi_index: HashMap<ValueIdx, usize>,
    // Reclaimed dead placeholder Phi slots available for reuse by `alloc_value`.
    free_value_slots: Vec<ValueIdx>,
    // Registered non-synthetic source local variable metadata (`VarKey -> (name, scope_span)`).
    registered_local_vars: HashMap<VarKey, (String, Span)>,
    // User-written `(VarKey, ValueIdx)` assignments recorded during lowering.
    recorded_local_bindings: Vec<(VarKey, ValueIdx)>,
}

impl FunctionBuilder<'static> {
    /// Starts building a new [`Function`] without an attached [`Symbols`] table.
    #[must_use]
    pub fn new(name: impl Into<QualifiedName>, span: Span) -> Self {
        Self::new_inner(name.into(), span, None)
    }
}

impl<'a> FunctionBuilder<'a> {
    /// Starts building a new [`Function`] with an attached [`Symbols`] table.
    #[must_use]
    pub fn with_symbols(name: impl Into<QualifiedName>, span: Span, symbols: &'a Symbols) -> Self {
        Self::new_inner(name.into(), span, Some(symbols))
    }

    fn new_inner(name: QualifiedName, span: Span, symbols: Option<&'a Symbols>) -> Self {
        Self {
            func: Function {
                name,
                params: Vec::new(),
                blocks: IndexVec::new(),
                values: IndexVec::new(),
                span,
                attrs: FuncAttrs::default(),
                local_bindings: Vec::new(),
                conditionals: Vec::new(),
            },
            symbols,
            current_block: None,
            default_conditional: None,
            current_def: HashMap::new(),
            var_writes: HashMap::new(),
            has_post_term_write: false,
            incomplete_phis: BTreeMap::new(),
            sealed_blocks: HashSet::new(),
            terminated_unsealed: BTreeSet::new(),
            dom_nodes: Vec::new(),
            pending_dom_blocks: Vec::new(),
            pending_dom_region_start: None,
            dom_non_convergent: None,
            trivial_aliases: HashMap::new(),
            live_phis: BTreeMap::new(),
            phi_users: BTreeMap::new(),
            active_phi_refs: Vec::new(),
            active_phi_index: HashMap::new(),
            free_value_slots: Vec::new(),
            registered_local_vars: HashMap::new(),
            recorded_local_bindings: Vec::new(),
        }
    }

    /// Returns the source span covering the function being built.
    #[must_use]
    pub const fn span(&self) -> Span {
        self.func.span
    }

    /// Registers lexical source variable metadata (`name`, `scope_span`) for `var`, ignoring
    /// empty names.
    pub fn register_local_var(&mut self, var: VarKey, name: impl Into<String>, scope_span: Span) {
        let name = name.into();
        if name.is_empty() || name.starts_with("__") {
            return;
        }
        self.registered_local_vars
            .entry(var)
            .or_insert((name, scope_span));
    }

    /// Returns the optional interner reference attached to this builder.
    #[must_use]
    pub const fn symbols(&self) -> Option<&'a Symbols> {
        self.symbols
    }

    /// Overwrites the attributes recorded on the built [`Function`].
    pub fn set_attrs(&mut self, attrs: FuncAttrs) {
        self.func.attrs = attrs;
    }

    /// Returns a mutable reference to the attributes on the [`Function`] being built.
    pub fn attrs_mut(&mut self) -> &mut FuncAttrs {
        &mut self.func.attrs
    }

    /// Sets the ordered formal generic type parameter names on the built [`Function`].
    pub fn set_type_params(&mut self, type_params: Vec<String>) {
        self.func.attrs.type_params = type_params;
    }

    /// Interns `tag` into [`Function::conditionals`], reusing any equal existing entry.
    ///
    /// # Panics
    ///
    /// Panics if the function records more than `u32::MAX` distinct conditional tags.
    fn intern_conditional(&mut self, tag: Option<ConditionalTag>) -> Option<u32> {
        let tag = tag?;
        if let Some(pos) = self.func.conditionals.iter().position(|t| t == &tag) {
            return Some(u32::try_from(pos).expect("conditional table overflowed u32"));
        }
        let idx =
            u32::try_from(self.func.conditionals.len()).expect("conditional table overflowed u32");
        self.func.conditionals.push(tag);
        Some(idx)
    }

    /// Sets a default [`ConditionalTag`] attached to subsequent instructions emitted via
    /// [`FunctionBuilder::emit`], deduplicating tags in [`Function::conditionals`].
    pub fn set_conditional(&mut self, conditional: Option<ConditionalTag>) {
        self.default_conditional = self.intern_conditional(conditional);
    }

    /// Returns the entry block `b0`, creating it if the function has no blocks yet.
    pub fn entry_block(&mut self) -> BlockIdx {
        if self.func.blocks.is_empty() {
            self.new_block()
        } else {
            BlockIdx::from_raw(0)
        }
    }

    /// Appends a formal parameter declaration and emits an `Inst::Param(i)` into the active
    /// block (or entry block `b0`, creating `b0` and selecting it if no blocks exist yet).
    ///
    /// # Panics
    ///
    /// Panics if the total parameter count overflows `u32::MAX`.
    pub fn add_param(
        &mut self,
        name: impl Into<String>,
        ty: Option<TypeRef>,
        span: Span,
    ) -> ValueIdx {
        let param_idx = self.add_param_decl(Param {
            name: name.into(),
            ty,
            span,
        });
        let had_active = self.current_block.is_some();
        let target = if let Some(b) = self.current_block {
            b
        } else if !self.func.blocks.is_empty() {
            BlockIdx::from_raw(0)
        } else {
            let b0 = self.new_block();
            self.switch_to(b0);
            b0
        };
        let prev = self.current_block;
        self.current_block = Some(target);
        let val = self.emit(Inst::Param(param_idx), span);
        if had_active {
            self.current_block = prev;
        }
        val
    }

    /// Appends a formal parameter declaration without emitting an `Inst::Param` instruction,
    /// returning its 0-based parameter index.
    ///
    /// # Panics
    ///
    /// Panics if the total parameter count overflows `u32::MAX`.
    pub fn add_param_decl(&mut self, param: Param) -> u32 {
        let idx = u32::try_from(self.func.params.len()).expect("parameter count overflowed u32");
        self.func.params.push(param);
        idx
    }

    /// Allocates a new basic block initialized with [`Terminator::None`] and returns its index.
    pub fn new_block(&mut self) -> BlockIdx {
        self.dom_nodes.push(DomNode::default());
        self.func.blocks.push(Block::default())
    }

    /// Returns the number of basic blocks allocated so far in this function.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.func.blocks.len()
    }

    /// Returns the currently selected basic block, if any.
    #[must_use]
    pub const fn current_block(&self) -> Option<BlockIdx> {
        self.current_block
    }

    /// Reports whether the currently active basic block already has a non-`None` terminator.
    #[must_use]
    pub fn is_current_block_terminated(&self) -> bool {
        self.current_block
            .is_some_and(|b| !matches!(self.func.blocks[b].terminator, Terminator::None))
    }

    /// Reports whether a block has any incoming CFG edges recorded so far.
    ///
    /// # Panics
    ///
    /// Panics if `block` is outside this function.
    #[must_use]
    pub fn has_predecessors(&self, block: BlockIdx) -> bool {
        !self.func.blocks[block].preds.is_empty()
    }

    /// Switches emission focus to `b`.
    ///
    /// # Panics
    ///
    /// Panics if `b` is out of bounds for this function.
    pub fn switch_to(&mut self, b: BlockIdx) {
        assert!(
            b.index() < self.func.blocks.len(),
            "block {b} does not exist in function"
        );
        self.current_block = Some(b);
    }

    /// Emits `inst` into the active block with source location `span` and returns its [`ValueIdx`].
    ///
    /// If `inst` is [`Inst::Phi`], it is inserted at the end of the leading phi prefix of the
    /// current block; all other instructions are appended to the end of the block.
    ///
    /// # Panics
    ///
    /// Panics if no active block has been selected with [`FunctionBuilder::switch_to`].
    pub fn emit(&mut self, inst: Inst, span: Span) -> ValueIdx {
        let conditional = self.default_conditional;
        self.emit_with_conditional_id(inst, span, conditional)
    }

    /// Emits `inst` into the active block with an explicit [`ConditionalTag`], deduplicating
    /// the tag inside [`Function::conditionals`].
    ///
    /// # Panics
    ///
    /// Panics if no active block has been selected with [`FunctionBuilder::switch_to`].
    pub fn emit_conditional(
        &mut self,
        inst: Inst,
        span: Span,
        conditional: Option<ConditionalTag>,
    ) -> ValueIdx {
        let cond_id = self.intern_conditional(conditional);
        self.emit_with_conditional_id(inst, span, cond_id)
    }

    /// Emits `inst` with an already-interned conditional table index.
    fn emit_with_conditional_id(
        &mut self,
        inst: Inst,
        span: Span,
        conditional: Option<u32>,
    ) -> ValueIdx {
        let block = self
            .current_block
            .expect("FunctionBuilder::emit called before switch_to");
        let is_phi = matches!(inst, Inst::Phi(_));
        let val = self.alloc_value(inst, span, conditional);
        if is_phi {
            self.insert_phi_in_block(block, val.to_inst());
        } else {
            self.func.blocks[block].insts.push(val.to_inst());
        }
        val
    }

    /// Sets the [`Terminator`] for the active block and updates predecessor lists of successor
    /// blocks.
    ///
    /// # Panics
    ///
    /// Panics if no active block is selected or if any successor [`BlockIdx`] is out of bounds.
    pub fn terminate(&mut self, terminator: Terminator) {
        let from = self
            .current_block
            .expect("FunctionBuilder::terminate called before switch_to");
        let succs = terminator.successors();
        if !matches!(terminator, Terminator::None) && !self.sealed_blocks.contains(&from) {
            self.terminated_unsealed.insert(from);
        }
        self.func.blocks[from].terminator = terminator;
        for succ in succs {
            self.add_pred(succ, from);
        }
    }

    /// Records `pred` as a CFG predecessor of `block` if not already present.
    ///
    /// # Panics
    ///
    /// Panics if either `block` or `pred` is out of bounds.
    pub fn add_pred(&mut self, block: BlockIdx, pred: BlockIdx) {
        assert!(
            pred.index() < self.func.blocks.len(),
            "predecessor block {pred} does not exist"
        );
        let preds = &mut self.func.blocks[block].preds;
        if !preds.contains(&pred) {
            preds.push(pred);
        }
    }

    /// Terminates the active block with [`Terminator::Jump`].
    ///
    /// # Panics
    ///
    /// Panics if no active block is selected or if `target` is out of bounds.
    pub fn jump(&mut self, target: BlockIdx) {
        self.terminate(Terminator::Jump(target));
    }

    /// Terminates the active block with [`Terminator::Branch`].
    ///
    /// # Panics
    ///
    /// Panics if no active block is selected or if `then` or `els` is out of bounds.
    pub fn branch(
        &mut self,
        cond: ValueIdx,
        cond_span: Option<Span>,
        then: BlockIdx,
        els: BlockIdx,
    ) {
        self.terminate(Terminator::Branch {
            cond,
            cond_span,
            then,
            els,
        });
    }

    /// Terminates the active block with [`Terminator::Switch`].
    ///
    /// # Panics
    ///
    /// Panics if no active block is selected or if any target block is out of bounds.
    pub fn switch(
        &mut self,
        scrutinee: ValueIdx,
        scrutinee_span: Option<Span>,
        cases: Vec<SwitchCase>,
        default: BlockIdx,
    ) {
        self.terminate(Terminator::Switch {
            scrutinee,
            scrutinee_span,
            cases,
            default,
        });
    }

    /// Terminates the active block with [`Terminator::Return`].
    ///
    /// # Panics
    ///
    /// Panics if no active block is selected.
    pub fn ret(&mut self, value: Option<ValueIdx>) {
        self.terminate(Terminator::Return(value));
    }

    /// Terminates the active block with [`Terminator::Throw`].
    ///
    /// # Panics
    ///
    /// Panics if no active block is selected.
    pub fn throw(&mut self, value: ValueIdx) {
        self.terminate(Terminator::Throw(value));
    }

    /// Terminates the active block with [`Terminator::Unreachable`].
    ///
    /// # Panics
    ///
    /// Panics if no active block is selected.
    pub fn unreachable(&mut self) {
        self.terminate(Terminator::Unreachable);
    }

    /// Records `value` as the current SSA definition of `var` at the end of `block`.
    pub fn write_var(&mut self, var: VarKey, block: BlockIdx, value: ValueIdx) {
        let canonical = self.resolve_alias(value);
        self.write_var_internal(var, block, canonical, true);
    }

    fn write_var_internal(
        &mut self,
        var: VarKey,
        block: BlockIdx,
        canonical: ValueIdx,
        user_write: bool,
    ) {
        if user_write {
            if self.registered_local_vars.contains_key(&var) {
                self.recorded_local_bindings.push((var, canonical));
            }
            if !matches!(self.func.blocks[block].terminator, Terminator::None) {
                self.has_post_term_write = true;
            }
            match self.var_writes.get_mut(&var) {
                None => {
                    self.var_writes.insert(
                        var,
                        VarWriteState::Single {
                            block,
                            value: canonical,
                        },
                    );
                }
                Some(VarWriteState::ReadUnwritten) => {}
                Some(entry @ VarWriteState::Single { .. }) => {
                    let VarWriteState::Single {
                        block: b0,
                        value: v0,
                    } = entry
                    else {
                        unreachable!();
                    };
                    if *b0 == block {
                        *v0 = canonical;
                    } else {
                        let prev_block = *b0;
                        *entry = VarWriteState::Multi {
                            blocks: vec![prev_block, block],
                            capped: false,
                        };
                    }
                }
                Some(VarWriteState::Multi { blocks, capped }) => {
                    if !*capped && !blocks.contains(&block) {
                        if blocks.len() < MAX_TRACKED_WRITE_BLOCKS {
                            blocks.push(block);
                        } else {
                            *capped = true;
                            blocks.clear();
                        }
                    }
                }
            }
        }
        self.current_def
            .entry(var)
            .or_default()
            .insert(block, canonical);
    }

    /// Looks up the active SSA definition of `var` in `block`, searching predecessors and
    /// inserting minimal `Phi` nodes on demand when `block` is sealed or unsealed.
    ///
    /// # Panics
    ///
    /// Panics if `block` is out of bounds for this function.
    pub fn read_var(&mut self, var: VarKey, block: BlockIdx) -> ValueIdx {
        assert!(
            block.index() < self.func.blocks.len(),
            "block {block} does not exist in function"
        );
        if let Some(&val) = self.current_def.get(&var).and_then(|m| m.get(&block)) {
            return self.resolve_alias(val);
        }
        if !self.has_post_term_write
            && self.terminated_unsealed.is_empty()
            && self.sealed_blocks.contains(&block)
            && self.dom_nodes[block.index()].root != u32::MAX
        {
            match self.var_writes.get(&var) {
                Some(VarWriteState::Single {
                    block: def_b,
                    value: def_v,
                }) => {
                    let def_b = *def_b;
                    let def_v = *def_v;
                    if self.sealed_blocks.contains(&def_b) && self.dom_dominates(def_b, block) {
                        return self.resolve_alias(def_v);
                    }
                }
                Some(VarWriteState::Multi {
                    blocks,
                    capped: false,
                }) => {
                    if let Some(anc) = self.find_highest_write_free_dominator(block, blocks) {
                        if let Some(&val) = self.current_def.get(&var).and_then(|m| m.get(&anc)) {
                            return self.resolve_alias(val);
                        }
                        if anc != block {
                            return self.read_var_inner(var, anc);
                        }
                    }
                }
                None => {
                    self.var_writes.insert(var, VarWriteState::ReadUnwritten);
                }
                _ => {}
            }
        } else {
            self.var_writes
                .entry(var)
                .or_insert(VarWriteState::ReadUnwritten);
        }
        self.read_var_inner(var, block)
    }

    /// Marks `b` as sealed (no further predecessors will be added) and resolves all incomplete
    /// `Phi` nodes waiting on `b`, removing any trivial `Phi`s created during sealing.
    ///
    /// Calling `seal_block` multiple times on the same block is idempotent.
    pub fn seal_block(&mut self, b: BlockIdx) {
        if !self.sealed_blocks.insert(b) {
            return;
        }
        self.terminated_unsealed.remove(&b);
        self.record_dom_on_seal(b);
        if self.terminated_unsealed.is_empty() && !self.pending_dom_blocks.is_empty() {
            self.reconcile_pending_dom_region();
        }
        if let Some(pending) = self.incomplete_phis.remove(&b) {
            for (var, phi) in pending {
                let phi = self.resolve_alias(phi);
                if matches!(
                    self.func.values.get(phi).map(|v| &v.inst),
                    Some(Inst::Phi(_))
                ) {
                    let count = self.func.blocks[b].preds.len();
                    let mut operands = Vec::with_capacity(count);
                    for index in 0..count {
                        let pred = self.func.blocks[b].preds[index];
                        operands.push((pred, self.read_var_inner(var, pred)));
                    }
                    self.set_phi_operands(phi, operands);
                    self.try_remove_trivial_phi(phi);
                }
            }
        }
    }

    /// Finalizes a function with forward jump targets. Statements after a terminator can
    /// acquire an incoming edge later, including a jump into a nested structured statement.
    /// Once every edge is known, remove instructions and phi inputs on disconnected paths.
    ///
    /// # Errors
    ///
    /// Returns the same SSA construction and validation errors as [`Self::finish`].
    pub fn finish_reachable(self) -> Result<Function, IrError> {
        self.finish_reachable_with_remap().map(|(func, _)| func)
    }

    /// Removes unreachable blocks and finalizes SSA construction, returning the finalized
    /// [`Function`] along with the `old_value -> new_value` remap produced by alias resolution
    /// and value compaction.
    ///
    /// # Errors
    ///
    /// Returns the same SSA construction and validation errors as [`Self::finish`].
    pub fn finish_reachable_with_remap(
        mut self,
    ) -> Result<(Function, Vec<Option<ValueIdx>>), IrError> {
        let mut reachable = vec![false; self.func.blocks.len()];
        if reachable.is_empty() {
            return self.finish_with_remap();
        }
        let mut pending = vec![BlockIdx::from_raw(0)];
        while let Some(block) = pending.pop() {
            if !reachable[block.index()] {
                reachable[block.index()] = true;
                pending.extend(self.func.blocks[block].terminator.successors());
            }
        }
        for (index, block) in self.func.blocks.iter_mut().enumerate() {
            if reachable[index] {
                block.preds.retain(|pred| reachable[pred.index()]);
                for inst in &block.insts {
                    let Inst::Phi(inputs) = &mut self.func.values[inst.to_value()].inst else {
                        break;
                    };
                    inputs.retain(|(pred, _)| reachable[pred.index()]);
                }
            } else {
                block.preds.clear();
                block.terminator = Terminator::Unreachable;
                block.insts.clear();
            }
        }
        self.finish_with_remap()
    }

    /// Finalizes SSA construction and validates the resulting [`Function`].
    ///
    /// # Errors
    ///
    /// Returns [`IrError::UnsealedBlock`] if any block still holds unresolved incomplete phis, or
    /// the first [`IrError`] reported by [`crate::validate()`].
    pub fn finish(self) -> Result<Function, IrError> {
        self.finish_with_remap().map(|(func, _)| func)
    }

    /// Finalizes SSA construction and validates the resulting [`Function`], returning the
    /// `old_value -> new_value` remap covering both alias resolution and value compaction.
    ///
    /// # Errors
    ///
    /// Returns [`IrError::UnsealedBlock`] if any block still holds unresolved incomplete phis, or
    /// the first [`IrError`] reported by [`crate::validate()`].
    pub fn finish_with_remap(mut self) -> Result<(Function, Vec<Option<ValueIdx>>), IrError> {
        if let Some(&block) = self.incomplete_phis.keys().next() {
            return Err(IrError::UnsealedBlock { block });
        }
        if let Some((block_count, passes)) = self.dom_non_convergent {
            return Err(IrError::DominatorsDidNotConverge {
                block_count,
                passes,
            });
        }

        let original_len = self.func.values.len();
        if !self.free_value_slots.is_empty() {
            let free_set: HashSet<ValueIdx> = self.free_value_slots.drain(..).collect();
            while !self.func.values.is_empty() {
                let last_idx = ValueIdx::new(self.func.values.len() - 1);
                if free_set.contains(&last_idx) {
                    let _ = self.func.values.pop();
                } else {
                    break;
                }
            }
        }

        self.normalize_aliases();

        if !self.recorded_local_bindings.is_empty() {
            let mut seen_bindings: HashSet<(u32, ValueIdx)> = HashSet::new();
            let mut local_bindings = Vec::new();
            let recorded = std::mem::take(&mut self.recorded_local_bindings);
            for (var, raw_val) in recorded {
                let Some((name, scope_span)) = self.registered_local_vars.get(&var) else {
                    continue;
                };
                let value = self.resolve_alias(raw_val);
                if value.index() >= self.func.values.len() {
                    continue;
                }
                if seen_bindings.insert((var.0, value)) {
                    local_bindings.push(LocalBinding {
                        var: var.0,
                        name: name.clone(),
                        value,
                        scope_span: *scope_span,
                    });
                }
            }
            self.func.local_bindings = local_bindings;
        }

        let old_to_new = self.compact_values()?;
        let remap = (0..original_len)
            .map(|i| {
                let resolved = self.resolve_alias(ValueIdx::new(i));
                old_to_new.get(resolved.index()).copied().flatten()
            })
            .collect();

        if let Err(errors) = validate(&self.func) {
            if let Some(first) = errors.into_iter().next() {
                return Err(first);
            }
        }
        Ok((self.func, remap))
    }

    /// Compacts [`Function::values`] so placed instructions form a dense 1-to-1 bijection with
    /// `0..values.len()`, rejecting any live operand pointing to an unplaced slot.
    fn compact_values(&mut self) -> Result<Vec<Option<ValueIdx>>, IrError> {
        let total = self.func.values.len();
        let mut placed = vec![false; total];
        for block in &self.func.blocks {
            for &inst_idx in &block.insts {
                if inst_idx.index() < total {
                    placed[inst_idx.index()] = true;
                }
            }
        }

        let mut old_to_new: Vec<Option<ValueIdx>> = vec![None; total];
        let mut next_raw = 0usize;
        for (old_idx, &is_placed) in placed.iter().enumerate() {
            if is_placed {
                old_to_new[old_idx] = Some(ValueIdx::new(next_raw));
                next_raw += 1;
            }
        }

        // Verify no live instruction or terminator still references an unplaced in-bounds slot.
        let mut unplaced_ref: Option<ValueIdx> = None;
        for block in &self.func.blocks {
            for &inst_idx in &block.insts {
                if inst_idx.index() >= total {
                    continue;
                }
                self.func.values[inst_idx.to_value()]
                    .inst
                    .visit_operands(|v| {
                        if unplaced_ref.is_none()
                            && v.index() < total
                            && old_to_new[v.index()].is_none()
                        {
                            unplaced_ref = Some(v);
                        }
                    });
                if let Some(value) = unplaced_ref {
                    return Err(IrError::UnplacedValue { value });
                }
            }
            for v in block.terminator.operands() {
                if v.index() < total && old_to_new[v.index()].is_none() {
                    return Err(IrError::UnplacedValue { value: v });
                }
            }
        }

        if next_raw == total {
            return Ok(old_to_new);
        }

        let old_values = std::mem::take(&mut self.func.values);
        let mut new_values = IndexVec::with_capacity(next_raw);
        for (old_idx, data) in old_values.into_iter().enumerate() {
            if old_to_new[old_idx].is_some() {
                let mut data = data;
                data.inst.visit_operands_mut(|v| {
                    if let Some(mapped) = old_to_new.get(v.index()).copied().flatten() {
                        *v = mapped;
                    }
                });
                new_values.push(data);
            }
        }
        self.func.values = new_values;

        for block in &mut self.func.blocks {
            for inst_idx in &mut block.insts {
                if let Some(mapped) = old_to_new.get(inst_idx.index()).copied().flatten() {
                    *inst_idx = mapped.to_inst();
                }
            }
            block.terminator.visit_operands_mut(|v| {
                if let Some(mapped) = old_to_new.get(v.index()).copied().flatten() {
                    *v = mapped;
                }
            });
        }

        let api_call_only = std::mem::take(&mut self.func.attrs.api_call_only_vals);
        self.func.attrs.api_call_only_vals = api_call_only
            .into_iter()
            .filter_map(|v| old_to_new.get(v.index()).copied().flatten())
            .collect();

        let bindings = std::mem::take(&mut self.func.local_bindings);
        self.func.local_bindings = bindings
            .into_iter()
            .filter_map(|mut binding| {
                let mapped = old_to_new.get(binding.value.index()).copied().flatten()?;
                binding.value = mapped;
                Some(binding)
            })
            .collect();

        Ok(old_to_new)
    }

    fn alloc_value(&mut self, inst: Inst, span: Span, conditional: Option<u32>) -> ValueIdx {
        let value = if let Some(slot) = self.free_value_slots.pop() {
            self.func.values[slot] = InstData {
                inst,
                span,
                conditional,
            };
            slot
        } else {
            self.func.values.push(InstData {
                inst,
                span,
                conditional,
            })
        };
        if let Inst::Phi(ops) = &self.func.values[value].inst {
            self.set_phi_operands(value, ops.clone());
        }
        value
    }

    fn insert_phi_in_block(&mut self, block: BlockIdx, phi_inst: InstIdx) {
        self.live_phis.insert(phi_inst.to_value(), block);
        let insts = &mut self.func.blocks[block].insts;
        let insert_at = insts
            .iter()
            .position(|&idx| !matches!(self.func.values[idx.to_value()].inst, Inst::Phi(_)))
            .unwrap_or(insts.len());
        insts.insert(insert_at, phi_inst);
    }

    fn insert_after_phis(&mut self, block: BlockIdx, inst: InstIdx) {
        let insts = &mut self.func.blocks[block].insts;
        let insert_at = insts
            .iter()
            .position(|&idx| !matches!(self.func.values[idx.to_value()].inst, Inst::Phi(_)))
            .unwrap_or(insts.len());
        insts.insert(insert_at, inst);
    }

    fn resolve_alias(&self, mut val: ValueIdx) -> ValueIdx {
        let mut steps = 0usize;
        while let Some(&next) = self.trivial_aliases.get(&val) {
            if next == val || steps >= self.func.values.len() {
                break;
            }
            val = next;
            steps += 1;
        }
        val
    }

    fn mark_active_phi_ref(&mut self, value: ValueIdx) {
        if let Some(&idx) = self.active_phi_index.get(&value) {
            self.active_phi_refs[idx].1 = true;
        }
    }

    /// Resolves incoming definitions in predecessor order. Each join reserves its phi before
    /// descending, so back edges can refer to it while the pending work lives on the heap.
    fn read_var_inner(&mut self, var: VarKey, mut cur: BlockIdx) -> ValueIdx {
        let mut pending: Vec<PendingPhi> = Vec::new();
        let mut trail = Vec::new();
        let mut trail_start = 0;
        let mut visiting = HashSet::new();

        'predecessor: loop {
            let mut value = loop {
                if let Some(&val) = self.current_def.get(&var).and_then(|m| m.get(&cur)) {
                    break self.resolve_alias(val);
                }
                if !self.sealed_blocks.contains(&cur) {
                    let phi = self.alloc_value(Inst::Phi(Vec::new()), self.func.span, None);
                    self.insert_phi_in_block(cur, phi.to_inst());
                    self.incomplete_phis
                        .entry(cur)
                        .or_default()
                        .push((var, phi));
                    self.write_var_internal(var, cur, phi, false);
                    break phi;
                }
                match self.func.blocks[cur].preds.len() {
                    0 => {}
                    1 if visiting.insert(cur) => {
                        trail.push(cur);
                        cur = self.func.blocks[cur].preds[0];
                        continue;
                    }
                    1 => {}
                    _ => {
                        let phi = self.alloc_value(Inst::Phi(Vec::new()), self.func.span, None);
                        self.active_phi_index
                            .insert(phi, self.active_phi_refs.len());
                        self.active_phi_refs.push((phi, false));
                        self.write_var_internal(var, cur, phi, false);
                        pending.push(PendingPhi {
                            block: cur,
                            phi,
                            next_pred: 0,
                            trail_start,
                            same: None,
                            operands: None,
                        });
                        trail_start = trail.len();
                        visiting.clear();
                        cur = self.func.blocks[cur].preds[0];
                        continue;
                    }
                }
                // No definition in a predecessor-free block or a single-predecessor cycle.
                let undef = self.emit_undef_in(cur);
                self.write_var_internal(var, cur, undef, false);
                break undef;
            };

            loop {
                if !self.active_phi_index.is_empty() {
                    self.mark_active_phi_ref(value);
                }
                for block in trail.drain(trail_start..) {
                    self.write_var_internal(var, block, value, false);
                }
                let Some(frame) = pending.last_mut() else {
                    return value;
                };
                let preds = &self.func.blocks[frame.block].preds;
                frame.record_operand(preds, value);
                if let Some(&next) = preds.get(frame.next_pred) {
                    cur = next;
                    trail_start = trail.len();
                    visiting.clear();
                    continue 'predecessor;
                }

                let frame = pending.pop().expect("pending join");
                trail_start = frame.trail_start;
                let block = frame.block;
                value = self.finish_phi_read(frame);
                self.write_var_internal(var, block, value, false);
            }
        }
    }

    fn emit_undef_in(&mut self, block: BlockIdx) -> ValueIdx {
        let val = self.alloc_value(Inst::Undef, self.func.span, None);
        self.insert_after_phis(block, val.to_inst());
        val
    }

    /// Materializes a completed join or reclaims its speculative result for a uniform input.
    fn finish_phi_read(&mut self, frame: PendingPhi) -> ValueIdx {
        let PendingPhi {
            block,
            phi,
            same,
            operands,
            ..
        } = frame;
        let popped = self.active_phi_refs.pop();
        debug_assert!(matches!(popped, Some((p, _)) if p == phi));
        self.active_phi_index.remove(&phi);
        if let Some(ops) = operands {
            self.insert_phi_in_block(block, phi.to_inst());
            self.set_phi_operands(phi, ops);
            return self.try_remove_trivial_phi(phi);
        }
        let was_referenced = popped.is_some_and(|(_, used)| used);

        let replacement = match same {
            Some(v) => {
                let r = self.resolve_alias(v);
                if r == phi {
                    self.emit_undef_in(block)
                } else {
                    r
                }
            }
            None => self.emit_undef_in(block),
        };
        if !was_referenced && !self.phi_users.contains_key(&phi) {
            if phi.index() + 1 == self.func.values.len() {
                let _ = self.func.values.pop();
            } else {
                self.func.values[phi].inst = Inst::Phi(Vec::new());
                self.free_value_slots.push(phi);
            }
        } else {
            self.trivial_aliases.insert(phi, replacement);
            self.replace_phi_uses_in_dependents(phi, replacement);
        }
        self.resolve_alias(replacement)
    }

    /// Propagates aliases in depth-first order using the reverse index of live phi uses.
    fn replace_phi_uses_in_dependents(&mut self, phi: ValueIdx, replacement: ValueIdx) {
        let mut pending = Vec::new();
        self.rewrite_phi_users(phi, replacement, &mut pending);
        while let Some(dep) = pending.pop() {
            if self.live_phis.contains_key(&dep) {
                let value = self.simplify_phi(dep);
                if value != dep {
                    self.rewrite_phi_users(dep, value, &mut pending);
                }
            }
        }
    }

    fn rewrite_phi_users(
        &mut self,
        phi: ValueIdx,
        replacement: ValueIdx,
        pending: &mut Vec<ValueIdx>,
    ) {
        let Some(dependent_phis) = self.phi_users.remove(&phi) else {
            return;
        };
        for &candidate in &dependent_phis {
            let Some(Inst::Phi(ops)) = self.func.values.get(candidate).map(|v| &v.inst) else {
                continue;
            };
            let ops = ops
                .iter()
                .map(|&(block, value)| (block, if value == phi { replacement } else { value }))
                .collect();
            self.set_phi_operands(candidate, ops);
        }
        pending.extend(dependent_phis.into_iter().rev());
    }

    fn try_remove_trivial_phi(&mut self, phi: ValueIdx) -> ValueIdx {
        let value = self.simplify_phi(phi);
        if value != phi {
            self.replace_phi_uses_in_dependents(phi, value);
        }
        self.resolve_alias(value)
    }

    fn simplify_phi(&mut self, phi: ValueIdx) -> ValueIdx {
        let mut same: Option<ValueIdx> = None;
        let Inst::Phi(ops) = &self.func.values[phi].inst else {
            return self.resolve_alias(phi);
        };

        for (_, raw_op) in ops {
            let op = self.resolve_alias(*raw_op);
            if op == phi || Some(op) == same {
                continue;
            }
            if same.is_some() {
                return phi;
            }
            same = Some(op);
        }

        let Some(phi_block) = self.live_phis.remove(&phi) else {
            return same.unwrap_or(phi);
        };

        let replacement = match same {
            Some(v) => {
                let r = self.resolve_alias(v);
                if r == phi {
                    self.emit_undef_in(phi_block)
                } else {
                    r
                }
            }
            None => self.emit_undef_in(phi_block),
        };

        self.trivial_aliases.insert(phi, replacement);
        let phi_inst = phi.to_inst();
        let block_insts = &mut self.func.blocks[phi_block].insts;
        if let Some(pos) = block_insts.iter().position(|&idx| idx == phi_inst) {
            block_insts.remove(pos);
        }

        // Removing a phi must not scan every other phi in the function. Large
        // object-property maps produce many unrelated phis at each CFG merge.
        // Visit only users indexed when their operands were installed.
        self.remove_phi_operand_uses(phi);
        if let Some(data) = self.func.values.get_mut(phi) {
            data.inst = Inst::Phi(Vec::new());
        }
        replacement
    }

    fn remove_phi_operand_uses(&mut self, phi: ValueIdx) {
        let Inst::Phi(ops) = &self.func.values[phi].inst else {
            return;
        };
        for &(_, operand) in ops {
            if let Some(users) = self.phi_users.get_mut(&operand) {
                users.remove(&phi);
                if users.is_empty() {
                    self.phi_users.remove(&operand);
                }
            }
        }
    }

    fn set_phi_operands(&mut self, phi: ValueIdx, mut ops: Vec<(BlockIdx, ValueIdx)>) {
        self.remove_phi_operand_uses(phi);
        for (_, operand) in &mut ops {
            *operand = self.resolve_alias(*operand);
            self.phi_users.entry(*operand).or_default().insert(phi);
        }
        self.func.values[phi].inst = Inst::Phi(ops);
    }

    fn normalize_aliases(&mut self) {
        if self.trivial_aliases.is_empty() {
            return;
        }
        let aliases = self.trivial_aliases.clone();
        let max_steps = self.func.values.len();
        let resolve = |mut v: ValueIdx| -> ValueIdx {
            let mut steps = 0usize;
            while let Some(&next) = aliases.get(&v) {
                if next == v || steps >= max_steps {
                    break;
                }
                v = next;
                steps += 1;
            }
            v
        };
        for data in &mut self.func.values {
            data.inst.visit_operands_mut(|v| *v = resolve(*v));
        }
        for block in &mut self.func.blocks {
            block.terminator.visit_operands_mut(|v| *v = resolve(*v));
        }
    }

    /// Updates incremental dominator tree metadata when `block` is sealed.
    fn record_dom_on_seal(&mut self, block: BlockIdx) {
        let preds = &self.func.blocks[block].preds;
        if preds.is_empty() {
            self.dom_attach(block, None);
            return;
        }
        let mut unsealed_pred: Option<u32> = None;
        let mut lca: Option<BlockIdx> = None;
        let mut has_ready_pred = false;
        let mut disjoint = false;

        for &pred in preds {
            if pred == block {
                continue;
            }
            if !self.sealed_blocks.contains(&pred) || self.dom_nodes[pred.index()].root == u32::MAX
            {
                let cur_min = pred.0.min(block.0);
                unsealed_pred = Some(unsealed_pred.map_or(cur_min, |m| m.min(cur_min)));
                continue;
            }
            if !has_ready_pred {
                lca = Some(pred);
                has_ready_pred = true;
            } else if let Some(cur) = lca {
                lca = self.dom_lca(cur, pred);
                if lca.is_none() {
                    disjoint = true;
                }
            }
        }

        if let Some(min_idx) = unsealed_pred {
            // Inside an open unsealed loop region; temporarily root at `block` and reconcile
            // once `terminated_unsealed` drains back to zero.
            self.dom_attach(block, None);
            self.pending_dom_blocks.push(block);
            self.pending_dom_region_start = Some(
                self.pending_dom_region_start
                    .map_or(min_idx, |m| m.min(min_idx)),
            );
            return;
        }
        if disjoint || !has_ready_pred {
            self.dom_attach(block, None);
            return;
        }
        self.dom_attach(block, lca);
    }

    /// Attaches `block` under `parent` in the online dominator forest with Myers skew-binary jumps.
    fn dom_attach(&mut self, block: BlockIdx, parent: Option<BlockIdx>) {
        match parent {
            None => {
                self.dom_nodes[block.index()] = DomNode {
                    parent: u32::MAX,
                    jump: u32::MAX,
                    depth: 0,
                    root: block.0,
                };
            }
            Some(p) => {
                let p_node = self.dom_nodes[p.index()];
                let j = if p_node.jump != u32::MAX {
                    let jp = self.dom_nodes[p_node.jump as usize];
                    if jp.jump != u32::MAX {
                        let jp2 = self.dom_nodes[jp.jump as usize];
                        if p_node.depth - jp.depth == jp.depth - jp2.depth {
                            jp.jump
                        } else {
                            p.0
                        }
                    } else {
                        p.0
                    }
                } else {
                    p.0
                };
                self.dom_nodes[block.index()] = DomNode {
                    parent: p.0,
                    jump: j,
                    depth: p_node.depth + 1,
                    root: p_node.root,
                };
            }
        }
    }

    /// Returns the ancestor of `b` at exact dominator depth `target_depth` in `O(log depth)`.
    fn dom_ancestor_at_depth(&self, mut b: BlockIdx, target_depth: u32) -> BlockIdx {
        while self.dom_nodes[b.index()].depth > target_depth {
            let node = self.dom_nodes[b.index()];
            if node.jump != u32::MAX && self.dom_nodes[node.jump as usize].depth >= target_depth {
                b = BlockIdx::from_raw(node.jump);
            } else {
                debug_assert_ne!(node.parent, u32::MAX);
                b = BlockIdx::from_raw(node.parent);
            }
        }
        b
    }

    /// Computes the lowest common dominator of two blocks in `dom_nodes`, or `None` if disjoint.
    fn dom_lca(&self, mut a: BlockIdx, mut b: BlockIdx) -> Option<BlockIdx> {
        let na = self.dom_nodes[a.index()];
        let nb = self.dom_nodes[b.index()];
        if na.root == u32::MAX || na.root != nb.root {
            return None;
        }
        if na.depth > nb.depth {
            a = self.dom_ancestor_at_depth(a, nb.depth);
        } else if nb.depth > na.depth {
            b = self.dom_ancestor_at_depth(b, na.depth);
        }
        while a != b {
            let node_a = self.dom_nodes[a.index()];
            let node_b = self.dom_nodes[b.index()];
            if node_a.jump != u32::MAX && node_b.jump != u32::MAX && node_a.jump != node_b.jump {
                a = BlockIdx::from_raw(node_a.jump);
                b = BlockIdx::from_raw(node_b.jump);
            } else {
                if node_a.parent == u32::MAX || node_b.parent == u32::MAX {
                    return None;
                }
                a = BlockIdx::from_raw(node_a.parent);
                b = BlockIdx::from_raw(node_b.parent);
            }
        }
        Some(a)
    }

    /// Returns whether `anc` dominates `b` in the sealed dominator forest.
    fn dom_dominates(&self, anc: BlockIdx, b: BlockIdx) -> bool {
        if anc == b {
            return true;
        }
        let na = self.dom_nodes[anc.index()];
        let nb = self.dom_nodes[b.index()];
        if na.root == u32::MAX || na.root != nb.root || nb.depth <= na.depth {
            return false;
        }
        self.dom_ancestor_at_depth(b, na.depth) == anc
    }

    /// Binary-searches `block`'s dominator chain for the shallowest ancestor whose strict
    /// subtree contains zero writes from `write_blocks`.
    fn find_highest_write_free_dominator(
        &self,
        block: BlockIdx,
        write_blocks: &[BlockIdx],
    ) -> Option<BlockIdx> {
        let nb = self.dom_nodes[block.index()];
        if nb.root == u32::MAX {
            return None;
        }
        for &w in write_blocks {
            if !self.sealed_blocks.contains(&w) {
                return None;
            }
        }
        let subtree_has_write = |cand: BlockIdx, cand_depth: u32| -> bool {
            write_blocks.iter().any(|&w| {
                w != cand
                    && self.dom_nodes[w.index()].root == nb.root
                    && self.dom_nodes[w.index()].depth > cand_depth
                    && self.dom_dominates(cand, w)
            })
        };
        let root_blk = BlockIdx::from_raw(nb.root);
        if !subtree_has_write(root_blk, 0) {
            return Some(root_blk);
        }
        if nb.depth == 0 {
            return Some(block);
        }
        let mut lo = 1u32;
        let mut hi = nb.depth;
        let mut best = block;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let cand = self.dom_ancestor_at_depth(block, mid);
            if subtree_has_write(cand, mid) {
                lo = mid + 1;
            } else {
                best = cand;
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
        }
        Some(best)
    }

    /// Collects all closed blocks in `[start..n_blocks]` reachable from entry predecessors `< start`
    /// (or roots within the region) in reverse postorder.
    fn collect_region_rpo(&self, start: usize, n_blocks: usize) -> Vec<BlockIdx> {
        let mut visited: HashSet<BlockIdx> = HashSet::new();
        let mut postorder: Vec<BlockIdx> = Vec::new();
        for idx in start..n_blocks {
            let b = BlockIdx::from_raw(u32::try_from(idx).unwrap_or(u32::MAX));
            if !self.sealed_blocks.contains(&b) || visited.contains(&b) {
                continue;
            }
            let is_region_entry = self.func.blocks[b].preds.is_empty()
                || self.func.blocks[b]
                    .preds
                    .iter()
                    .any(|&p| p.index() < start && self.sealed_blocks.contains(&p));
            if !is_region_entry {
                continue;
            }
            visited.insert(b);
            let mut stack: Vec<(BlockIdx, usize, Vec<BlockIdx>)> = vec![(
                b,
                0,
                self.func.blocks[b]
                    .terminator
                    .successors()
                    .into_iter()
                    .collect(),
            )];
            while let Some((cur, next_i, succs)) = stack.last_mut() {
                if *next_i < succs.len() {
                    let s = succs[*next_i];
                    *next_i += 1;
                    if s.index() >= start
                        && s.index() < n_blocks
                        && self.sealed_blocks.contains(&s)
                        && visited.insert(s)
                    {
                        let child_succs: Vec<BlockIdx> = self.func.blocks[s]
                            .terminator
                            .successors()
                            .into_iter()
                            .collect();
                        stack.push((s, 0, child_succs));
                    }
                } else {
                    postorder.push(*cur);
                    stack.pop();
                }
            }
        }
        postorder.reverse();
        postorder
    }

    /// Intersects two blocks during Cooper-Harvey-Kennedy reconciliation over `rpo_pos`,
    /// falling back to [`Self::dom_lca`] when both blocks lie outside the region.
    fn intersect_chk(
        &self,
        rpo_pos: &HashMap<BlockIdx, usize>,
        chk_idom: &[Option<Option<BlockIdx>>],
        mut a: BlockIdx,
        mut b: BlockIdx,
    ) -> Option<BlockIdx> {
        loop {
            if a == b {
                return Some(a);
            }
            match (rpo_pos.get(&a).copied(), rpo_pos.get(&b).copied()) {
                (Some(ra), Some(rb)) => {
                    if ra > rb {
                        match chk_idom[ra] {
                            Some(Some(pa)) => a = pa,
                            _ => return None,
                        }
                    } else {
                        match chk_idom[rb] {
                            Some(Some(pb)) => b = pb,
                            _ => return None,
                        }
                    }
                }
                (Some(ra), None) => match chk_idom[ra] {
                    Some(Some(pa)) => a = pa,
                    _ => return None,
                },
                (None, Some(rb)) => match chk_idom[rb] {
                    Some(Some(pb)) => b = pb,
                    _ => return None,
                },
                (None, None) => return self.dom_lca(a, b),
            }
        }
    }

    /// Recomputes Cooper-Harvey-Kennedy dominators across a closed loop region `[start_idx..len]`
    /// once all terminated blocks within it are closed.
    fn reconcile_pending_dom_region(&mut self) {
        self.pending_dom_blocks.clear();
        let Some(start_raw) = self.pending_dom_region_start.take() else {
            return;
        };
        let start = start_raw as usize;
        let n_blocks = self.func.blocks.len();
        if start >= n_blocks {
            return;
        }

        let rpo = self.collect_region_rpo(start, n_blocks);
        if rpo.is_empty() {
            return;
        }
        let mut rpo_pos: HashMap<BlockIdx, usize> = HashMap::with_capacity(rpo.len());
        for (i, &b) in rpo.iter().enumerate() {
            rpo_pos.insert(b, i);
        }

        // `chk_idom[i]`: `Some(Some(p))` = dominated by `p`; `Some(None)` = disjoint fresh root;
        // `None` = not yet visited in CHK iteration.
        let mut chk_idom: Vec<Option<Option<BlockIdx>>> = vec![None; rpo.len()];
        let mut converged = false;
        for _ in 0..MAX_DOM_RECONCILE_PASSES {
            let mut changed = false;
            for (i, &b) in rpo.iter().enumerate() {
                let preds = &self.func.blocks[b].preds;
                if preds.is_empty() {
                    if chk_idom[i] != Some(None) {
                        chk_idom[i] = Some(None);
                        changed = true;
                    }
                    continue;
                }
                let mut acc: Option<Option<BlockIdx>> = None;
                let mut unsealed_dep = false;
                for &p in preds {
                    if p == b {
                        continue;
                    }
                    let ready = if let Some(&rp) = rpo_pos.get(&p) {
                        chk_idom[rp].is_some()
                    } else {
                        self.sealed_blocks.contains(&p)
                            && self.dom_nodes[p.index()].root != u32::MAX
                    };
                    if !self.sealed_blocks.contains(&p) {
                        unsealed_dep = true;
                        break;
                    }
                    if !ready {
                        continue;
                    }
                    acc = Some(match acc {
                        None => Some(p),
                        Some(None) => None,
                        Some(Some(cur)) => self.intersect_chk(&rpo_pos, &chk_idom, cur, p),
                    });
                }
                let next = if unsealed_dep { Some(None) } else { acc };
                if next.is_some() && chk_idom[i] != next {
                    chk_idom[i] = next;
                    changed = true;
                }
            }
            if !changed {
                converged = true;
                break;
            }
        }

        if !converged {
            self.dom_non_convergent = Some((rpo.len(), MAX_DOM_RECONCILE_PASSES));
            return;
        }
        for (i, &b) in rpo.iter().enumerate() {
            match chk_idom[i] {
                Some(Some(parent)) => self.dom_attach(b, Some(parent)),
                _ => self.dom_attach(b, None),
            }
        }
    }
}

#[cfg(test)]
mod phi_dependency_tests {
    use super::*;
    use crate::Literal;

    #[test]
    fn trivial_phi_removal_updates_only_its_users_and_preserves_other_inputs() {
        let symbols = Symbols::new();
        let span = Span {
            file: symbols.intern("phi.rs"),
            byte_start: 0,
            byte_end: 1,
        };
        let mut builder = FunctionBuilder::new("phi_users", span);
        let entry = builder.new_block();
        let other = builder.new_block();
        builder.switch_to(entry);
        let a = builder.emit(Inst::Const(Literal::Int(1)), span);
        let b = builder.emit(Inst::Const(Literal::Int(2)), span);
        let first = builder.emit(Inst::Phi(vec![(entry, a), (other, a)]), span);
        let second = builder.emit(Inst::Phi(vec![(entry, first), (other, a)]), span);
        let mixed = builder.emit(Inst::Phi(vec![(entry, second), (other, b)]), span);
        let unrelated = builder.emit(Inst::Phi(vec![(entry, a), (other, b)]), span);
        assert_eq!(builder.phi_users[&first], BTreeSet::from([second]));
        assert_eq!(builder.try_remove_trivial_phi(first), a);
        assert_eq!(builder.resolve_alias(second), a);
        assert!(!builder.live_phis.contains_key(&first));
        assert!(!builder.live_phis.contains_key(&second));
        assert!(builder.live_phis.contains_key(&mixed));
        assert!(builder.live_phis.contains_key(&unrelated));
        for phi in [mixed, unrelated] {
            assert_eq!(
                builder.func.values[phi].inst,
                Inst::Phi(vec![(entry, a), (other, b)])
            );
        }
        assert!(!builder.phi_users.contains_key(&first));
        assert!(!builder.phi_users.contains_key(&second));
        assert_eq!(builder.phi_users[&a], BTreeSet::from([mixed, unrelated]));
        assert_eq!(builder.phi_users[&b], BTreeSet::from([mixed, unrelated]));
    }

    #[test]
    fn sealed_trivial_diamond_phis_reclaim_value_slots() {
        let symbols = Symbols::new();
        let span = Span {
            file: symbols.intern("diamond.rs"),
            byte_start: 0,
            byte_end: 1,
        };
        let mut builder = FunctionBuilder::new("diamond_chain", span);
        let entry = builder.new_block();
        builder.switch_to(entry);
        let outer_val = builder.emit(Inst::Const(Literal::Int(42)), span);
        let v_outer = VarKey::new(0);
        let v_branch = VarKey::new(1);
        builder.write_var(v_outer, entry, outer_val);
        builder.seal_block(entry);

        let mut prev = entry;
        let mut cond_vals = Vec::new();
        for step in 0..8 {
            builder.switch_to(prev);
            let cond = builder.emit(Inst::Const(Literal::Bool(true)), span);
            cond_vals.push(cond);
            let then_b = builder.new_block();
            let else_b = builder.new_block();
            let merge_b = builder.new_block();
            builder.branch(cond, None, then_b, else_b);
            builder.seal_block(then_b);
            builder.seal_block(else_b);

            builder.switch_to(then_b);
            let t_val = builder.emit(Inst::Const(Literal::Int(step)), span);
            builder.write_var(v_branch, then_b, t_val);
            builder.jump(merge_b);

            builder.switch_to(else_b);
            let e_val = builder.emit(Inst::Const(Literal::Int(step + 100)), span);
            builder.write_var(v_branch, else_b, e_val);
            builder.jump(merge_b);

            builder.seal_block(merge_b);
            prev = merge_b;
        }

        builder.switch_to(prev);
        let values_before_read = builder.func.values.len();
        assert_eq!(builder.read_var(v_outer, prev), outer_val);
        assert_eq!(
            builder.func.values.len(),
            values_before_read,
            "trivial sealed diamond chain must not retain dead Inst::Phi slots"
        );
        assert!(builder.trivial_aliases.is_empty());
        assert!(builder.phi_users.is_empty());

        let joined_branch = builder.read_var(v_branch, prev);
        assert_ne!(joined_branch, outer_val);
        assert!(matches!(
            builder.func.values[joined_branch].inst,
            Inst::Phi(_)
        ));
        builder.ret(Some(joined_branch));

        let func = builder.finish().expect("valid SSA function");
        assert!(func.values.len() <= values_before_read + 1);
    }

    #[test]
    fn wide_loop_joins_discard_self_inputs_regardless_of_predecessor_order() {
        let symbols = Symbols::new();
        let span = Span {
            file: symbols.intern("wide.js"),
            byte_start: 0,
            byte_end: 1,
        };
        for incoming_count in [64, 65] {
            let mut builder = FunctionBuilder::new("wide", span);
            let entry = builder.entry_block();
            builder.switch_to(entry);
            builder.seal_block(entry);
            let var = VarKey::new(0);
            builder.read_var(var, entry);
            let defined = builder.emit(Inst::Const(Literal::Int(7)), span);
            builder.write_var(var, entry, defined);
            let join = builder.new_block();
            for _ in 1..incoming_count {
                let next = builder.new_block();
                let condition = builder.emit(Inst::Const(Literal::Bool(true)), span);
                builder.branch(condition, None, join, next);
                builder.seal_block(next);
                builder.switch_to(next);
            }
            builder.jump(join);
            builder.switch_to(join);
            let exit = builder.new_block();
            let condition = builder.emit(Inst::Const(Literal::Bool(true)), span);
            builder.branch(condition, None, join, exit);
            builder.seal_block(join);
            builder.seal_block(exit);
            builder.switch_to(exit);
            assert_eq!(builder.read_var(var, exit), defined);
            builder.ret(Some(defined));
            builder.finish().expect("valid wide loop");
        }
    }

    #[test]
    fn simplifying_a_deep_phi_dependency_chain_updates_every_reader() {
        let symbols = Symbols::new();
        let span = Span {
            file: symbols.intern("dependents.js"),
            byte_start: 0,
            byte_end: 1,
        };
        let mut builder = FunctionBuilder::new("dependents", span);
        let left = builder.entry_block();
        let right = builder.new_block();
        builder.switch_to(left);
        let value = builder.emit(Inst::Const(Literal::Int(1)), span);
        let first = builder.emit(Inst::Phi(vec![(left, value), (right, value)]), span);
        let mut last = first;
        for _ in 0..4096 {
            let block = builder.new_block();
            builder.switch_to(block);
            last = builder.emit(Inst::Phi(vec![(left, last), (right, value)]), span);
        }
        assert_eq!(builder.try_remove_trivial_phi(first), value);
        assert_eq!(builder.resolve_alias(last), value);
        assert!(builder.live_phis.is_empty());
        assert!(builder.phi_users.is_empty());
    }

    #[test]
    fn deep_join_chain_reads_distinct_definitions_through_a_loop() {
        let symbols = Symbols::new();
        let span = Span {
            file: symbols.intern("nested.js"),
            byte_start: 0,
            byte_end: 1,
        };
        let mut builder = FunctionBuilder::new("join_chain", span);
        let entry = builder.entry_block();
        builder.switch_to(entry);
        builder.seal_block(entry);
        let var = VarKey::new(0);
        builder.read_var(var, entry);
        let initial = builder.emit(Inst::Const(Literal::Int(1)), span);
        builder.write_var(var, entry, initial);
        let alternative = builder.emit(Inst::Const(Literal::Int(2)), span);

        let mut prev = entry;
        for i in 0..4096 {
            let side = builder.new_block();
            let join = builder.new_block();
            let condition = builder.emit(Inst::Const(Literal::Bool(true)), span);
            builder.branch(condition, None, side, join);
            builder.seal_block(side);
            builder.switch_to(side);
            if i == 0 {
                builder.write_var(var, side, alternative);
            }
            builder.jump(join);
            builder.seal_block(join);
            builder.switch_to(join);
            prev = join;
        }

        let header = builder.new_block();
        let exit = builder.new_block();
        builder.jump(header);
        builder.switch_to(header);
        let condition = builder.emit(Inst::Const(Literal::Bool(true)), span);
        builder.branch(condition, None, header, exit);
        builder.seal_block(header);
        builder.seal_block(exit);
        builder.switch_to(exit);
        let joined = builder.read_var(var, exit);
        assert_eq!(joined, builder.read_var(var, prev));
        let Inst::Phi(ops) = &builder.func.values[joined].inst else {
            panic!("both incoming definitions must survive");
        };
        assert_eq!(
            ops.iter().map(|(_, value)| *value).collect::<BTreeSet<_>>(),
            BTreeSet::from([initial, alternative])
        );
        builder.ret(Some(joined));
        builder.finish().expect("valid deeply joined function");
    }

    #[test]
    fn non_convergent_dominators_return_error_from_finish() {
        let symbols = Symbols::new();
        let span = Span {
            file: symbols.intern("dom.rs"),
            byte_start: 0,
            byte_end: 1,
        };
        let mut builder = FunctionBuilder::new("non_convergent_dom", span);
        let entry = builder.entry_block();
        builder.switch_to(entry);
        builder.ret(None);
        builder.seal_block(entry);
        builder.dom_non_convergent = Some((1, MAX_DOM_RECONCILE_PASSES));
        assert_eq!(
            builder.finish(),
            Err(IrError::DominatorsDidNotConverge {
                block_count: 1,
                passes: MAX_DOM_RECONCILE_PASSES,
            })
        );
    }
}
