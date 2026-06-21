// Breadcrumb: crates/qlens-frontend-common/src/lowering.rs — Source spans, SSA variables and block completion.
//! Language-independent helpers for lowering tree-sitter source to qIR.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{Span, Symbol};
use qlens_ir::{
    BlockIdx, Function, FunctionBuilder, IrError, QualifiedName, SwitchCase, ValueIdx, VarKey,
};
use tree_sitter::Node;

/// Converts byte offsets to an ordered span, saturating at the qIR offset limit.
#[must_use]
pub fn make_span(file: Symbol, start: usize, end: usize) -> Span {
    let byte_start = u32::try_from(start).unwrap_or(u32::MAX);
    let byte_end = u32::try_from(end).unwrap_or(u32::MAX).max(byte_start);
    Span {
        file,
        byte_start,
        byte_end,
    }
}

/// Returns a syntax node's original byte range in its source file.
#[must_use]
pub fn ts_node_span(node: Node<'_>, file: Symbol) -> Span {
    make_span(file, node.start_byte(), node.end_byte())
}

/// Allocates a fresh SSA variable from a function's next available identifier.
pub fn fresh_var(next: &mut u32) -> VarKey {
    let key = VarKey::new(*next);
    *next += 1;
    key
}

/// Reuses an existing binding in the supplied scope, or creates one on first use.
pub fn get_or_alloc_var(vars: &mut BTreeMap<String, VarKey>, next: &mut u32, name: &str) -> VarKey {
    if let Some(&key) = vars.get(name) {
        return key;
    }
    let key = fresh_var(next);
    vars.insert(name.to_owned(), key);
    key
}

/// Appends implicit returns before resolving any remaining SSA predecessors.
///
/// The builder owns the ordered list of blocks and tracks completed predecessor sets.
/// Visit blocks in allocation order to keep generated values deterministic.
pub fn finalize_blocks(builder: &mut FunctionBuilder<'_>, terminated: &mut BTreeSet<BlockIdx>) {
    let blocks = (0..builder.block_count()).map(BlockIdx::new);
    for block in blocks.clone() {
        if !terminated.contains(&block) {
            builder.switch_to(block);
            builder.ret(None);
            terminated.insert(block);
        }
    }
    for block in blocks {
        builder.seal_block(block);
    }
}

/// Active loop control-flow targets for `continue` and `break` jumps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopTargets {
    /// Block jumped to by `continue`.
    pub continue_block: BlockIdx,
    /// Block jumped to by `break`.
    pub break_block: BlockIdx,
}

impl LoopTargets {
    /// Creates loop targets pairing a `continue` destination with a `break` destination.
    #[must_use]
    pub const fn new(continue_block: BlockIdx, break_block: BlockIdx) -> Self {
        Self {
            continue_block,
            break_block,
        }
    }
}

/// Manages active basic block selection, termination tracking, and finalization around a
/// [`FunctionBuilder`].
#[derive(Debug)]
pub struct BlockCursor<'a> {
    /// Underlying qIR SSA function builder.
    pub builder: FunctionBuilder<'a>,
    /// Currently active basic block index.
    pub cur_block: BlockIdx,
    /// Whether further emission or termination in [`Self::cur_block`] should be skipped.
    pub terminated: bool,
    /// Blocks that have already received a qIR terminator in [`Self::builder`].
    terminated_blocks: BTreeSet<BlockIdx>,
}

impl<'a> BlockCursor<'a> {
    /// Creates a cursor over `builder` positioned at `entry`.
    #[must_use]
    pub fn new(mut builder: FunctionBuilder<'a>, entry: BlockIdx) -> Self {
        builder.switch_to(entry);
        Self {
            builder,
            cur_block: entry,
            terminated: false,
            terminated_blocks: BTreeSet::new(),
        }
    }

    /// Creates and activates a fresh entry block on `builder` and marks it ready for lowering.
    #[must_use]
    pub fn with_entry(mut builder: FunctionBuilder<'a>) -> Self {
        let entry = builder.new_block();
        builder.switch_to(entry);
        builder.seal_block(entry);
        Self {
            builder,
            cur_block: entry,
            terminated: false,
            terminated_blocks: BTreeSet::new(),
        }
    }

    /// Switches active instruction emission to `blk` and refreshes [`Self::terminated`].
    pub fn switch_to(&mut self, blk: BlockIdx) {
        self.cur_block = blk;
        self.terminated = self.terminated_blocks.contains(&blk);
        self.builder.switch_to(blk);
    }

    /// Marks the active cursor unreachable without recording a qIR terminator, so
    /// [`Self::finalize`] still emits an implicit return if no terminator was written.
    pub fn mark_terminated(&mut self) {
        self.terminated = true;
    }

    /// Returns `true` if a qIR terminator has already been emitted into `blk`.
    #[must_use]
    pub fn is_block_terminated(&self, blk: BlockIdx) -> bool {
        self.terminated_blocks.contains(&blk)
    }

    /// Terminates the active block with an unconditional jump to `target` if not already
    /// terminated.
    pub fn terminate_jump(&mut self, target: BlockIdx) {
        if !self.terminated {
            self.builder.jump(target);
            self.terminated = true;
            self.terminated_blocks.insert(self.cur_block);
        }
    }

    /// Terminates the active block with a conditional branch if not already terminated.
    pub fn terminate_branch(
        &mut self,
        cond: ValueIdx,
        cond_span: Option<Span>,
        then_b: BlockIdx,
        else_b: BlockIdx,
    ) {
        if !self.terminated {
            self.builder.branch(cond, cond_span, then_b, else_b);
            self.terminated = true;
            self.terminated_blocks.insert(self.cur_block);
        }
    }

    /// Terminates the active block with a multi-way switch dispatch if not already terminated.
    pub fn terminate_switch(
        &mut self,
        scrutinee: ValueIdx,
        scrutinee_span: Option<Span>,
        cases: Vec<SwitchCase>,
        default: BlockIdx,
    ) {
        if !self.terminated {
            self.builder
                .switch(scrutinee, scrutinee_span, cases, default);
            self.terminated = true;
            self.terminated_blocks.insert(self.cur_block);
        }
    }

    /// Terminates the active block with a return instruction if not already terminated.
    pub fn terminate_return(&mut self, val: Option<ValueIdx>) {
        if !self.terminated {
            self.builder.ret(val);
            self.terminated = true;
            self.terminated_blocks.insert(self.cur_block);
        }
    }

    /// Terminates the active block with a throw/raise instruction if not already terminated.
    pub fn terminate_throw(&mut self, val: ValueIdx) {
        if !self.terminated {
            self.builder.throw(val);
            self.terminated = true;
            self.terminated_blocks.insert(self.cur_block);
        }
    }

    /// Reads the active SSA value of `var` in [`Self::cur_block`].
    pub fn read_var(&mut self, var: VarKey) -> ValueIdx {
        self.builder.read_var(var, self.cur_block)
    }

    /// Records `value` as the SSA definition of `var` in [`Self::cur_block`].
    pub fn write_var(&mut self, var: VarKey, value: ValueIdx) {
        self.builder.write_var(var, self.cur_block, value);
    }

    /// Appends implicit returns to any unterminated blocks and resolves remaining SSA
    /// predecessors in allocation order.
    pub fn finalize(&mut self) {
        finalize_blocks(&mut self.builder, &mut self.terminated_blocks);
    }

    /// Finalizes any remaining open blocks and builds the validated [`Function`].
    ///
    /// # Errors
    ///
    /// Returns [`IrError`] if [`FunctionBuilder::finish`] fails validation.
    pub fn finish(mut self) -> Result<Function, IrError> {
        self.finalize();
        self.builder.finish()
    }

    /// Finalizes any remaining open blocks, builds the validated [`Function`], and returns the
    /// old-to-new [`ValueIdx`] remap table produced by alias resolution and value compaction.
    ///
    /// # Errors
    ///
    /// Returns [`IrError`] if [`FunctionBuilder::finish_with_remap`] fails validation.
    pub fn finish_with_remap(mut self) -> Result<(Function, Vec<Option<ValueIdx>>), IrError> {
        self.finalize();
        self.builder.finish_with_remap()
    }
}

/// Assigns distinct `attrs.site_symbol` values to functions in the same module whose effective
/// [`Function::site_symbol`] collides, keeping `func.name` unchanged and preserving the earliest
/// declaration's symbol.
pub fn qualify_colliding_site_symbols(functions: &mut [Function]) {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut used: BTreeSet<String> = BTreeSet::new();
    for (idx, func) in functions.iter().enumerate() {
        let sym = func.site_symbol().to_owned();
        groups.entry(sym.clone()).or_default().push(idx);
        used.insert(sym);
    }
    for (sym, mut indices) in groups {
        if indices.len() < 2 {
            continue;
        }
        indices.sort_by_key(|&idx| {
            let span = functions[idx].span;
            (span.byte_start, span.byte_end, idx)
        });
        let mut ordinal = 1usize;
        for idx in indices.into_iter().skip(1) {
            let candidate = loop {
                let candidate = format!("{sym}#{ordinal}");
                ordinal += 1;
                if used.insert(candidate.clone()) {
                    break candidate;
                }
            };
            functions[idx].attrs.site_symbol = Some(QualifiedName::new(candidate));
        }
    }
}

/// Evaluates an integer binary operator `op` on compile-time constant operands `l` and `r`.
#[must_use]
pub fn eval_const_int_binop(op: &str, l: i128, r: i128) -> Option<i128> {
    match op {
        "+" => l.checked_add(r),
        "-" => l.checked_sub(r),
        "*" => l.checked_mul(r),
        "/" if r != 0 => l.checked_div(r),
        "%" if r != 0 => l.checked_rem(r),
        "|" => Some(l | r),
        "&" => Some(l & r),
        "^" => Some(l ^ r),
        "<<" => u32::try_from(r).ok().and_then(|sh| l.checked_shl(sh & 63)),
        ">>" => u32::try_from(r).ok().and_then(|sh| l.checked_shr(sh & 63)),
        _ => None,
    }
}

/// Unescapes backslash escape sequences in a quoted fragment after delimiter handling.
#[must_use]
pub fn unescape_fragment(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('0') => out.push('\0'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use qlens_core::Symbols;
    use qlens_ir::{Inst, Literal, Terminator};

    #[test]
    fn source_ranges_are_ordered_and_saturate_at_the_offset_limit() {
        let file = Symbols::new().intern("unit.src");
        let reversed = make_span(file, 7, 3);
        assert_eq!((reversed.byte_start, reversed.byte_end), (7, 7));
        let end = make_span(file, usize::MAX, usize::MAX);
        assert_eq!((end.byte_start, end.byte_end), (u32::MAX, u32::MAX));
    }

    #[test]
    fn lexical_scopes_share_an_allocator_with_temporaries() {
        let mut next = 1;
        let mut outer = BTreeMap::new();
        let mut inner = BTreeMap::new();
        let x = get_or_alloc_var(&mut outer, &mut next, "x");
        assert_eq!(x, VarKey::new(1));
        assert_eq!(fresh_var(&mut next), VarKey::new(2));
        assert_eq!(get_or_alloc_var(&mut inner, &mut next, "x"), VarKey::new(3));
        assert_eq!(get_or_alloc_var(&mut outer, &mut next, "x"), x);
        assert_eq!(next, 4);
    }

    #[test]
    fn block_cursor_tracks_termination_and_completes_open_blocks() {
        let symbols = Symbols::new();
        let file = symbols.intern("unit.src");
        let span = make_span(file, 0, 10);
        let builder = FunctionBuilder::with_symbols("test_fn", span, &symbols);
        let mut cursor = BlockCursor::with_entry(builder);

        let entry = cursor.cur_block;
        assert!(!cursor.terminated);
        assert!(!cursor.is_block_terminated(entry));

        let cond = cursor.builder.emit(Inst::Const(Literal::Bool(true)), span);
        let then_b = cursor.builder.new_block();
        let else_b = cursor.builder.new_block();
        let dead_b = cursor.builder.new_block();
        let targets = LoopTargets::new(then_b, dead_b);
        assert_eq!(targets.continue_block, then_b);
        assert_eq!(targets.break_block, dead_b);

        let var = VarKey::new(0);
        cursor.write_var(var, cond);
        assert_eq!(cursor.read_var(var), cond);

        cursor.terminate_branch(cond, Some(span), then_b, else_b);
        assert!(cursor.terminated);
        assert!(cursor.is_block_terminated(entry));
        // Duplicate termination on the same active block must be ignored.
        cursor.terminate_jump(dead_b);

        cursor.switch_to(then_b);
        assert!(!cursor.terminated);
        let ret_val = cursor.builder.emit(Inst::Const(Literal::Int(1)), span);
        cursor.terminate_return(Some(ret_val));
        assert!(cursor.is_block_terminated(then_b));

        cursor.switch_to(else_b);
        assert!(!cursor.terminated);
        let exc = cursor.builder.emit(Inst::Const(Literal::Null), span);
        cursor.terminate_throw(exc);
        assert!(cursor.is_block_terminated(else_b));

        // Switching back to a terminated block restores `terminated == true`.
        cursor.switch_to(entry);
        assert!(cursor.terminated);

        // `mark_terminated` stops emitting into an unreachable block while letting `finish`
        // emit the fallback return terminator.
        cursor.switch_to(dead_b);
        assert!(!cursor.terminated);
        cursor.mark_terminated();
        assert!(cursor.terminated);
        assert!(!cursor.is_block_terminated(dead_b));
        cursor.terminate_jump(then_b);

        let func = cursor.finish().expect("valid finalized function");
        assert!(matches!(
            func.blocks[entry].terminator,
            Terminator::Branch {
                cond_span,
                then,
                els,
                ..
            } if cond_span == Some(span) && then == then_b && els == else_b
        ));
        assert_eq!(
            func.blocks[then_b].terminator,
            Terminator::Return(Some(ret_val))
        );
        assert_eq!(func.blocks[else_b].terminator, Terminator::Throw(exc));
        assert_eq!(func.blocks[dead_b].terminator, Terminator::Return(None));
    }

    #[test]
    fn qualify_colliding_site_symbols_disambiguates_duplicates_without_renaming() {
        let symbols = Symbols::new();
        let file = symbols.intern("unit.src");
        let make_fn = |name: &str, start: usize, end: usize| {
            let mut cursor = BlockCursor::with_entry(FunctionBuilder::with_symbols(
                name,
                make_span(file, start, end),
                &symbols,
            ));
            cursor.terminate_return(None);
            cursor.finish().expect("valid function")
        };
        let mut functions = vec![
            make_fn("dup", 20, 30),
            make_fn("dup", 0, 10),
            make_fn("dup#1", 40, 50),
            make_fn("dup", 60, 70),
            make_fn("unique", 80, 90),
        ];

        qualify_colliding_site_symbols(&mut functions);

        assert_eq!(functions[1].site_symbol(), "dup");
        assert_eq!(functions[0].site_symbol(), "dup#2");
        assert_eq!(functions[2].site_symbol(), "dup#1");
        assert_eq!(functions[3].site_symbol(), "dup#3");
        assert_eq!(functions[4].site_symbol(), "unique");
        assert!(functions[1].attrs.site_symbol.is_none());
        assert!(functions[4].attrs.site_symbol.is_none());
        for (idx, expected_name) in ["dup", "dup", "dup#1", "dup", "unique"].iter().enumerate() {
            assert_eq!(functions[idx].name.as_str(), *expected_name);
        }
    }
}
