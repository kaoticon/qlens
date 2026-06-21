// Breadcrumb: crates/qlens-ir/src/validate.rs — Control-flow and SSA dominance validator for qIR functions.
//! Control-flow and SSA dominance validator for `qIR` functions.
//!
//! Computes the Cooper–Harvey–Kennedy (2001) dominator tree from entry block
//! `b0` and checks structural, CFG, phi, parameter, arena-bijection, span,
//! conditional-table, and SSA dominance invariants.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::Span;

use crate::ir::{BlockIdx, Function, Inst, InstIdx, IrError, Terminator, ValueIdx};

/// Cooper–Harvey–Kennedy dominator tree rooted at `BlockIdx(0)`.
struct DominatorTree {
    rpo_index: Vec<Option<usize>>,
    idom: Vec<Option<usize>>,
}

impl DominatorTree {
    /// Computes the dominator tree for `f` using `actual_preds`.
    fn compute(f: &Function, actual_preds: &[Vec<BlockIdx>]) -> Self {
        let n = f.blocks.len();
        if n == 0 {
            return Self {
                rpo_index: Vec::new(),
                idom: Vec::new(),
            };
        }

        let succs: Vec<Vec<BlockIdx>> = f
            .blocks
            .iter()
            .map(|b| {
                b.terminator
                    .successors()
                    .into_iter()
                    .filter(|s| s.index() < n)
                    .collect()
            })
            .collect();

        // Iterative DFS postorder from entry block `b0`.
        let mut visited = vec![false; n];
        let mut postorder = Vec::with_capacity(n);
        let mut stack: Vec<(BlockIdx, usize)> = vec![(BlockIdx::from_raw(0), 0)];
        visited[0] = true;

        while let Some((b, next_idx)) = stack.last_mut() {
            let b_idx = b.index();
            if *next_idx < succs[b_idx].len() {
                let s = succs[b_idx][*next_idx];
                *next_idx += 1;
                if !visited[s.index()] {
                    visited[s.index()] = true;
                    stack.push((s, 0));
                }
            } else {
                postorder.push(*b);
                stack.pop();
            }
        }

        postorder.reverse();
        let rpo = postorder;
        let mut rpo_index = vec![None; n];
        for (i, &b) in rpo.iter().enumerate() {
            rpo_index[b.index()] = Some(i);
        }

        let mut idom = vec![None; rpo.len()];
        if !idom.is_empty() {
            idom[0] = Some(0);
        }

        let mut changed = true;
        while changed {
            changed = false;
            for (i, &b) in rpo.iter().enumerate().skip(1) {
                let mut new_idom: Option<usize> = None;
                for &p in &actual_preds[b.index()] {
                    let Some(p_rpo) = rpo_index[p.index()] else {
                        continue;
                    };
                    if idom[p_rpo].is_none() {
                        continue;
                    }
                    new_idom = Some(match new_idom {
                        None => p_rpo,
                        Some(curr) => intersect_idom(&idom, p_rpo, curr),
                    });
                }
                if new_idom.is_some() && idom[i] != new_idom {
                    idom[i] = new_idom;
                    changed = true;
                }
            }
        }

        Self { rpo_index, idom }
    }

    /// Returns `true` when `def_b` dominates `use_b`.
    fn dominates(&self, def_b: BlockIdx, use_b: BlockIdx) -> bool {
        if def_b == use_b {
            return true;
        }
        let Some(d_rpo) = self.rpo_index.get(def_b.index()).copied().flatten() else {
            return false;
        };
        let Some(mut curr) = self.rpo_index.get(use_b.index()).copied().flatten() else {
            return false;
        };
        loop {
            if curr == d_rpo {
                return true;
            }
            if curr == 0 {
                return false;
            }
            let Some(next) = self.idom[curr] else {
                return false;
            };
            curr = next;
        }
    }
}

/// Computes the Cooper–Harvey–Kennedy intersection of two RPO indices.
fn intersect_idom(idom: &[Option<usize>], mut b1: usize, mut b2: usize) -> usize {
    while b1 != b2 {
        while b1 > b2 {
            b1 = idom[b1].expect("processed RPO predecessor has immediate dominator");
        }
        while b2 > b1 {
            b2 = idom[b2].expect("processed RPO predecessor has immediate dominator");
        }
    }
    b1
}

/// Validates that an optional terminator span is ordered and belongs to `func_span`'s file.
fn check_terminator_span(
    block: BlockIdx,
    opt_span: Option<Span>,
    func_file: qlens_core::Symbol,
    errors: &mut Vec<IrError>,
) {
    if let Some(span) = opt_span {
        if span.byte_start > span.byte_end || span.file != func_file {
            errors.push(IrError::InvalidTerminatorSpan { block, span });
        }
    }
}

/// Validates block terminators, terminator spans, block index bounds, and `Block::preds` equality,
/// returning the computed unique incoming predecessor lists per block.
fn validate_cfg_and_preds(f: &Function, errors: &mut Vec<IrError>) -> Vec<Vec<BlockIdx>> {
    let num_blocks = f.blocks.len();
    let mut actual_preds: Vec<Vec<BlockIdx>> = vec![Vec::new(); num_blocks];

    for (b, block) in f.blocks.iter_enumerated() {
        match &block.terminator {
            Terminator::None => errors.push(IrError::MissingTerminator { block: b }),
            Terminator::Branch { cond_span, .. } => {
                check_terminator_span(b, *cond_span, f.span.file, errors);
            }
            Terminator::Switch { scrutinee_span, .. } => {
                check_terminator_span(b, *scrutinee_span, f.span.file, errors);
            }
            Terminator::Jump(_)
            | Terminator::Return(_)
            | Terminator::Throw(_)
            | Terminator::Unreachable => {}
        }
        for succ in block.terminator.successors() {
            if succ.index() >= num_blocks {
                errors.push(IrError::DanglingBlock {
                    from: b,
                    target: succ,
                });
            } else {
                actual_preds[succ.index()].push(b);
            }
        }
        for &pred in &block.preds {
            if pred.index() >= num_blocks {
                errors.push(IrError::DanglingBlock {
                    from: b,
                    target: pred,
                });
            }
        }
    }

    for preds in &mut actual_preds {
        preds.sort_unstable();
        preds.dedup();
    }
    for (b, block) in f.blocks.iter_enumerated() {
        let expected = &actual_preds[b.index()];
        let mut sorted_actual = block.preds.clone();
        sorted_actual.sort_unstable();
        sorted_actual.dedup();
        let has_dups = sorted_actual.len() != block.preds.len();
        if has_dups || sorted_actual != *expected {
            errors.push(IrError::PredecessorMismatch {
                block: b,
                expected: expected.clone(),
                actual: block.preds.clone(),
            });
        }
    }

    actual_preds
}

/// Shared mutable validation state carried across instruction checks inside one function.
struct InstValidationCtx<'a> {
    f: &'a Function,
    seen_param_indices: BTreeSet<u32>,
    def_loc: BTreeMap<ValueIdx, (BlockIdx, usize)>,
    errors: &'a mut Vec<IrError>,
}

/// Validates instruction placement, duplicate definitions, conditional indices, phi invariants,
/// parameter indices, try-edge targets, and the 1-to-1 `ValueIdx` <-> `InstIdx` bijection.
fn validate_block_insts(
    f: &Function,
    errors: &mut Vec<IrError>,
) -> BTreeMap<ValueIdx, (BlockIdx, usize)> {
    let mut ctx = InstValidationCtx {
        f,
        seen_param_indices: BTreeSet::new(),
        def_loc: BTreeMap::new(),
        errors,
    };

    for (b, block) in f.blocks.iter_enumerated() {
        let mut seen_non_phi = false;
        let block_preds_set: BTreeSet<BlockIdx> = block.preds.iter().copied().collect();

        for (pos, &inst_idx) in block.insts.iter().enumerate() {
            validate_single_inst(
                &mut ctx,
                b,
                pos,
                inst_idx,
                &block.preds,
                &block_preds_set,
                &mut seen_non_phi,
            );
        }
    }

    for raw in 0..f.values.len() {
        let value = ValueIdx::new(raw);
        if !ctx.def_loc.contains_key(&value) {
            ctx.errors.push(IrError::UnplacedValue { value });
        }
    }

    ctx.def_loc
}

/// Validates a single instruction inside `block` and records its defining location.
fn validate_single_inst(
    ctx: &mut InstValidationCtx<'_>,
    block: BlockIdx,
    pos: usize,
    inst_idx: InstIdx,
    block_preds: &[BlockIdx],
    block_preds_set: &BTreeSet<BlockIdx>,
    seen_non_phi: &mut bool,
) {
    if inst_idx.index() >= ctx.f.values.len() {
        ctx.errors.push(IrError::DanglingInst {
            block,
            inst: inst_idx,
        });
        return;
    }
    let val = inst_idx.to_value();
    if let Some(&(first_block, _)) = ctx.def_loc.get(&val) {
        ctx.errors.push(IrError::DuplicateInst {
            inst: inst_idx,
            first_block,
            second_block: block,
        });
    } else {
        ctx.def_loc.insert(val, (block, pos));
    }

    let data = &ctx.f.values[val];
    if let Some(cond_idx) = data.conditional {
        if (cond_idx as usize) >= ctx.f.conditionals.len() {
            ctx.errors.push(IrError::InvalidConditionalIndex {
                block,
                inst: inst_idx,
                index: cond_idx,
                count: ctx.f.conditionals.len(),
            });
        }
    }

    match &data.inst {
        Inst::Phi(ops) => {
            if *seen_non_phi {
                ctx.errors.push(IrError::PhiNotAtBlockStart {
                    block,
                    inst: inst_idx,
                });
            }
            validate_phi_ops(
                ctx.f.blocks.len(),
                block,
                inst_idx,
                ops,
                block_preds,
                block_preds_set,
                ctx.errors,
            );
        }
        Inst::Param(idx) => {
            *seen_non_phi = true;
            let repeated = !ctx.seen_param_indices.insert(*idx);
            if repeated || (*idx as usize) >= ctx.f.params.len() {
                ctx.errors.push(IrError::InvalidParamIndex {
                    block,
                    inst: inst_idx,
                    index: *idx,
                    param_count: ctx.f.params.len(),
                });
            }
        }
        Inst::TryEdge { handler } => {
            *seen_non_phi = true;
            if handler.index() >= ctx.f.blocks.len() {
                ctx.errors.push(IrError::DanglingBlock {
                    from: block,
                    target: *handler,
                });
            }
        }
        _ => *seen_non_phi = true,
    }
}

/// Validates that a `Phi` instruction matches its enclosing block's predecessor list.
fn validate_phi_ops(
    num_blocks: usize,
    block: BlockIdx,
    inst_idx: InstIdx,
    ops: &[(BlockIdx, ValueIdx)],
    block_preds: &[BlockIdx],
    block_preds_set: &BTreeSet<BlockIdx>,
    errors: &mut Vec<IrError>,
) {
    let mut op_preds_set = BTreeSet::new();
    for &(pred_b, _) in ops {
        if pred_b.index() >= num_blocks {
            errors.push(IrError::DanglingBlock {
                from: block,
                target: pred_b,
            });
        }
        op_preds_set.insert(pred_b);
    }
    if block_preds.is_empty() || ops.len() != block_preds.len() || op_preds_set != *block_preds_set
    {
        errors.push(IrError::PhiArityMismatch {
            block,
            inst: inst_idx,
            expected: block_preds.len(),
            actual: ops.len(),
        });
    }
}

/// Computes the dominator tree and verifies every SSA operand use is dominated by its definition.
fn validate_ssa_dominance(
    f: &Function,
    actual_preds: &[Vec<BlockIdx>],
    def_loc: &BTreeMap<ValueIdx, (BlockIdx, usize)>,
    errors: &mut Vec<IrError>,
) {
    let num_values = f.values.len();
    let dom = DominatorTree::compute(f, actual_preds);
    let check_use = |user_block: BlockIdx,
                     user_inst: Option<InstIdx>,
                     val: ValueIdx,
                     is_dominated: &dyn Fn(BlockIdx, usize) -> bool,
                     errors: &mut Vec<IrError>| {
        if val.index() >= num_values {
            errors.push(IrError::DanglingValue {
                user_block,
                user_inst,
                value: val,
            });
        } else if let Some(&(def_b, def_pos)) = def_loc.get(&val) {
            if !is_dominated(def_b, def_pos) {
                errors.push(IrError::UseBeforeDef {
                    block: user_block,
                    user_inst,
                    value: val,
                });
            }
        } else {
            errors.push(IrError::UseBeforeDef {
                block: user_block,
                user_inst,
                value: val,
            });
        }
    };

    for (b, block) in f.blocks.iter_enumerated() {
        for (pos, &inst_idx) in block.insts.iter().enumerate() {
            if inst_idx.index() >= num_values {
                continue;
            }
            let inst = &f.values[inst_idx.to_value()].inst;
            if let Inst::Phi(ops) = inst {
                for &(pred_b, val) in ops {
                    check_use(
                        b,
                        Some(inst_idx),
                        val,
                        &|def_b, _| dom.dominates(def_b, pred_b),
                        errors,
                    );
                }
            } else {
                for val in inst.operands() {
                    check_use(
                        b,
                        Some(inst_idx),
                        val,
                        &|def_b, def_pos| {
                            if def_b == b {
                                def_pos < pos
                            } else {
                                dom.dominates(def_b, b)
                            }
                        },
                        errors,
                    );
                }
            }
        }

        for val in block.terminator.operands() {
            check_use(b, None, val, &|def_b, _| dom.dominates(def_b, b), errors);
        }
    }
}

/// Validates structural, CFG, phi, parameter, arena-bijection, terminator-span,
/// conditional-index, and SSA dominance invariants on `f`.
///
/// # Errors
///
/// Returns every [`IrError`] violated by `f` if validation fails.
pub fn validate(f: &Function) -> Result<(), Vec<IrError>> {
    let mut errors = Vec::new();
    if f.blocks.is_empty() {
        errors.push(IrError::EmptyFunction);
        return Err(errors);
    }

    let actual_preds = validate_cfg_and_preds(f, &mut errors);
    let def_loc = validate_block_insts(f, &mut errors);
    validate_ssa_dominance(f, &actual_preds, &def_loc, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
