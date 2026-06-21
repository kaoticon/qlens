// Breadcrumb: crates/qlens-ir/src/shape.rs — Canonical statement shape hashing for stable site and usage identifiers.
//! Canonical statement shape hashing for stable `SiteId` / `UsageId` derivation.
//!
//! Computes a BLAKE3 digest of an instruction's normalized expression DAG,
//! alpha-renaming local SSA values and excluding spans, block numbers, debug
//! labels, and parameter names.

use std::collections::{HashMap, HashSet};

use blake3::Hasher;

use crate::ir::{CallTarget, FuncRef, Function, GlobalTarget, Inst, InstIdx, Literal, ValueIdx};

const SHAPE_DOMAIN: &[u8] = b"qlens:qir:shape:v1\0";

/// Returns `true` when two instructions share identical top-level discriminant and
/// non-recursive metadata (so their [`statement_shape_hash`] can possibly match).
#[must_use]
pub fn top_level_shape_matches(a: &Inst, b: &Inst) -> bool {
    match (a, b) {
        (Inst::Const(la), Inst::Const(lb)) => la == lb,
        (Inst::Param(ia), Inst::Param(ib)) => ia == ib,
        (Inst::This, Inst::This)
        | (Inst::Undef, Inst::Undef)
        | (Inst::Index { .. }, Inst::Index { .. })
        | (Inst::IndexStore { .. }, Inst::IndexStore { .. })
        | (Inst::IterNext { .. }, Inst::IterNext { .. })
        | (Inst::TryEdge { .. }, Inst::TryEdge { .. })
        | (Inst::ExceptionValue, Inst::ExceptionValue)
        | (Inst::Rethrow, Inst::Rethrow) => true,
        (Inst::BinOp { op: oa, .. }, Inst::BinOp { op: ob, .. }) => oa == ob,
        (Inst::UnOp { op: oa, .. }, Inst::UnOp { op: ob, .. }) => oa == ob,
        (Inst::Load { field: fa, .. }, Inst::Load { field: fb, .. })
        | (Inst::Store { field: fa, .. }, Inst::Store { field: fb, .. }) => fa == fb,
        (
            Inst::Slice {
                lo: loa, hi: hia, ..
            },
            Inst::Slice {
                lo: lob, hi: hib, ..
            },
        ) => loa.is_some() == lob.is_some() && hia.is_some() == hib.is_some(),
        (Inst::Concat(va), Inst::Concat(vb)) => va.len() == vb.len(),
        (Inst::New { ty: ta, args: aa }, Inst::New { ty: tb, args: ab }) => {
            ta == tb && aa.len() == ab.len()
        }
        (
            Inst::Call {
                target: ta,
                recv: ra,
                args: aa,
                kwargs: ka,
            },
            Inst::Call {
                target: tb,
                recv: rb,
                args: ab,
                kwargs: kb,
            },
        ) => {
            let target_eq = match (ta, tb) {
                (CallTarget::Static(sa), CallTarget::Static(sb)) => sa == sb,
                (CallTarget::Virtual { method: ma }, CallTarget::Virtual { method: mb }) => {
                    ma == mb
                }
                (CallTarget::Dynamic(_), CallTarget::Dynamic(_)) => true,
                (CallTarget::Candidates(ca), CallTarget::Candidates(cb)) => ca == cb,
                (CallTarget::Unknown { name: na }, CallTarget::Unknown { name: nb }) => na == nb,
                (
                    CallTarget::Foreign {
                        abi: aa1,
                        symbol: sa1,
                    },
                    CallTarget::Foreign {
                        abi: ab1,
                        symbol: sb1,
                    },
                ) => aa1 == ab1 && sa1 == sb1,
                _ => false,
            };
            target_eq
                && ra.is_some() == rb.is_some()
                && aa.len() == ab.len()
                && ka.len() == kb.len()
                && ka.iter().zip(kb).all(|((na, _), (nb, _))| na == nb)
        }
        (Inst::Phi(oa), Inst::Phi(ob)) => oa.len() == ob.len(),
        (Inst::Cast { ty: ta, .. }, Inst::Cast { ty: tb, .. })
        | (Inst::TypeTest { ty: ta, .. }, Inst::TypeTest { ty: tb, .. }) => ta == tb,
        (Inst::CatchMatch { ty: ta, .. }, Inst::CatchMatch { ty: tb, .. }) => ta == tb,
        (
            Inst::Lambda {
                func: fa,
                captures: ca,
            },
            Inst::Lambda {
                func: fb,
                captures: cb,
            },
        ) => {
            let fn_eq = match (fa, fb) {
                (FuncRef::Func(_), FuncRef::Func(_)) => true,
                (FuncRef::Symbol(sa), FuncRef::Symbol(sb)) => sa == sb,
                _ => false,
            };
            fn_eq && ca.len() == cb.len()
        }
        (Inst::GlobalRef(ga), Inst::GlobalRef(gb)) => ga == gb,
        (
            Inst::Opaque {
                kind: ka, args: aa, ..
            },
            Inst::Opaque {
                kind: kb, args: ab, ..
            },
        ) => ka == kb && aa.len() == ab.len(),
        _ => false,
    }
}

/// Computes the 256-bit statement shape hash for `inst` inside `f`.
///
/// The hash covers the canonical instruction structure, literal values, symbol
/// targets, parameter indices, and backward operand expression DAG with local
/// SSA values alpha-renamed in traversal order. It is invariant to local
/// variable renaming, source span shifts, block renumbering, debug labels on
/// [`Inst::Opaque`], and insertion or reordering of unrelated statements, and
/// changes whenever any literal or operation in the expression cone changes.
#[must_use]
pub fn statement_shape_hash(f: &Function, inst: InstIdx) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(SHAPE_DOMAIN);
    let mut alpha = HashMap::new();
    let mut expanded = HashSet::new();
    hash_value(f, inst.to_value(), &mut alpha, &mut expanded, &mut hasher);
    *hasher.finalize().as_bytes()
}

/// Hashes a length-prefixed byte slice under `tag`.
fn hash_bytes(hasher: &mut Hasher, tag: &[u8], bytes: &[u8]) {
    hasher.update(tag);
    let len = u64::try_from(bytes.len()).expect("slice length overflowed u64");
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

/// Hashes a length-prefixed UTF-8 string under `tag`.
fn hash_str(hasher: &mut Hasher, tag: &[u8], s: &str) {
    hash_bytes(hasher, tag, s.as_bytes());
}

/// Hashes a `u32` scalar under `tag`.
fn hash_u32(hasher: &mut Hasher, tag: &[u8], val: u32) {
    hasher.update(tag);
    hasher.update(&val.to_le_bytes());
}

/// Recursively hashes `val` with alpha-renaming and cycle/sharing detection.
fn hash_value(
    f: &Function,
    val: ValueIdx,
    alpha: &mut HashMap<ValueIdx, u32>,
    expanded: &mut HashSet<ValueIdx>,
    hasher: &mut Hasher,
) {
    let next_id = u32::try_from(alpha.len()).expect("alpha map overflowed u32");
    let alpha_id = *alpha.entry(val).or_insert(next_id);
    hash_u32(hasher, b"val:", alpha_id);

    if !expanded.insert(val) {
        hasher.update(b"backref;");
        return;
    }

    let Some(data) = f.values.get(val) else {
        hasher.update(b"missing;");
        return;
    };
    hash_inst(&data.inst, f, alpha, expanded, hasher);
}

/// Hashes a literal constant payload.
fn hash_literal(lit: &Literal, hasher: &mut Hasher) {
    match lit {
        Literal::Str(s) => hash_str(hasher, b"lit:str:", s),
        Literal::Int(n) => {
            hasher.update(b"lit:int:");
            hasher.update(&n.to_le_bytes());
        }
        Literal::Bytes(b) => hash_bytes(hasher, b"lit:bytes:", b),
        Literal::Bool(b) => {
            hasher.update(b"lit:bool:");
            hasher.update(&[u8::from(*b)]);
        }
        Literal::Null => {
            hasher.update(b"lit:null;");
        }
    }
}

/// Hashes an ordered slice of SSA value operands.
fn hash_value_slice(
    vals: &[ValueIdx],
    f: &Function,
    alpha: &mut HashMap<ValueIdx, u32>,
    expanded: &mut HashSet<ValueIdx>,
    hasher: &mut Hasher,
) {
    let len = u32::try_from(vals.len()).expect("operand list overflowed u32");
    hash_u32(hasher, b"len:", len);
    for &v in vals {
        hash_value(f, v, alpha, expanded, hasher);
    }
}

/// Hashes an optional SSA value operand while distinguishing `None` from `Some`.
fn hash_opt_value(
    opt: Option<ValueIdx>,
    tag_some: &[u8],
    tag_none: &[u8],
    f: &Function,
    alpha: &mut HashMap<ValueIdx, u32>,
    expanded: &mut HashSet<ValueIdx>,
    hasher: &mut Hasher,
) {
    match opt {
        Some(v) => {
            hasher.update(tag_some);
            hash_value(f, v, alpha, expanded, hasher);
        }
        None => {
            hasher.update(tag_none);
        }
    }
}

/// Hashes a [`CallTarget`] discriminant and its symbol or dynamic operand.
fn hash_call_target(
    target: &CallTarget,
    f: &Function,
    alpha: &mut HashMap<ValueIdx, u32>,
    expanded: &mut HashSet<ValueIdx>,
    hasher: &mut Hasher,
) {
    match target {
        CallTarget::Static(sym) => {
            hasher.update(b"target:static;");
            hash_str(hasher, b"sym:", sym.as_str());
        }
        CallTarget::Virtual { method } => {
            hasher.update(b"target:virtual;");
            hash_str(hasher, b"method:", method);
        }
        CallTarget::Dynamic(callee) => {
            hasher.update(b"target:dynamic;");
            hash_value(f, *callee, alpha, expanded, hasher);
        }
        CallTarget::Candidates(cands) => {
            hasher.update(b"target:candidates;");
            let len = u32::try_from(cands.len()).expect("candidate list overflowed u32");
            hash_u32(hasher, b"cand_len:", len);
            for sym in cands {
                hash_str(hasher, b"sym:", sym.as_str());
            }
        }
        CallTarget::Unknown { name } => {
            hasher.update(b"target:unknown;");
            hash_str(hasher, b"name:", name);
        }
        CallTarget::Foreign { abi, symbol } => {
            hasher.update(b"target:foreign;");
            hash_str(hasher, b"abi:", abi.as_str());
            hash_str(hasher, b"sym:", symbol.as_str());
        }
    }
}

/// Hashes an `Inst::Call` target, optional receiver, positional arguments, and keyword arguments.
#[expect(
    clippy::too_many_arguments,
    reason = "shape hashing passes instruction fields and traversal state directly without allocating a wrapper"
)]
fn hash_call(
    target: &CallTarget,
    recv: Option<ValueIdx>,
    args: &[ValueIdx],
    kwargs: &[(String, ValueIdx)],
    f: &Function,
    alpha: &mut HashMap<ValueIdx, u32>,
    expanded: &mut HashSet<ValueIdx>,
    hasher: &mut Hasher,
) {
    hasher.update(b"op:call;");
    hash_call_target(target, f, alpha, expanded, hasher);
    hash_opt_value(recv, b"recv:1;", b"recv:0;", f, alpha, expanded, hasher);
    hash_value_slice(args, f, alpha, expanded, hasher);
    let kw_len = u32::try_from(kwargs.len()).expect("kwargs overflowed u32");
    hash_u32(hasher, b"kwargs:", kw_len);
    for (name, val) in kwargs {
        hash_str(hasher, b"kw:", name);
        hash_value(f, *val, alpha, expanded, hasher);
    }
}

/// Hashes a [`GlobalTarget`] discriminant and its optional symbol, config key, or env name.
fn hash_global_ref(target: &GlobalTarget, hasher: &mut Hasher) {
    hasher.update(b"op:global;");
    match target {
        GlobalTarget::Symbol(sym) => hash_str(hasher, b"g:sym:", sym.as_str()),
        GlobalTarget::Config(Some(key)) => hash_str(hasher, b"g:cfg:some:", key),
        GlobalTarget::Config(None) => {
            hasher.update(b"g:cfg:any;");
        }
        GlobalTarget::Env(Some(name)) => hash_str(hasher, b"g:env:some:", name),
        GlobalTarget::Env(None) => {
            hasher.update(b"g:env:any;");
        }
    }
}

/// Hashes a single SSA instruction and recursively visits its operands.
fn hash_inst(
    inst: &Inst,
    f: &Function,
    alpha: &mut HashMap<ValueIdx, u32>,
    expanded: &mut HashSet<ValueIdx>,
    hasher: &mut Hasher,
) {
    if hash_data_inst(inst, f, alpha, expanded, hasher) {
        return;
    }
    hash_control_and_type_inst(inst, f, alpha, expanded, hasher);
}

/// Hashes value-producing, memory, and call SSA instructions; returns `true` when handled.
fn hash_data_inst(
    inst: &Inst,
    f: &Function,
    alpha: &mut HashMap<ValueIdx, u32>,
    expanded: &mut HashSet<ValueIdx>,
    hasher: &mut Hasher,
) -> bool {
    match inst {
        Inst::Const(lit) => {
            hasher.update(b"op:const;");
            hash_literal(lit, hasher);
        }
        Inst::Param(idx) => {
            hasher.update(b"op:param;");
            hash_u32(hasher, b"pidx:", *idx);
        }
        Inst::This => {
            hasher.update(b"op:this;");
        }
        Inst::Undef => {
            hasher.update(b"op:undef;");
        }
        Inst::BinOp { op, lhs, rhs } => {
            hasher.update(b"op:binop;");
            hash_str(hasher, b"bop:", op.as_str());
            hash_value(f, *lhs, alpha, expanded, hasher);
            hash_value(f, *rhs, alpha, expanded, hasher);
        }
        Inst::UnOp { op, value } => {
            hasher.update(b"op:unop;");
            hash_str(hasher, b"uop:", op.as_str());
            hash_value(f, *value, alpha, expanded, hasher);
        }
        Inst::Load { base, field } => {
            hasher.update(b"op:load;");
            hash_str(hasher, b"field:", field.as_str());
            hash_value(f, *base, alpha, expanded, hasher);
        }
        Inst::Store { base, field, value } => {
            hasher.update(b"op:store;");
            hash_str(hasher, b"field:", field.as_str());
            hash_value(f, *base, alpha, expanded, hasher);
            hash_value(f, *value, alpha, expanded, hasher);
        }
        Inst::Index { base, idx } => {
            hasher.update(b"op:index;");
            hash_value(f, *base, alpha, expanded, hasher);
            hash_value(f, *idx, alpha, expanded, hasher);
        }
        Inst::IndexStore { base, idx, value } => {
            hasher.update(b"op:index_store;");
            hash_value(f, *base, alpha, expanded, hasher);
            hash_value(f, *idx, alpha, expanded, hasher);
            hash_value(f, *value, alpha, expanded, hasher);
        }
        Inst::Slice { base, lo, hi } => {
            hasher.update(b"op:slice;");
            hash_value(f, *base, alpha, expanded, hasher);
            hash_opt_value(*lo, b"lo:1;", b"lo:0;", f, alpha, expanded, hasher);
            hash_opt_value(*hi, b"hi:1;", b"hi:0;", f, alpha, expanded, hasher);
        }
        Inst::IterNext { iter } => {
            hasher.update(b"op:iter_next;");
            hash_value(f, *iter, alpha, expanded, hasher);
        }
        Inst::Concat(vals) => {
            hasher.update(b"op:concat;");
            hash_value_slice(vals, f, alpha, expanded, hasher);
        }
        Inst::New { ty, args } => {
            hasher.update(b"op:new;");
            hash_str(hasher, b"ty:", ty.as_str());
            hash_value_slice(args, f, alpha, expanded, hasher);
        }
        Inst::Call {
            target,
            recv,
            args,
            kwargs,
        } => hash_call(target, *recv, args, kwargs, f, alpha, expanded, hasher),
        _ => return false,
    }
    true
}

/// Hashes phi, typing, closure, global, exception, and opaque SSA instructions.
fn hash_control_and_type_inst(
    inst: &Inst,
    f: &Function,
    alpha: &mut HashMap<ValueIdx, u32>,
    expanded: &mut HashSet<ValueIdx>,
    hasher: &mut Hasher,
) {
    match inst {
        Inst::Phi(ops) => {
            hasher.update(b"op:phi;");
            let op_len = u32::try_from(ops.len()).expect("phi operands overflowed u32");
            hash_u32(hasher, b"phi_len:", op_len);
            // Omit raw BlockIdx numbers so block renumbering preserves shape hashes.
            for &(_, val) in ops {
                hash_value(f, val, alpha, expanded, hasher);
            }
        }
        Inst::Cast { value, ty } => {
            hasher.update(b"op:cast;");
            hash_str(hasher, b"ty:", ty.as_str());
            hash_value(f, *value, alpha, expanded, hasher);
        }
        Inst::TypeTest { value, ty } => {
            hasher.update(b"op:type_test;");
            hash_str(hasher, b"ty:", ty.as_str());
            hash_value(f, *value, alpha, expanded, hasher);
        }
        Inst::Lambda { func, captures } => {
            hasher.update(b"op:lambda;");
            match func {
                FuncRef::Func(_) => {
                    hasher.update(b"local_fn;");
                }
                FuncRef::Symbol(sym) => hash_str(hasher, b"sym:", sym.as_str()),
            }
            hash_value_slice(captures, f, alpha, expanded, hasher);
        }
        Inst::GlobalRef(target) => hash_global_ref(target, hasher),
        // Omit raw handler BlockIdx so block renumbering preserves shape hashes.
        Inst::TryEdge { .. } => {
            hasher.update(b"op:try_edge;");
        }
        Inst::CatchMatch { exc, ty } => {
            hasher.update(b"op:catch_match;");
            match ty {
                Some(t) => hash_str(hasher, b"ty:1:", t.as_str()),
                None => {
                    hasher.update(b"ty:0;");
                }
            }
            hash_value(f, *exc, alpha, expanded, hasher);
        }
        Inst::ExceptionValue => {
            hasher.update(b"op:exception_value;");
        }
        Inst::Rethrow => {
            hasher.update(b"op:rethrow;");
        }
        Inst::Opaque { kind, args, .. } => {
            hasher.update(b"op:opaque;");
            hash_str(hasher, b"kind:", kind.as_str());
            hash_value_slice(args, f, alpha, expanded, hasher);
        }
        _ => unreachable!("data instruction handled by hash_data_inst"),
    }
}
