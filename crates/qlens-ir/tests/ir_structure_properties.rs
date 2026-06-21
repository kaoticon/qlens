// Breadcrumb: crates/qlens-ir/tests/ir_structure_properties.rs — Property tests for qIR validator and shape hash laws.
//! Property-based tests for `qlens-ir` validator and shape hash laws

use proptest::prelude::*;
use qlens_core::{Span, Symbols};
use qlens_ir::{
    statement_shape_hash, validate, Block, BlockIdx, CallTarget, FuncAttrs, Function,
    FunctionBuilder, Inst, InstData, InstIdx, IrError, Literal, SymbolPath, Terminator, TypeRef,
    ValueIdx, VarKey,
};

fn build_diamond_or_branch_fn(
    symbols: &Symbols,
    extra_hops: usize,
    lit_a: &str,
    lit_b: &str,
) -> (Function, BlockIdx) {
    let file = symbols.intern("src/CipherProvider.java");
    let s = |a, b| Span {
        file,
        byte_start: a,
        byte_end: b,
    };

    let mut b = FunctionBuilder::with_symbols("Provider#select", s(0, 500), symbols);
    let entry = b.new_block();
    b.switch_to(entry);
    let p_cond = b.add_param("flag", Some(TypeRef::from("boolean")), s(1, 10));
    let mut prev = entry;
    for hop in 0..extra_hops {
        let next = b.new_block();
        b.jump(next);
        b.seal_block(prev);
        b.switch_to(next);
        let _noise = b.emit(
            Inst::Const(Literal::Int(i128::try_from(hop).expect("small hop"))),
            s(11, 15),
        );
        prev = next;
    }

    let then_b = b.new_block();
    let else_b = b.new_block();
    let merge_b = b.new_block();
    b.branch(p_cond, Some(s(1, 10)), then_b, else_b);
    b.seal_block(prev);

    let v_alg = VarKey::new(7);

    b.switch_to(then_b);
    let va = b.emit(Inst::Const(Literal::Str(lit_a.to_owned())), s(20, 30));
    b.write_var(v_alg, then_b, va);
    b.jump(merge_b);
    b.seal_block(then_b);

    b.switch_to(else_b);
    let vb = b.emit(Inst::Const(Literal::Str(lit_b.to_owned())), s(40, 50));
    b.write_var(v_alg, else_b, vb);
    b.jump(merge_b);
    b.seal_block(else_b);

    b.switch_to(merge_b);
    let chosen = b.read_var(v_alg, merge_b);
    let _call = b.emit(
        Inst::Call {
            target: CallTarget::Static(SymbolPath::from("javax.crypto.Cipher.getInstance")),
            recv: None,
            args: vec![chosen],
            kwargs: Vec::new(),
        },
        s(60, 95),
    );
    b.ret(Some(chosen));
    b.seal_block(merge_b);

    let func = b.finish().expect("builder constructs valid diamond CFG");
    (func, merge_b)
}

struct ConcatCase<'a> {
    var_mode: VarKey,
    param_name: &'a str,
    noise_before: &'a [Literal],
    span_shift: u32,
    file_path: &'a str,
    alg_prefix: &'a str,
    alg_mode: &'a str,
}

fn build_concat_call_fn(symbols: &Symbols, spec: &ConcatCase<'_>) -> (Function, InstIdx) {
    let file = symbols.intern(spec.file_path);
    let s = |a: u32, b: u32| Span {
        file,
        byte_start: a.saturating_add(spec.span_shift),
        byte_end: b.saturating_add(spec.span_shift),
    };

    let mut b = FunctionBuilder::with_symbols("Provider#build", s(0, 500), symbols);
    let entry = b.new_block();
    b.switch_to(entry);
    let p_extra = b.add_param(spec.param_name, Some(TypeRef::from("String")), s(5, 12));

    for (i, lit) in spec.noise_before.iter().enumerate() {
        let base_off = u32::try_from(i).unwrap_or(0) * 5;
        let v_n = b.emit(Inst::Const(lit.clone()), s(20 + base_off, 23 + base_off));
        let _ignored = b.emit(
            Inst::Call {
                target: CallTarget::Unknown {
                    name: format!("trace_{i}"),
                },
                recv: None,
                args: vec![v_n],
                kwargs: Vec::new(),
            },
            s(23 + base_off, 24 + base_off),
        );
    }

    let v_p = b.emit(
        Inst::Const(Literal::Str(spec.alg_prefix.to_owned())),
        s(100, 108),
    );
    let v_m = b.emit(
        Inst::Const(Literal::Str(spec.alg_mode.to_owned())),
        s(110, 120),
    );
    b.write_var(spec.var_mode, entry, v_m);
    let read_m = b.read_var(spec.var_mode, entry);
    let v_cat = b.emit(Inst::Concat(vec![v_p, read_m, p_extra]), s(130, 150));
    let target_call = b.emit(
        Inst::Call {
            target: CallTarget::Static(SymbolPath::from("javax.crypto.Cipher.getInstance")),
            recv: None,
            args: vec![v_cat],
            kwargs: Vec::new(),
        },
        s(160, 210),
    );
    b.ret(Some(target_call));
    b.seal_block(entry);

    let func = b.finish().expect("valid concat call fn");
    (func, target_call.to_inst())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 10_000,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn validator_rejects_use_before_def_mutations(
        extra_hops in 0usize..5,
        swap_within_block in any::<bool>(),
    ) {
        let symbols = Symbols::new();
        let (mut func, merge_b) =
            build_diamond_or_branch_fn(&symbols, extra_hops, "AES/GCM/NoPadding", "AES/CBC/PKCS5Padding");
        assert!(validate(&func).is_ok());

        if swap_within_block {
            // Inside `merge_b`, `insts` has `[phi, call]`. Swapping places the call before `phi`!
            func.blocks[merge_b].insts.swap(0, 1);
        } else {
            // Use a value defined in `then` branch inside sibling `else` branch (non-dominating).
            let else_b = BlockIdx::from_raw(u32::try_from(extra_hops + 2).expect("idx"));
            let then_b = BlockIdx::from_raw(u32::try_from(extra_hops + 1).expect("idx"));
            let then_def = func.blocks[then_b].insts[0].to_value();
            let bad_use = func.values.push(InstData {
                inst: Inst::Concat(vec![then_def]),
                span: func.span,
                conditional: None,
            });
            func.blocks[else_b].insts.push(bad_use.to_inst());
        }

        let errs = validate(&func).expect_err("use before def must fail validation");
        prop_assert!(
            errs.iter().any(|e| matches!(e, IrError::UseBeforeDef { .. })),
            "expected UseBeforeDef in {errs:?}"
        );
    }

    #[test]
    fn validator_rejects_missing_terminator_mutations(
        extra_hops in 0usize..5,
        block_pick in 0usize..16,
    ) {
        let symbols = Symbols::new();
        let (mut func, _) =
            build_diamond_or_branch_fn(&symbols, extra_hops, "AES/GCM/NoPadding", "AES/CBC/PKCS5Padding");
        assert!(validate(&func).is_ok());

        let target = BlockIdx::new(block_pick % func.blocks.len());
        func.blocks[target].terminator = Terminator::None;

        let errs = validate(&func).expect_err("missing terminator must fail validation");
        prop_assert!(
            errs.contains(&IrError::MissingTerminator { block: target }),
            "expected MissingTerminator({target}) in {errs:?}"
        );
    }

    #[test]
    fn validator_rejects_phi_arity_mutations(
        extra_hops in 0usize..5,
        mode in 0u8..3,
    ) {
        let symbols = Symbols::new();
        let (mut func, merge_b) =
            build_diamond_or_branch_fn(&symbols, extra_hops, "AES/GCM/NoPadding", "AES/CBC/PKCS5Padding");
        assert!(validate(&func).is_ok());

        let phi_val = func.blocks[merge_b].insts[0].to_value();
        let Inst::Phi(ops) = &mut func.values[phi_val].inst else {
            panic!("expected Phi at start of merge_b");
        };
        match mode {
            0 => {
                ops.pop();
            }
            1 => {
                ops.push(ops[0]);
            }
            _ => {
                // Assign wrong incoming block id (entry block b0 is not a predecessor of merge_b).
                ops[0].0 = BlockIdx::from_raw(0);
            }
        }

        let errs = validate(&func).expect_err("malformed phi arity must fail validation");
        prop_assert!(
            errs.iter().any(|e| matches!(e, IrError::PhiArityMismatch { block, .. } if *block == merge_b)),
            "expected PhiArityMismatch in {errs:?}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn validator_rejects_phi_placement_dangling_and_pred_mismatch(
        extra_hops in 0usize..4,
        mutation in 0u8..5,
    ) {
        let symbols = Symbols::new();
        let (mut func, merge_b) =
            build_diamond_or_branch_fn(&symbols, extra_hops, "AES/GCM/NoPadding", "AES/CBC/PKCS5Padding");

        match mutation {
            0 => {
                // PhiNotAtBlockStart: move non-phi instruction ahead of phi.
                let extra = func.values.push(InstData {
                    inst: Inst::Const(Literal::Bool(true)),
                    span: func.span,
                    conditional: None,
                });
                func.blocks[merge_b].insts.insert(0, extra.to_inst());
                let errs = validate(&func).expect_err("must reject late phi");
                prop_assert!(
                    errs.iter()
                        .any(|e| matches!(e, IrError::PhiNotAtBlockStart { .. })),
                    "expected PhiNotAtBlockStart in {errs:?}"
                );
            }
            1 => {
                // DanglingInst
                func.blocks[merge_b].insts.push(InstIdx::from_raw(9999));
                let errs = validate(&func).expect_err("must reject dangling inst");
                prop_assert!(
                    errs.iter()
                        .any(|e| matches!(e, IrError::DanglingInst { .. })),
                    "expected DanglingInst in {errs:?}"
                );
            }
            2 => {
                // DanglingValue
                let bad = func.values.push(InstData {
                    inst: Inst::Concat(vec![ValueIdx::from_raw(9999)]),
                    span: func.span,
                    conditional: None,
                });
                func.blocks[merge_b].insts.push(bad.to_inst());
                let errs = validate(&func).expect_err("must reject dangling value");
                prop_assert!(
                    errs.iter()
                        .any(|e| matches!(e, IrError::DanglingValue { .. })),
                    "expected DanglingValue in {errs:?}"
                );
            }
            3 => {
                // InvalidParamIndex
                let bad_param = func.values.push(InstData {
                    inst: Inst::Param(42),
                    span: func.span,
                    conditional: None,
                });
                func.blocks[BlockIdx::from_raw(0)].insts.push(bad_param.to_inst());
                let errs = validate(&func).expect_err("must reject out-of-range param");
                prop_assert!(
                    errs.iter()
                        .any(|e| matches!(e, IrError::InvalidParamIndex { .. })),
                    "expected InvalidParamIndex in {errs:?}"
                );
            }
            _ => {
                // PredecessorMismatch
                func.blocks[merge_b].preds.pop();
                let errs = validate(&func).expect_err("must reject stale preds");
                prop_assert!(
                    errs.iter()
                        .any(|e| matches!(e, IrError::PredecessorMismatch { .. })),
                    "expected PredecessorMismatch in {errs:?}"
                );
            }
        }
    }

    #[test]
    fn shape_hash_invariance_and_literal_sensitivity_laws(
        var_id_a in 0u32..1000,
        var_id_b in 1000u32..2000,
        param_a in "[a-z]{3,8}",
        param_b in "[a-z]{3,8}",
        noise_count in 1usize..6,
        span_shift in 1u32..50_000,
    ) {
        let symbols = Symbols::new();
        let noise: Vec<Literal> = (0..noise_count)
            .map(|i| Literal::Int(i128::try_from(i).expect("idx")))
            .collect();
        let noise_reordered: Vec<Literal> = noise.iter().rev().cloned().collect();

        let (fn_base, inst_base) = build_concat_call_fn(
            &symbols,
            &ConcatCase {
                var_mode: VarKey::new(var_id_a),
                param_name: &param_a,
                noise_before: &[],
                span_shift: 0,
                file_path: "a/File.java",
                alg_prefix: "AES/",
                alg_mode: "CBC/PKCS5Padding",
            },
        );
        let (fn_perturbed, inst_perturbed) = build_concat_call_fn(
            &symbols,
            &ConcatCase {
                var_mode: VarKey::new(var_id_b),
                param_name: &param_b,
                noise_before: &noise,
                span_shift,
                file_path: "other/dir/RenamedFile.java",
                alg_prefix: "AES/",
                alg_mode: "CBC/PKCS5Padding",
            },
        );
        let (fn_reordered, inst_reordered) = build_concat_call_fn(
            &symbols,
            &ConcatCase {
                var_mode: VarKey::new(var_id_b),
                param_name: &param_b,
                noise_before: &noise_reordered,
                span_shift,
                file_path: "other/dir/RenamedFile.java",
                alg_prefix: "AES/",
                alg_mode: "CBC/PKCS5Padding",
            },
        );

        prop_assert_eq!(
            statement_shape_hash(&fn_base, inst_base),
            statement_shape_hash(&fn_perturbed, inst_perturbed)
        );
        prop_assert_eq!(
            statement_shape_hash(&fn_base, inst_base),
            statement_shape_hash(&fn_reordered, inst_reordered)
        );

        let (fn_diff_lit, inst_diff_lit) = build_concat_call_fn(
            &symbols,
            &ConcatCase {
                var_mode: VarKey::new(var_id_a),
                param_name: &param_a,
                noise_before: &[],
                span_shift: 0,
                file_path: "a/File.java",
                alg_prefix: "AES/",
                alg_mode: "GCM/NoPadding",
            },
        );
        prop_assert_ne!(
            statement_shape_hash(&fn_base, inst_base),
            statement_shape_hash(&fn_diff_lit, inst_diff_lit)
        );
    }
}

#[test]
fn empty_function_and_duplicate_inst_are_rejected() {
    let symbols = Symbols::new();
    let file = symbols.intern("src/Empty.java");
    let empty = Function {
        name: "Empty#f".into(),
        params: Vec::new(),
        blocks: qlens_ir::IndexVec::new(),
        values: qlens_ir::IndexVec::new(),
        span: Span {
            file,
            byte_start: 0,
            byte_end: 1,
        },
        attrs: FuncAttrs::default(),
        local_bindings: Vec::new(),
        conditionals: Vec::new(),
    };
    assert_eq!(validate(&empty), Err(vec![IrError::EmptyFunction]));

    let mut duplicate = empty;
    let val = duplicate.values.push(InstData {
        inst: Inst::Const(Literal::Null),
        span: duplicate.span,
        conditional: None,
    });
    let b0 = duplicate.blocks.push(Block {
        insts: vec![val.to_inst()],
        terminator: Terminator::Jump(BlockIdx::from_raw(1)),
        preds: Vec::new(),
    });
    let b1 = duplicate.blocks.push(Block {
        insts: vec![val.to_inst()],
        terminator: Terminator::Return(None),
        preds: vec![b0],
    });
    let errs = validate(&duplicate).expect_err("duplicate inst must fail");
    assert!(errs.contains(&IrError::DuplicateInst {
        inst: val.to_inst(),
        first_block: b0,
        second_block: b1,
    }));
}

#[test]
fn validator_checks_unplaced_values_switch_and_conditional_indices() {
    let symbols = Symbols::new();
    let file = symbols.intern("src/SwitchCheck.java");
    let other_file = symbols.intern("src/Other.java");
    let s = |a, b| Span {
        file,
        byte_start: a,
        byte_end: b,
    };

    let mut b = FunctionBuilder::with_symbols("Switch#dispatch", s(0, 100), &symbols);
    let entry = b.entry_block();
    let arm = b.new_block();
    let default = b.new_block();
    b.switch_to(entry);
    let p = b.add_param("tag", None, s(1, 5));
    let k = b.emit_conditional(
        Inst::Const(Literal::Int(1)),
        s(6, 7),
        Some(qlens_ir::ConditionalTag::Active {
            condition: "FLAG".to_owned(),
        }),
    );
    b.switch(
        p,
        Some(s(1, 5)),
        vec![qlens_ir::SwitchCase {
            values: vec![k],
            target: arm,
        }],
        default,
    );
    b.seal_block(entry);
    b.switch_to(arm);
    b.ret(Some(k));
    b.seal_block(arm);
    b.switch_to(default);
    b.ret(None);
    b.seal_block(default);

    let mut func = b.finish().expect("valid switch function");
    assert_eq!(func.conditionals.len(), 1);
    assert!(validate(&func).is_ok());

    let unplaced = func.values.push(InstData {
        inst: Inst::Undef,
        span: s(8, 9),
        conditional: Some(9),
    });
    let errs = validate(&func).expect_err("unplaced value must fail validation");
    assert!(errs.contains(&IrError::UnplacedValue { value: unplaced }));

    func.blocks[default].insts.push(unplaced.to_inst());
    func.blocks[entry].terminator = Terminator::Branch {
        cond: p,
        cond_span: Some(Span {
            file: other_file,
            byte_start: 10,
            byte_end: 5,
        }),
        then: arm,
        els: default,
    };
    let errs = validate(&func).expect_err("invalid conditional and terminator span must fail");
    assert!(errs
        .iter()
        .any(|e| matches!(e, IrError::InvalidConditionalIndex { index: 9, .. })));
    assert!(errs
        .iter()
        .any(|e| matches!(e, IrError::InvalidTerminatorSpan { .. })));
}
