// Breadcrumb: crates/qlens-ir/tests/call_arity_and_parameter_validation.rs — Validator tests for parameter index uniqueness and bounds.
//! `validate` rejects a repeated or out-of-range parameter index while accepting
//! [`CallTarget::Unknown`] calls without a redundant arity field.

use qlens_core::{Span, Symbols};
use qlens_ir::{
    validate, BlockIdx, CallTarget, Function, FunctionBuilder, Inst, InstData, IrError, Literal,
};

/// Returns a synthetic source span for validator unit tests.
fn span(symbols: &Symbols) -> Span {
    let file = symbols.intern("fixture/Params.src");
    Span {
        file,
        byte_start: 0,
        byte_end: 8,
    }
}

/// Builds a function containing a single [`CallTarget::Unknown`] invocation.
fn unknown_call(arg_count: usize) -> Function {
    let symbols = Symbols::new();
    let span = span(&symbols);
    let mut builder = FunctionBuilder::with_symbols("Fixture.Call", span, &symbols);
    let entry = builder.entry_block();
    builder.switch_to(entry);
    let mut args = Vec::with_capacity(arg_count);
    for _ in 0..arg_count {
        args.push(builder.emit(Inst::Const(Literal::Int(2048)), span));
    }
    let _ = builder.emit(
        Inst::Call {
            target: CallTarget::Unknown {
                name: "Fixture.Create".to_owned(),
            },
            recv: None,
            args,
            kwargs: Vec::new(),
        },
        span,
    );
    builder.ret(None);
    builder.seal_block(entry);
    builder.finish().expect("unknown call validates")
}

#[test]
fn validate_accepts_unknown_call_without_arity_field() {
    let func = unknown_call(1);
    validate(&func).expect("unknown call with one argument is valid");
}

/// Builds a function declaring one formal parameter and returning it.
fn one_param_function() -> Function {
    let symbols = Symbols::new();
    let span = span(&symbols);
    let mut builder = FunctionBuilder::with_symbols("Fixture.Params", span, &symbols);
    let entry = builder.entry_block();
    builder.switch_to(entry);
    let param = builder.add_param("arg0", None, span);
    builder.ret(Some(param));
    builder.seal_block(entry);
    builder.finish().expect("one parameter validates")
}

#[test]
fn validate_rejects_repeated_and_out_of_range_param_index() {
    let mut repeated = one_param_function();
    let dup = repeated.values.push(InstData {
        inst: Inst::Param(0),
        span: repeated.span,
        conditional: None,
    });
    repeated.blocks[BlockIdx::from_raw(0)]
        .insts
        .push(dup.to_inst());
    let errs = validate(&repeated).expect_err("a repeated parameter index is invalid");
    assert!(
        errs.iter().any(|err| matches!(
            err,
            IrError::InvalidParamIndex {
                index: 0,
                param_count: 1,
                ..
            }
        )),
        "expected repeated InvalidParamIndex in {errs:?}"
    );

    let mut out_of_range = one_param_function();
    let bad = out_of_range.values.push(InstData {
        inst: Inst::Param(4),
        span: out_of_range.span,
        conditional: None,
    });
    out_of_range.blocks[BlockIdx::from_raw(0)]
        .insts
        .push(bad.to_inst());
    let errs = validate(&out_of_range).expect_err("an index outside the entry list is invalid");
    assert!(
        errs.iter().any(|err| matches!(
            err,
            IrError::InvalidParamIndex {
                index: 4,
                param_count: 1,
                ..
            }
        )),
        "expected out-of-range InvalidParamIndex in {errs:?}"
    );
}
