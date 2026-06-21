// Breadcrumb: crates/qlens-ir/src/lib.rs

//! Language-neutral SSA intermediate representation (`qIR`), builders, and validation.

#![deny(missing_docs)]

pub mod builder;
pub mod ir;
pub mod print;
pub mod shape;
pub mod validate;

pub use builder::{FunctionBuilder, VarKey};
pub use ir::{
    index_vec, BinaryOp, Block, BlockIdx, CallTarget, CallableMethodKind, ConditionalTag,
    FieldName, ForeignAbi, ForeignExport, FuncAttrs, FuncIdx, FuncRef, Function, Global,
    GlobalTarget, Idx, Import, IndexSlice, IndexVec, Inst, InstData, InstIdx, IrDiagnostic,
    IrDiagnosticCode, IrError, JsArgument, JsCallBinding, JsExport, JsForward, JsModuleEvidence,
    JsReceiver, JsSummary, Language, Literal, LocalBinding, Module, ModuleExtensions, OpaqueKind,
    Param, ParamBindingMeta, ParamKind, QualifiedName, SourceAnnotation, SourceAnnotationKind,
    SwitchCase, SymbolPath, Terminator, TypeDecl, TypeField, TypeMethod, TypeRef, UnaryOp,
    ValueData, ValueIdx,
};
pub use print::{print_function, print_inst, print_module};
pub use shape::{statement_shape_hash, top_level_shape_matches};
pub use validate::validate;
