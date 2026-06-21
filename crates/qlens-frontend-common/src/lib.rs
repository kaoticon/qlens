// Breadcrumb: crates/qlens-frontend-common/src/lib.rs — Shared frontend discovery and qIR re-exports for language frontends.
//! Shared frontend utilities, file discovery classification, and `qIR` re-exports.

#![deny(missing_docs)]

pub mod annotations;
pub mod discovery;
pub mod literals;
pub mod lowering;

pub use annotations::{
    assign_function_tiers_from_parse_tree, bind_target, collect_parse_error_spans,
    extract_tree_sitter_annotations, extract_tree_sitter_annotations_for_file, is_valid_yyyy_mm_dd,
    parse_directives, span_has_parse_error,
};
pub use discovery::{is_test_or_example_path, is_test_path, TestPathPatterns};
pub use literals::{parse_int_literal, IntSyntax};
mod frontend;
pub use frontend::{Frontend, FrontendError, Lowered, SinkLookup};
pub use qlens_core::{ClassifiedFile, FileKind, Origin, Position, Range, RepoPath, Span, Symbols};
pub use qlens_ir::{
    index_vec, print_function, print_inst, print_module, statement_shape_hash, validate, BinaryOp,
    Block, BlockIdx, CallTarget, CallableMethodKind, ConditionalTag, FieldName, ForeignAbi,
    ForeignExport, FuncAttrs, FuncIdx, FuncRef, Function, FunctionBuilder, Global, GlobalTarget,
    Idx, Import, IndexSlice, IndexVec, Inst, InstData, InstIdx, IrDiagnostic, IrDiagnosticCode,
    IrError, JsModuleEvidence, Language, Literal, Module, ModuleExtensions, OpaqueKind, Param,
    ParamBindingMeta, ParamKind, QualifiedName, SourceAnnotation, SourceAnnotationKind, SwitchCase,
    SymbolPath, Terminator, TypeDecl, TypeMethod, TypeRef, UnaryOp, ValueData, ValueIdx, VarKey,
};
