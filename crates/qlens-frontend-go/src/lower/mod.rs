// Breadcrumb: crates/qlens-frontend-go/src/lower/mod.rs — Go tree-sitter CST lowering entrypoints and shared types.
//! Go tree-sitter CST lowering to language-neutral `qIR`.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{ClassifiedFile, Digest, RepoPath, Span, Symbol, Symbols};
use qlens_frontend_common::lowering::{get_or_alloc_var, ts_node_span, BlockCursor, LoopTargets};
use qlens_frontend_common::{parse_int_literal, FrontendError, IntSyntax, Lowered};
use qlens_ir::{
    BinaryOp, BlockIdx, CallTarget, FieldName, FuncAttrs, FuncIdx, Function, FunctionBuilder,
    Global, GlobalTarget, Import, IndexVec, Inst, Language, Literal, Module, OpaqueKind,
    SwitchCase, SymbolPath, TypeDecl, TypeField, TypeMethod, TypeRef, UnaryOp, ValueIdx, VarKey,
};
use qlens_kb::model::MacroValueKind;
use qlens_kb::{kb::strip_go_vendor_prefix, Kb, ModelLanguage, ParamMeaning};
use tree_sitter::{Node, Parser};

use crate::signatures::{
    extract_go_file_signatures, qualify_go_name, resolve_go_slice_elem_type,
    resolve_go_type_with_imports, GoFileSignatures,
};
use crate::{GoLookup, TargetResolver};

mod evidence;
mod expr;
mod file_ctx;
mod fn_ctx;
mod helpers;

use evidence::{Evidence, Receiver};
use file_ctx::FileLowerCtx;
use fn_ctx::FnLowerCtx;
use helpers::{
    collect_go_add_operands, eval_go_const_numeric_composite, has_short_declaration,
    inner_has_map_or_struct_elided_type, is_go_secondary_status_ident, is_go_status_return_type,
    is_go_typed_slice, is_non_trivial_go_type, literal_execution, potentially_mutated_go_names,
    selector_literal, slice_elem_from_typed_name, without_parentheses, LiteralExecution,
};

pub use helpers::go_import_matches_local_pkg;
pub(crate) use helpers::{
    extract_go_field_type, is_go_builtin_or_composite_type, normalize_go_callee,
};

/// Declaration node kinds for `tree-sitter-go`.
pub const GO_DECL_KINDS: &[&str] = &[
    "function_declaration",
    "method_declaration",
    "type_declaration",
    "type_spec",
];

/// Additional evidence a caller may attach to existing, file-local Go instructions.
#[derive(Default, Clone, Copy)]
pub struct GoHints<'a> {
    /// Effective catalog, if it differs from the base.
    pub kb: Option<&'a Kb>,
    /// Additional type declarations visible in this workspace.
    pub lookup: Option<&'a dyn GoLookup>,
    /// Resolver for statically bound import targets.
    pub resolve_target: Option<TargetResolver>,
}

/// Lowers a Go source file to a `qIR` [`Module`].
///
/// # Errors
///
/// Returns [`FrontendError`] if `src` is not valid UTF-8, tree-sitter fails to parse, or `qIR`
/// construction fails.
pub fn lower_go_file(
    file: &ClassifiedFile,
    src: &[u8],
    symbols: &Symbols,
) -> Result<Module, FrontendError> {
    use qlens_frontend_common::Frontend;
    let lowered = crate::GoFrontend::new().lower(file, src, symbols)?;
    if lowered.recovered {
        return Err(FrontendError::Parse {
            file: file.path.as_str().to_owned(),
            reason: "incomplete syntax tree".to_owned(),
        });
    }
    Ok(lowered.module)
}

/// A Go syntax tree and its file-local declarations, bound to the original path and bytes.
#[derive(Debug)]
pub struct ParsedGo {
    path: RepoPath,
    digest: Digest,
    tree: tree_sitter::Tree,
    signatures: GoFileSignatures,
}

impl ParsedGo {
    /// Parses a file once for declaration indexing and lowering.
    ///
    /// # Errors
    ///
    /// Returns a file-specific diagnostic for invalid UTF-8, excessive size or parser failure.
    pub fn parse(
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<Self, FrontendError> {
        let parse_error = |reason: String| FrontendError::Parse {
            file: file.path.as_str().to_owned(),
            reason,
        };
        if u32::try_from(src.len()).is_err() {
            return Err(parse_error("file exceeds the qIR span range".to_owned()));
        }
        let text =
            std::str::from_utf8(src).map_err(|err| parse_error(format!("invalid UTF-8: {err}")))?;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .map_err(|err| parse_error(format!("failed to load tree-sitter-go grammar: {err}")))?;
        let tree = parser
            .parse(text, None)
            .ok_or_else(|| parse_error("tree-sitter parser returned no syntax tree".to_owned()))?;
        let signatures =
            extract_go_file_signatures(tree.root_node(), text, file.path.as_str(), symbols);
        Ok(Self {
            path: file.path.clone(),
            digest: Digest::blake3_of(src),
            tree,
            signatures,
        })
    }

    /// Returns the declarations for the caller's lookup table.
    #[must_use]
    pub fn signatures(&self) -> &GoFileSignatures {
        &self.signatures
    }

    pub(super) fn lower(
        self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
        direct: GoHints<'_>,
        workspace: Option<GoHints<'_>>,
    ) -> Result<Lowered, FrontendError> {
        if self.path != file.path || self.digest != Digest::blake3_of(src) {
            return Err(FrontendError::Lowering {
                file: file.path.as_str().to_owned(),
                reason: "Go source changed after parsing".to_owned(),
            });
        }
        let text = std::str::from_utf8(src).map_err(|err| FrontendError::Parse {
            file: file.path.as_str().to_owned(),
            reason: format!("invalid UTF-8: {err}"),
        })?;
        let root = self.tree.root_node();
        let file_sym = symbols.intern(file.path.as_str());
        let mut local_sigs = self.signatures;
        // The declaration index may have used a different symbol interner.
        let mut imports = std::mem::take(&mut local_sigs.imports);
        for import in &mut imports {
            import.span.file = file_sym;
        }
        let mut module = Module::new(file.path.clone(), Language::Go);

        let mut ctx = FileLowerCtx {
            file: &file.path,
            file_sym,
            src: text,
            symbols,
            kb: direct.kb,
            lookup: direct.lookup,
            resolve_target: direct.resolve_target,
            workspace,
            changes: Vec::new(),
            package_name: local_sigs.package_name.take(),
            imports,
            local_sigs,
            globals: Vec::new(),
            functions: IndexVec::new(),
            type_records: BTreeMap::new(),
            type_order: Vec::new(),
            top_level_decls: Vec::new(),
        };

        ctx.lower_node(root)?;

        if !ctx.top_level_decls.is_empty() {
            let decls = std::mem::take(&mut ctx.top_level_decls);
            let init_span = match (decls.first(), decls.last()) {
                (Some(&first), Some(&last)) => Span {
                    file: file_sym,
                    byte_start: ts_node_span(first, ctx.file_sym).byte_start,
                    byte_end: ts_node_span(last, ctx.file_sym).byte_end,
                },
                _ => ts_node_span(root, ctx.file_sym),
            };
            let init_fn =
                ctx.lower_stmt_list("<package_init>", init_span, None, &[], None, &decls)?;
            ctx.functions.push(init_fn);
        }

        module.imports = ctx.imports;
        module.globals = ctx.globals;
        module.functions = ctx.functions;
        module.types = ctx
            .type_order
            .into_iter()
            .filter_map(|name| ctx.type_records.remove(&name))
            .filter(|td| {
                !td.supertypes.is_empty() || !td.methods.is_empty() || !td.fields.is_empty()
            })
            .collect();
        module.add_annotations(
            qlens_frontend_common::extract_tree_sitter_annotations_for_file(
                root,
                src,
                file_sym,
                GO_DECL_KINDS,
                false,
            ),
        );
        qlens_frontend_common::assign_function_tiers_from_parse_tree(&mut module, root, file_sym);
        let enriched = if ctx.changes.is_empty() {
            None
        } else {
            let mut view = module.clone();
            for (idx, delta) in ctx.changes {
                delta.apply(&mut view.functions[idx], &file.path)?;
            }
            Some(view)
        };
        Ok(Lowered {
            module,
            enriched,
            recovered: root.has_error(),
        })
    }
}
