// Breadcrumb: crates/qlens-frontend-js/src/lower/mod.rs — Tree-sitter CST-based multi-block SSA lowering of JavaScript/TypeScript/TSX to qIR.
//! Tree-sitter CST-based multi-block SSA lowering of JavaScript, TypeScript, and TSX source files
//! to language-neutral qIR.

#[path = "../commonjs.rs"]
pub(super) mod commonjs;
#[path = "../lexical.rs"]
pub(super) mod lexical;
#[path = "../overlay.rs"]
pub(super) mod overlay;

mod expr;
mod file_ctx;
mod fn_ctx;
mod helpers;
mod ts_types;

use file_ctx::JsFileCtx;
use fn_ctx::{
    JsFnLowerCtx, LoweredJsExpr, TrackedObjectProp, TrackedPropDef, TrackedPropList,
    MAX_JS_LOWER_DEPTH,
};
use helpers::{
    eval_const_bytes_initializer, eval_const_int_from_js_node, extract_dotted_path,
    extract_literal_regex_pattern, infer_js_return_type, merge_tracked_prop_maps,
    parse_js_exact_int, parse_js_int, push_object_prop, select_kb_object_prop, unquote_js_string,
    unwrap_js_expr_node,
};
use ts_types::{
    collect_js_ts_class_fields, collect_js_ts_cst_items, member_obj_ts_cast, PendingJsTypeDecl,
};

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{ClassifiedFile, FileKind, RepoPath, Symbols};
use qlens_frontend_common::is_test_path;
use qlens_frontend_common::{Frontend, FrontendError, Lowered};
use qlens_ir::{Language, Module};
use tree_sitter::Parser;

use crate::package::is_relative_module_specifier;
pub(super) use crate::{JsFrontend, JsKbData, JsResolution};

/// Declaration node kinds for `tree-sitter-javascript` and `tree-sitter-typescript`.
pub const JS_DECL_KINDS: &[&str] = &[
    "function_declaration",
    "generator_function_declaration",
    "method_definition",
    "class_declaration",
    "abstract_class_declaration",
    "interface_declaration",
    "enum_declaration",
    "type_alias_declaration",
    "export_statement",
];

/// Lowers a JavaScript, TypeScript, or TSX source file to a validated `qIR` [`Module`].
///
/// # Errors
///
/// Returns [`FrontendError`] if `src` is not valid UTF-8 or if `qIR` construction/validation fails.
pub fn lower_js_file(
    file: &ClassifiedFile,
    src: &[u8],
    symbols: &Symbols,
) -> Result<Module, FrontendError> {
    let lowered = JsFrontend::new().lower(file, src, symbols)?;
    if lowered.recovered {
        return Err(FrontendError::Parse {
            file: file.path.as_str().to_owned(),
            reason: "incomplete syntax tree".to_owned(),
        });
    }
    Ok(lowered.module)
}

pub(crate) fn lower_js_file_with_kb(
    file: &ClassifiedFile,
    src: &[u8],
    symbols: &Symbols,
    resolver: Option<&dyn JsResolution>,
    resolved_kb_data: Option<&JsKbData>,
) -> Result<(Module, bool), FrontendError> {
    let lowered = lower_views(file, src, symbols, resolver, resolved_kb_data, None)?;
    Ok((lowered.module, lowered.recovered))
}

pub(crate) fn lower_views(
    file: &ClassifiedFile,
    src: &[u8],
    symbols: &Symbols,
    resolver: Option<&dyn JsResolution>,
    resolved_kb_data: Option<&JsKbData>,
    workspace: Option<(Option<&JsKbData>, &dyn JsResolution)>,
) -> Result<Lowered, FrontendError> {
    if u32::try_from(src.len()).is_err() {
        return Err(FrontendError::Parse {
            file: file.path.as_str().to_owned(),
            reason: "file exceeds the qIR span range".to_owned(),
        });
    }
    let text = std::str::from_utf8(src).map_err(|err| FrontendError::Parse {
        file: file.path.as_str().to_owned(),
        reason: format!("invalid UTF-8: {err}"),
    })?;

    let language = detect_js_language(file);
    let mut parser = Parser::new();
    let ts_lang: tree_sitter::Language = if file.path.as_str().ends_with(".tsx")
        || (language == Language::JavaScript && text.contains("@flow"))
    {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    } else if language == Language::TypeScript {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    } else {
        tree_sitter_javascript::LANGUAGE.into()
    };
    parser
        .set_language(&ts_lang)
        .map_err(|err| FrontendError::Parse {
            file: file.path.as_str().to_owned(),
            reason: format!("tree-sitter language init failed: {err}"),
        })?;
    let tree = parser
        .parse(src, None)
        .ok_or_else(|| FrontendError::Parse {
            file: file.path.as_str().to_owned(),
            reason: "tree-sitter parse returned None".to_owned(),
        })?;
    let root = tree.root_node();

    let file_sym = symbols.intern(file.path.as_str());
    let is_test = is_test_path(file.path.as_str());

    let mut module = Module::new(file.path.clone(), language);
    let (lexical, shadows) = lexical::analyze(root, src, file_sym, &mut module);
    let prepare = |resolved_kb_data, resolver| JsFileCtx {
        lexical: &lexical,
        file: &file.path,
        file_sym,
        src,
        text,
        symbols,
        is_test,
        resolver,
        kb_data: resolved_kb_data,
        kb: resolved_kb_data.map(|d| &d.kb),
        imports: Vec::new(),
        globals: Vec::new(),
        functions: Vec::new(),
        types: Vec::new(),
        aliases: default_js_aliases(resolved_kb_data),
        constructor_types: BTreeMap::new(),
        commonjs_namespaces: BTreeSet::new(),
        resolved_namespaces: BTreeMap::new(),
        ts_type_supertypes: BTreeMap::new(),
        shadows: BTreeMap::new(),
        const_literals: BTreeMap::new(),
    };

    let mut ctx = prepare(resolved_kb_data, resolver);
    ctx.shadows = shadows;
    ctx.collect_cst_imports_requires_and_globals(root, true);
    ctx.collect_ts_type_aliases(root);
    lexical::diagnose(&ctx, root, &mut module);
    ctx.lower_program(root, text.len())?;

    module.imports = ctx.imports;
    module.globals = ctx.globals;
    module.functions = ctx.functions.into();
    module.types = ctx.types;
    module.add_annotations(
        qlens_frontend_common::extract_tree_sitter_annotations_for_file(
            root,
            src,
            file_sym,
            JS_DECL_KINDS,
            false,
        ),
    );
    qlens_frontend_common::assign_function_tiers_from_parse_tree(&mut module, root, file_sym);
    let overlay = workspace.and_then(|(kb, private)| {
        let mut hints = prepare(kb, Some(private));
        hints.shadows = ctx.shadows;
        hints.ts_type_supertypes = ctx.ts_type_supertypes;
        hints.collect_cst_imports_requires_and_globals(root, true);
        overlay::project(&module, &hints, root, private)
    });
    Ok(Lowered {
        module,
        enriched: overlay,
        recovered: root.has_error(),
    })
}

/// Determines whether a [`ClassifiedFile`] should be tagged as [`Language::TypeScript`] or [`Language::JavaScript`].
pub(super) fn detect_js_language(file: &ClassifiedFile) -> Language {
    if file.kind == FileKind::TypeScript {
        return Language::TypeScript;
    }
    let path = file.path.as_str();
    if path.ends_with(".ts")
        || path.ends_with(".tsx")
        || path.ends_with(".mts")
        || path.ends_with(".cts")
    {
        Language::TypeScript
    } else {
        Language::JavaScript
    }
}

/// Normalize an import specifier against catalog aliases and the optional resolver.
pub(super) fn normalize_js_module_specifier_with_index(
    raw: &str,
    from_file: Option<&RepoPath>,
    resolver: Option<&dyn JsResolution>,
    kb_data: Option<&JsKbData>,
) -> String {
    let trimmed = raw.trim();
    if let Some(target) = resolver.and_then(|r| r.resolve_module(trimmed)) {
        return target;
    }
    if let Some(d) = kb_data {
        if let Some(canon) = d.module_specifier_aliases.get(trimmed) {
            return canon.clone();
        }
        // A package subpath may carry a runtime extension. Match only a
        // complete declared owner, never the last segment of a local path.
        if !is_relative_module_specifier(trimmed)
            && !trimmed.starts_with('/')
            && trimmed.contains('/')
        {
            if let Some(stem) = trimmed
                .strip_suffix(".js")
                .filter(|s| !s.starts_with('@') || s.matches('/').count() >= 2)
            {
                if !d.callable_owners.contains(trimmed) && d.callable_owners.contains(stem) {
                    return stem.to_owned();
                }
            }
        }
    }
    if is_relative_module_specifier(trimmed) {
        if let (Some(file), Some(index)) = (from_file, resolver) {
            if let Some(pkg_name) = index.resolve_relative(file, trimmed) {
                if let Some(d) = kb_data {
                    if let Some(canon) = d.module_specifier_aliases.get(pkg_name) {
                        return canon.clone();
                    }
                }
                return pkg_name.to_owned();
            }
        }
    }
    trimmed.to_owned()
}

/// Seeds built-in global module aliases from precomputed KB catalog data (`pkg:generic/*`)
/// so scripts referencing globals or standard aliases resolve cleanly.
pub(super) fn default_js_aliases(kb_data: Option<&JsKbData>) -> BTreeMap<String, String> {
    kb_data
        .map(|d| d.default_aliases.clone())
        .unwrap_or_default()
}
