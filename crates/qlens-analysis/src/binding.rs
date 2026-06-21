// Breadcrumb: crates/qlens-analysis/src/binding.rs — Import bindings and symbol normalization.
//! Resolve names against local imports and the knowledge base.

use std::collections::BTreeMap;

use qlens_ir::{Import, Language};
use qlens_kb::{Kb, ModelLanguage};

/// Binding trait for language-specific type and module prefix resolution.
pub trait Binding {
    /// Resolves a short or qualified type/module name based on language imports and KB models.
    fn resolve_type(&self, raw_name: &str, imports: &[Import], kb: &Kb) -> Option<String>;

    /// Returns the canonical string type name for this language.
    fn string_type(&self) -> &'static str {
        "java.lang.String"
    }

    /// Returns the canonical mutable string builder/buffer type name for this language.
    fn string_builder_type(&self) -> &'static str {
        "java.lang.StringBuilder"
    }

    /// Returns `true` when `ty` denotes a built-in scalar type in this language.
    fn is_scalar_type(&self, _ty: &str) -> bool {
        false
    }
}

/// Strips a `prefix` followed by `sep` (such as `"."` or `"::"`) from `text` without allocating.
#[doc(hidden)]
#[inline]
pub fn strip_member_prefix<'a>(text: &'a str, prefix: &str, sep: &str) -> Option<&'a str> {
    text.strip_prefix(prefix)?.strip_prefix(sep)
}

/// Checks whether a KB API model's [`ModelLanguage`] is compatible with a source module's [`Language`].
///
/// Kotlin (`Language::Kotlin`) matches both `ModelLanguage::Kotlin` and `ModelLanguage::Java` models, while `Language::Java` only matches `ModelLanguage::Java`.
#[must_use]
pub const fn language_matches_model_ecosystem(lang: Language, eco: ModelLanguage) -> bool {
    match lang {
        Language::Java => matches!(eco, ModelLanguage::Java),
        Language::Kotlin => matches!(eco, ModelLanguage::Kotlin | ModelLanguage::Java),
        Language::Python => matches!(eco, ModelLanguage::Python),
        Language::Go => matches!(eco, ModelLanguage::Go),
        Language::JavaScript | Language::TypeScript => matches!(eco, ModelLanguage::Js),
        Language::C | Language::Cpp => matches!(eco, ModelLanguage::C),
        Language::CSharp => matches!(eco, ModelLanguage::CSharp | ModelLanguage::Dotnet),
        Language::Rust => matches!(eco, ModelLanguage::Rust),
        _ => false,
    }
}

/// Strips generic type arguments (`<...>`, including turbofish `::<...>`) from a symbol path
/// and returns `(stripped_symbol, extracted_type_args)`.
#[must_use]
pub fn strip_generic_args(symbol: &str) -> (String, Vec<String>) {
    let trimmed = symbol.trim();
    if !trimmed.contains('<') || trimmed.ends_with(".<init>()") && trimmed.matches('<').count() == 1
    {
        return (trimmed.to_owned(), Vec::new());
    }

    let mut stripped = String::with_capacity(trimmed.len());
    let mut args = Vec::new();
    let chars: Vec<char> = trimmed.chars().collect();
    let n = chars.len();
    let mut i = 0usize;

    while i < n {
        // Preserve Java constructor marker `.<init>`
        if chars[i] == '<' && i + 6 <= n && chars[i..i + 6].iter().collect::<String>() == "<init>" {
            stripped.push_str("<init>");
            i += 6;
            continue;
        }
        if chars[i] == '<' {
            // If preceded by turbofish `::`, strip the extra `::` before `<` if another `::` follows `>`
            let had_turbofish = stripped.ends_with("::");
            let mut depth = 1usize;
            let start = i + 1;
            i += 1;
            while i < n && depth > 0 {
                if chars[i] == '<' {
                    depth += 1;
                } else if chars[i] == '>' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            let inner: String = chars[start..i.min(n)].iter().collect();
            for part in split_top_level_generic_list(&inner) {
                let clean = part.trim();
                if !clean.is_empty() {
                    args.push(clean.to_owned());
                }
            }
            if i < n && chars[i] == '>' {
                i += 1;
            }
            // Collapse `Type::<T>::method` -> `Type::method` and `fn_name::<T>` -> `fn_name`
            if had_turbofish {
                stripped.truncate(stripped.len().saturating_sub(2));
            }
            continue;
        }
        stripped.push(chars[i]);
        i += 1;
    }

    (stripped, args)
}

/// Splits a comma-separated generic argument list at top-level angle-bracket depth.
fn split_top_level_generic_list(inner: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= inner.len() {
        out.push(&inner[start..]);
    }
    out
}

/// Return an imported symbol only when its written root has an unambiguous,
/// explicit local binding. Unlike type lookup this never guesses a module.
#[must_use]
pub fn resolve_imported_symbol(raw: &str, imports: &[Import]) -> Option<String> {
    let (path, rest) = imported_parts(raw, imports)?;
    Some(format!("{path}{rest}"))
}

fn imported_parts<'a, 'b>(raw: &'a str, imports: &'b [Import]) -> Option<(&'b str, &'a str)> {
    let (root, rest) = raw
        .split_once('.')
        .map_or((raw, ""), |(r, _)| (r, &raw[r.len()..]));
    let mut paths = imports
        .iter()
        .filter(|i| !i.is_wildcard)
        .filter_map(|import| {
            let path = import.path.as_str();
            let bound = import
                .alias
                .as_deref()
                .unwrap_or_else(|| path.rsplit('.').next().unwrap_or(path));
            (bound == root).then_some(path)
        });
    let path = paths.next()?;
    paths.all(|other| other == path).then_some((path, rest))
}

/// Verify the required module (or a declared `module_aliases` prefix targeting it)
/// against the imported path before appending the member.
pub(crate) fn matches_required_module(
    raw: &str,
    imports: &[Import],
    module: &str,
    module_aliases: &BTreeMap<String, String>,
    stem: &str,
) -> bool {
    let Some((path, rest)) = imported_parts(raw, imports) else {
        return false;
    };
    let matches_path = |candidate: &str| {
        (candidate == module || strip_member_prefix(candidate, module, ".").is_some())
            && stem.strip_prefix(candidate) == Some(rest)
    };
    matches_path(path)
        || qlens_kb::kb::canonicalize_required_module_path(path, module, module_aliases)
            .is_some_and(|canonical| matches_path(&canonical))
}

/// Binding implementation for Python (`import pkg as alias`, `from pkg import sym`).
pub struct PythonBinding;

impl Binding for PythonBinding {
    fn resolve_type(&self, raw_name: &str, imports: &[Import], kb: &Kb) -> Option<String> {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            return None;
        }
        let canonicalize = |resolved: String| {
            let rewrites = kb.canonicalize_python_module_paths(&resolved);
            if let [only] = rewrites.as_slice() {
                only.clone()
            } else {
                resolved
            }
        };

        for imp in imports {
            let path = imp.path.as_str();
            if path == trimmed
                || trimmed
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with('.'))
            {
                return Some(canonicalize(trimmed.to_owned()));
            }
            if let Some(ref alias) = imp.alias {
                if alias == trimmed {
                    return Some(canonicalize(path.to_owned()));
                }
                if let Some(rest) = strip_member_prefix(trimmed, alias, ".") {
                    return Some(canonicalize(format!("{path}.{rest}")));
                }
                // An explicit alias binds only the alias in the importing module.
                continue;
            }
            if !imp.is_wildcard {
                if path.rsplit('.').next() == Some(trimmed) {
                    return Some(canonicalize(path.to_owned()));
                }
                if let Some((head, tail)) = trimmed.split_once('.') {
                    if path.rsplit('.').next() == Some(head) {
                        return Some(canonicalize(format!("{path}.{tail}")));
                    }
                }
            }
        }

        kb.python_module_for_short(trimmed).map(ToOwned::to_owned)
    }

    fn string_type(&self) -> &'static str {
        "str"
    }

    fn string_builder_type(&self) -> &'static str {
        "io.StringIO"
    }

    fn is_scalar_type(&self, ty: &str) -> bool {
        matches!(
            ty,
            "bool" | "bytes" | "bytearray" | "complex" | "float" | "int" | "None" | "str"
        )
    }
}

/// Binding implementation for Go (`import "crypto/tls"`, `import alias "golang.org/x/crypto/..."`).
pub struct GoBinding;

/// Resolves a short Go package identifier (e.g., `"x509"`, `"ocsp"`) using explicit imports first
/// (respecting aliases like `stdocsp`), then KB-indexed Go standard/x-crypto defaults only when
/// `imports` is empty so unimported local variables (for example `var cipher`) never shadow-match.
fn resolve_go_package_name(pkg: &str, imports: &[Import], kb: &Kb) -> Option<String> {
    for imp in imports {
        let path = imp.path.as_str().trim_matches('"');
        let local = imp.alias.as_deref().or_else(|| path.rsplit('/').next());
        if !imp.is_wildcard && local == Some(pkg) {
            return Some(path.to_owned());
        }
    }
    if !imports.is_empty() {
        return None;
    }

    kb.go_package_for_short(pkg).map(ToOwned::to_owned)
}

impl Binding for GoBinding {
    fn resolve_type(&self, raw_name: &str, imports: &[Import], kb: &Kb) -> Option<String> {
        let trimmed = raw_name.trim().trim_start_matches(['*', '&']).trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.contains('/') {
            return Some(trimmed.to_owned());
        }
        if let Some((pkg, type_tail)) = trimmed.split_once('.') {
            let resolved_pkg = resolve_go_package_name(pkg.trim(), imports, kb)?;
            return Some(format!("{resolved_pkg}.{}", type_tail.trim()));
        }
        resolve_go_package_name(trimmed, imports, kb)
    }

    fn string_type(&self) -> &'static str {
        "string"
    }

    fn string_builder_type(&self) -> &'static str {
        "strings.Builder"
    }

    fn is_scalar_type(&self, ty: &str) -> bool {
        matches!(
            ty,
            "bool"
                | "byte"
                | "complex64"
                | "complex128"
                | "float32"
                | "float64"
                | "int"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "rune"
                | "string"
                | "uint"
                | "uint8"
                | "uint16"
                | "uint32"
                | "uint64"
                | "uintptr"
        )
    }
}

/// Binding implementation for JavaScript and TypeScript.
pub struct JsBinding;

impl Binding for JsBinding {
    fn resolve_type(&self, raw_name: &str, imports: &[Import], kb: &Kb) -> Option<String> {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            return None;
        }

        for imp in imports {
            let path = imp.path.as_str();
            if let Some(ref alias) = imp.alias {
                if alias == trimmed {
                    return Some(normalize_js_specifier(path, kb));
                }
                if let Some(rest) = strip_member_prefix(trimmed, alias, ".") {
                    return Some(format!("{}.{rest}", normalize_js_specifier(path, kb)));
                }
            }
            if !imp.is_wildcard && path.rsplit('.').next() == Some(trimmed) {
                return Some(normalize_js_specifier(path, kb));
            }
        }

        kb.js_default_aliases().get(trimmed).cloned()
    }

    fn string_type(&self) -> &'static str {
        "String"
    }

    fn string_builder_type(&self) -> &'static str {
        "String"
    }

    fn is_scalar_type(&self, ty: &str) -> bool {
        matches!(
            ty,
            "bigint"
                | "BigInt"
                | "boolean"
                | "Boolean"
                | "null"
                | "number"
                | "Number"
                | "string"
                | "String"
                | "symbol"
                | "undefined"
        )
    }
}

/// Normalizes short JS/TS module specifiers using canonical KB catalog module aliases.
fn normalize_js_specifier(raw: &str, kb: &Kb) -> String {
    if !raw.contains('.') {
        if let Some(canonical) = kb.js_default_aliases().get(raw) {
            if !canonical.contains('.') {
                return canonical.clone();
            }
        }
    }
    raw.to_owned()
}

/// Returns a binding for a locally supported language.
#[must_use]
pub fn get_binding(lang: Language) -> Option<Box<dyn Binding>> {
    match lang {
        Language::Python => Some(Box::new(PythonBinding)),
        Language::Go => Some(Box::new(GoBinding)),
        Language::JavaScript | Language::TypeScript => Some(Box::new(JsBinding)),
        _ => None,
    }
}
