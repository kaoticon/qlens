// Breadcrumb: crates/qlens-frontend-python/src/declarations.rs
//! Names, imports and local class facts for a Python compilation unit.

use std::collections::{BTreeMap, BTreeSet};

/// Static attribute and inheritance summary extracted from a single Python `class` body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PythonClassSummary {
    /// Raw superclass names written in `class Sub(Base):`.
    pub bases: Vec<String>,
    /// Class attributes statically bound to hash constructors (`field = hashlib.sha256`).
    pub hash_fields: BTreeMap<String, Vec<(String, String)>>,
    /// Class attributes statically bound to hash lookup dictionaries.
    pub hash_dicts: BTreeSet<String>,
    /// Class attributes bound to nested callable/descriptor lookup dicts (`slot -> candidates`).
    pub callable_dicts: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    /// Unambiguous streaming cipher role (`Encryptor` vs `Decryptor`) inferred from methods.
    pub stream_fields: BTreeMap<String, String>,
}

/// Computes canonical dotted module path, optional unstripped path, and package `__init__` flag.
///
/// Strips common Python source-layout root prefixes (`src.`, `lib.`, `python.` by default).
/// Override the comma-separated prefix list via `QLENS_PYTHON_SOURCE_ROOTS` (set empty to disable stripping).
pub fn python_module_paths(file_path: &str) -> (String, Option<String>, bool) {
    let trimmed = file_path.trim_start_matches("./");
    let no_ext = trimmed
        .strip_suffix(".py")
        .or_else(|| trimmed.strip_suffix(".pyi"))
        .unwrap_or(trimmed);
    let is_init = no_ext == "__init__" || no_ext.ends_with("/__init__");
    let mod_rel = if no_ext == "__init__" {
        ""
    } else if let Some(prefix) = no_ext.strip_suffix("/__init__") {
        prefix
    } else {
        no_ext
    };
    let raw_dotted = mod_rel.replace('/', ".");
    let stripped = match std::env::var("QLENS_PYTHON_SOURCE_ROOTS") {
        Ok(raw) => raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .find_map(|root| {
                let prefix = format!("{}.", root.trim_end_matches('.'));
                raw_dotted.strip_prefix(&prefix)
            }),
        Err(_) => ["src.", "lib.", "python."]
            .into_iter()
            .find_map(|prefix| raw_dotted.strip_prefix(prefix)),
    };
    match stripped {
        Some(canon) if !canon.is_empty() => (canon.to_owned(), Some(raw_dotted), is_init),
        _ => (raw_dotted, None, is_init),
    }
}

/// Resolves relative Python imports (`.foo.Bar`, `..pkg.Bar`) against `current_module`.
pub fn resolve_relative_python_import(
    current_module: &str,
    is_init_pkg: bool,
    import_path: &str,
) -> String {
    let dots = import_path.bytes().take_while(|&b| b == b'.').count();
    if dots == 0 {
        return import_path.to_owned();
    }
    let tail = import_path[dots..].trim_start_matches('.');
    let mut pkg_parts: Vec<&str> = if current_module.is_empty() {
        Vec::new()
    } else {
        current_module.split('.').collect()
    };
    if !is_init_pkg && !pkg_parts.is_empty() {
        pkg_parts.pop();
    }
    let pop_more = dots.saturating_sub(1);
    let keep = pkg_parts.len().saturating_sub(pop_more);
    pkg_parts.truncate(keep);
    if tail.is_empty() {
        pkg_parts.join(".")
    } else if pkg_parts.is_empty() {
        tail.to_owned()
    } else {
        format!("{}.{tail}", pkg_parts.join("."))
    }
}

/// Forms a module-qualified class name cleanly when `module_path` may be empty.
pub fn qualify_python_class(module_path: &str, class_name: &str) -> String {
    if module_path.is_empty() {
        class_name.to_owned()
    } else {
        format!("{module_path}.{class_name}")
    }
}
