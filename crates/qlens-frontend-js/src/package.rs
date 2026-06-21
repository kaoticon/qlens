// Breadcrumb: crates/qlens-frontend-js/src/package.rs — Relative module syntax.
/// Returns `true` when `specifier` is a relative JS/TS module specifier (`"."`, `".."`, `"./..."`, or `"../..."`).
#[must_use]
pub fn is_relative_module_specifier(specifier: &str) -> bool {
    let trimmed = specifier.trim();
    trimmed == "." || trimmed == ".." || trimmed.starts_with("./") || trimmed.starts_with("../")
}
