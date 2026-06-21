// Breadcrumb: qlens/crates/qlens-scanner-lint/tests/repository_ratchet.rs
//! Repository-wide scanner knowledge ratchet test executed as part of the workspace test suite.

use std::path::{Path, PathBuf};

use qlens_scanner_lint_lib::config::{discover_workspace_root, resolve_paths, CompiledConfig};
use qlens_scanner_lint_lib::{run_allowlist_audit, run_check};

/// Returns the repository root reported by `cargo metadata --format-version 1 --no-deps`.
fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    discover_workspace_root(manifest).expect("workspace root via cargo metadata")
}

/// Enforces the knowledge boundary across the real repository: production scanner counts match
/// `scanner-lint-baseline.json` and every `scanner-lint.toml` allowlist entry matches live code.
/// Loads `kb_term` rules when `QLENS_SCANNER_LINT__KB` (or dotenv config) sets a KB directory.
#[test]
fn repository_scanner_lint_ratchet_and_allowlist_pass() {
    let root = workspace_root();
    let paths = resolve_paths(&root, None, None, None).expect("resolve scanner-lint paths");
    let mut config = CompiledConfig::from_file(&paths.config_path).expect("load scanner-lint.toml");
    if let Some(dir) = &paths.kb_dir {
        config.load_kb(dir).expect("load KB directory for kb_term");
    }

    let check = run_check(&paths.root, &config, &paths.baseline_path)
        .expect("run scanner-lint check against repository");
    assert!(check.is_clean(), "{}", check.format_text());

    let audit =
        run_allowlist_audit(&paths.root, &config).expect("run scanner-lint allowlist-audit");
    assert!(audit.is_clean(), "{}", audit.format_text());
}
