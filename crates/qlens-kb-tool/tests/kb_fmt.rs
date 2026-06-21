// Breadcrumb: crates/qlens-kb-tool/tests/kb_fmt.rs — Integration test exercising `xtask kb-fmt` on real KB fixture files.
//! Verifies `xtask kb-fmt --check` and `xtask kb-fmt` round-trip behavior on copies of real KB files.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use qlens_kb::kb_fmt::format_model_yaml;
use qlens_kb::{build_release_bundle, BundleBuildOptions};

/// Returns the path to the real checked-in KB fixture directory.
fn fixture_kb_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb")
}

/// Recursively copies `src` into `dst` preserving relative layout.
fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create destination dir");
    for entry in fs::read_dir(src).expect("read source dir") {
        let entry = entry.expect("dir entry");
        let file_type = entry.file_type().expect("entry type");
        let dest_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &dest_path);
        } else {
            fs::copy(entry.path(), &dest_path).expect("copy real fixture file");
        }
    }
}

/// Copies the real KB fixture tree into a fresh temporary directory.
fn staged_real_kb() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let kb_dir = tmp.path().join("kb");
    copy_dir_recursive(&fixture_kb_dir(), &kb_dir);
    (tmp, kb_dir)
}

/// Builds a release bundle into `out` with default options.
fn build(kb_dir: &Path, out: &Path) -> Result<qlens_kb::BundleManifest, qlens_kb::BundleError> {
    build_release_bundle(kb_dir, out, &BundleBuildOptions::default(), None)
}

#[test]
fn kb_fmt_normalizes_real_models_preserving_comments_and_bundle_digest() {
    let (tmp, kb_dir) = staged_real_kb();
    let before_manifest = build(&kb_dir, &tmp.path().join("before.tar")).expect("before bundle");

    // Inject standalone and inline comments into a real map-shaped model before formatting.
    let node_path = kb_dir.join("models/js/node-crypto.yaml");
    let node_raw = fs::read_to_string(&node_path).expect("read node-crypto.yaml");
    let node_commented = node_raw.replacen("model: ", "# Model identity comment\nmodel: ", 1);
    fs::write(&node_path, &node_commented).expect("write commented node-crypto.yaml");

    // List-shaped files must produce byte-identical normalized JSON after key reordering.
    let authlib_path = kb_dir.join("models/python/authlib.yaml");
    let authlib_before = qlens_kb::yaml_strict::parse_strict_yaml_json(
        "models/python/authlib.yaml",
        &fs::read_to_string(&authlib_path).expect("read authlib.yaml"),
        false,
    )
    .expect("parse authlib before");
    let kb_before = qlens_kb::Kb::load_dir(&kb_dir).expect("load kb before fmt");

    let xtask = env!("CARGO_BIN_EXE_xtask");
    let check_before = Command::new(xtask)
        .args(["kb-fmt", "--check", "--kb-dir"])
        .arg(&kb_dir)
        .output()
        .expect("run xtask kb-fmt --check");
    assert!(
        !check_before.status.success(),
        "real unformatted models must fail --check"
    );
    let stderr = String::from_utf8_lossy(&check_before.stderr);
    assert!(stderr.contains("models/go/crypto.yaml"), "stderr: {stderr}");
    assert!(
        stderr.contains("top-level mapping must be a list"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("keys out of canonical order"),
        "stderr: {stderr}"
    );

    let fmt_run = Command::new(xtask)
        .args(["kb-fmt", "--kb-dir"])
        .arg(&kb_dir)
        .output()
        .expect("run xtask kb-fmt");
    assert!(
        fmt_run.status.success(),
        "kb-fmt failed: {}",
        String::from_utf8_lossy(&fmt_run.stderr)
    );

    // Must be idempotent and pass --check.
    let check_after = Command::new(xtask)
        .args(["kb-fmt", "--check", "--kb-dir"])
        .arg(&kb_dir)
        .output()
        .expect("run xtask kb-fmt --check after fmt");
    assert!(
        check_after.status.success(),
        "kb-fmt --check failed after formatting: {}",
        String::from_utf8_lossy(&check_after.stderr)
    );

    // Verify comments preserved and canonical order enforced.
    let formatted_node = fs::read_to_string(&node_path).expect("read formatted node-crypto.yaml");
    assert!(formatted_node.contains("# Breadcrumb:"), "breadcrumb lost");
    assert!(
        formatted_node.contains("# Model identity comment"),
        "standalone comment lost"
    );
    assert!(
        formatted_node.contains("- model: "),
        "expected list entry starting with `- model:`"
    );
    let library_pos = formatted_node.find("\n  library:").expect("library key");
    let types_pos = formatted_node.find("\n  types:").expect("types key");
    let tests_pos = formatted_node.find("\n  tests:").expect("tests key");
    assert!(library_pos < types_pos && types_pos < tests_pos);

    // List-shaped file JSON stays identical; wrapped map files keep identical indexed KB counts.
    let authlib_after = qlens_kb::yaml_strict::parse_strict_yaml_json(
        "models/python/authlib.yaml",
        &fs::read_to_string(&authlib_path).expect("read formatted authlib.yaml"),
        false,
    )
    .expect("parse authlib after");
    assert_eq!(
        serde_jcs::to_vec(&authlib_before).expect("jcs before"),
        serde_jcs::to_vec(&authlib_after).expect("jcs after")
    );
    let after_manifest = build(&kb_dir, &tmp.path().join("after.tar")).expect("after bundle");
    let kb_after = qlens_kb::Kb::load_dir(&kb_dir).expect("load kb after fmt");
    let info_before = qlens_kb::kb_info(&kb_before);
    let info_after = qlens_kb::kb_info(&kb_after);
    assert_eq!(info_before.api_model_count, info_after.api_model_count);
    assert_eq!(info_before.alias_count, info_after.alias_count);
    assert_eq!(before_manifest.files.len(), after_manifest.files.len());
    // Format preserves map contents inside the new single-element list wrapper.
    let node_after = qlens_kb::yaml_strict::parse_strict_yaml_json(
        "models/js/node-crypto.yaml",
        &formatted_node,
        false,
    )
    .expect("parse formatted node");
    let node_before = qlens_kb::yaml_strict::parse_strict_yaml_json(
        "models/js/node-crypto.yaml",
        &node_commented,
        false,
    )
    .expect("parse original node");
    assert_eq!(node_after, serde_json::json!([node_before]));

    // Format rejects strict YAML defects (anchor).
    let anchored = formatted_node.replacen("maturity: ", "maturity: &m ", 1);
    let err = format_model_yaml("models/js/node-crypto.yaml", &anchored)
        .expect_err("kb-fmt must reject anchors");
    assert!(err.contains("anchor"), "unexpected error: {err}");
}
