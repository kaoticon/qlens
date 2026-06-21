// Breadcrumb: crates/qlens-cli/tests/kb_extension.rs — CLI KB extension flag and env var tests.
//! Verifies `--kb-extension` and `QLENS_KB_EXTENSIONS` against a real checked-in KB fixture.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use qlens_core::Digest;
use qlens_kb::extension::{ExtensionManifest, ExtensionTarget};
use qlens_kb::{build_release_bundle, BundleBuildOptions, TrustPolicy};
use serde_json::{json, Value};
use tempfile::tempdir;

const KB_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../qlens-kb/tests/fixtures/cli"
);
const GO_SOURCE: &str = r#"package checksum
import "crypto/sha256"
func digest(data []byte) [32]byte { return sha256.Sum256(data) }
"#;

fn cli(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_qlens"));
    cmd.current_dir(root).env_clear();
    cmd
}

fn run_checked(cmd: &mut Command, expected: i32) -> Output {
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(expected),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn build_base_and_extension(root: &Path) -> (String, String, String, String) {
    let base_path = root.join("base.tar");
    let opts = BundleBuildOptions::default();
    let base_manifest =
        build_release_bundle(Path::new(KB_FIXTURE), &base_path, &opts, None).unwrap();
    let base_pin = Digest::sha256_of(&fs::read(&base_path).unwrap()).to_canonical_string();

    let recipe_entry = base_manifest
        .files
        .iter()
        .find(|f| f.path == "recipes/digest.json")
        .expect("fixture recipe entry");
    let ext_source = root.join("ext-src");
    fs::create_dir_all(ext_source.join("recipes")).unwrap();

    let ext_manifest = ExtensionManifest {
        namespace: "example.notes".into(),
        base_digest: base_manifest.content_digest.clone(),
        dependencies: vec![],
        extensions: vec![ExtensionTarget {
            id: recipe_entry.path.clone(),
            kind: recipe_entry.file_kind().expect("recipe file kind"),
            predecessor: format!("sha256:{}", recipe_entry.sha256),
        }],
    };
    let manifest_yaml = json!({
        "kb_version": "1.0.1",
        "schema_version": 1,
        "min_schema_version": 1,
        "created": "2026-06-17T00:00:00Z",
        "files": ["recipes/digest.yaml"],
        "extension": ext_manifest,
    });
    fs::write(ext_source.join("manifest.yaml"), manifest_yaml.to_string()).unwrap();

    let original_yaml =
        fs::read_to_string(Path::new(KB_FIXTURE).join("recipes/digest.yaml")).unwrap();
    let updated_yaml = original_yaml.replace(
        "  refs:\n",
        "  - id: verify-sha256-outputs\n    when:\n      language: go\n    safety: interop_change\n    steps:\n    - Compare SHA-256 digests against the reference output before deployment.\n  refs:\n",
    );
    assert_ne!(original_yaml, updated_yaml, "expected fixture refs block");
    fs::write(ext_source.join("recipes/digest.yaml"), updated_yaml).unwrap();

    let ext_path = root.join("ext.tar");
    build_release_bundle(
        &ext_source,
        &ext_path,
        &opts,
        Some((&base_path, &TrustPolicy::allow_unsigned_dev())),
    )
    .unwrap();
    let ext_pin = Digest::sha256_of(&fs::read(&ext_path).unwrap()).to_canonical_string();
    (
        base_path.display().to_string(),
        base_pin,
        ext_path.display().to_string(),
        ext_pin,
    )
}

#[test]
fn kb_extension_cli_and_env_load_real_fixture_and_reject_mismatches() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let (base_path, base_pin, ext_path, ext_pin) = build_base_and_extension(root);
    let src_dir = root.join("app");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("main.go"), GO_SOURCE).unwrap();

    let ext_arg = format!("example.notes:{ext_pin}:{ext_path}");
    let env_json = json!([{
        "path": ext_path,
        "digest": ext_pin,
        "namespace": "example.notes",
    }])
    .to_string();

    let base_info: Value = serde_json::from_slice(
        &run_checked(
            cli(root).args(["kb", "info", "--kb", &base_path, "--kb-sha256", &base_pin]),
            0,
        )
        .stdout,
    )
    .unwrap();
    let cli_info: Value = serde_json::from_slice(
        &run_checked(
            cli(root).args([
                "kb",
                "info",
                "--kb",
                &base_path,
                "--kb-sha256",
                &base_pin,
                "--kb-extension",
                &ext_arg,
            ]),
            0,
        )
        .stdout,
    )
    .unwrap();
    let env_info: Value = serde_json::from_slice(
        &run_checked(
            cli(root)
                .env("QLENS_KB", &base_path)
                .env("QLENS_KB_SHA256", &base_pin)
                .env("QLENS_KB_EXTENSIONS", &env_json)
                .args(["kb", "info"]),
            0,
        )
        .stdout,
    )
    .unwrap();

    assert_eq!(cli_info, env_info);
    assert_ne!(cli_info["digest"], base_info["digest"]);
    assert_eq!(
        cli_info["deployment"]["archives"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        cli_info["deployment"]["archives"][1]["namespace"],
        json!("example.notes")
    );

    // Matching CLI + env succeeds and produces a valid scan.
    let scan_out = root.join("scan.json");
    run_checked(
        cli(root).env("QLENS_KB_EXTENSIONS", &env_json).args([
            "scan",
            src_dir.to_str().unwrap(),
            "--kb",
            &base_path,
            "--kb-sha256",
            &base_pin,
            "--kb-extension",
            &ext_arg,
            "--out",
            scan_out.to_str().unwrap(),
        ]),
        0,
    );
    let scan: Value = serde_json::from_slice(&fs::read(&scan_out).unwrap()).unwrap();
    assert!(!scan["usages"].as_array().unwrap().is_empty());

    // Conflicting CLI and env values fail with usage error 64.
    let wrong_ns_arg = format!("other.notes:{ext_pin}:{ext_path}");
    run_checked(
        cli(root).env("QLENS_KB_EXTENSIONS", &env_json).args([
            "kb",
            "info",
            "--kb",
            &base_path,
            "--kb-sha256",
            &base_pin,
            "--kb-extension",
            &wrong_ns_arg,
        ]),
        64,
    );

    // Wrong digest or wrong namespace fails closed.
    let wrong_pin_arg = format!("example.notes:{base_pin}:{ext_path}");
    run_checked(
        cli(root).args([
            "kb",
            "info",
            "--kb",
            &base_path,
            "--kb-sha256",
            &base_pin,
            "--kb-extension",
            &wrong_pin_arg,
        ]),
        3,
    );
    run_checked(
        cli(root).args([
            "kb",
            "info",
            "--kb",
            &base_path,
            "--kb-sha256",
            &base_pin,
            "--kb-extension",
            &wrong_ns_arg,
        ]),
        3,
    );
}
