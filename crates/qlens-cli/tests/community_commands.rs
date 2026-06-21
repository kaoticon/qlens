// Breadcrumb: crates/qlens-cli/tests/community_commands.rs
//! Clean-cache CLI checks using the scoped Go model and its source references.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use qlens_core::Digest;
use qlens_kb::{build_release_bundle, BundleBuildOptions};
use serde_json::Value;
use tempfile::tempdir;

const KB: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../qlens-kb/tests/fixtures/cli"
);
const CURRENT: &str = r#"package checksum
import "crypto/sha256"
func digest(data []byte) [32]byte { return sha256.Sum256(data) }
"#;
const LEGACY: &str = r#"package checksum
import "crypto/sha1"
func digest(data []byte) [20]byte { return sha1.Sum(data) }
"#;

fn cli(root: &Path) -> Command {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_qlens"));
    cli.current_dir(root).env_clear();
    cli
}

fn checked(command: &mut Command, expected: i32) -> Output {
    let result = command.output().unwrap();
    assert_eq!(
        result.status.code(),
        Some(expected),
        "{command:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn invoke(root: &Path, args: &[&str], expected: i32) -> Vec<u8> {
    checked(cli(root).args(args), expected).stdout
}

fn json(command: &mut Command) -> Value {
    serde_json::from_slice(&checked(command, 0).stdout).unwrap()
}

fn rejected(command: &mut Command) -> String {
    let result = checked(command, 64);
    assert!(result.stdout.is_empty(), "{command:?}");
    String::from_utf8(result.stderr).unwrap()
}

fn failed(command: &mut Command) -> String {
    let result = checked(command, 3);
    assert!(result.stdout.is_empty(), "{command:?}");
    String::from_utf8(result.stderr).unwrap()
}

fn archive(root: &Path, version: &str) -> String {
    let file = root.join("base.tar");
    let options = BundleBuildOptions {
        kb_version: Some(version.to_owned()),
        ..BundleBuildOptions::default()
    };
    build_release_bundle(Path::new(KB), &file, &options, None).unwrap();
    Digest::sha256_of(&fs::read(file).unwrap()).to_canonical_string()
}

fn package(root: &Path, version: &str) -> String {
    let pin = archive(root, version);
    let settings = serde_json::json!({"filename":"base.tar","sha256":pin,"trust":"pinned"});
    fs::write(root.join("qlens-kb.json"), settings.to_string()).unwrap();
    pin
}

fn scan(root: &Path, path: &str, name: &str) -> Value {
    invoke(root, &["scan", path, "--kb-source", KB, "--out", name], 0);
    invoke(root, &["validate", "--in", name], 0);
    serde_json::from_slice(&fs::read(root.join(name)).unwrap()).unwrap()
}

#[test]
fn scans_explain_locations_and_export_valid_reports() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("checksum.go"), LEGACY).unwrap();
    let scan = scan(root, "checksum.go", "scan.qlg");
    assert_eq!(scan["usages"].as_array().unwrap().len(), 1);
    assert_eq!(scan["sites"][0]["file"], "checksum.go");
    assert_eq!(scan["sites"][0]["range"]["start"]["line"], 3);
    assert_eq!(scan["usages"][0]["operation"], "hash");
    assert_eq!(scan["assessments"][0]["verdict"], "disallowed");
    assert!(!scan["usages"][0]["evidence"].as_array().unwrap().is_empty());

    let plan = &scan["remediations"][0];
    assert_eq!(plan["recipe"], "sha1-to-sha256");
    assert_eq!(plan["strategy"], "change-digest");
    assert_eq!(plan["safety"], "interop_change");
    assert_eq!(plan["migration_point"], scan["sites"][0]["id"]);
    assert_eq!(
        plan["steps"][0],
        "Coordinate the new digest length with every consumer."
    );
    assert_eq!(scan["assessments"][0]["remediation"][0], plan["id"]);
    assert!(scan.get("patches").is_none());
    assert_eq!(
        fs::read_to_string(root.join("checksum.go")).unwrap(),
        LEGACY
    );

    let id = scan["usages"][0]["id"].as_str().unwrap();
    let info: Value = serde_json::from_slice(&invoke(
        root,
        &["explain", id, "--in", "scan.qlg", "--format", "json"],
        0,
    ))
    .unwrap();
    assert_eq!(info["operations"][0]["usage"]["id"], id);
    assert_eq!(info["assessments"][0]["rule"], "weak-hash");
    let text = String::from_utf8(invoke(root, &["explain", id, "--in", "scan.qlg"], 0)).unwrap();
    assert!(text.contains("weak-hash"));
    assert!(text.contains("Coordinate the new digest length with every consumer."));

    invoke(
        root,
        &[
            "convert",
            "--in",
            "scan.qlg",
            "--out",
            "scan.ndjson",
            "--format",
            "ndjson",
        ],
        0,
    );
    invoke(root, &["validate", "--in", "scan.ndjson"], 0);
    let converted: Value = serde_json::from_slice(&invoke(
        root,
        &["convert", "--in", "scan.ndjson", "--format", "json"],
        0,
    ))
    .unwrap();
    assert_eq!(converted, scan);
    let calls: Value = serde_json::from_slice(&invoke(
        root,
        &[
            "inventory",
            "--in",
            "scan.ndjson",
            "--view",
            "calls",
            "--format",
            "json",
        ],
        0,
    ))
    .unwrap();
    assert_eq!(calls["totals"]["call_sites"], 1);
    assert_eq!(calls["calls"][0]["operations"][0], id);
    let assessment: Value = serde_json::from_slice(&invoke(
        root,
        &["assess", "--in", "scan.ndjson", "--kb-source", KB],
        0,
    ))
    .unwrap();
    assert_eq!(assessment["assessments"], scan["assessments"]);
    assert_eq!(assessment["tool"]["kb"], scan["tool"]["kb"]);

    let sarif =
        String::from_utf8(invoke(root, &["export", "sarif", "--in", "scan.qlg"], 0)).unwrap();
    qlens_export::validate_sarif(&sarif).unwrap();
    let cbom = String::from_utf8(invoke(root, &["export", "cbom", "--in", "scan.qlg"], 0)).unwrap();
    qlens_export::validate_cbom(&cbom, qlens_export::CbomSpec::V1_6).unwrap();
    let cbom_json: Value = serde_json::from_str(&cbom).unwrap();
    let alg_1_6 = cbom_json["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "algorithm")
        .expect("algorithm component in CBOM 1.6");
    assert_eq!(
        alg_1_6["cryptoProperties"]["algorithmProperties"]["primitive"],
        "hash"
    );
    let doc: qlens_qlg::Document =
        serde_json::from_slice(&fs::read(root.join("scan.qlg")).unwrap()).unwrap();
    let (cbom_1_7, loss_1_7) = qlens_export::to_cbom(
        &doc,
        &qlens_export::CbomOptions {
            spec: qlens_export::CbomSpec::V1_7,
            ..qlens_export::CbomOptions::default()
        },
    )
    .unwrap();
    let cbom_1_7_json: Value = serde_json::from_str(&cbom_1_7).unwrap();
    let alg_1_7 = cbom_1_7_json["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "algorithm")
        .expect("algorithm component in CBOM 1.7");
    assert_eq!(
        alg_1_7["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "SHA-1"
    );
    assert_eq!(
        alg_1_7["cryptoProperties"]["algorithmProperties"]["primitive"],
        "hash"
    );
    assert!(
        !loss_1_7
            .entries
            .iter()
            .any(|e| e.reason.contains("algorithmProperties")),
        "unexpected algorithmProperties loss: {:?}",
        loss_1_7.entries
    );
}

#[test]
fn kb_cyclonedx_enums_match_export_schema_v1_7() {
    let schema: Value = serde_json::from_str(qlens_kb::schema::ALGORITHM_REGISTRY_SCHEMA_JSON)
        .expect("parse algorithm-registry.schema.json");
    let props = &schema["$defs"]["cyclonedxAlgorithmProperties"]["properties"];
    for (kb_field, cdx_field) in [
        ("algorithmFamily", "algorithmFamily"),
        ("primitive", "primitive"),
        ("mode", "mode"),
        ("padding", "padding"),
        ("curve", "ellipticCurve"),
    ] {
        let values = props[kb_field]["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("missing enum for {kb_field}"));
        assert!(!values.is_empty(), "empty enum for {kb_field}");
        for val in values {
            let doc = serde_json::json!({
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [{
                    "type": "cryptographic-asset",
                    "name": "enum-check",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": { cdx_field: val }
                    }
                }]
            });
            qlens_export::validate_cbom(&doc.to_string(), qlens_export::CbomSpec::V1_7)
                .unwrap_or_else(|e| panic!("{kb_field}={val} rejected by CycloneDX 1.7: {e}"));
        }
    }
}

#[test]
fn gates_compare_new_verdicts_and_reject_unknown_coverage() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("source")).unwrap();
    fs::write(root.join("source/checksum.go"), CURRENT).unwrap();
    let mut clean = scan(root, "source", "clean.qlg");
    clean["stats"]
        .as_object_mut()
        .unwrap()
        .remove("policy_unmatched");
    fs::write(
        root.join("incomplete.qlg"),
        serde_json::to_vec(&clean).unwrap(),
    )
    .unwrap();
    invoke(root, &["gate", "--in", "incomplete.qlg"], 2);
    invoke(root, &["gate", "--in", "clean.qlg"], 0);
    fs::write(root.join("source/checksum.go"), LEGACY).unwrap();
    scan(root, "source", "alert.qlg");
    invoke(root, &["gate", "--in", "alert.qlg"], 1);
    invoke(
        root,
        &[
            "diff",
            "--base",
            "clean.qlg",
            "--head",
            "alert.qlg",
            "--out",
            "changed.qlg",
        ],
        0,
    );
    invoke(root, &["gate", "--in", "changed.qlg"], 1);
    invoke(
        root,
        &[
            "diff",
            "--base",
            "clean.qlg",
            "--head",
            "clean.qlg",
            "--out",
            "unchanged.qlg",
        ],
        0,
    );
    invoke(root, &["gate", "--in", "unchanged.qlg"], 0);
    fs::write(root.join("source/Other.java"), "class Other {}").unwrap();
    let mixed = scan(root, "source", "mixed.qlg");
    assert_eq!(mixed["scope"]["api_call_inventory"]["status"], "complete");
    assert_eq!(mixed["scope"]["api_call_inventory"]["out_of_scope"], 1);
    invoke(root, &["gate", "--in", "mixed.qlg"], 1);
    let unsupported = scan(root, "source/Other.java", "unsupported.qlg");
    assert_eq!(
        unsupported["scope"]["api_call_inventory"]["collected"],
        false
    );
    invoke(root, &["gate", "--in", "unsupported.qlg"], 2);
    invoke(
        root,
        &["gate", "--in", "unsupported.qlg", "--fail-on-unknown"],
        1,
    );
    invoke(
        root,
        &["inventory", "--in", "unsupported.qlg", "--view", "calls"],
        3,
    );
}

#[test]
fn clean_repo_with_out_of_scope_files_reports_complete_and_passes_gate() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("repo")).unwrap();
    fs::write(root.join("repo/checksum.go"), CURRENT).unwrap();
    let source_only = scan(root, "repo", "source_only.qlg");
    fs::write(root.join("repo/run.sh"), "#!/bin/sh\necho ok\n").unwrap();
    fs::write(root.join("repo/Makefile"), "all:\n\t@true\n").unwrap();
    fs::write(root.join("repo/tool.bin"), b"\x7fELF\x02\x01\x01\x00").unwrap();
    let report = scan(root, "repo", "clean_mixed.qlg");
    assert_eq!(report["scope"]["api_call_inventory"]["status"], "complete");
    assert_eq!(report["scope"]["api_call_inventory"]["out_of_scope"], 3);
    assert_ne!(source_only["id"], report["id"]);
    assert_eq!(
        source_only["tool"]["config_digest"],
        report["tool"]["config_digest"]
    );
    invoke(root, &["gate", "--in", "clean_mixed.qlg"], 0);
}

fn assert_unknown_comparison(root: &Path, base: &Value, head: &Value) {
    for (name, report) in [("base.qlg", base), ("head.qlg", head)] {
        fs::write(root.join(name), serde_json::to_vec(report).unwrap()).unwrap();
        invoke(root, &["validate", "--in", name], 0);
    }
    invoke(
        root,
        &[
            "diff", "--base", "base.qlg", "--head", "head.qlg", "--out", "diff.qlg",
        ],
        0,
    );
    invoke(
        root,
        &["gate", "--in", "diff.qlg", "--fail-on", "disallowed"],
        2,
    );
}

#[test]
fn scan_identity_tracks_omissions_separately_from_settings() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("repo")).unwrap();
    fs::write(root.join("repo/checksum.go"), CURRENT).unwrap();
    let limited = || {
        json(
            cli(root)
                .env("QLENS_MAX_FILES", "1")
                .args(["scan", "repo", "--kb-source", KB]),
        )
    };
    let complete = limited();
    fs::write(root.join("repo/second.go"), LEGACY).unwrap();
    let partial = limited();
    assert_eq!(complete["sites"], partial["sites"]);
    assert_eq!(complete["scope"]["budget_hits"], 0);
    assert_eq!(partial["scope"]["budget_hits"], 1);
    assert_eq!(
        complete["tool"]["config_digest"],
        partial["tool"]["config_digest"]
    );
    assert_ne!(
        complete["subject"]["root_digest"],
        partial["subject"]["root_digest"]
    );
    assert_ne!(complete["id"], partial["id"]);
    assert_eq!(partial["id"], limited()["id"]);
    fs::rename(root.join("repo/second.go"), root.join("repo/third.go")).unwrap();
    assert_ne!(partial["id"], limited()["id"]);
    assert_unknown_comparison(root, &complete, &partial);
    invoke(
        root,
        &["gate", "--in", "base.qlg", "--fail-on", "disallowed"],
        0,
    );
    invoke(
        root,
        &["gate", "--in", "head.qlg", "--fail-on", "disallowed"],
        2,
    );
}

#[test]
fn scan_identity_tracks_effective_path_classification() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("quantum")).unwrap();
    fs::write(root.join("quantum/checksum.go"), CURRENT).unwrap();
    let args = ["scan", ".", "--kb-source", KB];
    let original = json(cli(root).args(args));
    let custom = |segments: &str| {
        let mut command = cli(root);
        command.env("QLENS_TEST_DIR_SEGMENTS", segments);
        command
    };
    let classified = json(custom("quantum,tests").args(args));
    let equivalent = json(custom("TESTS, Quantum,quantum").args(args));
    let config = json(custom("TESTS, Quantum,quantum").arg("config"));
    assert_eq!(
        config["test_paths"]["test_dir_segments"],
        serde_json::json!(["quantum", "tests"])
    );
    assert_eq!(
        config["overrides"],
        serde_json::json!(["QLENS_TEST_DIR_SEGMENTS"])
    );
    // The configuration must distinguish these scans even for a frontend that
    // determines test functions from language conventions alone.
    assert_eq!(original["sites"][0]["file"], "quantum/checksum.go");
    assert_eq!(original["sites"], classified["sites"]);
    assert_eq!(
        original["subject"]["root_digest"],
        classified["subject"]["root_digest"]
    );
    assert_ne!(
        original["tool"]["config_digest"],
        classified["tool"]["config_digest"]
    );
    assert_ne!(original["id"], classified["id"]);
    assert_eq!(classified["id"], equivalent["id"]);
    assert_unknown_comparison(root, &original, &classified);
}

#[test]
fn limits_mark_skips_and_invalid_input_preserves_existing_output() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("checksum.go"), CURRENT).unwrap();
    let limited = cli(root)
        .env("QLENS_MAX_FILE_BYTES", "1")
        .args([
            "scan",
            "checksum.go",
            "--kb-source",
            KB,
            "--fail-on",
            "disallowed",
        ])
        .output()
        .unwrap();
    assert_eq!(limited.status.code(), Some(2));
    let doc: Value = serde_json::from_slice(&limited.stdout).unwrap();
    assert_eq!(doc["scope"]["budget_hits"], 1);
    fs::write(root.join("unsafe"), "invalid archive").unwrap();
    fs::write(root.join("keep"), "prior data").unwrap();
    invoke(root, &["kb", "import", "unsafe", "--out", "keep"], 64);
    let pin = Digest::sha256_of(b"invalid archive").to_canonical_string();
    invoke(
        root,
        &[
            "kb",
            "import",
            "unsafe",
            "--kb-sha256",
            &pin,
            "--out",
            "keep",
        ],
        3,
    );
    invoke(
        root,
        &[
            "convert", "--in", "unsafe", "--format", "json", "--out", "keep",
        ],
        3,
    );
    assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "prior data");
}

#[test]
fn exit_codes_distinguish_usage_errors_from_runtime_failures() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("corrupt.qlg"), "{not valid json").unwrap();
    assert!(rejected(cli(root).args(["--unknown-flag"])).contains("--unknown-flag"));
    assert!(failed(cli(root).args(["validate", "--in", "missing.qlg"])).contains("missing.qlg"));
    failed(cli(root).args(["validate", "--in", "corrupt.qlg"]));
    let help = checked(cli(root).args(["gate", "--help"]), 0);
    let help_text = String::from_utf8(help.stdout).unwrap();
    assert!(help_text.contains("0 pass, 1 violation, 2 unknown, 3 runtime error, 64 usage error"));
    let diff_help =
        String::from_utf8(checked(cli(root).args(["diff", "--help"]), 0).stdout).unwrap();
    assert!(diff_help.contains("--base") && diff_help.contains("--head"));
    let validate_help =
        String::from_utf8(checked(cli(root).args(["validate", "--help"]), 0).stdout).unwrap();
    assert!(validate_help.contains("--in"));
    let convert_help =
        String::from_utf8(checked(cli(root).args(["convert", "--help"]), 0).stdout).unwrap();
    assert!(convert_help.contains("--format"));
}

#[test]
fn explicit_archive_pin_is_not_overridden_by_source_or_conflicting_arguments() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let result = cli(root)
        .env("QLENS_KB_SHA256", "sha256:invalid")
        .args(["kb", "info", "--kb-source", KB])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(64));
    assert!(result.stdout.is_empty());
    let config = cli(root)
        .env("QLENS_KB", "never-print-this-path")
        .env("QLENS_KB_TRUST_ISSUER", "https://issuer.example")
        .env(
            "QLENS_KB_TRUST_SUBJECT",
            "https://github.com/kaoticon/qlens-kb/.github/workflows/ship.yml@refs/tags/",
        )
        .args(["config"])
        .output()
        .unwrap();
    assert!(config.status.success());
    let config_stdout = String::from_utf8(config.stdout).unwrap();
    assert!(!config_stdout.contains("never-print-this-path"));
    let config_json: Value = serde_json::from_str(&config_stdout).unwrap();
    assert_eq!(config_json["kb_trust_issuer"], "https://issuer.example");
    assert_eq!(
        config_json["kb_trust_subject"],
        "https://github.com/kaoticon/qlens-kb/.github/workflows/ship.yml@refs/tags/"
    );
    assert_eq!(config_json["kb_pq_trusted_keys_configured"], false);
}

#[test]
fn pinned_archive_verifies_imports_scans_and_reassesses_offline() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let pin = archive(root, "1.0.0");
    fs::write(root.join("checksum.go"), LEGACY).unwrap();
    let source = scan(root, "checksum.go", "source.qlg");
    let verified = json(cli(root).args([
        "kb",
        "verify",
        "base.tar",
        "--kb-trust",
        "pinned",
        "--kb-sha256",
        &pin,
    ]));
    assert_eq!(verified["signed"], false);
    assert_eq!(verified["deployment"]["trust"], "pinned");
    let records = verified["deployment"]["archives"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["signed"], false);
    assert_eq!(records[0]["expected_sha256"], pin);
    assert_eq!(records[0]["actual_sha256"], pin);
    assert_eq!(verified["digest"], source["tool"]["kb"]["digest"]);
    assert_ne!(verified["digest"], pin);
    assert!(!verified.to_string().contains(root.to_str().unwrap()));

    let mut operator = cli(root);
    operator
        .env("QLENS_KB_TRUST", "pinned")
        .env("QLENS_KB_SHA256", &pin);
    let import = ["kb", "import", "base.tar", "--out"];
    assert_eq!(json(operator.args(import).arg("local.tar")), verified);
    let original = fs::read(root.join("base.tar")).unwrap();
    assert_eq!(fs::read(root.join("local.tar")).unwrap(), original);
    fs::write(root.join("keep"), "existing bytes").unwrap();
    failed(
        cli(root)
            .args(import)
            .args(["keep", "--kb-trust", "pinned", "--kb-sha256", &pin]),
    );
    assert_eq!(
        fs::read_to_string(root.join("keep")).unwrap(),
        "existing bytes"
    );

    fs::remove_file(root.join("base.tar")).unwrap();
    let offline = || {
        let mut cmd = cli(root);
        cmd.env("QLENS_KB_TRUST", "pinned")
            .env("QLENS_KB_SHA256", &pin)
            .env("QLENS_KB", "local.tar");
        cmd
    };
    assert_eq!(json(offline().args(["kb", "info"])), verified);
    let run = ["scan", "checksum.go", "--out", "offline.qlg"];
    checked(offline().args(run), 0);
    invoke(root, &["validate", "--in", "offline.qlg"], 0);
    let saved = fs::read(root.join("offline.qlg")).unwrap();
    let scanned: Value = serde_json::from_slice(&saved).unwrap();
    assert!(scanned["tool"].get("trust").is_none());
    assert_eq!(scanned["usages"], source["usages"]);
    assert_eq!(scanned["assessments"][0]["verdict"], "disallowed");
    let reassessed = json(offline().args(["assess", "--in", "offline.qlg"]));
    assert_eq!(reassessed["assessments"], source["assessments"]);
    assert_eq!(reassessed["tool"]["kb"], source["tool"]["kb"]);

    let other = archive(root, "1.0.1");
    fs::rename(root.join("base.tar"), root.join("local.tar")).unwrap();
    fs::write(root.join("local.tar.sha256"), other).unwrap();
    failed(offline().args(run));
    failed(offline().args(["assess", "--in", "offline.qlg"]));
    assert_eq!(fs::read(root.join("offline.qlg")).unwrap(), saved);
}

#[test]
fn archive_policy_rejects_ambiguous_inputs_and_invalid_pins() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let pin = archive(root, "1.0.0");
    let verify = || {
        let mut cmd = cli(root);
        cmd.args(["kb", "verify", "base.tar"]);
        cmd
    };
    let pinned = ["--kb-trust", "pinned", "--kb-sha256", &pin];
    let info = json(verify().args(pinned));
    let digest = info["digest"].as_str().unwrap();
    fs::write(
        root.join(".env"),
        format!("QLENS_KB=base.tar\nQLENS_KB_TRUST=pinned\nQLENS_KB_SHA256={pin}\n"),
    )
    .unwrap();
    fs::write(
        root.join("qlens.toml"),
        format!("[kb]\ntrust='pinned'\nsha256='{pin}'\n"),
    )
    .unwrap();
    rejected(cli(root).args(["kb", "info"]));
    assert_eq!(json(verify().args(["--kb-sha256", &pin])), info);
    failed(verify().args(["--kb-trust", "signed", "--kb-sha256", &pin]));
    rejected(verify().args(["--kb-trust", "pinned"]));
    for bad in ["", "sha256:00", &pin[7..], &pin.to_ascii_uppercase()] {
        rejected(verify().args(["--kb-trust", "pinned", "--kb-sha256", bad]));
    }
    assert!(
        failed(verify().args(["--kb-trust", "pinned", "--kb-sha256", digest]))
            .contains("digest mismatch")
    );
    for bad in ["", "unsigned", "PINNED", "pinned "] {
        rejected(
            verify()
                .env("QLENS_KB_TRUST", bad)
                .env("QLENS_KB_SHA256", &pin),
        );
    }
    assert_eq!(
        json(
            verify()
                .env("QLENS_KB_TRUST", "pinned")
                .env("QLENS_KB_SHA256", &pin)
                .args(pinned)
        ),
        info
    );
    assert!(
        rejected(verify().env("QLENS_KB_TRUST", "signed").args(pinned))
            .contains("conflicts with QLENS_KB_TRUST")
    );
    assert!(
        rejected(verify().env("QLENS_KB_SHA256", digest).args(pinned))
            .contains("conflicts with QLENS_KB_SHA256")
    );
    assert!(rejected(
        cli(root)
            .env("QLENS_KB", "alternate.tar")
            .args(["kb", "info", "--kb", "base.tar"])
            .args(pinned)
    )
    .contains("conflicts with QLENS_KB"));
    rejected(verify().args(pinned).args(["--kb-trust", "pinned"]));
    rejected(verify().args(pinned).args(["--kb-sha256", &pin]));
    for (key, value) in [
        ("QLENS_KB", "base.tar"),
        ("QLENS_KB_TRUST", "signed"),
        ("QLENS_KB_SHA256", &pin),
    ] {
        rejected(
            cli(root)
                .env(key, value)
                .args(["kb", "info", "--kb-source", KB]),
        );
    }
    failed(cli(root).args([
        "kb",
        "import",
        "base.tar",
        "--out",
        "new.tar",
        "--kb-trust",
        "pinned",
        "--kb-sha256",
        digest,
    ]));
    assert!(!root.join("new.tar").exists());
}

#[test]
fn package_approval_applies_only_to_automatic_discovery() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let installed = root.join("installed");
    let pin = package(&installed, "1.0.1");
    let own = archive(root, "1.0.2");
    fs::write(root.join("checksum.go"), LEGACY).unwrap();
    fs::write(
        root.join(".env"),
        "QLENS_KB_TRUST=signed\nQLENS_KB=base.tar\n",
    )
    .unwrap();
    let launcher = || {
        let mut cmd = cli(root);
        cmd.env("QLENS_KB_PACKAGE", installed.join("qlens-kb.json"));
        cmd
    };
    let info = json(launcher().args(["kb", "info"]));
    assert_eq!(info["deployment"]["archives"][0]["actual_sha256"], pin);
    let report = json(launcher().args(["scan", "checksum.go"]));
    assert_eq!(report["tool"]["kb"]["digest"], info["digest"]);
    assert_eq!(report["sites"][0]["range"]["start"]["line"], 3);
    assert_eq!(report["assessments"][0]["verdict"], "disallowed");
    for args in [
        &["kb", "info", "--kb", "installed/base.tar"][..],
        &["kb", "info", "--kb-trust", "signed"],
        &["kb", "info", "--kb-sha256", &pin],
        &["kb", "verify", "installed/base.tar"],
        &["kb", "verify", "installed/base.tar", "--kb-trust", "pinned"],
        &["kb", "import", "installed/base.tar", "--out", "copy.tar"],
    ] {
        rejected(launcher().args(args));
    }
    assert!(!root.join("copy.tar").exists());
    rejected(
        launcher()
            .env("QLENS_KB", "installed/base.tar")
            .args(["kb", "info"]),
    );
    rejected(
        launcher()
            .env("QLENS_KB_TRUST", "pinned")
            .args(["kb", "info"]),
    );
    fs::remove_file(installed.join("qlens-kb.json")).unwrap();
    let source = json(launcher().args(["kb", "info", "--kb-source", KB]));
    assert_eq!(source["version"], "1.0.0");
    let explicit = json(launcher().args([
        "kb",
        "info",
        "--kb",
        "base.tar",
        "--kb-trust",
        "pinned",
        "--kb-sha256",
        &own,
    ]));
    assert_eq!(explicit["version"], "1.0.2");
    assert_eq!(explicit["deployment"]["archives"][0]["actual_sha256"], own);
    assert!(failed(launcher().args(["kb", "info"])).contains("Restore"));
}

#[test]
fn package_requires_complete_settings_and_an_independent_sibling_pin() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let installed = root.join("installed");
    let pin = package(&installed, "1.0.1");
    let path = installed.join("qlens-kb.json");
    let info = |settings: &Path| {
        let mut cmd = cli(root);
        cmd.env("QLENS_KB_PACKAGE", settings).args(["kb", "info"]);
        cmd
    };
    let original = fs::read_to_string(&path).unwrap();
    rejected(&mut info(Path::new("installed/qlens-kb.json")));
    fs::copy(installed.join("base.tar"), root.join("base.tar")).unwrap();
    for bad in [
        original.replace("base.tar", "../base.tar"),
        original.replace("pinned", "signed"),
        original.replace("pinned", "unknown"),
        original.replace(r#""pinned""#, r#"{"pinned":null}"#),
        original.replace(&pin, ""),
        original.replace('{', r#"{"trust":"pinned","#),
        original.replace('{', r#"{"other":"value","#),
        format!(r#"{{"filename":"base.tar","sha256":"{pin}"}}"#),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(failed(&mut info(&path)).contains("Restore"));
    }
    fs::write(&path, original).unwrap();
    let changed = archive(&installed, "1.0.2");
    fs::write(installed.join("base.tar.sha256"), changed).unwrap();
    assert!(failed(&mut info(&path)).contains("digest mismatch"));
    fs::copy(root.join("base.tar"), installed.join("base.tar")).unwrap();
    assert_eq!(json(&mut info(&path))["version"], "1.0.1");
}

#[cfg(unix)]
#[test]
fn package_follows_opt_updates_but_rejects_linked_members() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let root = temp.path();
    let opt = root.join("opt");
    let first = root.join("first");
    let second = root.join("second");
    package(&first, "1.0.1");
    package(&second, "1.0.2");
    let info = || {
        let mut cmd = cli(root);
        cmd.env("QLENS_KB_PACKAGE", opt.join("qlens-kb.json"))
            .args(["kb", "info"]);
        cmd
    };
    symlink(&first, &opt).unwrap();
    let previous = json(&mut info());
    assert_eq!(previous["version"], "1.0.1");
    symlink(&second, root.join("next")).unwrap();
    fs::rename(root.join("next"), &opt).unwrap();
    assert_eq!(json(&mut info())["version"], "1.0.2");
    for name in ["base.tar", "qlens-kb.json"] {
        let file = second.join(name);
        let outside = root.join(name);
        fs::rename(&file, &outside).unwrap();
        symlink(&outside, &file).unwrap();
        failed(&mut info());
        fs::rename(&outside, &file).unwrap();
    }
    fs::remove_file(&opt).unwrap();
    failed(&mut info());
    symlink(first, opt.as_path()).unwrap();
    assert_eq!(json(&mut info()), previous);
}

#[test]
fn discovery_respects_exclusions_and_reports_empty_scope() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let source = root.join("source");
    fs::create_dir_all(source.join("node_modules")).unwrap();
    fs::write(source.join("node_modules/ignored.go"), LEGACY).unwrap();
    fs::write(source.join("ignored.go"), LEGACY).unwrap();
    fs::write(source.join(".gitignore"), "ignored.go\n").unwrap();
    #[cfg(unix)]
    {
        fs::write(root.join("outside.go"), LEGACY).unwrap();
        std::os::unix::fs::symlink("../outside.go", source.join("link.go")).unwrap();
    }
    let empty = scan(root, "source", "empty.qlg");
    assert_eq!(empty["stats"]["files_scanned"], 0);
    invoke(root, &["gate", "--in", "empty.qlg"], 2);
    fs::write(source.join("main.go"), "package main\nfunc main() {}\n").unwrap();
    let clean = scan(root, "source", "clean.qlg");
    assert_eq!(clean["stats"]["files_scanned"], 1);
    assert_eq!(clean["usages"], serde_json::json!([]));
    invoke(root, &["gate", "--in", "clean.qlg"], 0);
}

#[test]
fn conversion_preserves_saved_patch_records_without_touching_source() {
    use qlens_core::{IdInput, PatchId};
    use serde_json::json;

    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("checksum.go"), LEGACY).unwrap();
    let mut report = scan(root, "checksum.go", "scan.qlg");
    // A wire-format example supplied by another report producer. It contains
    // only an explanatory comment. The converter must treat it as data.
    let mut input = IdInput::new();
    input.with_field_str("comment-on-digest");
    let patch = PatchId::derive(&input);
    report["remediations"][0]["patches"] = json!([patch]);
    report["patches"] = json!([{
        "id": patch,
        "remediation": report["remediations"][0]["id"],
        "safety": "interop_change",
        "author": {"type": "tool", "name": "example", "codemod": "comment"},
        "targets": [report["usages"][0]["id"]],
        "base": {"files": [{"path": "checksum.go", "digest": Digest::sha256_of(LEGACY.as_bytes())}]},
        "edits": [{
            "file": "checksum.go",
            "range": {"start": {"line":1,"column":1}, "end": {"line":1,"column":1}},
            "replacement": "// Check digest length.\n"
        }],
        "diff": "--- checksum.go\n+++ checksum.go\n@@ -1 +1,2 @@\n+// Check digest length.\n package checksum\n",
        "verification": {"status":"not_run"}
    }]);
    fs::write(root.join("input.qlg"), serde_json::to_vec(&report).unwrap()).unwrap();
    invoke(
        root,
        &[
            "convert",
            "--in",
            "input.qlg",
            "--format",
            "ndjson",
            "--out",
            "input.ndjson",
        ],
        0,
    );
    let restored: Value = serde_json::from_slice(&invoke(
        root,
        &["convert", "--in", "input.ndjson", "--format", "json"],
        0,
    ))
    .unwrap();
    assert_eq!(restored, report);
    assert_eq!(
        fs::read_to_string(root.join("checksum.go")).unwrap(),
        LEGACY
    );
}
