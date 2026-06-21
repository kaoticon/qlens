// Breadcrumb: crates/qlens-kb/tests/yaml_strict_and_fmt.rs — Real-fixture tests for strict YAML, manifest parity, and symlinks.
//! Integration tests exercising strict YAML validation, exact manifest membership,
//! and symlink/hardlink rejection on copies of real KB files.

use std::fs;
use std::path::{Path, PathBuf};

use qlens_kb::yaml_strict::validate_strict_yaml;
use qlens_kb::{build_release_bundle, BundleBuildOptions};

/// Returns the path to the real checked-in KB fixture directory.
fn fixture_kb_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kb")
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

/// Returns the 1-based line number of `needle` inside `text`.
fn line_of(text: &str, needle: &str) -> usize {
    text.lines()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("needle `{needle}` not found"))
        + 1
}

/// Builds a release bundle into `out` with default options.
fn build(kb_dir: &Path, out: &Path) -> Result<qlens_kb::BundleManifest, qlens_kb::BundleError> {
    build_release_bundle(kb_dir, out, &BundleBuildOptions::default(), None)
}

#[test]
fn real_fixture_kb_bundles_deterministically_with_strict_validation() {
    let (tmp, kb_dir) = staged_real_kb();
    let out_a = tmp.path().join("a.tar");
    let out_b = tmp.path().join("b.tar");

    let manifest_a = build(&kb_dir, &out_a).expect("first bundle build");
    let manifest_b = build(&kb_dir, &out_b).expect("second bundle build");

    assert_eq!(manifest_a.content_digest, manifest_b.content_digest);
    assert_eq!(
        fs::read(&out_a).expect("read a"),
        fs::read(&out_b).expect("read b")
    );
}

#[test]
fn rejects_duplicate_mapping_keys_in_model_and_manifest() {
    let (tmp, kb_dir) = staged_real_kb();
    let model_path = kb_dir.join("models/python/authlib.yaml");
    let original = fs::read_to_string(&model_path).expect("read authlib.yaml");
    let mutated = original.replacen(
        "  maturity: stable\n",
        "  maturity: stable\n  maturity: beta\n",
        1,
    );
    assert_ne!(original, mutated, "expected maturity key in authlib.yaml");
    let dup_line = line_of(&mutated, "maturity: beta");
    fs::write(&model_path, &mutated).expect("write mutated model");

    // Check duplicate key error includes exact file path and line number.
    let err = build(&kb_dir, &tmp.path().join("out.tar"))
        .expect_err("duplicate key must fail")
        .to_string();
    let expected_loc = format!("authlib.yaml:{dup_line}:");
    assert!(
        err.contains(&expected_loc),
        "expected `{expected_loc}` in error: {err}"
    );
    assert!(err.contains("duplicate key"), "missing reason: {err}");

    let (tmp_m, kb_m) = staged_real_kb();
    let manifest_path = kb_m.join("manifest.yaml");
    let orig_manifest = fs::read_to_string(&manifest_path).expect("read manifest.yaml");
    let dup_manifest = orig_manifest.replacen(
        "kb_version: 1.0.0\n",
        "kb_version: 1.0.0\nkb_version: 2.0.0\n",
        1,
    );
    let dup_manifest_line = line_of(&dup_manifest, "kb_version: 2.0.0");
    fs::write(&manifest_path, &dup_manifest).expect("write mutated manifest");

    let manifest_err = build(&kb_m, &tmp_m.path().join("out.tar"))
        .expect_err("duplicate manifest key must fail")
        .to_string();
    let expected_m_loc = format!("manifest.yaml:{dup_manifest_line}:");
    assert!(
        manifest_err.contains(&expected_m_loc),
        "expected `{expected_m_loc}` in error: {manifest_err}"
    );
    assert!(
        manifest_err.contains("duplicate key"),
        "missing reason: {manifest_err}"
    );
}

#[test]
fn rejects_yaml_anchor_alias_tag_directive_and_multi_doc() {
    let cases: &[(&str, &str, &str)] = &[
        ("maturity: &mat stable\n", "anchor", "maturity: stable\n"),
        ("maturity: *mat\n", "alias", "maturity: stable\n"),
        ("maturity: !!str stable\n", "tag", "maturity: stable\n"),
        ("maturity: !custom stable\n", "tag", "maturity: stable\n"),
        (
            "maturity: !<tag:yaml.org,2002:str> stable\n",
            "tag",
            "maturity: stable\n",
        ),
    ];

    for (replacement, expected_word, target) in cases {
        let (tmp, kb_dir) = staged_real_kb();
        let model_path = kb_dir.join("models/python/authlib.yaml");
        let orig = fs::read_to_string(&model_path).expect("read authlib.yaml");
        let mutated = orig.replacen(target, replacement, 1);
        assert_ne!(orig, mutated, "target `{target}` not found");
        let expected_line = line_of(&mutated, replacement.trim());
        fs::write(&model_path, &mutated).expect("write defect");

        let err = build(&kb_dir, &tmp.path().join("out.tar"))
            .expect_err("strict YAML defect must fail")
            .to_string();
        let needle = format!("authlib.yaml:{expected_line}:");
        assert!(err.contains(&needle), "expected `{needle}` in error: {err}");
        assert!(
            err.to_ascii_lowercase().contains(expected_word),
            "expected `{expected_word}` in error: {err}"
        );
    }

    // %TAG directive at top of manifest.yaml
    let (tmp_t, kb_t) = staged_real_kb();
    let manifest_path = kb_t.join("manifest.yaml");
    let orig_m = fs::read_to_string(&manifest_path).expect("read manifest.yaml");
    fs::write(
        &manifest_path,
        format!("%TAG !k! tag:example.com,2026:kb/\n{orig_m}"),
    )
    .expect("write %TAG manifest");
    let tag_err = build(&kb_t, &tmp_t.path().join("out.tar"))
        .expect_err("%TAG directive must fail")
        .to_string();
    assert!(
        tag_err.contains("manifest.yaml:1:"),
        "unexpected error: {tag_err}"
    );
    assert!(tag_err.contains("%TAG"), "unexpected error: {tag_err}");

    // Multi-document stream in manifest.yaml
    let (tmp_d, kb_d) = staged_real_kb();
    let manifest_d = kb_d.join("manifest.yaml");
    let orig_d = fs::read_to_string(&manifest_d).expect("read manifest.yaml");
    let multi = format!("{orig_d}---\nkb_version: 2.0.0\n");
    let marker_line = line_of(&multi, "---");
    fs::write(&manifest_d, &multi).expect("write multi-doc manifest");
    let multi_err = build(&kb_d, &tmp_d.path().join("out.tar"))
        .expect_err("multi-doc must fail")
        .to_string();
    let expected = format!("manifest.yaml:{marker_line}:");
    assert!(
        multi_err.contains(&expected),
        "expected `{expected}` in error: {multi_err}"
    );
}

#[test]
fn allows_indicators_in_comments_quotes_plain_scalars_and_block_scalars() {
    let (_tmp, kb_dir) = staged_real_kb();
    let authlib =
        fs::read_to_string(kb_dir.join("models/python/authlib.yaml")).expect("read authlib.yaml");
    let doc = format!(
        "# Comment with &anchor *alias !tag\n\
         {authlib}\
         # Expression: u.algorithm.id in [\"md5\"] && u.purpose.value != \"non_security\"\n"
    );
    validate_strict_yaml("authlib.yaml", &doc, false).expect("comments and plain text must pass");

    let expr_yaml = "\
match: u.algorithm.id in [\"md5\", \"sha-1\"] && u.purpose.value != \"non_security\"
quoted_double: \"&not_anchor *not_alias !not_tag\"
quoted_single: '&not_anchor *not_alias !not_tag'
url: https://example.com:8443/path?a=1&b=2
regex: ^[a-z]*$
block: |
  &literal_anchor
  *literal_alias
  !literal_tag
next: ok
";
    validate_strict_yaml("policy.yaml", expr_yaml, false)
        .expect("plain/quoted/block scalars must not false-positive");
    // Extension mode allows anchors/aliases while still rejecting explicit tags.
    let ext_yaml = "base: &b\n  k: v\ncopy: *b\n";
    validate_strict_yaml("ext.yaml", ext_yaml, true)
        .expect("extension mode allows anchors and aliases");
    let ext_tag = "base: !str v\n";
    assert!(validate_strict_yaml("ext.yaml", ext_tag, true).is_err());
}

#[test]
fn rejects_non_utf8_unlisted_missing_empty_and_symlink_inputs() {
    // Non-UTF-8 bytes in a real KB YAML file
    let (tmp_u, kb_u) = staged_real_kb();
    let alias_path = kb_u.join("algorithms/aliases/node.yaml");
    let mut bytes = fs::read(&alias_path).expect("read node.yaml");
    bytes.extend_from_slice(&[0xff, 0xfe]);
    fs::write(&alias_path, bytes).expect("write invalid utf-8");
    let utf8_err = build(&kb_u, &tmp_u.path().join("out.tar"))
        .expect_err("non-UTF-8 must fail")
        .to_string();
    assert!(utf8_err.contains("node.yaml"), "missing path: {utf8_err}");
    assert!(
        utf8_err.contains("UTF-8"),
        "missing UTF-8 reason: {utf8_err}"
    );

    // Unlisted file in models/, scripts/, NOTICE, and nested AGENTS.md
    for rel in [
        "models/python/unlisted.yaml",
        "scripts/helper.py",
        "NOTICE",
        "models/AGENTS.md",
    ] {
        let (tmp_e, kb_e) = staged_real_kb();
        let extra = kb_e.join(rel);
        fs::create_dir_all(extra.parent().expect("parent")).expect("mkdir");
        fs::copy(kb_e.join("models/python/authlib.yaml"), &extra).expect("copy real file");
        let err = build(&kb_e, &tmp_e.path().join("out.tar"))
            .expect_err("unlisted file must fail")
            .to_string();
        assert!(err.contains(rel), "expected `{rel}` in error: {err}");
    }

    // Missing manifest entry
    let (tmp_m, kb_m) = staged_real_kb();
    fs::remove_file(kb_m.join("algorithms/aliases/node.yaml")).expect("remove listed file");
    let err = build(&kb_m, &tmp_m.path().join("out.tar"))
        .expect_err("missing manifest entry must fail")
        .to_string();
    assert!(
        err.contains("node.yaml"),
        "expected node.yaml in error: {err}"
    );

    // Zero-byte listed file
    let (tmp_z, kb_z) = staged_real_kb();
    fs::write(kb_z.join("algorithms/aliases/node.yaml"), b"").expect("truncate file");
    let err = build(&kb_z, &tmp_z.path().join("out.tar"))
        .expect_err("empty file must fail")
        .to_string();
    assert!(
        err.contains("empty"),
        "expected empty reason in error: {err}"
    );

    // Missing manifest.yaml
    let (tmp_nm, kb_nm) = staged_real_kb();
    fs::remove_file(kb_nm.join("manifest.yaml")).expect("remove manifest");
    assert!(build(&kb_nm, &tmp_nm.path().join("out.tar")).is_err());

    // Symlink rejections on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let (tmp_s1, kb_s1) = staged_real_kb();
        symlink(
            kb_s1.join("models/python/authlib.yaml"),
            kb_s1.join("models/python/link.yaml"),
        )
        .expect("create data symlink");
        assert!(build(&kb_s1, &tmp_s1.path().join("out.tar")).is_err());

        let (tmp_s2, kb_s2) = staged_real_kb();
        fs::create_dir_all(kb_s2.join("tests")).expect("mkdir tests");
        symlink(
            kb_s2.join("models/python/authlib.yaml"),
            kb_s2.join("tests/link.yaml"),
        )
        .expect("create tests symlink");
        assert!(build(&kb_s2, &tmp_s2.path().join("out.tar")).is_err());

        let (tmp_s3, kb_s3) = staged_real_kb();
        let real_manifest = tmp_s3.path().join("external-manifest.yaml");
        fs::rename(kb_s3.join("manifest.yaml"), &real_manifest).expect("move manifest");
        symlink(&real_manifest, kb_s3.join("manifest.yaml")).expect("symlink manifest");
        assert!(build(&kb_s3, &tmp_s3.path().join("out.tar")).is_err());

        // Root AGENTS.md hardlink (nlink == 2) must fail; regular single-link must succeed.
        let (tmp_h, kb_h) = staged_real_kb();
        let agents = kb_h.join("AGENTS.md");
        fs::write(&agents, "# Local instructions\n").expect("write AGENTS.md");
        build(&kb_h, &tmp_h.path().join("ok.tar")).expect("single-link AGENTS.md allowed");
        fs::hard_link(&agents, tmp_h.path().join("agents-hardlink.md")).expect("hard link");
        let err = build(&kb_h, &tmp_h.path().join("bad.tar"))
            .expect_err("hardlinked AGENTS.md must fail")
            .to_string();
        assert!(err.contains("AGENTS.md"), "unexpected error: {err}");
    }
}
