// Breadcrumb: crates/qlens-kb/src/kb/tests.rs — Unit tests for KB loading, indexing, validation, and queries.
//! Unit tests for the Knowledge Base loader, validator, indexer, and query API.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use qlens_core::{Calg, DetailValue, Digest, Oid, ParamRole, ParamValue, SymbolPath};

use crate::bundle::{BundleError, DevKbMetadata, SUPPORTED_KB_SCHEMA_VERSION};
use crate::model::{
    AlgorithmDef, AliasResolution, ApiModel, CallLifecycle, CombinerInput, CombinerInputSpec,
    CombinerPhase, CurveDef, Ecosystem, MethodModel, ModelCallKind, ModelEntry, ModelId,
    ParamMeaning, PolicyPackDef, Primitive, ReturnBinding, ReturnSpec, SecurityStatus,
};
use crate::schema::{validate_kb_value, KbFileKind};

use super::decode::{fingerprint_kb_dir, write_dir_cache_snapshot, CachedDirKbSnapshot};
use super::index::symbols::index_api_model;
use super::index::types::{
    build_model_symbol_index, canonicalize_required_module_path, extract_go_package_from_symbol,
    is_required_module_alias,
};
use super::index::FxMap;
use super::validate::{
    validate_algorithm_bit_lengths, validate_algorithm_cyclonedx, validate_algorithm_oids,
    validate_algorithm_spki,
};
use super::*;

#[test]
fn vendor_prefix_removal_requires_a_complete_path_segment() {
    for (raw, expected) in [
        ("vendor/example.org/pkg", "example.org/pkg"),
        ("app/vendor/example.org/pkg", "example.org/pkg"),
        ("app/vendorish/pkg", "app/vendorish/pkg"),
        ("example.org/pkg", "example.org/pkg"),
        ("vendor/", ""),
        ("", ""),
    ] {
        assert_eq!(strip_go_vendor_prefix(raw), expected);
    }
}

#[test]
fn return_placeholders_do_not_match_concrete_types_or_unknown_tokens() {
    for token in ["this", "data_out", "key", "reader", "void", "bool", "int"] {
        assert!(is_placeholder_return_token(token), "{token}");
    }
    for token in ["", "Key", "pkg.reader", "unknown"] {
        assert!(!is_placeholder_return_token(token), "{token}");
    }
}

#[test]
fn cached_snapshot_cannot_bypass_source_schema_or_content_checks() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let cache = root.path().join("cache");
    std::fs::create_dir_all(source.join("models/python")).unwrap();
    std::fs::write(
            source.join("models/python/vault.yaml"),
            r#"{"model":"vault","library":{"ecosystem":"python","purl":"pkg:pypi/vault"},"maturity":"stable","functions":{"load":{"symbols":["vault.load"],"operation":"key_load"}}}"#,
        ).unwrap();
    let write_header = |schema, minimum| {
        let header = serde_json::json!({
            "kb_version":"1.0",
            "schema_version":schema,
            "min_schema_version":minimum,
            "files":["models/python/vault.yaml"]
        });
        std::fs::write(source.join("manifest.yaml"), header.to_string()).unwrap();
    };
    let snapshot_path = || cache.join(format!("kb-{}.json", fingerprint_kb_dir(&source).unwrap()));
    write_header(1, 1);
    let original = load_dir_with_disk_cache(&source, &cache).unwrap();
    let snapshot = std::fs::read(snapshot_path()).unwrap();
    let mut changed: CachedDirKbSnapshot = serde_json::from_slice(&snapshot).unwrap();
    changed.entries.clear();
    std::fs::write(snapshot_path(), serde_json::to_vec(&changed).unwrap()).unwrap();
    let restored = load_dir_with_disk_cache(&source, &cache).unwrap();
    assert_eq!(kb_info(&restored).api_model_count, 1);
    assert_eq!(restored.digest(), original.digest());
    for (schema, minimum) in [(0, 0), (1, 0), (1, 2), (2, 1)] {
        write_header(schema, minimum);
        std::fs::write(snapshot_path(), &snapshot).unwrap();
        assert!(matches!(
            load_dir_with_disk_cache(&source, &cache),
            Err(KbError::Bundle(
                BundleError::IncompatibleSchemaVersion { .. }
            ))
        ));
    }
}

/// Verifies that `KbCache` reuses the loaded instance and leaves invalid paths uncached.
#[test]
fn kb_cache_reuses_loaded_instance_and_does_not_cache_errors() {
    let dir = tempfile::tempdir().unwrap();
    let kb_dir = dir.path();
    std::fs::create_dir(kb_dir.join("algorithms")).unwrap();
    std::fs::write(
        kb_dir.join("algorithms/families.yaml"),
        r#"
- id: ec
  family: EC
  primitive: key-agree
  maturity: stable
  quantum: { status: shor_broken, effective_bits: 0 }
  refs: ["RFC 5480"]
"#,
    )
    .unwrap();
    std::fs::write(
        kb_dir.join("algorithms/curves.yaml"),
        r#"
- id: secp256r1
  family: NIST-P
  algorithm: ec
  field_bits: 256
  classical_bits: 128
  quantum: { status: shor_broken, effective_bits: 0 }
  maturity: stable
  refs: ["RFC 5480"]
"#,
    )
    .unwrap();
    let cache = crate::ext::KbCache::new(None);
    let missing = kb_dir.join("does-not-exist-kb-cache-test");
    assert!(Kb::builder()
        .trust(crate::ext::BaseTrust::Development)
        .base(&missing)
        .cache(cache.clone())
        .load()
        .is_err());

    let first = Kb::builder()
        .trust(crate::ext::BaseTrust::Development)
        .base(kb_dir)
        .cache(cache.clone())
        .load()
        .expect("first cached load");
    let second = Kb::builder()
        .trust(crate::ext::BaseTrust::Development)
        .base(kb_dir.join("."))
        .cache(cache)
        .load()
        .expect("second cached load");
    assert!(Arc::ptr_eq(&first.inner, &second.inner));
    assert_eq!(first.digest(), second.digest());
    assert!(!first.curves().is_empty());
}

#[test]
fn model_entry_constructors_populate_fields_without_template() {
    let kb_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kb");
    let kb = Kb::load_dir(&kb_dir).expect("load fixture KB");

    let js_model = kb
        .model(&ModelId("js.node.crypto".to_owned()))
        .expect("js.node.crypto");
    let (type_name, type_model) = js_model
        .types
        .get_key_value("node:crypto.Hash")
        .expect("node:crypto.Hash");
    let ctor = ModelEntry::for_type_constructor(js_model, type_name, type_model);
    assert_eq!(ctor.model_id, js_model.model);
    assert_eq!(ctor.library, js_model.library);
    assert_eq!(ctor.type_name.as_deref(), Some("node:crypto.Hash"));
    assert_eq!(ctor.call_name, "<init>");
    assert_eq!(ctor.call_kind, ModelCallKind::Factory);
    assert_eq!(ctor.symbol_pattern, "node:crypto.Hash");
    assert!(ctor.params.is_empty());
    assert_eq!(ctor.returns.as_deref(), Some("this"));
    assert_eq!(
        ctor.returns_spec,
        Some(ReturnSpec::binding(ReturnBinding::This))
    );
    assert_eq!(ctor.operation, type_model.operation);
    assert_eq!(ctor.implies, type_model.implies);
    assert!(ctor.implies_any.is_empty());
    assert!(ctor.when_arg.is_empty());
    assert!(ctor.anchor_kind.is_none());
    assert_eq!(ctor.lifecycle, Some(CallLifecycle::Factory));

    let factory = &type_model.factory[0];
    let fac_entry =
        ModelEntry::for_type_factory(js_model, type_name, "createHash", type_model, factory);
    assert_eq!(fac_entry.call_kind, ModelCallKind::Factory);
    assert_eq!(fac_entry.symbol_pattern, factory.symbol);
    assert_eq!(fac_entry.params, factory.params);
    assert_eq!(fac_entry.returns_spec, factory.returns);
    assert_eq!(fac_entry.anchor_kind, factory.anchor_kind);
    assert!(fac_entry.implies_any.is_empty());
    assert_eq!(fac_entry.lifecycle, Some(CallLifecycle::Factory));

    let method = type_model.methods.get("digest").expect("digest method");
    let method_entry = ModelEntry::for_type_method(
        js_model,
        type_name,
        "digest",
        type_model,
        method,
        &method.symbols[0],
    );
    assert_eq!(method_entry.call_kind, ModelCallKind::Method);
    assert_eq!(method_entry.call_name, "digest");
    assert_eq!(method_entry.symbol_pattern, method.symbols[0]);
    assert_eq!(method_entry.returns.as_deref(), Some("data_out"));
    assert_eq!(method_entry.anchor_kind, method.anchor_kind);
    assert_eq!(method_entry.lifecycle, Some(CallLifecycle::Terminal));

    let go_model = kb
        .model(&ModelId("go-crypto".to_owned()))
        .expect("go-crypto");
    let (fn_name, fn_model) = go_model
        .functions
        .get_key_value("crypto/sha256.Sum256")
        .expect("crypto/sha256.Sum256");
    let fn_entry =
        ModelEntry::for_function_symbol(go_model, fn_name, &fn_model.symbols[0], fn_model);
    assert_eq!(fn_entry.model_id, go_model.model);
    assert!(fn_entry.type_name.is_none());
    assert_eq!(fn_entry.call_name, "crypto/sha256.Sum256");
    assert_eq!(fn_entry.call_kind, ModelCallKind::Function);
    assert_eq!(fn_entry.symbol_pattern, "crypto/sha256.Sum256");
    assert_eq!(fn_entry.params, fn_model.params);
    assert_eq!(fn_entry.operation, fn_model.operation);
    assert_eq!(fn_entry.implies, fn_model.implies);
    assert!(fn_entry.anchor_kind.is_none());
    assert_eq!(fn_entry.lifecycle, Some(CallLifecycle::OneShot));
}

#[test]
fn invalid_alias_algorithm_reference_fails_kb_load() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kb");
    let dir = tempfile::tempdir().unwrap();
    fn copy_dir_all(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir_all(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    copy_dir_all(&src, dir.path());
    let alias_path = dir.path().join("algorithms/aliases/node.yaml");
    let original = std::fs::read_to_string(&alias_path).unwrap();
    let mutated = original.replacen(
        "      algorithm: sha-256\n",
        "      algorithm: sha-256\n      params:\n        version: \"1.2\"\n",
        1,
    );
    assert_ne!(original, mutated, "expected sha-256 alias entry in fixture");
    std::fs::write(&alias_path, mutated).unwrap();

    let err = Kb::load_dir(dir.path()).expect_err("undeclared alias param must fail load");
    assert!(
        matches!(err, KbError::Schema(_)),
        "expected Schema error for undeclared param, got: {err}"
    );

    let unknown_alg = original.replacen(
        "      algorithm: sha-256\n",
        "      algorithm: nonexistent-alg\n",
        1,
    );
    std::fs::write(&alias_path, unknown_alg).unwrap();
    let err = Kb::load_dir(dir.path()).expect_err("unknown alias algorithm must fail load");
    assert!(
        matches!(err, KbError::InvalidAlgorithmReference { .. }),
        "expected InvalidAlgorithmReference, got: {err}"
    );
}

#[test]
fn unknown_named_capture_returns_none_instead_of_raw_text() {
    let kb_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kb");
    let kb = Kb::load_dir(&kb_dir).expect("load fixture KB");
    let node = Ecosystem::parse("node").expect("node ecosystem");
    assert_eq!(
        kb.resolve_named_hash_capture(&node, "definitely-not-a-hash"),
        None
    );
    assert_eq!(
        kb.resolve_named_algorithm_capture(&node, "definitely-not-an-alg"),
        None
    );
    assert_eq!(
        kb.resolve_named_hash_capture(&node, "SHA-256").as_deref(),
        Some("sha-256")
    );
}

#[test]
fn write_dir_cache_snapshot_reports_io_errors() {
    let dir = tempfile::tempdir().unwrap();
    let file_instead_of_dir = dir.path().join("not-a-dir");
    std::fs::write(&file_instead_of_dir, b"file").unwrap();
    let meta = DevKbMetadata {
        kb_version: "1.0.0".to_owned(),
        schema_version: SUPPORTED_KB_SCHEMA_VERSION,
        min_schema_version: SUPPORTED_KB_SCHEMA_VERSION,
        created: None,
        files: Vec::new(),
        extension: None,
    };
    let err = write_dir_cache_snapshot(
        &file_instead_of_dir,
        &file_instead_of_dir.join("kb-snap.json"),
        &meta,
        Digest::sha256_of(b"demo"),
        &[],
    )
    .expect_err("snapshot write into non-directory path must fail");
    assert!(matches!(err, KbError::Io(_)), "got: {err}");
}

#[test]
fn refinements_and_curves_validate_and_index_explicitly() {
    let dir = tempfile::tempdir().unwrap();
    let kb_dir = dir.path();
    std::fs::create_dir(kb_dir.join("algorithms")).unwrap();
    std::fs::write(
        kb_dir.join("algorithms/families.yaml"),
        r#"
- id: sha-512
  family: SHA-2
  primitive: hash
  maturity: stable
  quantum: { status: grover_reduced, effective_bits: 170 }
  refs: ["FIPS 180-4"]
- id: hmac
  family: HMAC
  primitive: mac
  maturity: stable
  params:
    hash: { type: hash_ref, default: sha-512 }
  quantum: { status: grover_reduced, effective_bits: 128 }
  refs: ["RFC 2104"]
- id: ed25519
  family: EdDSA
  primitive: signature
  maturity: stable
  quantum: { status: shor_broken, effective_bits: 0 }
  refs: ["RFC 8032"]
"#,
    )
    .unwrap();
    std::fs::write(
        kb_dir.join("algorithms/curves.yaml"),
        r#"
- id: ed25519
  family: Edwards
  algorithm: ed25519
  field_bits: 255
  classical_bits: 128
  oids: ["1.3.101.112"]
  quantum: { status: shor_broken, effective_bits: 0 }
  maturity: stable
  refs: ["RFC 8032"]
"#,
    )
    .unwrap();

    let kb = Kb::load_dir(kb_dir).expect("load curve KB");
    assert_eq!(
        kb.quantum_status_with_params(
            &Calg::from_id("hmac").unwrap(),
            &BTreeMap::from([(
                "hash".to_owned(),
                qlens_core::ParamValue::String("sha-512".to_owned()),
            )]),
        )
        .effective_bits,
        Some(128)
    );
    let ed_oid = Oid::new("1.3.101.112").expect("ed25519 oid");
    assert_eq!(
        kb.resolve_oid(&ed_oid)
            .expect("ed25519 resolution")
            .algorithm,
        "ed25519"
    );

    // Unknown curve algorithm must fail load.
    std::fs::write(
        kb_dir.join("algorithms/curves.yaml"),
        r#"
- id: bad
  family: Test
  algorithm: nonexistent
  field_bits: 256
  classical_bits: 128
  quantum: { status: unknown }
  maturity: stable
  refs: ["RFC 8032"]
"#,
    )
    .unwrap();
    assert!(matches!(Kb::load_dir(kb_dir), Err(KbError::Schema(_))));
}

#[test]
fn model_precedence_module_root_and_go_package_syntax() {
    let low_yaml = r#"
model: vendor.low
library: { ecosystem: go, purl: pkg:golang/example.com/low }
maturity: stable
precedence: 1
types:
  example.com/low/dup.Client: {}
"#;
    let high_yaml = r#"
model: vendor.high
library: { ecosystem: go, purl: pkg:golang/example.com/high }
maturity: stable
precedence: 10
types:
  example.com/high/dup.Client: {}
"#;
    let js_yaml = r#"
model: vendor.js
library: { ecosystem: js, purl: pkg:generic/example-js }
maturity: stable
module_root: custom.Root
types:
  custom.Root.Client: {}
"#;
    let low: ApiModel = serde_yml::from_str(low_yaml).expect("low model");
    let high: ApiModel = serde_yml::from_str(high_yaml).expect("high model");
    let js: ApiModel = serde_yml::from_str(js_yaml).expect("js model");
    let models = BTreeMap::from([
        (high.model.clone(), high),
        (low.model.clone(), low),
        (js.model.clone(), js),
    ]);
    let idx = build_model_symbol_index(&models);
    assert_eq!(
        idx.go_pkg_by_short.get("dup").map(String::as_str),
        Some("example.com/high/dup")
    );
    assert_eq!(
        idx.js_aliases.get("custom.Root").map(String::as_str),
        Some("custom.Root")
    );
    assert_eq!(
        extract_go_package_from_symbol("example.com/custom/pkg.NewCipher"),
        Some("example.com/custom/pkg")
    );
    assert_eq!(
        extract_go_package_from_symbol("(*example.com/custom/pkg.Key).Sign"),
        Some("example.com/custom/pkg")
    );
    assert_eq!(extract_go_package_from_symbol("plainFunc"), None);
}

#[test]
fn python_required_module_aliases_index_only_required_targets() {
    let alpha_yaml = r#"
model: vendor.alpha
library: { ecosystem: python, purl: pkg:pypi/alpha-example }
maturity: stable
required_module: alpha_pkg
module_aliases:
  beta_pkg: alpha_pkg
  beta_sub: alpha_pkg.sub
  alpha_pkg: alpha_pkg
  shared_alias: alpha_pkg
  unrelated: other_pkg.leaf
functions:
  alpha_pkg.run:
    symbols: [alpha_pkg.run]
"#;
    let gamma_yaml = r#"
model: vendor.gamma
library: { ecosystem: python, purl: pkg:pypi/gamma-example }
maturity: stable
required_module: gamma_pkg
module_aliases:
  shared_alias: gamma_pkg
functions:
  gamma_pkg.run:
    symbols: [gamma_pkg.run]
"#;
    let no_required_yaml = r#"
model: vendor.noreq
library: { ecosystem: python, purl: pkg:pypi/noreq-example }
maturity: stable
module_aliases:
  short_leaf: other_pkg.deep.short_leaf
functions:
  other_pkg.deep.short_leaf.run:
    symbols: [other_pkg.deep.short_leaf.run]
"#;
    let alpha: ApiModel = serde_yml::from_str(alpha_yaml).expect("alpha model");
    let gamma: ApiModel = serde_yml::from_str(gamma_yaml).expect("gamma model");
    let no_req: ApiModel = serde_yml::from_str(no_required_yaml).expect("no-required model");

    assert!(is_required_module_alias(
        "alpha_pkg",
        "beta_pkg",
        "alpha_pkg"
    ));
    assert!(is_required_module_alias(
        "alpha_pkg",
        "beta_sub",
        "alpha_pkg.sub"
    ));
    assert!(!is_required_module_alias(
        "alpha_pkg",
        "alpha_pkg",
        "alpha_pkg"
    ));
    assert!(!is_required_module_alias(
        "alpha_pkg",
        "short_leaf",
        "alpha_pkg_other.sub"
    ));
    assert_eq!(
        canonicalize_required_module_path("beta_pkg", "alpha_pkg", &alpha.module_aliases)
            .as_deref(),
        Some("alpha_pkg")
    );
    assert_eq!(
        canonicalize_required_module_path(
            "beta_pkg.kdf.derive",
            "alpha_pkg",
            &alpha.module_aliases
        )
        .as_deref(),
        Some("alpha_pkg.kdf.derive")
    );
    assert_eq!(
        canonicalize_required_module_path("beta_sub.run", "alpha_pkg", &alpha.module_aliases)
            .as_deref(),
        Some("alpha_pkg.sub.run")
    );
    assert_eq!(
        canonicalize_required_module_path(
            "beta_pkg_extra.kdf.derive",
            "alpha_pkg",
            &alpha.module_aliases
        ),
        None
    );
    assert_eq!(
        canonicalize_required_module_path("unrelated.run", "alpha_pkg", &alpha.module_aliases),
        None
    );

    let models = BTreeMap::from([
        (alpha.model.clone(), alpha),
        (gamma.model.clone(), gamma),
        (no_req.model.clone(), no_req),
    ]);
    let idx = build_model_symbol_index(&models);
    assert_eq!(
        idx.python_module_aliases
            .get("beta_pkg")
            .map(|s| s.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(vec!["alpha_pkg"])
    );
    assert_eq!(
        idx.python_module_aliases
            .get("beta_sub")
            .map(|s| s.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(vec!["alpha_pkg.sub"])
    );
    assert_eq!(
        idx.python_module_aliases
            .get("shared_alias")
            .map(|s| s.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(vec!["alpha_pkg", "gamma_pkg"])
    );
    assert!(!idx.python_module_aliases.contains_key("alpha_pkg"));
    assert!(!idx.python_module_aliases.contains_key("unrelated"));
    assert!(!idx.python_module_aliases.contains_key("short_leaf"));
    assert_eq!(
        idx.python_mod_by_short
            .get("short_leaf")
            .map(String::as_str),
        Some("other_pkg.deep.short_leaf")
    );
}

#[test]
fn operation_from_type_only_inherits_op_for_terminal_or_one_shot() {
    let model_yaml = r#"
model: vendor.stream
library: { ecosystem: js, purl: pkg:generic/stream }
maturity: stable
types:
  stream.Hasher:
    operation: hash
    operation_from:
      algorithm_from: algorithm
    methods:
      update:
        lifecycle: update
        symbols: [stream.Hasher.update]
      digest:
        lifecycle: terminal
        symbols: [stream.Hasher.digest]
"#;
    let model: ApiModel = serde_yml::from_str(model_yaml).expect("stream model");
    let mut index = FxMap::default();
    index_api_model(&model, &mut index);
    assert!(index["stream.Hasher.update"]
        .iter()
        .all(|e| e.operation.is_none()));
    assert!(index["stream.Hasher.digest"]
        .iter()
        .all(|e| e.operation == Some(qlens_core::Operation::Hash)));
}

#[test]
fn cyclonedx_mapping_populates_asset_and_rejects_invalid_enums() {
    let dir = tempfile::tempdir().unwrap();
    let kb_dir = dir.path();
    std::fs::create_dir(kb_dir.join("algorithms")).unwrap();
    std::fs::write(
        kb_dir.join("algorithms/families.yaml"),
        r#"
- id: ml-kem
  family: ML-KEM
  primitive: kem
  maturity: stable
  assumptions: [lattice.cyclotomic.mlwe]
  quantum: { status: pq_safe }
  cyclonedx:
    algorithmFamily: ML-KEM
    primitive: kem
  parameter_sets:
    ML-KEM-768:
      classical_bits: 192
      cyclonedx:
        parameterSetIdentifier: ML-KEM-768
  refs: ["FIPS 203"]
- id: csprng
  family: CRNG
  primitive: crng
  maturity: stable
  quantum: { status: not_applicable }
  refs: ["NIST SP 800-90B"]
"#,
    )
    .unwrap();
    std::fs::write(
        kb_dir.join("algorithms/curves.yaml"),
        r#"
- id: secp256r1
  family: NIST-P
  algorithm: ml-kem
  field_bits: 256
  classical_bits: 128
  quantum: { status: shor_broken, effective_bits: 0 }
  maturity: stable
  refs: ["RFC 5480"]
"#,
    )
    .unwrap();

    let kb = Kb::load_dir(kb_dir).expect("load valid cyclonedx KB");
    let asset = kb.algorithm_asset(&Calg::parse("calg:ml-kem@ML-KEM-768").unwrap());
    let alg_props = asset
        .cyclonedx
        .as_ref()
        .and_then(|c| c.get("algorithmProperties"))
        .and_then(DetailValue::as_object)
        .expect("nested algorithmProperties");
    assert_eq!(
        alg_props
            .get("algorithmFamily")
            .and_then(DetailValue::as_str),
        Some("ML-KEM")
    );
    assert_eq!(
        alg_props.get("primitive").and_then(DetailValue::as_str),
        Some("kem")
    );
    assert_eq!(
        alg_props
            .get("parameterSetIdentifier")
            .and_then(DetailValue::as_str),
        Some("ML-KEM-768")
    );
    assert!(kb
        .algorithm_asset(&Calg::parse("calg:csprng").unwrap())
        .cyclonedx
        .is_none());
}

#[test]
fn algorithm_asset_inherits_cyclonedx_curve_from_curve_definition() {
    let dir = tempfile::tempdir().unwrap();
    let kb_dir = dir.path();
    std::fs::create_dir(kb_dir.join("algorithms")).unwrap();
    std::fs::write(
        kb_dir.join("algorithms/families.yaml"),
        r#"
- id: alpha-kem
  family: AlphaKEM
  primitive: kem
  maturity: stable
  quantum: { status: shor_broken, effective_bits: 0 }
  params:
    curve: { type: curve_ref }
  cyclonedx:
    primitive: kem
  refs: ["RFC 9180"]
- id: beta-curve
  family: Beta
  primitive: key-agree
  maturity: stable
  quantum: { status: shor_broken, effective_bits: 0 }
  cyclonedx:
    algorithmFamily: ECDH
    curve: other/Curve25519
    primitive: key-agree
  refs: ["RFC 7748"]
- id: gamma-ec
  family: GammaEC
  primitive: signature
  maturity: stable
  quantum: { status: shor_broken, effective_bits: 0 }
  refs: ["RFC 5480"]
"#,
    )
    .unwrap();
    std::fs::write(
        kb_dir.join("algorithms/curves.yaml"),
        r#"
- id: beta-curve
  aliases: [beta-alias]
  family: Montgomery
  algorithm: beta-curve
  field_bits: 255
  classical_bits: 128
  quantum: { status: shor_broken, effective_bits: 0 }
  maturity: stable
  refs: ["RFC 7748"]
- id: secp256r1
  family: NIST-P
  algorithm: gamma-ec
  field_bits: 256
  classical_bits: 128
  quantum: { status: shor_broken, effective_bits: 0 }
  maturity: stable
  refs: ["RFC 5480"]
"#,
    )
    .unwrap();

    let kb = Kb::load_dir(kb_dir).expect("load curve inheritance KB");
    let curve_of = |alg_id: &str, curve: Option<&str>| {
        let mut params = BTreeMap::new();
        if let Some(c) = curve {
            params.insert(
                "curve".to_owned(),
                qlens_core::ParamValue::String(c.to_owned()),
            );
        }
        kb.algorithm_asset_with_params(&Calg::from_id(alg_id).unwrap(), &params)
            .cyclonedx
            .and_then(|c| c.get("algorithmProperties").cloned())
            .and_then(|v| match v {
                DetailValue::Object(m) => m
                    .get("curve")
                    .and_then(DetailValue::as_str)
                    .map(str::to_owned),
                _ => None,
            })
    };
    assert_eq!(
        curve_of("alpha-kem", Some("beta-curve")).as_deref(),
        Some("other/Curve25519")
    );
    assert_eq!(
        curve_of("alpha-kem", Some("beta-alias")).as_deref(),
        Some("other/Curve25519")
    );
    assert_eq!(curve_of("alpha-kem", Some("secp256r1")), None);
    assert_eq!(curve_of("alpha-kem", None), None);
}

#[test]
fn cyclonedx_mapping_rejects_invalid_enums() {
    let dir = tempfile::tempdir().unwrap();
    let kb_dir = dir.path();
    std::fs::create_dir(kb_dir.join("algorithms")).unwrap();
    for (label, bad_field) in [
        ("algorithmFamily", "algorithmFamily: SHA2"),
        ("primitive", "primitive: crng"),
        ("mode", "mode: siv"),
        ("padding", "padding: pss"),
        ("curve", "curve: Edwards25519"),
    ] {
        let yaml = format!(
            r#"
- id: bad
  family: Bad
  primitive: hash
  maturity: stable
  quantum: {{ status: unknown }}
  cyclonedx:
    {bad_field}
  refs: ["RFC 0000"]
"#
        );
        std::fs::write(kb_dir.join("algorithms/families.yaml"), &yaml).unwrap();
        let err = Kb::load_dir(kb_dir).expect_err(&format!("{label} should fail"));
        assert!(
            matches!(
                err,
                KbError::Schema(_) | KbError::Bundle(BundleError::Schema(_))
            ),
            "expected Schema error for {label}, got {err}"
        );
        let parsed: Vec<AlgorithmDef> = serde_yml::from_str(&yaml).unwrap();
        assert!(
            matches!(
                validate_algorithm_cyclonedx(&parsed),
                Err(KbError::Schema(_))
            ),
            "direct validator should reject {label}"
        );
    }

    // Invalid parameter-set override must also fail both schema and direct validation.
    let bad_ps = r#"
- id: bad-ps
  family: Bad
  primitive: hash
  maturity: stable
  quantum: { status: unknown }
  parameter_sets:
    P1:
      cyclonedx:
        algorithmFamily: NotAFamily
  refs: ["RFC 0000"]
"#;
    std::fs::write(kb_dir.join("algorithms/families.yaml"), bad_ps).unwrap();
    assert!(matches!(
        Kb::load_dir(kb_dir),
        Err(KbError::Schema(_) | KbError::Bundle(BundleError::Schema(_)))
    ));
    let parsed_ps: Vec<AlgorithmDef> = serde_yml::from_str(bad_ps).unwrap();
    assert!(matches!(
        validate_algorithm_cyclonedx(&parsed_ps),
        Err(KbError::Schema(_))
    ));
}

#[test]
fn test_algorithm_bit_lengths_and_model_optional_attributes() {
    let yaml_zero_block = r#"
- id: aes
  family: AES
  primitive: block-cipher
  maturity: stable
  block_bits: 0
  quantum:
    status: grover_reduced
  refs: ["FIPS 197"]
"#;
    let parsed: Vec<AlgorithmDef> = serde_yml::from_str(yaml_zero_block).unwrap();
    assert!(matches!(
        validate_algorithm_bit_lengths(&parsed),
        Err(KbError::Schema(_))
    ));

    let yaml_zero_iv = yaml_zero_block.replace("block_bits: 0", "iv_bits: 0");
    let parsed_iv: Vec<AlgorithmDef> = serde_yml::from_str(&yaml_zero_iv).unwrap();
    assert!(matches!(
        validate_algorithm_bit_lengths(&parsed_iv),
        Err(KbError::Schema(_))
    ));

    let yaml_valid = yaml_zero_block.replace("block_bits: 0", "block_bits: 128\n  iv_bits: 96");
    let parsed_ok: Vec<AlgorithmDef> = serde_yml::from_str(&yaml_valid).unwrap();
    assert!(validate_algorithm_bit_lengths(&parsed_ok).is_ok());
    assert_eq!(parsed_ok[0].block_bits, Some(128));
    assert_eq!(parsed_ok[0].iv_bits, Some(96));

    let model_json = serde_json::json!({
        "model": "test.envelope",
        "library": { "ecosystem": "go", "purl": "pkg:golang/example.com/env" },
        "maturity": "stable",
        "stored_format": "identified",
        "functions": {
            "noop": {
                "symbols": ["env.Noop"],
                "hints": {
                    "mutates_receiver": false
                }
            },
            "unspecified": {
                "symbols": ["env.Other"]
            }
        }
    });
    let models = decode_api_models("test.json", &model_json).unwrap();
    assert_eq!(
        models[0].stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert_eq!(models[0].functions["noop"].mutates_receiver(), Some(false));
    assert_eq!(models[0].functions["unspecified"].mutates_receiver(), None);
}

#[test]
fn test_curve_type_and_policy_optional_attributes() {
    let curve_json = serde_json::json!([
        {
            "id": "x25519",
            "family": "Montgomery",
            "algorithm": "x25519",
            "field_bits": 255,
            "key_bits": 256,
            "named_group": true,
            "classical_bits": 128,
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "maturity": "stable",
            "refs": ["RFC 7748"]
        },
        {
            "id": "secp256r1",
            "family": "NIST-P",
            "algorithm": "ec",
            "field_bits": 256,
            "classical_bits": 128,
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "maturity": "stable",
            "refs": ["FIPS 186-5"]
        }
    ]);
    validate_kb_value(KbFileKind::Curves, "curves.json", &curve_json).unwrap();
    let curves: Vec<CurveDef> = serde_json::from_value(curve_json).unwrap();
    assert_eq!(curves[0].named_group, Some(true));
    assert_eq!(curves[1].named_group, None);
    let serialized_curve = serde_json::to_value(&curves[1]).unwrap();
    assert!(serialized_curve.get("named_group").is_none());

    let model_json = serde_json::json!({
        "model": "test.types",
        "library": { "ecosystem": "dotnet", "purl": "pkg:nuget/Example.Crypto" },
        "maturity": "stable",
        "types": {
            "Example.Engine": {
                "stateful_engine": true,
                "constants": {
                    "Tls12": 0x0C00,
                    "SHA256": "HashAlgorithmName.SHA256"
                }
            },
            "Example.Generator": {}
        }
    });
    validate_kb_value(KbFileKind::ApiModel, "model.json", &model_json).unwrap();
    let models = decode_api_models("model.json", &model_json).unwrap();
    let engine = &models[0].types["Example.Engine"];
    assert_eq!(engine.stateful_engine, Some(true));
    assert_eq!(
        engine.constants.get("Tls12"),
        Some(&crate::model::YamlScalar::Int(0x0C00))
    );
    assert_eq!(
        engine.constants.get("SHA256"),
        Some(&crate::model::YamlScalar::String(
            "HashAlgorithmName.SHA256".to_owned()
        ))
    );
    let generator = &models[0].types["Example.Generator"];
    assert_eq!(generator.stateful_engine, None);
    assert!(generator.constants.is_empty());
    let serialized_gen = serde_json::to_value(generator).unwrap();
    assert!(serialized_gen.get("stateful_engine").is_none());
    assert!(serialized_gen.get("constants").is_none());

    let policy_json = serde_json::json!({
        "policy": "test-tls",
        "version": "1.0.0",
        "maturity": "stable",
        "requires_tls_config_recovery": true,
        "rules": [
            {
                "id": "tls.example",
                "match": "u.operation == \"protocol_config\"",
                "verdict": "needs_review"
            }
        ]
    });
    validate_kb_value(KbFileKind::PolicyPack, "policy.json", &policy_json).unwrap();
    let policy: PolicyPackDef = serde_json::from_value(policy_json).unwrap();
    assert_eq!(policy.requires_tls_config_recovery, Some(true));

    let policy_unset_json = serde_json::json!({
        "policy": "test-plain",
        "version": "1.0.0",
        "maturity": "stable",
        "rules": [
            {
                "id": "plain.example",
                "match": "u.operation == \"hash\"",
                "verdict": "disallowed"
            }
        ]
    });
    validate_kb_value(KbFileKind::PolicyPack, "policy.json", &policy_unset_json).unwrap();
    let policy_unset: PolicyPackDef = serde_json::from_value(policy_unset_json).unwrap();
    assert_eq!(policy_unset.requires_tls_config_recovery, None);
    let serialized_policy = serde_json::to_value(&policy_unset).unwrap();
    assert!(serialized_policy
        .get("requires_tls_config_recovery")
        .is_none());
}

#[test]
fn test_method_call_inventory_attribute() {
    assert!(MethodModel::default().call_inventory());

    let model_json = serde_json::json!({
        "model": "test.call_inventory",
        "library": { "ecosystem": "go", "purl": "pkg:golang/example.com/helper" },
        "maturity": "stable",
        "functions": {
            "defaulted": {
                "symbols": ["helper.Defaulted"]
            },
            "suppressed": {
                "symbols": ["helper.Suppressed"],
                "hints": {
                    "call_inventory": false
                }
            },
            "explicit_true": {
                "symbols": ["helper.ExplicitTrue"],
                "hints": {
                    "call_inventory": true
                }
            }
        },
        "types": {
            "helper.Box": {
                "methods": {
                    "omit": {
                        "symbols": ["helper.Box.Omit"],
                        "hints": {
                            "call_inventory": false
                        }
                    },
                    "keep": {
                        "symbols": ["helper.Box.Keep"]
                    }
                }
            }
        }
    });
    validate_kb_value(KbFileKind::ApiModel, "model.json", &model_json).unwrap();
    let models = decode_api_models("model.json", &model_json).unwrap();
    let model = &models[0];

    assert!(model.functions["defaulted"].call_inventory());
    assert!(!model.functions["suppressed"].call_inventory());
    assert!(model.functions["explicit_true"].call_inventory());
    assert!(!model.types["helper.Box"].methods["omit"].call_inventory());
    assert!(model.types["helper.Box"].methods["keep"].call_inventory());

    let serialized_defaulted = serde_json::to_value(&model.functions["defaulted"]).unwrap();
    assert!(serialized_defaulted.get("hints").is_none());
    let serialized_explicit_true = serde_json::to_value(&model.functions["explicit_true"]).unwrap();
    assert!(serialized_explicit_true.get("hints").is_none());
    let serialized_suppressed = serde_json::to_value(&model.functions["suppressed"]).unwrap();
    assert_eq!(
        serialized_suppressed
            .get("hints")
            .and_then(|h| h.get("call_inventory")),
        Some(&serde_json::json!(false))
    );

    let mut invalid = model_json.clone();
    invalid["functions"]["suppressed"]["hints"]["call_inventory"] = serde_json::json!("false");
    assert!(validate_kb_value(KbFileKind::ApiModel, "model.json", &invalid).is_err());

    let bytes = serde_json::to_vec(&model_json).unwrap();
    let kb = build_kb_from_json_entries(
        "1.0.0".to_owned(),
        Digest::sha256_of(&bytes),
        false,
        None,
        &[(
            "models/go/helper.json".to_owned(),
            KbFileKind::ApiModel,
            bytes,
        )],
    )
    .unwrap();
    let default_entries = kb.models_for_symbol(&SymbolPath::new("helper.Defaulted"), None);
    assert_eq!(default_entries.len(), 1);
    assert!(kb.model_entry_call_inventory(&default_entries[0]));
    let suppressed_entries = kb.models_for_symbol(&SymbolPath::new("helper.Suppressed"), None);
    assert_eq!(suppressed_entries.len(), 1);
    assert!(!kb.model_entry_call_inventory(&suppressed_entries[0]));
    let method_omit = kb.models_for_symbol(&SymbolPath::new("helper.Box.Omit"), None);
    assert_eq!(method_omit.len(), 1);
    assert!(!kb.model_entry_call_inventory(&method_omit[0]));
}

fn oid_and_spki_families() -> serde_json::Value {
    serde_json::json!([
        {
            "id": "rsa",
            "family": "RSA",
            "primitive": "pke",
            "maturity": "stable",
            "oids": ["1.2.840.113549.1.1.1", "2.5.8.1.1"],
            "primary_oid": "1.2.840.113549.1.1.1",
            "spki": { "encoding": "rsa" },
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 8017"]
        },
        {
            "id": "ed25519",
            "family": "EdDSA",
            "primitive": "signature",
            "maturity": "stable",
            "oids": ["1.3.101.112", "1.3.6.1.4.1.11591.4.15"],
            "primary_oid": "1.3.101.112",
            "spki": { "encoding": "raw_fixed", "raw_key_bytes": 32, "params_absent": true },
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 8410"]
        },
        {
            "id": "aes-gcm",
            "family": "AES",
            "primitive": "ae",
            "maturity": "stable",
            "oids": ["2.16.840.1.101.3.4.1.6", "2.16.840.1.101.3.4.1.26", "2.16.840.1.101.3.4.1.46"],
            "params": { "key_size": { "type": "int", "required": true } },
            "oid_by_params": [
                { "when": { "key_size": 128 }, "oid": "2.16.840.1.101.3.4.1.6" },
                { "when": { "key_size": 256 }, "oid": "2.16.840.1.101.3.4.1.46" }
            ],
            "quantum": { "status": "grover_reduced" },
            "refs": ["NIST SP 800-38D"]
        },
        {
            "id": "aes",
            "family": "AES",
            "primitive": "block-cipher",
            "maturity": "stable",
            "oids": ["2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.42"],
            "params": { "key_size": { "type": "int", "required": true }, "mode": { "type": "mode_ref" } },
            "oid_by_params": [
                { "when": { "key_size": 128, "mode": "cbc" }, "oid": "2.16.840.1.101.3.4.1.2" },
                { "when": { "key_size": 256, "mode": "cbc" }, "oid": "2.16.840.1.101.3.4.1.42" }
            ],
            "quantum": { "status": "grover_reduced" },
            "refs": ["FIPS 197"]
        },
        {
            "id": "sha-256",
            "family": "SHA-2",
            "primitive": "hash",
            "maturity": "stable",
            "oids": ["2.16.840.1.101.3.4.2.1"],
            "quantum": { "status": "grover_reduced" },
            "refs": ["FIPS 180-4"]
        },
        {
            "id": "hmac",
            "family": "HMAC",
            "primitive": "mac",
            "maturity": "stable",
            "params": { "hash": { "type": "hash_ref" } },
            "oids": ["1.2.840.113549.2.9"],
            "oid_by_params": [
                { "when": { "hash": "sha-256" }, "oid": "1.2.840.113549.2.9" }
            ],
            "quantum": { "status": "grover_reduced" },
            "refs": ["RFC 2104", "RFC 4231"]
        }
    ])
}

#[test]
fn test_algorithm_oid_resolution_spki_and_ecosystems() {
    let families_json = oid_and_spki_families();
    let ecosystems_json = serde_json::json!({
        "fallbacks": { "go": ["openssl", "jca"] },
        "languages": { "rust": ["rust", "openssl", "x509-oid"] }
    });
    validate_kb_value(
        KbFileKind::AlgorithmRegistry,
        "algorithms/families.json",
        &families_json,
    )
    .unwrap();
    validate_kb_value(
        KbFileKind::Ecosystems,
        "algorithms/ecosystems.json",
        &ecosystems_json,
    )
    .unwrap();

    let fams_bytes = serde_json::to_vec(&families_json).unwrap();
    let eco_bytes = serde_json::to_vec(&ecosystems_json).unwrap();
    let kb = build_kb_from_json_entries(
        "1.0.0".to_owned(),
        Digest::sha256_of(&fams_bytes),
        false,
        None,
        &[
            (
                "algorithms/families.json".to_owned(),
                KbFileKind::AlgorithmRegistry,
                fams_bytes,
            ),
            (
                "algorithms/ecosystems.json".to_owned(),
                KbFileKind::Ecosystems,
                eco_bytes,
            ),
        ],
    )
    .unwrap();

    let oid_of = |alg_id: &str, params: BTreeMap<String, qlens_core::ParamValue>| {
        kb.algorithm_asset_with_params(&Calg::from_id(alg_id).unwrap(), &params)
            .oid
            .map(|o| o.as_str().to_owned())
    };
    let int_p = |k: &str, v: i64| (k.to_owned(), qlens_core::ParamValue::Int(v));
    let str_p = |k: &str, v: &str| (k.to_owned(), qlens_core::ParamValue::String(v.to_owned()));
    assert_eq!(
        oid_of("rsa", BTreeMap::from([int_p("key_size", 2048)])).as_deref(),
        Some("1.2.840.113549.1.1.1")
    );
    assert_eq!(
        oid_of("ed25519", BTreeMap::new()).as_deref(),
        Some("1.3.101.112")
    );
    assert_eq!(
        oid_of("aes-gcm", BTreeMap::from([int_p("key_size", 256)])).as_deref(),
        Some("2.16.840.1.101.3.4.1.46")
    );
    assert_eq!(oid_of("aes-gcm", BTreeMap::new()), None);
    assert_eq!(
        oid_of(
            "aes",
            BTreeMap::from([int_p("key_size", 128), str_p("mode", "cbc")]),
        )
        .as_deref(),
        Some("2.16.840.1.101.3.4.1.2")
    );
    assert_eq!(oid_of("aes", BTreeMap::from([str_p("mode", "cbc")])), None);
    assert_eq!(
        oid_of("hmac", BTreeMap::new()).as_deref(),
        Some("1.2.840.113549.2.9")
    );
    assert_eq!(
        oid_of("hmac", BTreeMap::from([str_p("hash", "sha-256")])).as_deref(),
        Some("1.2.840.113549.2.9")
    );
    let go = Ecosystem::parse("go").unwrap();
    let openssl = Ecosystem::parse("openssl").unwrap();
    let jca = Ecosystem::parse("jca").unwrap();
    let rust = Ecosystem::parse("rust").unwrap();
    let x509_oid = Ecosystem::parse("x509-oid").unwrap();
    assert_eq!(kb.ecosystem_fallbacks(&go), &[openssl.clone(), jca]);
    assert_eq!(kb.alias_ecosystems("rust"), &[rust, openssl, x509_oid]);

    let mut bad_primary = families_json.clone();
    bad_primary[0]["primary_oid"] = serde_json::json!("1.2.3.4");
    let bad_defs: Vec<AlgorithmDef> = serde_json::from_value(bad_primary).unwrap();
    assert!(validate_algorithm_oids(&bad_defs).is_err());

    let mut bad_spki = families_json.clone();
    bad_spki[0]["spki"]["raw_key_bytes"] = serde_json::json!(32);
    let bad_spki_defs: Vec<AlgorithmDef> = serde_json::from_value(bad_spki).unwrap();
    assert!(validate_algorithm_spki(&bad_spki_defs).is_err());

    let mut missing_raw_len = families_json;
    missing_raw_len[1]["spki"] = serde_json::json!({ "encoding": "raw_fixed" });
    let missing_raw_defs: Vec<AlgorithmDef> = serde_json::from_value(missing_raw_len).unwrap();
    assert!(validate_algorithm_spki(&missing_raw_defs).is_err());
}

fn xml_security_families() -> serde_json::Value {
    serde_json::json!([
        {
            "id": "md5",
            "family": "MD5",
            "primitive": "hash",
            "maturity": "stable",
            "security_status": "broken",
            "operations": ["hash"],
            "quantum": { "status": "grover_reduced", "effective_bits": 64 },
            "refs": ["RFC 6151"]
        },
        {
            "id": "rsa-ssa",
            "family": "RSA",
            "primitive": "signature",
            "maturity": "stable",
            "operations": ["sign", "verify"],
            "params": { "hash": { "type": "hash_ref" } },
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 8017"]
        },
        {
            "id": "sha-256",
            "family": "SHA-2",
            "primitive": "hash",
            "maturity": "stable",
            "security_status": "acceptable",
            "operations": ["hash"],
            "quantum": { "status": "grover_reduced", "effective_bits": 128 },
            "refs": ["FIPS 180-4"]
        },
        {
            "id": "ec",
            "family": "EC",
            "primitive": "key-agree",
            "maturity": "stable",
            "operations": ["key_generation"],
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 5480"]
        }
    ])
}

fn digest_method_model() -> serde_json::Value {
    serde_json::json!([
        {
            "model": "test.xml-and-combiner",
            "library": { "ecosystem": "csharp", "purl": "pkg:nuget/Example.Crypto" },
            "maturity": "stable",
            "stored_format": "identified",
            "types": {
                "Example.Digest": {
                    "methods": {
                        "Update": {
                            "symbols": ["Example.Digest.Update"],
                            "lifecycle": "update",
                            "hints": {
                                "combiner": {
                                    "phase": "absorb"
                                }
                            }
                        },
                        "LoadRaw": {
                            "symbols": ["Example.Digest.LoadRaw"],
                            "operation": "key_load",
                            "stored_format": "implicit"
                        },
                        "Finish": {
                            "symbols": ["Example.Digest.Finish"],
                            "operation": "hash",
                            "lifecycle": "terminal",
                            "hints": {
                                "combiner": {
                                    "phase": "finalize"
                                }
                            }
                        }
                    }
                }
            }
        }
    ])
}

#[test]
fn xml_ecosystem_security_status_method_fields_and_cyclonedx_modes() {
    let families = xml_security_families();
    let curves = serde_json::json!([
        {
            "id": "secp192r1",
            "family": "NIST-P",
            "algorithm": "ec",
            "field_bits": 192,
            "classical_bits": 96,
            "security_status": "deprecated",
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "maturity": "stable",
            "refs": ["RFC 5480"]
        }
    ]);
    let xml_aliases = serde_json::json!({
        "ecosystem": "xml",
        "maturity": "stable",
        "entries": [
            {
                "match": { "literal": "rsa-sha256" },
                "to": { "algorithm": "rsa-ssa", "params": { "hash": "sha-256" } },
                "refs": ["https://www.w3.org/TR/xmldsig-core1/"]
            }
        ]
    });
    let model = digest_method_model();

    for (kind, path, value) in [
        (
            KbFileKind::AlgorithmRegistry,
            "algorithms/families.json",
            &families,
        ),
        (KbFileKind::Curves, "algorithms/curves.json", &curves),
        (
            KbFileKind::AliasTable,
            "algorithms/aliases/xml.yaml",
            &xml_aliases,
        ),
        (KbFileKind::ApiModel, "models/csharp/example.json", &model),
    ] {
        validate_kb_value(kind, path, value).unwrap_or_else(|e| panic!("{path}: {e:?}"));
    }

    let entries = vec![
        (
            "algorithms/families.json".to_owned(),
            KbFileKind::AlgorithmRegistry,
            serde_json::to_vec(&families).unwrap(),
        ),
        (
            "algorithms/curves.json".to_owned(),
            KbFileKind::Curves,
            serde_json::to_vec(&curves).unwrap(),
        ),
        (
            "algorithms/aliases/xml.json".to_owned(),
            KbFileKind::AliasTable,
            serde_json::to_vec(&xml_aliases).unwrap(),
        ),
        (
            "models/csharp/example.json".to_owned(),
            KbFileKind::ApiModel,
            serde_json::to_vec(&model).unwrap(),
        ),
    ];
    let kb = super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"xml-security-status-test"),
        false,
        None,
        &entries,
    )
    .expect("kb loads");

    let xml = Ecosystem::parse("xml").expect("xml ecosystem");
    assert_eq!(xml.as_str(), "xml");
    assert_eq!("xml".parse::<Ecosystem>().ok(), Some(xml.clone()));
    match kb.resolve_alias_in_ecosystem(&xml, "rsa-sha256") {
        AliasResolution::Resolved { calg, params, .. } => {
            assert_eq!(calg.to_canonical(), "calg:rsa-ssa");
            assert_eq!(
                params.get("hash"),
                Some(&qlens_core::ParamValue::String("sha-256".to_owned()))
            );
        }
        other => panic!("expected xml alias resolution, got {other:?}"),
    }

    assert_eq!(
        kb.algorithm_security_status("md5"),
        Some(SecurityStatus::Broken)
    );
    assert_eq!(
        kb.algorithm_security_status("sha-256"),
        Some(SecurityStatus::Acceptable)
    );
    assert_eq!(kb.algorithm_security_status("rsa-ssa"), None);
    assert_eq!(
        kb.curve_security_status("secp192r1"),
        Some(SecurityStatus::Deprecated)
    );
    assert_eq!(
        "broken".parse::<SecurityStatus>(),
        Ok(SecurityStatus::Broken)
    );
    assert_eq!(
        "final_reset".parse::<CombinerPhase>(),
        Ok(CombinerPhase::FinalReset)
    );

    let update_entry = kb
        .models_for_symbol(&SymbolPath::new("Example.Digest.Update"), None)
        .first()
        .expect("Update entry");
    assert_eq!(update_entry.combiner_phase(), Some(CombinerPhase::Absorb));
    assert_eq!(
        update_entry.stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    let load_entry = kb
        .models_for_symbol(&SymbolPath::new("Example.Digest.LoadRaw"), None)
        .first()
        .expect("LoadRaw entry");
    assert_eq!(
        load_entry.stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    assert_eq!(load_entry.combiner_phase(), None);

    let modes: Vec<&str> = kb.cyclonedx_modes().collect();
    for expected in ["cbc", "ccm", "cfb", "ctr", "ecb", "gcm", "ofb"] {
        assert!(
            modes.contains(&expected),
            "missing mode {expected} in {modes:?}"
        );
    }
}

fn combiner_and_wrapper_model() -> serde_json::Value {
    serde_json::json!([
        {
            "model": "test.method-metadata",
            "library": { "ecosystem": "csharp", "purl": "pkg:nuget/Example.Crypto" },
            "maturity": "stable",
            "stored_format": "identified",
            "functions": {
                "InheritFormat": {
                    "symbols": ["Example.Crypto.InheritFormat"],
                    "operation": "key_load"
                },
                "OverrideFormat": {
                    "symbols": ["Example.Crypto.OverrideFormat"],
                    "operation": "key_load",
                    "stored_format": "implicit",
                    "params": [
                        {
                            "index": 0,
                            "meaning": "data_in",
                            "type": "Example.ReadOnlyBuffer"
                        },
                        {
                            "index": 1,
                            "meaning": "data_out"
                        }
                    ]
                }
            },
            "types": {
                "Example.Combiner": {
                    "factory": [
                        {
                            "symbol": "Example.Combiner.Create"
                        }
                    ],
                    "methods": {
                        "Combine": {
                            "symbols": ["Example.Combiner.Combine"],
                            "operation": "hash",
                            "lifecycle": "one_shot",
                            "hints": {
                                "combiner": {
                                    "phase": "single_shot",
                                    "inputs": [0, { "arg": 2, "meaning": "salt" }, { "arg": 5 }],
                                    "dest_arg": 1,
                                    "offset_len_args": [3, 4],
                                    "clears_dest": true,
                                    "key_field": "Key",
                                    "reads_receiver_key": true
                                }
                            },
                            "registration_callback": true,
                            "keyset_mutator": true,
                            "params": [
                                {
                                    "index": 0,
                                    "meaning": "data_in",
                                    "type": "Example.Span"
                                }
                            ]
                        }
                    }
                },
                "Example.Wrapper": {
                    "virtual_wrapper": true,
                    "methods": {
                        "Wrap": {
                            "symbols": ["Example.Wrapper.Wrap"],
                            "operation": "encrypt"
                        }
                    }
                }
            }
        }
    ])
}

/// Verifies parsing, validation, defaults, serialization, and `ModelEntry` propagation for
/// function `stored_format`, combiner descriptors, `paramSpec.type`, and registration/wrapper flags.
#[test]
fn test_combiner_param_type_registration_and_wrapper_metadata() {
    let default_method = MethodModel::default();
    assert!(default_method.combiner().is_none());
    assert_eq!(default_method.combiner_dest_arg(), None);
    assert!(!default_method.combiner_clears_dest());
    assert!(!default_method.registration_callback);
    assert!(!default_method.keyset_mutator);

    let model_json = combiner_and_wrapper_model();

    validate_kb_value(KbFileKind::ApiModel, "models/csharp/meta.json", &model_json)
        .expect("valid additive method/param/type metadata");

    let entries = vec![(
        "models/csharp/meta.json".to_owned(),
        KbFileKind::ApiModel,
        serde_json::to_vec(&model_json).unwrap(),
    )];
    let kb = super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"method-param-type-metadata-test"),
        false,
        None,
        &entries,
    )
    .expect("kb loads");

    // Function stored_format inherits model default or overrides it.
    let inherit_fn = kb
        .models_for_symbol(&SymbolPath::new("Example.Crypto.InheritFormat"), None)
        .first()
        .expect("InheritFormat entry");
    assert_eq!(
        inherit_fn.stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert!(inherit_fn.combiner_inputs().is_empty());
    assert!(!inherit_fn.registration_callback);
    assert!(!inherit_fn.keyset_mutator);

    let override_fn = kb
        .models_for_symbol(&SymbolPath::new("Example.Crypto.OverrideFormat"), None)
        .first()
        .expect("OverrideFormat entry");
    assert_eq!(
        override_fn.stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    assert_eq!(
        override_fn.params[0].param_type.as_deref(),
        Some("Example.ReadOnlyBuffer")
    );
    assert_eq!(override_fn.params[1].param_type, None);
    let roundtrip_p0 = serde_json::to_value(&override_fn.params[0]).unwrap();
    let roundtrip_p1 = serde_json::to_value(&override_fn.params[1]).unwrap();
    assert_eq!(
        roundtrip_p0.get("type"),
        Some(&serde_json::json!("Example.ReadOnlyBuffer"))
    );
    assert!(roundtrip_p1.get("type").is_none());

    assert_combiner_and_wrapper_entries(&kb);
}

fn assert_combiner_and_wrapper_entries(kb: &Kb) {
    let model = kb
        .model(&ModelId("test.method-metadata".to_owned()))
        .expect("model present");

    // Method combiner, registration_callback, and keyset_mutator propagate into ModelEntry.
    let expected_inputs = vec![
        CombinerInput::Index(0),
        CombinerInput::Detailed(CombinerInputSpec {
            arg: 2,
            meaning: Some(ParamMeaning::Salt),
        }),
        CombinerInput::Detailed(CombinerInputSpec {
            arg: 5,
            meaning: None,
        }),
    ];
    let combine = kb
        .models_for_symbol(&SymbolPath::new("Example.Combiner.Combine"), None)
        .first()
        .expect("Combine entry");
    assert_eq!(combine.combiner_inputs(), expected_inputs.as_slice());
    assert_eq!(combine.combiner_dest_arg(), Some(1));
    assert_eq!(combine.combiner_offset_len_args(), Some([3, 4]));
    assert!(combine.combiner_clears_dest());
    assert_eq!(combine.combiner_key_field(), Some("Key"));
    assert!(combine.combiner_reads_receiver_key());
    assert!(combine.registration_callback);
    assert!(combine.keyset_mutator);
    assert_eq!(
        combine.params[0].param_type.as_deref(),
        Some("Example.Span")
    );

    // Constructor, factory, method, and function constructors match expected propagation.
    let combiner_ty = &model.types["Example.Combiner"];
    let ctor_entry = ModelEntry::for_type_constructor(model, "Example.Combiner", combiner_ty);
    assert!(ctor_entry.combiner_inputs().is_empty());
    assert_eq!(ctor_entry.combiner_dest_arg(), None);
    assert_eq!(ctor_entry.combiner_offset_len_args(), None);
    assert!(!ctor_entry.combiner_clears_dest());
    assert_eq!(ctor_entry.combiner_key_field(), None);
    assert!(!ctor_entry.combiner_reads_receiver_key());
    assert!(!ctor_entry.registration_callback);
    assert!(!ctor_entry.keyset_mutator);

    let fac_entry = ModelEntry::for_type_factory(
        model,
        "Example.Combiner",
        "Create",
        combiner_ty,
        &combiner_ty.factory[0],
    );
    assert!(fac_entry.combiner_inputs().is_empty());
    assert!(!fac_entry.registration_callback);
    assert!(!fac_entry.keyset_mutator);

    let method_entry = ModelEntry::for_type_method(
        model,
        "Example.Combiner",
        "Combine",
        combiner_ty,
        &combiner_ty.methods["Combine"],
        "Example.Combiner.Combine",
    );
    assert_eq!(method_entry.combiner_inputs(), expected_inputs.as_slice());
    assert_eq!(method_entry.combiner_dest_arg(), Some(1));
    assert_eq!(method_entry.combiner_offset_len_args(), Some([3, 4]));
    assert!(method_entry.combiner_clears_dest());
    assert_eq!(method_entry.combiner_key_field(), Some("Key"));
    assert!(method_entry.combiner_reads_receiver_key());
    assert!(method_entry.registration_callback);
    assert!(method_entry.keyset_mutator);

    let fn_entry = ModelEntry::for_function_symbol(
        model,
        "OverrideFormat",
        "Example.Crypto.OverrideFormat",
        &model.functions["OverrideFormat"],
    );
    assert_eq!(
        fn_entry.stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    assert!(fn_entry.combiner_inputs().is_empty());
    assert!(!fn_entry.registration_callback);
    assert!(!fn_entry.keyset_mutator);

    // Virtual wrapper flag defaults to false and omits default false values on serialization.
    let wrapper_ty = kb
        .type_models("Example.Wrapper")
        .into_iter()
        .next()
        .expect("Example.Wrapper")
        .1;
    assert!(wrapper_ty.virtual_wrapper);
    assert!(!combiner_ty.virtual_wrapper);
    assert!(serde_json::to_value(combiner_ty)
        .unwrap()
        .get("virtual_wrapper")
        .is_none());
}

#[test]
fn invalid_combiner_and_wrapper_metadata_is_rejected() {
    // Serde rejects unknown properties on detailed combiner_inputs items.
    assert!(serde_json::from_value::<CombinerInput>(serde_json::json!({
        "arg": 0,
        "extra": true
    }))
    .is_err());

    // Schema rejects invalid values for every new property.
    let model_json = combiner_and_wrapper_model();
    let mut bad_cases: Vec<serde_json::Value> = Vec::new();
    for mutate in [
        (|v: &mut serde_json::Value| {
            v[0]["types"]["Example.Combiner"]["methods"]["Combine"]["hints"]["combiner"]
                ["inputs"] = serde_json::json!([{ "arg": 0, "extra": true }]);
        }) as fn(&mut serde_json::Value),
        |v| {
            v[0]["types"]["Example.Combiner"]["methods"]["Combine"]["hints"]["combiner"]
                ["offset_len_args"] = serde_json::json!([0]);
        },
        |v| {
            v[0]["types"]["Example.Combiner"]["methods"]["Combine"]["hints"]["combiner"]
                ["offset_len_args"] = serde_json::json!([0, 1, 2]);
        },
        |v| {
            v[0]["types"]["Example.Combiner"]["methods"]["Combine"]["hints"]["combiner"]
                ["key_field"] = serde_json::json!("");
        },
        |v| {
            v[0]["functions"]["OverrideFormat"]["params"][0]["type"] = serde_json::json!("");
        },
        |v| {
            v[0]["functions"]["OverrideFormat"]["stored_format"] = serde_json::json!("raw");
        },
        |v| {
            v[0]["types"]["Example.Wrapper"]["virtual_wrapper"] = serde_json::json!("true");
        },
        |v| {
            v[0]["types"]["Example.Combiner"]["methods"]["Combine"]["registration_callback"] =
                serde_json::json!(1);
        },
        |v| {
            v[0]["types"]["Example.Combiner"]["methods"]["Combine"]["keyset_mutator"] =
                serde_json::json!("yes");
        },
    ] {
        let mut candidate = model_json.clone();
        mutate(&mut candidate);
        bad_cases.push(candidate);
    }
    for (idx, bad) in bad_cases.iter().enumerate() {
        assert!(
            validate_kb_value(KbFileKind::ApiModel, "models/csharp/meta.json", bad).is_err(),
            "expected schema error for bad_cases[{idx}]"
        );
    }
}

fn validated_key_width_and_provider_families() -> serde_json::Value {
    let families_json = serde_json::json!([
        {
            "id": "example-width-alg",
            "family": "RSA",
            "primitive": "pke",
            "maturity": "stable",
            "accepts_bit_width": true,
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 8017"]
        },
        {
            "id": "example-group-alg",
            "family": "ECDH",
            "primitive": "key-agree",
            "maturity": "stable",
            "accepts_bit_width": false,
            "provider_default_curves": {
                "ExampleProviderA": "x25519",
                "ExampleProviderB": "secp256r1"
            },
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 7748"]
        },
        {
            "id": "example-prng",
            "family": "ExamplePRNG",
            "primitive": "other",
            "maturity": "stable",
            "quantum": { "status": "not_applicable" },
            "refs": ["https://example.org/prng"]
        }
    ]);
    validate_kb_value(
        KbFileKind::AlgorithmRegistry,
        "algorithms/families.json",
        &families_json,
    )
    .expect("valid families with accepts_bit_width, provider_default_curves, and other PRNG");
    families_json
}

/// Verifies additive schema-1 fields for key-width eligibility, provider-default curves,
/// fluent builder chaining steps, and non-CSPRNG classification via `Primitive::Other`.
#[test]
fn test_key_width_provider_curves_builder_step_and_prng_metadata() {
    let families_json = validated_key_width_and_provider_families();
    let model_json = serde_json::json!([
        {
            "model": "test.builder-step",
            "library": { "ecosystem": "java", "purl": "pkg:maven/example/crypto" },
            "maturity": "stable",
            "functions": {
                "ConfigureFn": {
                    "symbols": ["example.ConfigureFn"],
                    "hints": {
                        "chainable_builder_step": true
                    }
                }
            },
            "types": {
                "example.Builder": {
                    "factory": [{ "symbol": "example.Builder.create" }],
                    "methods": {
                        "withOpt": {
                            "symbols": ["example.Builder.withOpt"],
                            "hints": {
                                "chainable_builder_step": true
                            }
                        },
                        "build": {
                            "symbols": ["example.Builder.build"]
                        }
                    }
                }
            }
        }
    ]);
    validate_kb_value(
        KbFileKind::ApiModel,
        "models/java/builder.json",
        &model_json,
    )
    .expect("valid model with chainable_builder_step");

    let entries = vec![
        (
            "algorithms/families.json".to_owned(),
            KbFileKind::AlgorithmRegistry,
            serde_json::to_vec(&families_json).unwrap(),
        ),
        (
            "models/java/builder.json".to_owned(),
            KbFileKind::ApiModel,
            serde_json::to_vec(&model_json).unwrap(),
        ),
    ];
    let kb = super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"schema-1-prereqs-test"),
        false,
        None,
        &entries,
    )
    .expect("kb loads");

    let width_alg = kb.algorithm("example-width-alg").expect("width alg");
    assert_eq!(width_alg.accepts_bit_width, Some(true));
    assert!(width_alg.provider_default_curves.is_empty());
    assert!(serde_json::to_value(width_alg)
        .unwrap()
        .get("provider_default_curves")
        .is_none());

    let group_alg = kb.algorithm("example-group-alg").expect("group alg");
    assert_eq!(group_alg.accepts_bit_width, Some(false));
    assert_eq!(
        group_alg
            .provider_default_curves
            .get("ExampleProviderA")
            .map(String::as_str),
        Some("x25519")
    );
    assert_eq!(
        group_alg
            .provider_default_curves
            .get("ExampleProviderB")
            .map(String::as_str),
        Some("secp256r1")
    );

    let prng_alg = kb.algorithm("example-prng").expect("prng alg");
    assert_eq!(prng_alg.primitive, Primitive::Other);
    assert_eq!(prng_alg.accepts_bit_width, None);
    assert!(serde_json::to_value(prng_alg)
        .unwrap()
        .get("accepts_bit_width")
        .is_none());

    assert_builder_step_propagation(&kb);

    // Schema rejects invalid types and values for every new field.
    for (idx, mutate) in [
        (|v: &mut serde_json::Value| {
            v[0]["accepts_bit_width"] = serde_json::json!("yes");
        }) as fn(&mut serde_json::Value),
        |v| {
            v[1]["provider_default_curves"] = serde_json::json!({ "": "x25519" });
        },
        |v| {
            v[1]["provider_default_curves"] = serde_json::json!({ "ExampleProviderA": "P-256" });
        },
        |v| {
            v[1]["provider_default_curves"] = serde_json::json!({ "ExampleProviderA": 256 });
        },
    ]
    .into_iter()
    .enumerate()
    {
        let mut bad = families_json.clone();
        mutate(&mut bad);
        assert!(
            validate_kb_value(
                KbFileKind::AlgorithmRegistry,
                "algorithms/families.json",
                &bad
            )
            .is_err(),
            "expected algorithm schema error for case {idx}"
        );
    }
    let mut bad_model = model_json;
    bad_model[0]["types"]["example.Builder"]["methods"]["withOpt"]["hints"]
        ["chainable_builder_step"] = serde_json::json!("true");
    assert!(
        validate_kb_value(KbFileKind::ApiModel, "models/java/builder.json", &bad_model).is_err()
    );
}

fn assert_builder_step_propagation(kb: &Kb) {
    let model = kb
        .model(&ModelId("test.builder-step".to_owned()))
        .expect("model present");
    let builder_ty = &model.types["example.Builder"];
    assert!(!MethodModel::default().chainable_builder_step());
    assert!(serde_json::to_value(&builder_ty.methods["build"])
        .unwrap()
        .get("hints")
        .is_none());

    let with_opt_entry = kb
        .models_for_symbol(&SymbolPath::new("example.Builder.withOpt"), None)
        .first()
        .expect("withOpt entry");
    assert!(with_opt_entry.chainable_builder_step());
    let build_entry = kb
        .models_for_symbol(&SymbolPath::new("example.Builder.build"), None)
        .first()
        .expect("build entry");
    assert!(!build_entry.chainable_builder_step());
    let fn_entry = kb
        .models_for_symbol(&SymbolPath::new("example.ConfigureFn"), None)
        .first()
        .expect("ConfigureFn entry");
    assert!(fn_entry.chainable_builder_step());

    assert!(
        !ModelEntry::for_type_constructor(model, "example.Builder", builder_ty)
            .chainable_builder_step()
    );
    assert!(!ModelEntry::for_type_factory(
        model,
        "example.Builder",
        "create",
        builder_ty,
        &builder_ty.factory[0],
    )
    .chainable_builder_step());
    assert!(ModelEntry::for_type_method(
        model,
        "example.Builder",
        "withOpt",
        builder_ty,
        &builder_ty.methods["withOpt"],
        "example.Builder.withOpt",
    )
    .chainable_builder_step());
    assert!(ModelEntry::for_function_symbol(
        model,
        "ConfigureFn",
        "example.ConfigureFn",
        &model.functions["ConfigureFn"],
    )
    .chainable_builder_step());
}

fn validated_pgp_and_mode_families() -> serde_json::Value {
    let families_json = serde_json::json!([
        {
            "id": "rsa",
            "family": "RSA",
            "primitive": "pke",
            "maturity": "stable",
            "codepoints": { "pgp_pubkey_alg": [1, 2, 3] },
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 9580"]
        },
        {
            "id": "ed25519",
            "family": "EdDSA",
            "primitive": "signature",
            "maturity": "stable",
            "codepoints": { "pgp_pubkey_alg": [27] },
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 9580"]
        },
        {
            "id": "aes",
            "family": "AES",
            "primitive": "block-cipher",
            "maturity": "stable",
            "mode_properties": {
                "cbc": {
                    "requires_block_iv": true,
                    "authenticated": false,
                    "padded_block": true
                },
                "gcm": {
                    "requires_block_iv": false,
                    "authenticated": true,
                    "padded_block": false
                },
                "ige": {
                    "requires_block_iv": false,
                    "authenticated": false,
                    "padded_block": true
                }
            },
            "quantum": { "status": "grover_reduced", "effective_bits": 128 },
            "refs": ["FIPS 197"]
        }
    ]);
    validate_kb_value(
        KbFileKind::AlgorithmRegistry,
        "algorithms/families.json",
        &families_json,
    )
    .expect("valid families with pgp_pubkey_alg and mode_properties");
    families_json
}

fn validated_consolidation_model() -> serde_json::Value {
    let model_json = serde_json::json!([
        {
            "model": "test.consolidation",
            "library": { "ecosystem": "java", "purl": "pkg:maven/example/crypto" },
            "maturity": "stable",
            "exclude_unimported_short_aliases": ["Engine", "Handle"],
            "seed_unimported_shorts": false,
            "functions": {
                "Open": {
                    "symbols": ["example.Open"],
                    "consolidate_kind": "exclude",
                    "spawns_child_handle": true,
                    "inherits_receiver_algorithm": true,
                    "config_consumer": true,
                    "hints": {
                        "suppress_receiver_origin": true,
                        "consolidate_first_arg_span": true
                    }
                }
            },
            "types": {
                "example.Engine": {
                    "factory": [{ "symbol": "example.Engine.create" }],
                    "key_object": true,
                    "consolidate_kind": "subordinate",
                    "config_consumer": true,
                    "hints": {
                        "single_op_consolidatable": true
                    },
                    "methods": {
                        "run": {
                            "symbols": ["example.Engine.run"],
                            "consolidate_kind": "primary",
                            "spawns_child_handle": true,
                            "inherits_receiver_algorithm": true,
                            "hints": {
                                "suppress_receiver_origin": true,
                                "consolidate_first_arg_span": true
                            }
                        },
                        "plain": {
                            "symbols": ["example.Engine.plain"]
                        }
                    }
                }
            }
        }
    ]);
    validate_kb_value(
        KbFileKind::ApiModel,
        "models/java/consolidation.json",
        &model_json,
    )
    .expect("valid model with consolidation and short-alias fields");
    model_json
}

#[test]
fn pgp_codepoints_mode_properties_protocol_aliases_and_consolidation_metadata() {
    let families_json = validated_pgp_and_mode_families();
    let ecosystems_json = serde_json::json!({
        "protocol_aliases": {
            "jose": ["jws", "jwe", "jwt"]
        },
        "pq_assumptions": {
            "lattice.cyclotomic.mlwe": ["lattice", "lattice.cyclotomic"]
        }
    });
    validate_kb_value(
        KbFileKind::Ecosystems,
        "algorithms/ecosystems.json",
        &ecosystems_json,
    )
    .expect("valid ecosystems with protocol_aliases and pq_assumptions");

    let model_json = validated_consolidation_model();

    let entries = vec![
        (
            "algorithms/families.json".to_owned(),
            KbFileKind::AlgorithmRegistry,
            serde_json::to_vec(&families_json).unwrap(),
        ),
        (
            "algorithms/ecosystems.json".to_owned(),
            KbFileKind::Ecosystems,
            serde_json::to_vec(&ecosystems_json).unwrap(),
        ),
        (
            "models/java/consolidation.json".to_owned(),
            KbFileKind::ApiModel,
            serde_json::to_vec(&model_json).unwrap(),
        ),
    ];
    let kb = super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"schema-1-n80-test"),
        false,
        None,
        &entries,
    )
    .expect("kb loads cleanly");

    assert_algorithm_and_protocol_lookups(&kb);
    assert_consolidation_metadata(&kb);
    assert_ecosystem_document_merging(&ecosystems_json);

    // Reject zero pgp_pubkey_alg, duplicate across families, and colliding protocol_aliases.
    let mut bad_zero_pgp = families_json.clone();
    bad_zero_pgp[0]["codepoints"]["pgp_pubkey_alg"] = serde_json::json!([0]);
    assert!(validate_kb_value(
        KbFileKind::AlgorithmRegistry,
        "algorithms/families.json",
        &bad_zero_pgp
    )
    .is_err());
    let mut dup_pgp_entries = entries.clone();
    let mut dup_families = families_json;
    dup_families[1]["codepoints"]["pgp_pubkey_alg"] = serde_json::json!([1]);
    dup_pgp_entries[0].2 = serde_json::to_vec(&dup_families).unwrap();
    assert!(super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"dup-pgp"),
        false,
        None,
        &dup_pgp_entries,
    )
    .is_err());

    let mut bad_eco = ecosystems_json.clone();
    bad_eco["protocol_aliases"]["jose"] = serde_json::json!([]);
    assert!(validate_kb_value(
        KbFileKind::Ecosystems,
        "algorithms/ecosystems.json",
        &bad_eco
    )
    .is_err());
    let mut colliding_eco_entries = entries;
    let mut colliding_eco = ecosystems_json;
    colliding_eco["protocol_aliases"]["cose"] = serde_json::json!(["jws"]);
    colliding_eco_entries[1].2 = serde_json::to_vec(&colliding_eco).unwrap();
    assert!(super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"colliding-alias"),
        false,
        None,
        &colliding_eco_entries,
    )
    .is_err());
}

fn assert_algorithm_and_protocol_lookups(kb: &Kb) {
    use crate::model::ModeProperties;

    // OpenPGP codepoints lookup and omission when empty.
    assert_eq!(kb.by_pgp_pubkey_alg(1).map(|a| a.id.as_str()), Some("rsa"));
    assert_eq!(kb.by_pgp_pubkey_alg(3).map(|a| a.id.as_str()), Some("rsa"));
    assert_eq!(
        kb.by_pgp_pubkey_alg(27).map(|a| a.id.as_str()),
        Some("ed25519")
    );
    assert!(kb.by_pgp_pubkey_alg(99).is_none());
    assert!(serde_json::to_value(crate::model::Codepoints::default())
        .unwrap()
        .get("pgp_pubkey_alg")
        .is_none());

    // Protocol aliases lookup.
    assert_eq!(kb.canonical_protocol_ecosystem("jose"), Some("jose"));
    assert_eq!(kb.canonical_protocol_ecosystem("JWS"), Some("jose"));
    assert_eq!(kb.canonical_protocol_ecosystem(" jwe "), Some("jose"));
    assert_eq!(kb.canonical_protocol_ecosystem("jwt"), Some("jose"));
    assert_eq!(kb.canonical_protocol_ecosystem("unknown"), None);

    // Mode properties lookup.
    assert_eq!(
        kb.mode_properties("CBC"),
        Some(&ModeProperties {
            requires_block_iv: true,
            authenticated: false,
            padded_block: true,
        })
    );
    assert_eq!(
        kb.mode_properties("gcm"),
        Some(&ModeProperties {
            requires_block_iv: false,
            authenticated: true,
            padded_block: false,
        })
    );
    assert_eq!(
        kb.mode_properties("ige"),
        Some(&ModeProperties {
            requires_block_iv: false,
            authenticated: false,
            padded_block: true,
        })
    );
    assert_eq!(kb.mode_properties("ctr"), None);
    assert!(kb.is_valid_pq_assumption_or_ancestor("lattice.cyclotomic.mlwe"));
    assert!(kb.is_valid_pq_assumption_or_ancestor("lattice.cyclotomic"));
    assert!(kb.is_valid_pq_assumption_or_ancestor("lattice"));
    assert!(!kb.is_valid_pq_assumption_or_ancestor("code.goppa.sd"));
}

fn assert_consolidation_metadata(kb: &Kb) {
    use crate::model::ConsolidateKind;

    // Serde round-trip and default omission on ApiModel, TypeModel, MethodModel.
    let model = kb
        .model(&ModelId("test.consolidation".to_owned()))
        .expect("model present");
    assert_eq!(
        model.exclude_unimported_short_aliases,
        vec!["Engine".to_owned(), "Handle".to_owned()]
    );
    assert!(!model.seed_unimported_shorts);
    let ty = &model.types["example.Engine"];
    assert!(ty.key_object);
    assert_eq!(ty.consolidate_kind, Some(ConsolidateKind::Subordinate));
    assert!(ty.single_op_consolidatable());
    assert!(ty.config_consumer);
    let plain_json = serde_json::to_value(&ty.methods["plain"]).unwrap();
    for omitted in [
        "hints",
        "consolidate_kind",
        "spawns_child_handle",
        "inherits_receiver_algorithm",
        "config_consumer",
    ] {
        assert!(
            plain_json.get(omitted).is_none(),
            "expected {omitted} omitted"
        );
    }
    let default_model: ApiModel = serde_json::from_value(serde_json::json!({
        "model": "test.defaults",
        "library": { "ecosystem": "java", "purl": "pkg:maven/example/defaults" },
        "maturity": "stable"
    }))
    .unwrap();
    assert!(default_model.seed_unimported_shorts);
    assert!(default_model.exclude_unimported_short_aliases.is_empty());
    let default_json = serde_json::to_value(&default_model).unwrap();
    assert!(default_json.get("seed_unimported_shorts").is_none());
    assert!(default_json
        .get("exclude_unimported_short_aliases")
        .is_none());

    // ModelEntry propagation (override vs type inheritance vs free function vs factory/ctor).
    let run_entry = kb
        .models_for_symbol(&SymbolPath::new("example.Engine.run"), None)
        .first()
        .expect("run entry");
    assert!(run_entry.suppress_receiver_origin());
    assert_eq!(run_entry.consolidate_kind, Some(ConsolidateKind::Primary));
    assert!(run_entry.consolidate_first_arg_span());
    assert!(run_entry.spawns_child_handle);
    assert!(run_entry.inherits_receiver_algorithm);
    assert!(run_entry.config_consumer);

    let plain_entry = kb
        .models_for_symbol(&SymbolPath::new("example.Engine.plain"), None)
        .first()
        .expect("plain entry");
    assert!(!plain_entry.suppress_receiver_origin());
    assert_eq!(
        plain_entry.consolidate_kind,
        Some(ConsolidateKind::Subordinate)
    );
    assert!(plain_entry.config_consumer);

    let open_entry = kb
        .models_for_symbol(&SymbolPath::new("example.Open"), None)
        .first()
        .expect("open entry");
    assert!(open_entry.suppress_receiver_origin());
    assert_eq!(open_entry.consolidate_kind, Some(ConsolidateKind::Exclude));
    assert!(open_entry.consolidate_first_arg_span());
    assert!(open_entry.spawns_child_handle);
    assert!(open_entry.inherits_receiver_algorithm);
    assert!(open_entry.config_consumer);

    let ctor = ModelEntry::for_type_constructor(model, "example.Engine", ty);
    assert_eq!(ctor.consolidate_kind, Some(ConsolidateKind::Subordinate));
    assert!(ctor.config_consumer);
    let fac = ModelEntry::for_type_factory(model, "example.Engine", "create", ty, &ty.factory[0]);
    assert_eq!(fac.consolidate_kind, Some(ConsolidateKind::Subordinate));
    assert!(fac.config_consumer);
}

fn assert_ecosystem_document_merging(ecosystems_json: &serde_json::Value) {
    use crate::ext::KbDocumentKind;

    // EcosystemsKind merges disjoint documents and rejects duplicate keys.
    let empty_algs = BTreeMap::new();
    let empty_curves = BTreeMap::new();
    let empty_aliases = BTreeMap::new();
    let empty_models = BTreeMap::new();
    let core = crate::ext::CoreIndexes {
        algorithms: &empty_algs,
        curves: &empty_curves,
        aliases: &empty_aliases,
        models: &empty_models,
    };
    let merged = crate::ext::EcosystemsKind::index(
        &[
            crate::ext::KbDocument::new(
                "algorithms/ecosystems.json",
                "qlens.ecosystems",
                ecosystems_json.clone(),
            ),
            crate::ext::KbDocument::new(
                "algorithms/ecosystems-extra.json",
                "qlens.ecosystems",
                serde_json::json!({
                    "protocol_aliases": { "cose": ["cwt"] },
                    "pq_assumptions": {
                        "code.goppa.sd": ["code", "code.goppa"]
                    }
                }),
            ),
        ],
        &core,
    )
    .expect("disjoint ecosystems merge cleanly");
    assert_eq!(merged.protocol_aliases.len(), 2);
    assert_eq!(merged.pq_assumptions.len(), 2);
    assert!(crate::ext::EcosystemsKind::index(
        &[
            crate::ext::KbDocument::new(
                "algorithms/a.json",
                "qlens.ecosystems",
                ecosystems_json.clone(),
            ),
            crate::ext::KbDocument::new(
                "algorithms/b.json",
                "qlens.ecosystems",
                serde_json::json!({ "pq_assumptions": { "lattice.cyclotomic.mlwe": ["lattice"] } }),
            ),
        ],
        &core,
    )
    .is_err());
}

fn load_stored_format_types() -> Kb {
    let model_json = serde_json::json!([
        {
            "model": "test.stored-format-types",
            "library": { "ecosystem": "java", "purl": "pkg:maven/example/keys" },
            "maturity": "stable",
            "stored_format": "unknown",
            "types": {
                "example.TypedKey": {
                    "stored_format": "identified",
                    "implies": "rsa",
                    "factory": [
                        { "symbol": "example.TypedKey.inherited" },
                        { "symbol": "example.TypedKey.overridden", "stored_format": "implicit" }
                    ],
                    "methods": {
                        "inherit": { "symbols": ["example.TypedKey.inherit"] },
                        "overrideFmt": {
                            "symbols": ["example.TypedKey.overrideFmt"],
                            "stored_format": "implicit"
                        }
                    }
                },
                "example.FallbackKey": {
                    "factory": [
                        { "symbol": "example.FallbackKey.make" }
                    ],
                    "methods": {
                        "read": { "symbols": ["example.FallbackKey.read"] }
                    }
                }
            }
        }
    ]);
    validate_kb_value(
        KbFileKind::ApiModel,
        "models/java/stored-format-types.json",
        &model_json,
    )
    .expect("valid type and factory stored_format");

    let mut bad_type = model_json.clone();
    bad_type[0]["types"]["example.TypedKey"]["stored_format"] = serde_json::json!("raw");
    assert!(validate_kb_value(
        KbFileKind::ApiModel,
        "models/java/stored-format-types.json",
        &bad_type,
    )
    .is_err());

    let mut bad_factory = model_json.clone();
    bad_factory[0]["types"]["example.TypedKey"]["factory"][0]["stored_format"] =
        serde_json::json!("raw");
    assert!(validate_kb_value(
        KbFileKind::ApiModel,
        "models/java/stored-format-types.json",
        &bad_factory,
    )
    .is_err());

    let families_json = serde_json::json!([
        {
            "id": "rsa",
            "family": "RSA",
            "primitive": "pke",
            "maturity": "stable",
            "quantum": { "status": "shor_broken", "effective_bits": 0 },
            "refs": ["RFC 8017"]
        }
    ]);
    let entries = vec![
        (
            "algorithms/families.json".to_owned(),
            KbFileKind::AlgorithmRegistry,
            serde_json::to_vec(&families_json).unwrap(),
        ),
        (
            "models/java/stored-format-types.json".to_owned(),
            KbFileKind::ApiModel,
            serde_json::to_vec(&model_json).unwrap(),
        ),
    ];
    super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"stored-format-types-test"),
        false,
        None,
        &entries,
    )
    .expect("kb loads cleanly")
}

#[test]
fn type_and_factory_stored_format_serde_schema_and_inheritance() {
    let kb = load_stored_format_types();
    let model = kb
        .model(&ModelId("test.stored-format-types".to_owned()))
        .expect("model present");
    let typed = &model.types["example.TypedKey"];
    let fallback = &model.types["example.FallbackKey"];

    // Serde round-trip and omission when unset.
    assert_eq!(
        typed.stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert_eq!(typed.factory[0].stored_format, None);
    assert_eq!(
        typed.factory[1].stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    let typed_round_trip: crate::model::TypeModel =
        serde_json::from_value(serde_json::to_value(typed).unwrap()).unwrap();
    assert_eq!(typed_round_trip.stored_format, typed.stored_format);
    assert_eq!(
        typed_round_trip.factory[1].stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    let fallback_json = serde_json::to_value(fallback).unwrap();
    assert!(fallback_json.get("stored_format").is_none());
    assert!(fallback_json["factory"][0].get("stored_format").is_none());

    // Indexed lookup inheritance precedence: factory/method > type > model.
    assert_eq!(
        kb.models_for_symbol(&SymbolPath::new("example.TypedKey"), None)
            .first()
            .expect("synthetic ctor")
            .stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert_eq!(
        kb.models_for_symbol(&SymbolPath::new("example.TypedKey.inherited"), None)
            .first()
            .expect("inherited factory")
            .stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert_eq!(
        kb.models_for_symbol(&SymbolPath::new("example.TypedKey.overridden"), None)
            .first()
            .expect("overridden factory")
            .stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    assert_eq!(
        kb.models_for_symbol(&SymbolPath::new("example.TypedKey.inherit"), None)
            .first()
            .expect("inherited method")
            .stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert_eq!(
        kb.models_for_symbol(&SymbolPath::new("example.TypedKey.overrideFmt"), None)
            .first()
            .expect("overridden method")
            .stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    assert_eq!(
        kb.models_for_symbol(&SymbolPath::new("example.FallbackKey.make"), None)
            .first()
            .expect("fallback factory")
            .stored_format,
        Some(qlens_core::StoredFormat::Unknown)
    );
    assert_eq!(
        kb.models_for_symbol(&SymbolPath::new("example.FallbackKey.read"), None)
            .first()
            .expect("fallback method")
            .stored_format,
        Some(qlens_core::StoredFormat::Unknown)
    );

    // ModelEntry constructors match indexed inheritance precedence.
    assert_eq!(
        ModelEntry::for_type_constructor(model, "example.TypedKey", typed).stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert_eq!(
        ModelEntry::for_type_factory(
            model,
            "example.TypedKey",
            "inherited",
            typed,
            &typed.factory[0]
        )
        .stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert_eq!(
        ModelEntry::for_type_factory(
            model,
            "example.TypedKey",
            "overridden",
            typed,
            &typed.factory[1]
        )
        .stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    assert_eq!(
        ModelEntry::for_type_method(
            model,
            "example.TypedKey",
            "inherit",
            typed,
            &typed.methods["inherit"],
            "example.TypedKey.inherit",
        )
        .stored_format,
        Some(qlens_core::StoredFormat::Identified)
    );
    assert_eq!(
        ModelEntry::for_type_method(
            model,
            "example.TypedKey",
            "overrideFmt",
            typed,
            &typed.methods["overrideFmt"],
            "example.TypedKey.overrideFmt",
        )
        .stored_format,
        Some(qlens_core::StoredFormat::Implicit)
    );
    assert_eq!(
        ModelEntry::for_type_constructor(model, "example.FallbackKey", fallback).stored_format,
        Some(qlens_core::StoredFormat::Unknown)
    );
}

fn build_param_registry(extra: Vec<(&str, KbFileKind, serde_json::Value)>) -> Result<Kb, KbError> {
    let families = serde_json::json!([
        {
            "id": "sha-256",
            "family": "SHA-2",
            "primitive": "hash",
            "maturity": "stable",
            "operations": ["hash"],
            "quantum": { "status": "grover_reduced", "effective_bits": 85 },
            "refs": ["FIPS 180-4"]
        },
        {
            "id": "aes",
            "family": "AES",
            "primitive": "block-cipher",
            "maturity": "stable",
            "operations": ["encrypt"],
            "params": {
                "mode": { "type": "mode_ref", "enum": ["cbc", "gcm"] },
                "key_size": { "type": "int", "enum": [128, 256] },
                "hash": { "type": "hash_ref" },
                "curve": { "type": "curve_ref" }
            },
            "parameter_sets": {
                "AES-256": { "params": { "key_size": 256 } }
            },
            "oids": ["2.16.840.1.101.3.4.1.2"],
            "oid_by_params": [
                { "when": { "key_size": 128, "mode": "cbc" }, "oid": "2.16.840.1.101.3.4.1.2" }
            ],
            "quantum": { "status": "grover_reduced", "effective_bits": 128 },
            "refs": ["FIPS 197"]
        }
    ]);
    let curves = serde_json::json!([{
        "id": "secp256r1",
        "family": "NIST-P",
        "algorithm": "aes",
        "field_bits": 256,
        "classical_bits": 128,
        "quantum": { "status": "shor_broken", "effective_bits": 0 },
        "maturity": "stable",
        "refs": ["RFC 5480"]
    }]);
    let mut entries = vec![
        (
            "algorithms/families.json".to_owned(),
            KbFileKind::AlgorithmRegistry,
            serde_json::to_vec(&families).unwrap(),
        ),
        (
            "algorithms/curves.json".to_owned(),
            KbFileKind::Curves,
            serde_json::to_vec(&curves).unwrap(),
        ),
    ];
    for (path, kind, val) in extra {
        entries.push((path.to_owned(), kind, serde_json::to_vec(&val).unwrap()));
    }
    build_kb_from_json_entries(
        "1.0".to_owned(),
        Digest::sha256_of(b"param-validation"),
        false,
        None,
        &entries,
    )
}

#[test]
fn load_time_registry_validation_enforces_param_domains_aliases_recipes_and_policies() {
    // Valid alias, recipe, and policy pack load cleanly.
    let valid_alias = serde_json::json!({
        "ecosystem": "node",
        "maturity": "stable",
        "entries": [{
            "match": { "literal": "aes-256-cbc" },
            "to": {
                "algorithm": "aes",
                "parameter_set": "AES-256",
                "params": { "key_size": 256, "mode": "cbc", "hash": "sha-256", "curve": "secp256r1" }
            }
        }]
    });
    let valid_recipe = serde_json::json!([{
        "recipe": "fix-cbc",
        "title": "Fix CBC",
        "maturity": "stable",
        "applies_to": { "algorithm": "aes", "params": { "mode": "cbc" } },
        "strategies": [{ "id": "s1", "safety": "interop_change", "when": { "language": "go" }, "steps": ["Switch mode."] }],
        "refs": ["FIPS 197"]
    }]);
    let valid_policy = serde_json::json!({
        "policy": "p",
        "version": "1",
        "maturity": "stable",
        "rules": [{ "id": "r", "match": "true", "verdict": "disallowed", "remediation": ["kb:recipe/fix-cbc"] }]
    });
    build_param_registry(vec![
        (
            "algorithms/aliases/node.json",
            KbFileKind::AliasTable,
            valid_alias,
        ),
        ("recipes/fix.json", KbFileKind::Recipe, valid_recipe),
        (
            "policies/p.json",
            KbFileKind::PolicyPack,
            valid_policy.clone(),
        ),
    ])
    .expect("valid alias, recipe, and policy should load");

    // Invalid parameter domains and enum violations in alias entries fail load.
    for bad_params in [
        serde_json::json!({ "hash": "missing-hash" }),
        serde_json::json!({ "curve": "missing-curve" }),
        serde_json::json!({ "mode": "bogus-mode" }),
        serde_json::json!({ "key_size": 192 }),
    ] {
        let bad_alias = serde_json::json!({
            "ecosystem": "node",
            "maturity": "stable",
            "entries": [{ "match": { "literal": "bad" }, "to": { "algorithm": "aes", "params": bad_params } }]
        });
        assert!(build_param_registry(vec![(
            "algorithms/aliases/node.json",
            KbFileKind::AliasTable,
            bad_alias
        )])
        .is_err());
    }

    // Unknown parameter_set, candidates, service_algorithms, and generic_algorithm fail load.
    for bad_entry in [
        serde_json::json!({ "match": { "literal": "a" }, "to": { "algorithm": "aes", "parameter_set": "NOPE" } }),
        serde_json::json!({ "match": { "literal": "b" }, "to": { "algorithm": "aes", "candidates": ["nope"] } }),
        serde_json::json!({ "match": { "literal": "c" }, "to": { "algorithm": "aes" }, "service_algorithms": { "Cipher": "nope" } }),
        serde_json::json!({ "match": { "literal": "d" }, "to": { "algorithm": "aes" }, "generic_algorithm": "nope" }),
    ] {
        let bad_alias = serde_json::json!({
            "ecosystem": "node",
            "maturity": "stable",
            "entries": [bad_entry]
        });
        assert!(matches!(
            build_param_registry(vec![(
                "algorithms/aliases/node.json",
                KbFileKind::AliasTable,
                bad_alias
            )]),
            Err(KbError::InvalidAlgorithmReference { .. })
        ));
    }

    // Unknown recipe applies_to.algorithm, invalid applies_to.params, and dangling policy link fail load.
    let bad_recipe_alg = serde_json::json!([{
        "recipe": "bad-alg",
        "title": "Bad",
        "maturity": "stable",
        "applies_to": { "algorithm": "missing-alg" },
        "strategies": [{ "id": "s1", "safety": "interop_change", "when": { "language": "go" }, "steps": ["Switch."] }],
        "refs": ["FIPS 197"]
    }]);
    assert!(matches!(
        build_param_registry(vec![(
            "recipes/bad.json",
            KbFileKind::Recipe,
            bad_recipe_alg
        )]),
        Err(KbError::InvalidAlgorithmReference { .. })
    ));

    let bad_recipe_param = serde_json::json!([{
        "recipe": "bad-param",
        "title": "Bad",
        "maturity": "stable",
        "applies_to": { "algorithm": "aes", "params": { "mode": "bogus" } },
        "strategies": [{ "id": "s1", "safety": "interop_change", "when": { "language": "go" }, "steps": ["Switch."] }],
        "refs": ["FIPS 197"]
    }]);
    assert!(matches!(
        build_param_registry(vec![(
            "recipes/bad.json",
            KbFileKind::Recipe,
            bad_recipe_param
        )]),
        Err(KbError::Schema(_))
    ));

    assert!(matches!(
        build_param_registry(vec![(
            "policies/p.json",
            KbFileKind::PolicyPack,
            valid_policy
        )]),
        Err(KbError::Schema(_))
    ));
}

#[test]
fn load_time_registry_validation_rejects_invalid_defaults_parameter_sets_and_oid_rules() {
    // Invalid params.default, parameter_sets.params, and oid_by_params.when fail load.
    for (field_json, label) in [
        (
            serde_json::json!({ "id": "aes", "family": "AES", "primitive": "block-cipher", "maturity": "stable", "params": { "mode": { "type": "mode_ref", "default": "bogus" } }, "quantum": { "status": "grover_reduced" }, "refs": [] }),
            "default",
        ),
        (
            serde_json::json!({ "id": "aes", "family": "AES", "primitive": "block-cipher", "maturity": "stable", "params": { "key_size": { "type": "int", "enum": [128] } }, "parameter_sets": { "AES-256": { "params": { "key_size": 256 } } }, "quantum": { "status": "grover_reduced" }, "refs": [] }),
            "parameter_set",
        ),
        (
            serde_json::json!({ "id": "aes", "family": "AES", "primitive": "block-cipher", "maturity": "stable", "params": { "key_size": { "type": "int", "enum": [128] } }, "oids": ["2.16.840.1.101.3.4.1.2"], "oid_by_params": [{ "when": { "key_size": 256 }, "oid": "2.16.840.1.101.3.4.1.2" }], "quantum": { "status": "grover_reduced" }, "refs": [] }),
            "oid_by_params",
        ),
    ] {
        let res = build_kb_from_json_entries(
            "1.0".to_owned(),
            Digest::sha256_of(label.as_bytes()),
            false,
            None,
            &[(
                "algorithms/families.json".to_owned(),
                KbFileKind::AlgorithmRegistry,
                serde_json::to_vec(&serde_json::json!([field_json])).unwrap(),
            )],
        );
        assert!(
            matches!(res, Err(KbError::Schema(_))),
            "expected Schema error for {label}"
        );
    }
}

#[test]
fn new_kb_ecosystem_and_pq_assumption_work_without_rust_enum_changes() {
    let families_json = serde_json::json!([
        {
            "id": "aes",
            "family": "AES",
            "primitive": "block-cipher",
            "maturity": "stable",
            "mode_properties": {
                "ige": {
                    "authenticated": false,
                    "padded_block": true,
                    "requires_block_iv": false
                }
            },
            "quantum": { "status": "grover_reduced", "effective_bits": 128 },
            "refs": ["FIPS 197"]
        },
        {
            "id": "example-pq",
            "family": "ExamplePQ",
            "primitive": "kem",
            "maturity": "experimental",
            "assumptions": ["isogeny.supersingular.si"],
            "quantum": { "status": "pq_safe", "effective_bits": 128 },
            "refs": ["Example Spec"]
        }
    ]);
    let ecosystems_json = serde_json::json!({
        "ecosystems": ["pkcs11"],
        "languages": {
            "c": ["pkcs11"]
        },
        "pq_assumptions": {
            "isogeny.supersingular.si": ["isogeny", "isogeny.supersingular"]
        }
    });
    let alias_json = serde_json::json!({
        "ecosystem": "pkcs11",
        "maturity": "experimental",
        "entries": [
            {
                "match": { "literal": "CKM_AES_ECB" },
                "to": { "algorithm": "aes" },
                "refs": ["PKCS#11 v3.1"]
            }
        ]
    });

    for (kind, path, doc) in [
        (
            KbFileKind::AlgorithmRegistry,
            "algorithms/families.json",
            &families_json,
        ),
        (
            KbFileKind::Ecosystems,
            "algorithms/ecosystems.json",
            &ecosystems_json,
        ),
        (
            KbFileKind::AliasTable,
            "algorithms/aliases/pkcs11.json",
            &alias_json,
        ),
    ] {
        validate_kb_value(kind, path, doc).unwrap_or_else(|errs| panic!("{path}: {errs:?}"));
    }

    let kb = super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"open-ecosystem-and-pq-assumption"),
        false,
        None,
        &[
            (
                "algorithms/families.json".to_owned(),
                KbFileKind::AlgorithmRegistry,
                serde_json::to_vec(&families_json).unwrap(),
            ),
            (
                "algorithms/ecosystems.json".to_owned(),
                KbFileKind::Ecosystems,
                serde_json::to_vec(&ecosystems_json).unwrap(),
            ),
            (
                "algorithms/aliases/pkcs11.json".to_owned(),
                KbFileKind::AliasTable,
                serde_json::to_vec(&alias_json).unwrap(),
            ),
        ],
    )
    .expect("brand-new ecosystem and PQ assumption load cleanly");

    let pkcs11 = kb.ecosystem("pkcs11").expect("pkcs11 declared");
    assert_eq!(kb.alias_ecosystems("c"), std::slice::from_ref(pkcs11));
    assert!(matches!(
        kb.resolve_alias_in_ecosystem(pkcs11, "CKM_AES_ECB"),
        AliasResolution::Resolved { ref calg, .. } if calg.registry_id() == "aes"
    ));
    assert_eq!(
        kb.mode_properties("ige")
            .map(|p| (p.authenticated, p.padded_block, p.requires_block_iv)),
        Some((false, true, false))
    );
    assert!(kb.is_valid_pq_assumption_or_ancestor("isogeny.supersingular.si"));
    assert!(kb.is_valid_pq_assumption_or_ancestor("isogeny.supersingular"));
    assert!(kb.is_valid_pq_assumption_or_ancestor("isogeny"));
    assert!(!kb.is_valid_pq_assumption_or_ancestor("lattice.cyclotomic.mlwe"));

    // Undeclared ecosystem in alias table fails validation when `ecosystems` is declared.
    let bad_alias = serde_json::json!({
        "ecosystem": "undeclared-eco",
        "maturity": "experimental",
        "entries": [
            {
                "match": { "literal": "FOO" },
                "to": { "algorithm": "aes" }
            }
        ]
    });
    let err = super::index::build_kb_from_json_entries(
        "test".to_owned(),
        Digest::sha256_of(b"undeclared-ecosystem"),
        false,
        None,
        &[
            (
                "algorithms/families.json".to_owned(),
                KbFileKind::AlgorithmRegistry,
                serde_json::to_vec(&families_json).unwrap(),
            ),
            (
                "algorithms/ecosystems.json".to_owned(),
                KbFileKind::Ecosystems,
                serde_json::to_vec(&ecosystems_json).unwrap(),
            ),
            (
                "algorithms/aliases/undeclared-eco.json".to_owned(),
                KbFileKind::AliasTable,
                serde_json::to_vec(&bad_alias).unwrap(),
            ),
        ],
    )
    .expect_err("undeclared ecosystem must fail load");
    assert!(matches!(err, KbError::Schema(_)), "got: {err}");
}

#[test]
fn component_key_size_takes_precedence_over_key_size() {
    let kb_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kb");
    let kb = Kb::load_dir(&kb_dir).expect("load public fixture KB");
    let aes = Calg::from_id("aes").unwrap();
    let mut params = BTreeMap::new();
    params.insert(ParamRole::KEY_SIZE.to_owned(), ParamValue::Int(512));
    params.insert(
        ParamRole::COMPONENT_KEY_SIZE.to_owned(),
        ParamValue::Int(256),
    );
    params.insert(
        ParamRole::MODE.to_owned(),
        ParamValue::String("siv".to_owned()),
    );
    assert_eq!(kb.classical_bits_with_params(&aes, &params), Some(256));
    assert_eq!(
        kb.quantum_status_with_params(&aes, &params).effective_bits,
        Some(128)
    );
    params.remove(ParamRole::COMPONENT_KEY_SIZE);
    params.insert(ParamRole::KEY_SIZE.to_owned(), ParamValue::Int(128));
    assert_eq!(kb.classical_bits_with_params(&aes, &params), Some(128));
}
