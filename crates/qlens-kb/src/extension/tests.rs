// Breadcrumb: crates/qlens-kb/src/extension/tests.rs — Extension schema acceptance and failure cases.

use super::*;
use crate::ext::{Extension, ExtensionNamespace};
use crate::{
    build_extension_bundle, build_release_bundle, extension::compat::export_ordered,
    extract_bundle_entry, kb_verify, BundleBuildOptions, DeploymentPolicy, Kb,
};
use qlens_core::Digest;
use serde_json::json;
use std::fs;

fn model() -> Value {
    json!({
        "model": "example",
        "library": {"ecosystem":"python","purl":"pkg:pypi/example"},
        "maturity":"stable",
        "functions":{"open":{"symbols":["sample.open"],"operation":"key_load","returns":{"type":"sample.Stream"}}},
        "types":{"sample.Stream":{"methods":{"finish":{"symbols":["sample.Stream.finish"],"operation":"hash"}}}}
    })
}

fn base_metadata() -> Value {
    json!({
        "kb_version":"1.0",
        "schema_version":1,
        "min_schema_version":1,
        "files":["models/python/sample.yaml"]
    })
}

fn layer_metadata(base: &BundleManifest) -> Value {
    let mut meta = base_metadata();
    let file = &base.files[0];
    meta["kb_version"] = json!("1.1");
    meta["extension"] = json!({
        "namespace":"example",
        "base_digest":base.content_digest,
        "dependencies":[],
        "extensions":[{
            "id":file.path, "kind":file.kind,
            "predecessor":format!("sha256:{}", file.sha256)
        }]
    });
    meta
}

fn write_source(source: &Path, input: &Value, meta: &Value) {
    fs::create_dir_all(source.join("models/python")).unwrap();
    fs::write(source.join("manifest.yaml"), meta.to_string()).unwrap();
    fs::write(source.join("models/python/sample.yaml"), input.to_string()).unwrap();
}

#[test]
fn source_and_archive_require_the_same_explicit_schema() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let base = root.path().join("base.tar");
    let opts = BundleBuildOptions::default();
    let package = || build_release_bundle(&source, &base, &opts, None);
    let original = base_metadata();
    write_source(&source, &model(), &original);
    let manifest = package().unwrap();
    assert!(manifest.extension.is_none());
    assert_eq!(
        Kb::load_dir(&source)
            .unwrap()
            .digest()
            .to_canonical_string(),
        manifest.content_digest
    );
    let wire = serde_json::to_value(&manifest).unwrap();
    let valid = |meta: &Value| validate_kb_value(KbFileKind::Manifest, "manifest.json", meta);
    valid(&wire).unwrap();

    let reject = |mutate: &dyn Fn(&mut Value)| {
        let mut input = original.clone();
        mutate(&mut input);
        fs::write(source.join("manifest.yaml"), input.to_string()).unwrap();
        assert!(Kb::load_dir(&source).is_err(), "{input}");
        assert!(package().is_err(), "{input}");
        let mut archive = wire.clone();
        mutate(&mut archive);
        assert!(valid(&archive).is_err(), "{archive}");
    };
    for (schema, minimum) in [(0, 0), (1, 0), (0, 1), (1, 2), (2, 1), (2, 2)] {
        reject(&|meta| {
            meta["schema_version"] = json!(schema);
            meta["min_schema_version"] = json!(minimum);
        });
    }
    for field in ["schema_version", "min_schema_version"] {
        reject(&|meta| {
            meta.as_object_mut().unwrap().remove(field);
        });
    }
    reject(&|meta| meta["extension"] = Value::Null);
    reject(&|meta| {
        meta["supplement"] = json!({
            "base_digest":manifest.content_digest, "namespace":"example", "replaces":[]
        });
    });
    let verified = kb_verify(&base, &TrustPolicy::allow_unsigned_dev()).unwrap();
    assert_eq!(verified.manifest, manifest);
}

#[test]
fn encoded_layer_recreates_the_protected_view_without_transporting_public_contracts() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let base = root.path().join("base.tar");
    let layer = root.path().join("layer.tar");
    let opts = BundleBuildOptions::default();
    let trust = TrustPolicy::allow_unsigned_dev();
    let path = "models/python/sample.json";
    let original = model();
    write_source(&source, &original, &base_metadata());
    let initial = build_release_bundle(&source, &base, &opts, None).unwrap();
    let meta = layer_metadata(&initial);
    let mut changed = original.clone();
    changed["functions"]["open"]["symbols"] = json!(["sample.open", "sample.start"]);
    changed["functions"]["open"]["key_origin"] = json!("kms");
    write_source(&source, &changed, &meta);
    assert!(Kb::load_dir(&source).is_err());
    assert!(build_release_bundle(&source, &layer, &opts, None).is_err());
    let encode = || build_extension_bundle(&source, &layer, &opts, &base, &trust);
    let manifest = encode().unwrap();
    let bytes = fs::read(&layer).unwrap();
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.min_schema_version, 1);
    assert_eq!(json!(manifest.extension), meta["extension"]);
    assert_eq!(kb_verify(&layer, &trust).unwrap().manifest, manifest);
    assert!(kb_verify(&layer, &TrustPolicy::default()).is_err());
    assert!(Kb::load_bundle(&layer, &trust).is_err());
    let raw = extract_bundle_entry(&layer, path).unwrap().unwrap();
    let body = document(path, &raw).unwrap();
    assert_eq!(body["additions"].as_array().unwrap().len(), 2);
    assert!(!body.to_string().contains("sample.Stream"));
    build_release_bundle(&source, &layer, &opts, Some((&base, &trust))).unwrap();
    assert_eq!(fs::read(&layer).unwrap(), bytes);
    let ext = |file: &Path| {
        Extension::new(
            file,
            Digest::parse(&format!("sha256:{}", sha256_hex(&fs::read(file).unwrap()))).unwrap(),
            ExtensionNamespace::parse("example").unwrap(),
            trust.clone(),
        )
    };
    let current = export_ordered(&base, &trust, &[ext(&layer)]).unwrap();
    assert_eq!(document(path, &current[path]).unwrap(), changed);
    assert_eq!(
        document(path, &export_ordered(&base, &trust, &[]).unwrap()[path]).unwrap(),
        original
    );

    let mut unverified = meta.clone();
    unverified["extension"]["dependencies"] = json!([manifest.content_digest]);
    write_source(&source, &changed, &unverified);
    assert!(encode().is_err());
    let mut stale = meta.clone();
    stale["extension"]["extensions"][0]["predecessor"] = json!(initial.content_digest);
    write_source(&source, &changed, &stale);
    assert!(encode().is_err());

    changed["types"]
        .as_object_mut()
        .unwrap()
        .remove("sample.Stream");
    write_source(&source, &changed, &meta);
    assert!(encode().is_err());
    assert_eq!(fs::read(&layer).unwrap(), bytes);
    assert!(DeploymentPolicy::internal(&trust)
        .load(&base, &[ext(&layer), ext(&layer)])
        .is_err());
    let truncated = root.path().join("truncated.tar");
    for end in [bytes.len() / 3, bytes.len() - 512, bytes.len() - 1] {
        fs::write(&truncated, &bytes[..end]).unwrap();
        assert!(kb_verify(&truncated, &trust).is_err());
    }
}

#[test]
fn extensions_require_explicit_claims_and_a_matching_ordered_chain() {
    let path = "models/python/sample.json";
    let previous = canonical(path, &model()).unwrap();
    let extension = json!({"kind":"api_model","additions":[{
        "model":"example","target":{"scope":"function","name":"open"},
        "field":"key_origin","value":"kms"
    }]});
    let payload = canonical(path, &extension).unwrap();
    let digest = |bytes: &[u8]| format!("sha256:{}", sha256_hex(bytes));
    let dep = digest(b"dependency");
    let base = digest(b"base");
    let mut manifest: BundleManifest = serde_json::from_value(json!({
        "schema_version":1,"min_schema_version":1,"kb_version":"1.0",
        "created":"2026-01-01T00:00:00Z","content_digest":digest(b"this"),
        "files":[{"path":path,"kind":"qlens.api-model","sha256":sha256_hex(&payload),"size":payload.len()}],
        "extension":{"namespace":"example","base_digest":base,"dependencies":[dep],
            "extensions":[{"kind":"qlens.api-model","id":path,"predecessor":digest(&previous)}]}
    })).unwrap();
    let inputs = BTreeMap::from([(path.to_owned(), previous)]);
    let attempt = |meta: &BundleManifest, chain: &[String]| {
        let mut data = BTreeMap::from([(path.to_owned(), payload.clone())]);
        apply_extension(meta, &base, "example", chain, &inputs, &mut data)
    };
    assert!(attempt(&manifest, &[]).is_err());
    let chain = [dep];
    attempt(&manifest, &chain).unwrap();
    manifest.extension.as_mut().unwrap().extensions[0].predecessor = digest(b"wrong");
    assert!(attempt(&manifest, &chain).is_err());
    manifest.extension.as_mut().unwrap().extensions.clear();
    assert!(attempt(&manifest, &chain).is_err());
    let mut wire = serde_json::to_value(manifest).unwrap();
    wire["min_schema_version"] = json!(0);
    assert!(validate_kb_value(KbFileKind::Manifest, "manifest.json", &wire).is_err());
    wire["min_schema_version"] = json!(1);
    wire["extension"]["replaces"] = json!([]);
    assert!(validate_kb_value(KbFileKind::Manifest, "manifest.json", &wire).is_err());
}

#[test]
fn strict_decoder_rejects_pointers_ambiguity_and_overwrites() {
    let item = json!({"model":"example","target":{"scope":"function","name":"open"},
        "field":"key_origin","value":"kms"});
    let decode = |rows| {
        ExtensionPayload::decode(
            KbFileKind::ApiModel,
            json!({"kind":"api_model","additions":rows}),
            "test",
        )
    };
    assert!(decode(json!([item, item])).is_err());
    for (key, value) in [
        ("path", json!("/types")),
        ("field", json!("returns")),
        (
            "target",
            json!({"scope":"function","name":"open","index":1}),
        ),
    ] {
        let mut changed = item.clone();
        changed[key] = value;
        assert!(decode(json!([changed])).is_err());
    }
    assert!(document("example", br#"{"kind":"recipe","kind":"api_model"}"#).is_err());
    let mut occupied = model();
    occupied["functions"]["open"]["key_origin"] = json!("hsm");
    assert!(decode(json!([item]))
        .unwrap()
        .materialize(occupied)
        .is_err());
    let alias = json!({"model":"example","target":{"scope":"function","name":"open"},
        "field":"symbols","value":["sample.open"]});
    assert!(decode(json!([alias]))
        .unwrap()
        .materialize(model())
        .is_err());
}

#[test]
fn shared_guidance_preserves_public_identity_and_order() {
    let directive = json!({"kind":"recipe", "items":[{"recipe":"one", "strategies":[{"id":"a","add":{"steps":["changed"]}}]}]});
    assert!(ExtensionPayload::decode(KbFileKind::Recipe, directive, "example").is_err());
    let original = json!([{"recipe":"one","strategies":[{"id":"a","steps":["first"]},{"id":"b"}]}]);
    let mut expected = original.clone();
    expected[0]["strategies"][0]["snippets"] = json!([{"language":"go","text":"example"}]);
    expected[0]["strategies"]
        .as_array_mut()
        .unwrap()
        .insert(1, json!({"id":"new"}));
    let extend = |target: &Value| {
        ExtensionPayload::derive(KbFileKind::Recipe, &original, target)
            .unwrap()
            .materialize(original.clone())
    };
    assert_eq!(extend(&expected).unwrap(), expected);
    expected[0]["strategies"].as_array_mut().unwrap().reverse();
    assert!(extend(&expected).is_err());
    let mut pack = json!({"policy":"example","version":"1","params":{},"rules":[{"id":"first"}]});
    let new = ExtensionPayload::derive(KbFileKind::PolicyPack, &pack, &pack).unwrap();
    assert!(new.materialize(pack.clone()).is_err());
    let before = pack.clone();
    pack["version"] = json!("2");
    let qualified = ExtensionPayload::derive(KbFileKind::PolicyPack, &before, &pack).unwrap();
    assert_eq!(qualified.materialize(before).unwrap(), pack);
}

#[test]
fn failed_cache_activation_preserves_existing_entries_and_removes_only_new_ones() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let cache = root.path().join("cache");
    let previous = root.path().join("previous.tar");
    let base = root.path().join("base.tar");
    let layer = root.path().join("layer.tar");
    let options = BundleBuildOptions::default();
    let trust = TrustPolicy::allow_unsigned_dev();
    let mut record = model();
    write_source(&source, &record, &base_metadata());
    build_release_bundle(&source, &previous, &options, None).unwrap();
    crate::kb_import(&previous, &cache, &trust, "prior").unwrap();
    let pointer = cache.join("current.json");
    let active = fs::read(&pointer).unwrap();

    record["maturity"] = json!("beta");
    write_source(&source, &record, &base_metadata());
    let manifest = build_release_bundle(&source, &base, &options, None).unwrap();
    record["functions"]["open"]["key_origin"] = json!("kms");
    write_source(&source, &record, &layer_metadata(&manifest));
    build_extension_bundle(&source, &layer, &options, &base, &trust).unwrap();
    let digest = |path: &Path| format!("sha256:{}", sha256_hex(&fs::read(path).unwrap()));
    let cached = |path: &Path| cache.join(crate::bundle::archive_name(&digest(path)).unwrap());
    let base_dest = cached(&base);
    let layer_dest = cached(&layer);
    let ext = Extension::new(
        &layer,
        Digest::parse(&digest(&layer)).unwrap(),
        ExtensionNamespace::parse("example").unwrap(),
        trust.clone(),
    );
    let exts = std::slice::from_ref(&ext);
    let policy = DeploymentPolicy::internal(&trust);
    let import = || policy.import_ordered(&base, &cache, "next", exts);

    fs::create_dir(&base_dest).unwrap();
    assert!(import().is_err());
    assert!(!layer_dest.exists());
    fs::copy(&layer, &layer_dest).unwrap();
    assert!(import().is_err());
    assert_eq!(digest(&layer_dest), digest(&layer));
    let damaged = &fs::read(&layer).unwrap()[..512];
    fs::write(&layer_dest, damaged).unwrap();
    assert!(import().is_err());
    assert_eq!(fs::read(&layer_dest).unwrap(), damaged);
    assert_eq!(fs::read(&pointer).unwrap(), active);
    policy.load_cached(&cache, "prior", &[]).unwrap();
    fs::remove_dir(&base_dest).unwrap();

    fs::remove_file(&pointer).unwrap();
    fs::create_dir(&pointer).unwrap();
    assert!(import().is_err());
    assert!(pointer.is_dir());
    assert!(!base_dest.exists());
    assert_eq!(fs::read(&layer_dest).unwrap(), damaged);
    fs::remove_dir(&pointer).unwrap();
    fs::write(&pointer, active).unwrap();
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| import().unwrap());
        import().unwrap();
        writer.join().unwrap();
    });
    assert_eq!(digest(&layer_dest), digest(&layer));
    assert_eq!(digest(&base_dest), digest(&base));
    policy.load_cached(&cache, "next", exts).unwrap();
    // Three archives, the selection pointer and the persistent writer lock.
    assert_eq!(fs::read_dir(&cache).unwrap().count(), 5);
}

fn prepare_typed_extension_sources(
    base_src: &Path,
    base: &Path,
    ext_src: &Path,
    opts: &BundleBuildOptions,
) -> Value {
    let model_doc = json!({
        "model": "example",
        "library": {"ecosystem":"python","purl":"pkg:pypi/example"},
        "maturity":"stable",
        "functions":{"open":{"symbols":["sample.open"],"operation":"key_load","returns":{"type":"sample.Stream"}}},
        "types":{"sample.Stream":{"factory":[{"symbol":"sample.Stream"}],"methods":{"finish":{"symbols":["sample.Stream.finish"],"operation":"hash"}}}}
    });
    let recipe_doc = json!([{
        "recipe": "sample-recipe",
        "title": "Sample recipe",
        "maturity": "stable",
        "applies_to": {"operation": ["hash"]},
        "strategies": [{"id": "first", "safety": "interop_change", "steps": ["Keep public step."]}]
    }]);
    let policy_doc = json!({
        "policy": "sample-policy",
        "version": "1.0",
        "title": "Sample policy",
        "maturity": "stable",
        "params": {},
        "rules": [{"id": "rule.one", "title": "Rule One", "match": "true", "verdict": "disallowed", "rationale": "Base rule."}]
    });

    fs::create_dir_all(base_src.join("models/python")).unwrap();
    fs::create_dir_all(base_src.join("recipes")).unwrap();
    fs::create_dir_all(base_src.join("policies")).unwrap();
    fs::write(
        base_src.join("manifest.yaml"),
        json!({
            "kb_version": "1.0",
            "schema_version": 1,
            "min_schema_version": 1,
            "files": ["models/python/sample.yaml", "recipes/sample.yaml", "policies/sample.yaml"]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        base_src.join("models/python/sample.yaml"),
        model_doc.to_string(),
    )
    .unwrap();
    fs::write(base_src.join("recipes/sample.yaml"), recipe_doc.to_string()).unwrap();
    fs::write(
        base_src.join("policies/sample.yaml"),
        policy_doc.to_string(),
    )
    .unwrap();
    let base_manifest = build_release_bundle(base_src, base, opts, None).unwrap();

    let claims: Vec<Value> = base_manifest
        .files
        .iter()
        .map(|f| {
            json!({
                "id": f.path,
                "kind": f.kind,
                "predecessor": format!("sha256:{}", f.sha256)
            })
        })
        .collect();
    fs::create_dir_all(ext_src.join("models/python")).unwrap();
    fs::create_dir_all(ext_src.join("recipes")).unwrap();
    fs::create_dir_all(ext_src.join("policies")).unwrap();
    fs::write(
        ext_src.join("manifest.yaml"),
        json!({
            "kb_version": "1.1",
            "schema_version": 1,
            "min_schema_version": 1,
            "files": ["models/python/sample.yaml", "recipes/sample.yaml", "policies/sample.yaml"],
            "extension": {
                "namespace": "example",
                "base_digest": base_manifest.content_digest,
                "dependencies": [],
                "extensions": claims
            }
        })
        .to_string(),
    )
    .unwrap();
    model_doc
}

#[test]
fn typed_author_extensions_build_canonical_payloads_and_reject_invalid_inputs() {
    let root = tempfile::tempdir().unwrap();
    let base_src = root.path().join("base");
    let ext_src = root.path().join("ext");
    let base = root.path().join("base.tar");
    let layer = root.path().join("layer.tar");
    let opts = BundleBuildOptions::default();
    let trust = TrustPolicy::allow_unsigned_dev();

    let model_doc = prepare_typed_extension_sources(&base_src, &base, &ext_src, &opts);
    let valid_model = r#"- target:
    model: example
    scope: function
    name: open
  add:
    key_origin: kms
    symbols:
      - sample.start
- target:
    model: example
    scope: factory
    owner: sample.Stream
    symbol: sample.Stream
  add:
    anchor_kind: composite_literal
"#;
    let valid_recipe = r#"- target:
    recipe: sample-recipe
  add_strategies:
    - target:
        id: first
      add:
        snippets:
          - language: python
            when: {}
            text: "example()"
    - new:
        id: second
        safety: interop_change
        steps:
          - "Added strategy."
"#;
    let valid_policy = r#"kind: policy_pack
policy: sample-policy
version: "2.0"
params:
  threshold: 1
rules:
  - id: rule.one
    title: Rule One
    match: "true"
    verdict: disallowed
    rationale: Updated rationale.
"#;
    fs::write(ext_src.join("models/python/sample.yaml"), valid_model).unwrap();
    fs::write(ext_src.join("recipes/sample.yaml"), valid_recipe).unwrap();
    fs::write(ext_src.join("policies/sample.yaml"), valid_policy).unwrap();

    let build = || {
        crate::build_typed_extension_bundle_with_kinds(&ext_src, &layer, &opts, &base, &trust, &[])
    };
    build().unwrap();
    let model_payload = document(
        "models/python/sample.json",
        &extract_bundle_entry(&layer, "models/python/sample.json")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(model_payload["kind"], "api_model");
    assert_eq!(model_payload["additions"].as_array().unwrap().len(), 3);
    let recipe_payload = document(
        "recipes/sample.json",
        &extract_bundle_entry(&layer, "recipes/sample.json")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(recipe_payload["kind"], "recipe");
    let policy_payload = document(
        "policies/sample.json",
        &extract_bundle_entry(&layer, "policies/sample.json")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(policy_payload["kind"], "policy_pack");
    assert_eq!(policy_payload["version"], "2.0");

    // Reject invalid target/field/directive combinations and full resolved docs in typed-only mode.
    for bad_model in [
        r#"- target: { model: example, scope: model }
  add: { key_origin: kms }"#,
        r#"- target: { model: example, scope: function, name: open, extra: true }
  add: { key_origin: kms }"#,
        r#"- target: { model: example, scope: function, name: open }
  add: { "/functions/open/key_origin": kms }"#,
        r#"- target: { model: example, scope: function, name: open }
  add: {}"#,
        &model_doc.to_string(),
    ] {
        fs::write(ext_src.join("models/python/sample.yaml"), bad_model).unwrap();
        assert!(build().is_err(), "expected failure for {bad_model}");
    }
    fs::write(ext_src.join("models/python/sample.yaml"), valid_model).unwrap();

    for bad_recipe in [
        r#"- target: { recipe: sample-recipe }
  add_strategies:
    - target: { id: first }
      add: { steps: ["overwrite"] }"#,
        r#"- $base: "/recipe=sample-recipe""#,
    ] {
        fs::write(ext_src.join("recipes/sample.yaml"), bad_recipe).unwrap();
        assert!(build().is_err(), "expected failure for {bad_recipe}");
    }
    fs::write(ext_src.join("recipes/sample.yaml"), valid_recipe).unwrap();

    for bad_policy in [
        valid_policy.replace("kind: policy_pack\n", ""),
        valid_policy.replace("version: \"2.0\"", "version: \"1.0\""),
        format!("{valid_policy}title: {{ $base: \"/title\" }}\n"),
    ] {
        fs::write(ext_src.join("policies/sample.yaml"), &bad_policy).unwrap();
        assert!(build().is_err(), "expected failure for {bad_policy}");
    }
}

#[test]
fn sign_and_attach_signatures_support_custom_kinds() {
    struct NotesKind;
    struct NotesIndex;

    fn match_notes(path: &str) -> bool {
        path.starts_with("notes/") && (path.ends_with(".yaml") || path.ends_with(".json"))
    }

    impl crate::ext::KbDocumentKind for NotesKind {
        const ID: &'static str = "example.notes";
        const SCHEMA: &'static str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["note"],"additionalProperties":false,"properties":{"note":{"type":"string"}}}"#;
        type Index = NotesIndex;

        fn index(
            _docs: &[crate::ext::KbDocument],
            _core: &crate::ext::CoreIndexes<'_>,
        ) -> std::result::Result<Self::Index, crate::KbError> {
            Ok(NotesIndex)
        }
    }

    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let unsigned = root.path().join("unsigned.tar");
    let signed = root.path().join("signed.tar");
    let attached = root.path().join("attached.tar");
    fs::create_dir_all(source.join("notes")).unwrap();
    fs::write(
        source.join("manifest.yaml"),
        json!({
            "kb_version": "1.0",
            "schema_version": 1,
            "min_schema_version": 1,
            "files": ["notes/info.yaml"]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(source.join("notes/info.yaml"), "note: ok\n").unwrap();

    let kinds = [crate::ext::RegisteredKind::of::<NotesKind>().with_path_matcher(match_notes)];
    crate::build_release_bundle_with_kinds(
        &source,
        &unsigned,
        &BundleBuildOptions::default(),
        None,
        &kinds,
    )
    .unwrap();

    let key = p256::ecdsa::SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
    let pem = p256::pkcs8::EncodePublicKey::to_public_key_pem(
        key.verifying_key(),
        p256::pkcs8::LineEnding::LF,
    )
    .unwrap();
    let identity = crate::SigstoreIdentity::new("https://issuer.example", "signer@example")
        .with_public_key_pem(pem);
    let sig_bundle =
        crate::sign_bundle_with_p256_with_kinds(&unsigned, &signed, &key, &identity, &kinds)
            .unwrap();
    let sig_json = serde_jcs::to_vec(&sig_bundle).unwrap();
    let manifest_bytes = extract_bundle_entry(&signed, crate::MANIFEST_ENTRY_PATH)
        .unwrap()
        .unwrap();
    let pq =
        qlens_trust::pq_keypair_from_seed(qlens_trust::PqAlgorithm::MlDsa87, &[9u8; 32]).unwrap();
    let pq_sig =
        qlens_trust::sign_pq_payload(&pq, qlens_trust::CTX_KB_V1, &manifest_bytes).unwrap();
    crate::attach_signatures_to_bundle_with_kinds(
        &unsigned,
        &attached,
        Some(&sig_json),
        Some(&pq_sig),
        &kinds,
    )
    .unwrap();

    let trust = TrustPolicy::strict(vec![identity]).with_pq_trust(qlens_trust::PqTrust {
        require_pq_signature: true,
        allow_classical_pinned_keys: true,
        trusted_keys: vec![qlens_trust::PqTrustedKey::from_spki_der(
            qlens_trust::PqAlgorithm::MlDsa87,
            pq.spki_der().to_vec(),
        )],
        revoked_key_ids: Vec::new(),
    });
    assert!(kb_verify(&attached, &trust).is_err());
    let verified = crate::kb_verify_with_kinds(&attached, &trust, &kinds).unwrap();
    assert!(verified.signed);
    assert!(verified.pq_verified);
    assert!(kb_verify(&signed, &trust).is_err());
    let classical_trust = trust.with_pq_trust(qlens_trust::PqTrust {
        require_pq_signature: false,
        allow_classical_pinned_keys: true,
        trusted_keys: Vec::new(),
        revoked_key_ids: Vec::new(),
    });
    assert!(
        crate::kb_verify_with_kinds(&signed, &classical_trust, &kinds)
            .unwrap()
            .signed
    );
}

#[test]
fn policy_pack_extension_merges_rules_and_params_without_mutating_direct_view() {
    let root = tempfile::tempdir().unwrap();
    let base_src = root.path().join("base");
    let ext_src = root.path().join("ext");
    let base = root.path().join("base.tar");
    let layer = root.path().join("layer.tar");
    let opts = BundleBuildOptions::default();
    let trust = TrustPolicy::allow_unsigned_dev();

    let policy_doc = json!({
        "policy": "sample-policy",
        "version": "1.0",
        "title": "Sample policy",
        "maturity": "stable",
        "params": {
            "keep": "base",
            "override_me": 1
        },
        "rules": [
            {"id": "rule.one", "title": "Rule One", "match": "true", "verdict": "disallowed", "rationale": "Base rule one."},
            {"id": "rule.two", "title": "Rule Two", "match": "false", "verdict": "acceptable", "rationale": "Base rule two."}
        ]
    });
    fs::create_dir_all(base_src.join("policies")).unwrap();
    fs::write(
        base_src.join("manifest.yaml"),
        json!({
            "kb_version": "1.0",
            "schema_version": 1,
            "min_schema_version": 1,
            "files": ["policies/sample.yaml"]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        base_src.join("policies/sample.yaml"),
        policy_doc.to_string(),
    )
    .unwrap();
    let base_manifest = build_release_bundle(&base_src, &base, &opts, None).unwrap();

    fs::create_dir_all(ext_src.join("policies")).unwrap();
    fs::write(
        ext_src.join("manifest.yaml"),
        json!({
            "kb_version": "1.1",
            "schema_version": 1,
            "min_schema_version": 1,
            "files": ["policies/sample.yaml"],
            "extension": {
                "namespace": "example",
                "base_digest": base_manifest.content_digest,
                "dependencies": [],
                "extensions": [{
                    "id": base_manifest.files[0].path,
                    "kind": base_manifest.files[0].kind,
                    "predecessor": format!("sha256:{}", base_manifest.files[0].sha256)
                }]
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        ext_src.join("policies/sample.yaml"),
        r#"kind: policy_pack
policy: sample-policy
version: "2.0"
params:
  override_me: 2
  added: true
rules:
  - id: rule.three
    title: Rule Three
    match: "true"
    verdict: needs_review
    rationale: Added rule three.
"#,
    )
    .unwrap();

    crate::build_typed_extension_bundle_with_kinds(&ext_src, &layer, &opts, &base, &trust, &[])
        .unwrap();
    let ext = Extension::new(
        &layer,
        Digest::parse(&format!(
            "sha256:{}",
            sha256_hex(&fs::read(&layer).unwrap())
        ))
        .unwrap(),
        ExtensionNamespace::parse("example").unwrap(),
        trust.clone(),
    );
    let loaded = DeploymentPolicy::internal(&trust)
        .load(&base, &[ext])
        .unwrap();

    let workspace_pack = loaded.policy_pack("sample-policy").unwrap();
    assert_eq!(workspace_pack.version, "2.0");
    assert_eq!(
        workspace_pack.params,
        BTreeMap::from([
            ("added".to_owned(), json!(true)),
            ("keep".to_owned(), json!("base")),
            ("override_me".to_owned(), json!(2)),
        ])
    );
    let workspace_ids: Vec<&str> = workspace_pack.rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(workspace_ids, vec!["rule.one", "rule.two", "rule.three"]);

    let direct_pack = loaded.direct().policy_pack("sample-policy").unwrap();
    assert_eq!(direct_pack.version, "1.0");
    assert_eq!(
        direct_pack.params,
        BTreeMap::from([
            ("keep".to_owned(), json!("base")),
            ("override_me".to_owned(), json!(1)),
        ])
    );
    let direct_ids: Vec<&str> = direct_pack.rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(direct_ids, vec!["rule.one", "rule.two"]);
}

#[test]
fn policy_pack_materialize_replaces_in_place_supports_param_only_and_rejects_invalid() {
    let base = json!({
        "policy": "sample-policy",
        "version": "1.0",
        "params": {"keep": "base", "limit": 1},
        "rules": [
            {"id": "rule.one", "rationale": "old one"},
            {"id": "rule.two", "rationale": "old two"}
        ]
    });

    // Replace matching rule in place and append new rule after base rules.
    let replace_and_add = ExtensionPayload::decode(
        KbFileKind::PolicyPack,
        json!({
            "kind": "policy_pack",
            "policy": "sample-policy",
            "version": "2.0",
            "params": {"limit": 2, "extra": "ok"},
            "rules": [
                {"id": "rule.three", "rationale": "new three"},
                {"id": "rule.one", "rationale": "updated one"}
            ]
        }),
        "policies/sample.json",
    )
    .unwrap();
    let merged = replace_and_add.materialize(base.clone()).unwrap();
    assert_eq!(merged["version"], "2.0");
    assert_eq!(
        merged["params"],
        json!({"keep": "base", "limit": 2, "extra": "ok"})
    );
    assert_eq!(
        merged["rules"],
        json!([
            {"id": "rule.one", "rationale": "updated one"},
            {"id": "rule.two", "rationale": "old two"},
            {"id": "rule.three", "rationale": "new three"}
        ])
    );

    // Param-only extension with empty rules preserves all base rules.
    let param_only = json!({
        "kind": "policy_pack",
        "policy": "sample-policy",
        "version": "2.1",
        "params": {"limit": 3},
        "rules": []
    });
    let merged_params =
        ExtensionPayload::decode_author(KbFileKind::PolicyPack, param_only.clone(), "p")
            .unwrap()
            .materialize(base.clone())
            .unwrap();
    assert_eq!(merged_params["params"], json!({"keep": "base", "limit": 3}));
    assert_eq!(merged_params["rules"], base["rules"]);
    assert!(ExtensionPayload::decode(KbFileKind::PolicyPack, param_only, "p").is_ok());

    // Base pack omitting `params` receives extension params cleanly.
    let base_without_params = json!({
        "policy": "sample-policy",
        "version": "1.0",
        "rules": [{"id": "rule.one", "rationale": "base"}]
    });
    let with_params = ExtensionPayload::decode(
        KbFileKind::PolicyPack,
        json!({
            "kind": "policy_pack",
            "policy": "sample-policy",
            "version": "2.0",
            "params": {"limit": 4},
            "rules": []
        }),
        "p",
    )
    .unwrap()
    .materialize(base_without_params)
    .unwrap();
    assert_eq!(with_params["params"], json!({"limit": 4}));

    // Empty params and empty rules are rejected in both decoders.
    let empty = json!({
        "kind": "policy_pack",
        "policy": "sample-policy",
        "version": "2.0",
        "params": {},
        "rules": []
    });
    assert!(ExtensionPayload::decode_author(KbFileKind::PolicyPack, empty.clone(), "p").is_err());
    assert!(ExtensionPayload::decode(KbFileKind::PolicyPack, empty, "p").is_err());

    // Duplicate rule IDs inside an extension payload are rejected.
    let dup = ExtensionPayload::decode(
        KbFileKind::PolicyPack,
        json!({
            "kind": "policy_pack",
            "policy": "sample-policy",
            "version": "2.0",
            "params": {},
            "rules": [{"id": "rule.one"}, {"id": "rule.one"}]
        }),
        "p",
    )
    .unwrap();
    assert!(dup.materialize(base).is_err());
}

#[test]
fn stored_format_annotation_allows_model_type_factory_function_and_method() {
    let base_model = json!([{
        "model": "example",
        "library": {"ecosystem": "python", "purl": "pkg:pypi/example"},
        "maturity": "stable",
        "functions": {
            "open": {"symbols": ["sample.open"], "operation": "key_load"}
        },
        "types": {
            "sample.Stream": {
                "factory": [{"symbol": "sample.Stream"}],
                "methods": {
                    "load": {"symbols": ["sample.Stream.load"], "operation": "key_load"}
                }
            }
        }
    }]);

    let author_ext = json!([
        {
            "target": {"model": "example", "scope": "model"},
            "add": {"stored_format": "identified"}
        },
        {
            "target": {"model": "example", "scope": "type", "name": "sample.Stream"},
            "add": {"stored_format": "implicit"}
        },
        {
            "target": {"model": "example", "scope": "factory", "owner": "sample.Stream", "symbol": "sample.Stream"},
            "add": {"stored_format": "identified"}
        },
        {
            "target": {"model": "example", "scope": "function", "name": "open"},
            "add": {"stored_format": "implicit"}
        },
        {
            "target": {"model": "example", "scope": "method", "owner": "sample.Stream", "name": "load"},
            "add": {"stored_format": "unknown"}
        }
    ]);
    let payload = ExtensionPayload::decode_author(
        KbFileKind::ApiModel,
        author_ext,
        "models/python/example.yaml",
    )
    .expect("valid stored_format annotations");
    let materialized = payload
        .materialize(base_model.clone())
        .expect("apply stored_format annotations");
    assert_eq!(materialized[0]["stored_format"], json!("identified"));
    assert_eq!(
        materialized[0]["types"]["sample.Stream"]["stored_format"],
        json!("implicit")
    );
    assert_eq!(
        materialized[0]["types"]["sample.Stream"]["factory"][0]["stored_format"],
        json!("identified")
    );
    assert_eq!(
        materialized[0]["functions"]["open"]["stored_format"],
        json!("implicit")
    );
    assert_eq!(
        materialized[0]["types"]["sample.Stream"]["methods"]["load"]["stored_format"],
        json!("unknown")
    );
    crate::validate_kb_value(
        KbFileKind::ApiModel,
        "models/python/example.json",
        &materialized,
    )
    .expect("materialized model passes schema");
    assert!(
        crate::extension::compat::compare_document(
            "example",
            "models/python/example.json",
            KbFileKind::ApiModel,
            &serde_json::to_vec(&base_model).unwrap(),
            &serde_json::to_vec(&materialized).unwrap(),
        )
        .unwrap()
        .is_empty(),
        "adding stored_format on model, type, factory, function, and method must pass compat review"
    );

    // Reject invalid values.
    for bad in [
        json!([{"target": {"model": "example", "scope": "model"}, "add": {"stored_format": "raw"}}]),
        json!([{"target": {"model": "example", "scope": "model"}, "add": {"stored_format": ""}}]),
        json!([{"target": {"model": "example", "scope": "model"}, "add": {"stored_format": 123}}]),
        json!([{"target": {"model": "example", "scope": "type", "name": "sample.Stream"}, "add": {"stored_format": "raw"}}]),
        json!([{"target": {"model": "example", "scope": "factory", "owner": "sample.Stream", "symbol": "sample.Stream"}, "add": {"stored_format": "raw"}}]),
    ] {
        assert!(
            ExtensionPayload::decode_author(KbFileKind::ApiModel, bad.clone(), "m").is_err(),
            "expected failure for {bad}"
        );
    }

    // Reject occupying an already populated stored_format slot.
    let occupied = ExtensionPayload::decode_author(
        KbFileKind::ApiModel,
        json!([{"target": {"model": "example", "scope": "model"}, "add": {"stored_format": "implicit"}}]),
        "m",
    )
    .unwrap();
    assert!(occupied.materialize(materialized.clone()).is_err());

    // Compat review rejects changing an existing stored_format on model, type, or factory.
    let mut overwritten_model = materialized.clone();
    overwritten_model[0]["stored_format"] = json!("implicit");
    let mut overwritten_type = materialized.clone();
    overwritten_type[0]["types"]["sample.Stream"]["stored_format"] = json!("unknown");
    let mut overwritten_factory = materialized.clone();
    overwritten_factory[0]["types"]["sample.Stream"]["factory"][0]["stored_format"] =
        json!("implicit");
    for overwritten in [overwritten_model, overwritten_type, overwritten_factory] {
        assert!(!crate::extension::compat::compare_document(
            "example",
            "models/python/example.json",
            KbFileKind::ApiModel,
            &serde_json::to_vec(&materialized).unwrap(),
            &serde_json::to_vec(&overwritten).unwrap(),
        )
        .unwrap()
        .is_empty());
    }
}

#[test]
fn schema15_consolidation_and_short_alias_annotations_round_trip() {
    let base_model = json!([{
        "model": "example",
        "library": {"ecosystem": "python", "purl": "pkg:pypi/example"},
        "maturity": "stable",
        "functions": {
            "open": {"symbols": ["sample.open"], "operation": "key_load"}
        },
        "types": {
            "sample.Handle": {
                "factory": [{"symbol": "sample.Handle"}],
                "methods": {
                    "derive": {"symbols": ["sample.Handle.derive"], "operation": "key_derivation"}
                }
            }
        }
    }]);

    let author_ext = json!([
        {
            "target": {"model": "example", "scope": "model"},
            "add": {
                "exclude_unimported_short_aliases": ["Handle"],
                "seed_unimported_shorts": false
            }
        },
        {
            "target": {"model": "example", "scope": "type", "name": "sample.Handle"},
            "add": {
                "key_object": true,
                "consolidate_kind": "primary",
                "config_consumer": true,
                "hints": {
                    "single_op_consolidatable": true
                }
            }
        },
        {
            "target": {"model": "example", "scope": "function", "name": "open"},
            "add": {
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
        {
            "target": {"model": "example", "scope": "method", "owner": "sample.Handle", "name": "derive"},
            "add": {
                "consolidate_kind": "representative_override",
                "spawns_child_handle": true,
                "inherits_receiver_algorithm": true,
                "config_consumer": true,
                "hints": {
                    "suppress_receiver_origin": true,
                    "consolidate_first_arg_span": true
                }
            }
        }
    ]);
    let payload = ExtensionPayload::decode_author(
        KbFileKind::ApiModel,
        author_ext,
        "models/python/example.yaml",
    )
    .expect("valid schema 1 annotations");
    let materialized = payload
        .materialize(base_model.clone())
        .expect("apply schema 1 annotations");
    crate::validate_kb_value(
        KbFileKind::ApiModel,
        "models/python/example.json",
        &materialized,
    )
    .expect("materialized model validates against schema");
    assert!(
        crate::extension::compat::compare_document(
            "example",
            "models/python/example.json",
            KbFileKind::ApiModel,
            &serde_json::to_vec(&base_model).unwrap(),
            &serde_json::to_vec(&materialized).unwrap(),
        )
        .unwrap()
        .is_empty(),
        "adding schema 1 metadata must pass compat review"
    );

    // Extending exclude_unimported_short_aliases by prefix append works cleanly.
    let mut extended = materialized.clone();
    extended[0]["exclude_unimported_short_aliases"] = json!(["Handle", "Other"]);
    assert!(crate::extension::compat::compare_document(
        "example",
        "models/python/example.json",
        KbFileKind::ApiModel,
        &serde_json::to_vec(&materialized).unwrap(),
        &serde_json::to_vec(&extended).unwrap(),
    )
    .unwrap()
    .is_empty());
    let append_ext = json!([
        {
            "target": {"model": "example", "scope": "model"},
            "add": {"exclude_unimported_short_aliases": ["Other"]}
        }
    ]);
    let appended = ExtensionPayload::decode_author(KbFileKind::ApiModel, append_ext, "m")
        .unwrap()
        .materialize(materialized.clone())
        .unwrap();
    assert_eq!(
        appended[0]["exclude_unimported_short_aliases"],
        json!(["Handle", "Other"])
    );

    // Reject duplicate alias append and invalid enum/boolean/scope combinations.
    let dup_append = ExtensionPayload::decode_author(
        KbFileKind::ApiModel,
        json!([{"target": {"model": "example", "scope": "model"}, "add": {"exclude_unimported_short_aliases": ["Handle"]}}]),
        "m",
    )
    .unwrap();
    assert!(dup_append.materialize(materialized).is_err());

    for bad in [
        json!([{"target": {"model": "example", "scope": "model"}, "add": {"exclude_unimported_short_aliases": []}}]),
        json!([{"target": {"model": "example", "scope": "model"}, "add": {"exclude_unimported_short_aliases": ["Dup", "Dup"]}}]),
        json!([{"target": {"model": "example", "scope": "model"}, "add": {"seed_unimported_shorts": "false"}}]),
        json!([{"target": {"model": "example", "scope": "type", "name": "sample.Handle"}, "add": {"consolidate_kind": "bogus"}}]),
        json!([{"target": {"model": "example", "scope": "type", "name": "sample.Handle"}, "add": {"spawns_child_handle": true}}]),
        json!([{"target": {"model": "example", "scope": "factory", "owner": "sample.Handle", "symbol": "sample.Handle"}, "add": {"config_consumer": true}}]),
    ] {
        assert!(
            ExtensionPayload::decode_author(KbFileKind::ApiModel, bad.clone(), "m").is_err(),
            "expected rejection for {bad}"
        );
    }
}
