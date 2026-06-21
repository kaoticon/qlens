// Breadcrumb: crates/qlens-kb/tests/vocab.rs — Unit tests for closed KB vocabulary enums and typed Implies parsing.
//! Verification tests for `CallLifecycle`, `ParamMeaning`, `Primitive`, `ClearField`, and `Implies`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use qlens_core::{ApiCallRole, ParamRole};
use qlens_kb::{CallLifecycle, ClearField, Implies, Kb, KbError, ParamMeaning, Primitive};

#[test]
fn call_lifecycle_matches_api_call_role_in_order() {
    assert_eq!(CallLifecycle::ALL.len(), ApiCallRole::ALL.len());
    for (&lifecycle, &api_role) in CallLifecycle::ALL.iter().zip(ApiCallRole::ALL.iter()) {
        assert_eq!(lifecycle.as_str(), api_role.as_str());
        assert_eq!(ApiCallRole::from(lifecycle), api_role);
        assert_eq!(CallLifecycle::from(api_role), lifecycle);
        assert_eq!(
            lifecycle.as_str().parse::<CallLifecycle>().unwrap(),
            lifecycle
        );
    }
}

#[test]
fn param_meaning_converts_to_param_role_and_rejects_removed_spellings() {
    assert_eq!(ParamMeaning::ALL.len(), 84);
    let mut seen = std::collections::BTreeSet::new();
    for &meaning in ParamMeaning::ALL {
        assert!(
            seen.insert(meaning.as_str()),
            "duplicate {}",
            meaning.as_str()
        );
        assert_eq!(meaning.as_str().parse::<ParamMeaning>().unwrap(), meaning);
        let key = ParamRole::from(meaning);
        assert_eq!(key.as_str(), meaning.as_str());
    }
    for removed in [
        "aad",
        "certificates",
        "cipher",
        "ciphersuites",
        "data_length",
        "key_length",
        "key_usage",
        "length",
        "mac",
        "output_bytes",
        "property",
        "tag",
        "tls_cipher_suites",
        "tls_max_version",
        "tls_min_version",
        "unknown",
    ] {
        assert!(
            removed.parse::<ParamMeaning>().is_err(),
            "removed spelling `{removed}` must be rejected"
        );
    }
}

#[test]
fn primitive_and_clear_field_round_trip() {
    assert_eq!(Primitive::ALL.len(), 15);
    for &prim in Primitive::ALL {
        assert_eq!(prim.as_str().parse::<Primitive>().unwrap(), prim);
    }
    assert!("combiner".parse::<Primitive>().is_err());
    assert!("unknown".parse::<Primitive>().is_err());

    assert_eq!(ClearField::ALL.len(), 2);
    for &field in ClearField::ALL {
        assert_eq!(field.as_str().parse::<ClearField>().unwrap(), field);
    }
    assert!("none".parse::<ClearField>().is_err());
}

#[test]
fn implies_enforces_bare_canonical_grammar_and_registry_membership() {
    let valid = Implies::parse("hmac?hash=sha-256", "model.yaml", "/functions/mac/implies")
        .expect("valid implies");
    assert_eq!(valid.as_str(), "hmac?hash=sha-256");
    assert_eq!(valid.registry_id(), "hmac");
    assert_eq!(valid.calg().to_canonical(), "calg:hmac");
    assert_eq!(
        valid.params().get("hash"),
        Some(&qlens_core::ParamValue::String("sha-256".to_owned()))
    );

    let bare = Implies::parse("sha-256", "model.yaml", "/implies").expect("bare id");
    assert_eq!(bare.as_str(), "sha-256");

    let pset = Implies::parse("ml-dsa@ML-DSA-65", "model.yaml", "/implies").expect("param set");
    assert_eq!(pset.calg().parameter_set(), Some("ML-DSA-65"));

    for bad in [
        "",
        "none",
        "TLS",
        "calg:sha-256",
        "hmac?z=1&a=2",
        "hmac?hash=sha-256&hash=sha-512",
        "ml-dsa?parameter_set=ML-DSA-65",
    ] {
        let err = Implies::parse(bad, "models/test.yaml", "/functions/f/implies").unwrap_err();
        assert!(
            matches!(
                err,
                KbError::InvalidImplies { ref file, ref pointer, ref value }
                    if file == "models/test.yaml"
                        && pointer == "/functions/f/implies"
                        && value == bad
            ),
            "unexpected error for `{bad}`: {err}"
        );
    }

    let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kb");
    let kb = Kb::load_dir(&fixture_dir).expect("load real KB fixture");
    let registry: BTreeMap<String, _> = kb
        .algorithms()
        .iter()
        .map(|alg| (alg.id.to_ascii_lowercase(), alg))
        .collect();

    valid
        .validate_against_registry(&registry, "models/test.yaml", "/functions/mac/implies")
        .expect("hmac?hash=sha-256 exists in real fixture registry");

    let unknown_alg = Implies::parse("missing-alg", "models/test.yaml", "/implies").unwrap();
    assert!(matches!(
        unknown_alg.validate_against_registry(&registry, "models/test.yaml", "/implies"),
        Err(KbError::InvalidImplies { .. })
    ));

    let unknown_param =
        Implies::parse("hmac?nonexistent=1", "models/test.yaml", "/implies").unwrap();
    assert!(matches!(
        unknown_param.validate_against_registry(&registry, "models/test.yaml", "/implies"),
        Err(KbError::InvalidImplies { .. })
    ));
}

#[test]
fn schema_enums_match_rust_enums_and_all_properties_are_documented() {
    use qlens_core::Operation;
    use qlens_kb::KbFileKind;
    use serde_json::Value;

    let load_schema = |name: &str| -> Value {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("schema")
            .join(name);
        let raw = std::fs::read_to_string(&path).expect("read schema");
        serde_json::from_str(&raw).expect("parse schema JSON")
    };
    let as_strings = |val: &Value| -> Vec<String> {
        val.as_array()
            .expect("JSON enum array")
            .iter()
            .map(|item| item.as_str().expect("enum string").to_owned())
            .collect()
    };
    let assert_props_described = |root: &Value, name: &str| {
        fn walk(node: &Value, path: &str, schema_name: &str) {
            match node {
                Value::Object(map) => {
                    if let Some(Value::Object(props)) = map.get("properties") {
                        for (k, v) in props {
                            let has_desc = v
                                .get("description")
                                .and_then(Value::as_str)
                                .is_some_and(|d| !d.trim().is_empty());
                            assert!(has_desc, "{schema_name}: missing description at {path}.{k}");
                            walk(v, &format!("{path}.{k}"), schema_name);
                        }
                    }
                    for (k, v) in map {
                        if k != "properties" {
                            walk(v, &format!("{path}.{k}"), schema_name);
                        }
                    }
                }
                Value::Array(items) => {
                    for (idx, item) in items.iter().enumerate() {
                        walk(item, &format!("{path}[{idx}]"), schema_name);
                    }
                }
                _ => {}
            }
        }
        walk(root, "$", name);
    };

    let api = load_schema("api-model.schema.json");
    assert_eq!(
        as_strings(&api["$defs"]["operation"]["enum"]),
        Operation::ALL
            .iter()
            .map(|op| op.as_str().to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        as_strings(&api["$defs"]["callLifecycle"]["enum"]),
        CallLifecycle::ALL
            .iter()
            .map(|v| v.as_str().to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        as_strings(&api["$defs"]["paramMeaning"]["enum"]),
        ParamMeaning::ALL
            .iter()
            .map(|v| v.as_str().to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        as_strings(&api["$defs"]["clearField"]["enum"]),
        ClearField::ALL
            .iter()
            .map(|v| v.as_str().to_owned())
            .collect::<Vec<_>>()
    );
    assert_props_described(&api, "api-model.schema.json");

    let alg = load_schema("algorithm-registry.schema.json");
    assert_eq!(
        as_strings(&alg["items"]["properties"]["primitive"]["enum"]),
        Primitive::ALL
            .iter()
            .map(|v| v.as_str().to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        as_strings(&alg["items"]["properties"]["operations"]["items"]["enum"]),
        Operation::ALL
            .iter()
            .copied()
            .filter(|&op| op != Operation::Unknown)
            .map(|op| op.as_str().to_owned())
            .collect::<Vec<_>>()
    );
    assert_props_described(&alg, "algorithm-registry.schema.json");

    let alias = load_schema("alias-table.schema.json");
    assert_props_described(&alias, "alias-table.schema.json");

    let ecosystems = load_schema("ecosystems.schema.json");
    assert_props_described(&ecosystems, "ecosystems.schema.json");

    let manifest = load_schema("manifest.schema.json");
    assert_eq!(
        manifest["properties"]["files"]["items"]["properties"]["kind"]["pattern"].as_str(),
        Some(r"^[a-z][a-z0-9.-]*\.[a-z][a-z0-9-]*$")
    );
    for kind in KbFileKind::ALL
        .iter()
        .copied()
        .filter(|&k| k != KbFileKind::Manifest)
    {
        let id = kind.as_str();
        let (ns, name) = id.split_once('.').expect("namespaced kind");
        assert!(ns == "qlens" && !name.is_empty(), "invalid core kind {id}");
    }
    assert_props_described(&manifest, "manifest.schema.json");
}
