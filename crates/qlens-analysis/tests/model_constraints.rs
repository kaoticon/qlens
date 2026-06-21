// Breadcrumb: crates/qlens-analysis/tests/model_constraints.rs — Direct call semantics.
//! Model constraints distinguish operations from descriptors and failed attempts.

use qlens_analysis::{scan, Source};
use qlens_core::{ApiCallRole, ConfigurationDisposition, Operation};
use qlens_kb::Kb;
use qlens_qlg::{validate_document, Document};
use std::{path::Path, sync::OnceLock};

fn analyze(program: &str) -> Document {
    static KB: OnceLock<Kb> = OnceLock::new();
    let kb = KB.get_or_init(|| {
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap()
    });
    let doc = scan(&[Source::new("example.py", program.as_bytes())], kb).unwrap();
    assert!(validate_document(&doc).is_valid());
    doc
}

#[test]
fn only_a_proven_tag_comparison_reports_a_verification() {
    let doc = analyze(
        "import secrets\nimport hmac\n\
         secrets.compare_digest(other, expected)\n\
         tag = hmac.new(key, data, 'sha-256').digest()\n\
         secrets.compare_digest(expected, tag)\n",
    );
    assert_eq!(doc.facts.sites.len(), 4);
    assert_eq!(doc.facts.usages.len(), 2);
    let verified = doc
        .facts
        .usages
        .iter()
        .find(|u| u.operation == Operation::MacVerify)
        .unwrap();
    assert_eq!(
        doc.facts
            .sites
            .iter()
            .find(|s| s.id == verified.site)
            .unwrap()
            .range
            .start
            .line,
        5
    );
    assert_eq!(verified.algorithm.known().unwrap().registry_id(), "hmac");
}

#[test]
fn closed_selectors_distinguish_invalid_literals_from_runtime_inputs() {
    let doc = analyze(
        "from authlib.jose import OKPKey\n\
         OKPKey.generate_key('invalid')\n\
         OKPKey.generate_key('Ed25519')\n\
         OKPKey.generate_key(selection)\n",
    );
    assert_eq!(doc.facts.sites.len(), 3);
    assert_eq!(doc.facts.usages.len(), 2);
    let invalid = doc
        .facts
        .sites
        .iter()
        .find(|s| s.range.start.line == 2)
        .unwrap();
    assert_eq!(invalid.configurations.len(), 1);
    assert_eq!(
        invalid.configurations[0].disposition,
        ConfigurationDisposition::KnownInvalidAttempt
    );
    let algorithms = doc
        .facts
        .usages
        .iter()
        .filter_map(|u| u.algorithm.known())
        .collect::<Vec<_>>();
    assert_eq!(algorithms.len(), 1);
    assert_eq!(algorithms[0].registry_id(), "ed25519");
}

#[test]
fn shared_terminal_uses_the_direction_selected_by_configuration() {
    for (method, expected) in [
        ("decryptor", Operation::Decrypt),
        ("encryptor", Operation::Encrypt),
    ] {
        let doc = analyze(&format!(
            "from cryptography.hazmat.primitives.ciphers import Cipher\n\
             from cryptography.hazmat.primitives.ciphers.algorithms import AES\n\
             cipher = Cipher(AES(key), mode)\n\
             context = cipher.{method}()\n\
             result = context.update(data) + context.finalize()\n"
        ));
        assert_eq!(doc.facts.usages.len(), 1);
        let usage = &doc.facts.usages[0];
        assert_eq!(usage.operation, expected);
        assert_eq!(usage.algorithm.known().unwrap().registry_id(), "aes");
        assert_eq!(usage.call_sites.len(), 5);
        assert!(doc
            .facts
            .sites
            .iter()
            .all(|site| site.configurations.is_empty()));
        assert!(doc
            .facts
            .sites
            .iter()
            .any(|site| site.api_call.as_ref().unwrap().role == ApiCallRole::ParameterDescriptor));
    }
}

#[test]
fn helper_namespaces_do_not_hide_descriptor_return_consumers() {
    let kb =
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap();
    assert!(kb.has_static_owner_or_type("io"));
    assert!(!kb.has_direct_api_owner("io"));
    let input = br#"package main
import (
    "crypto"
    "io"
)
func digest(reader io.Reader) []byte {
    data, _ := io.ReadAll(reader)
    h := crypto.SHA256.New()
    h.Write(data)
    return h.Sum(nil)
}"#;
    let report = scan(&[Source::new("digest.go", input)], &kb).unwrap();
    assert!(
        !qlens_analysis::incomplete(&report),
        "{:?}",
        report.diagnostics
    );
    assert_eq!(report.facts.usages.len(), 1);
    let digest = &report.facts.usages[0];
    assert_eq!(digest.operation, Operation::Hash);
    assert_eq!(digest.call_sites.len(), 3);
    assert_eq!(digest.algorithm.known().unwrap().registry_id(), "sha-256");
}

#[test]
fn independent_contexts_keep_only_their_own_direction_and_updates() {
    let doc = analyze(
        "from cryptography.hazmat.primitives.ciphers import Cipher\n\
         from cryptography.hazmat.primitives.ciphers.algorithms import AES\n\
         cipher = Cipher(AES(key), mode)\n\
         enc = cipher.encryptor()\n\
         dec = cipher.decryptor()\n\
         enc.update(plain)\n\
         dec.update(ciphertext)\n\
         enc.finalize()\n\
         dec.finalize()\n",
    );
    assert_eq!(doc.facts.usages.len(), 2);
    for (expected, lines) in [
        (Operation::Encrypt, [3, 3, 4, 6, 8]),
        (Operation::Decrypt, [3, 3, 5, 7, 9]),
    ] {
        let usage = doc
            .facts
            .usages
            .iter()
            .find(|u| u.operation == expected)
            .unwrap();
        let members = usage
            .call_sites
            .iter()
            .map(|id| {
                doc.facts
                    .sites
                    .iter()
                    .find(|s| s.id == *id)
                    .unwrap()
                    .range
                    .start
                    .line
            })
            .collect::<Vec<_>>();
        assert_eq!(members, lines);
        assert_eq!(usage.algorithm.known().unwrap().registry_id(), "aes");
    }
    assert!(doc
        .facts
        .sites
        .iter()
        .all(|site| site.configurations.is_empty()));
}

#[test]
fn internal_dispatch_preserves_other_libraries_tests_and_external_callers() {
    let kb =
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap();
    let program = b"from cryptography.hazmat.primitives.ciphers import Cipher\n\
                    from cryptography.hazmat.primitives.ciphers.algorithms import AES\n\
                    import hashlib\n\
                    ctx = Cipher(AES(key), mode).encryptor()\n\
                    ctx.finalize()\n\
                    hashlib.sha256(data).digest()\n";
    for (file, internal) in [
        ("src/cryptography/engine.py", true),
        ("src/cryptography/hazmat/engine.py", true),
        ("src/cryptography/tests/engine.py", false),
        ("src/cryptography/test_engine.py", false),
        ("src/cryptography/examples/engine.py", false),
        ("src/cryptography_client/engine.py", false),
        ("src/client/engine.py", false),
    ] {
        let report = scan(&[Source::new(file, program)], &kb).unwrap();
        let operations = &report.facts.usages;
        assert_eq!(operations.len(), if internal { 1 } else { 2 }, "{file}");
        assert!(operations
            .iter()
            .any(|usage| usage.operation == Operation::Hash));
        assert_eq!(
            operations
                .iter()
                .any(|usage| usage.operation == Operation::Encrypt),
            !internal,
            "{file}"
        );
        assert_eq!(
            report.facts.sites.len(),
            if internal { 2 } else { 6 },
            "{file}"
        );
        assert!(
            !qlens_analysis::incomplete(&report),
            "{file}: {:?}",
            report.diagnostics
        );
    }

    // A matching package never exempts an unrelated unmodeled member.
    let unknown = scan(
        &[Source::new(
            "src/cryptography/engine.py",
            b"import hashlib\nhashlib.sha512(data).digest()\n",
        )],
        &kb,
    )
    .unwrap();
    assert!(qlens_analysis::incomplete(&unknown));
}

fn python_model_kb(model_file: &str, models: &str) -> Kb {
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let fixture_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb");
    let dir = std::env::temp_dir().join(format!(
        "qlens-analysis-{model_file}-test-{}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let dir = TempDir(dir);
    std::fs::create_dir_all(dir.0.join("algorithms")).unwrap();
    std::fs::create_dir_all(dir.0.join("models/python")).unwrap();
    std::fs::copy(
        fixture_root.join("algorithms/families.yaml"),
        dir.0.join("algorithms/families.yaml"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("manifest.yaml"),
        format!("kb_version: 1.0.0\nschema_version: 1\nmin_schema_version: 1\ncreated: '2026-06-19T00:00:00Z'\nfiles:\n- algorithms/families.yaml\n- models/python/{model_file}\n"),
    )
    .unwrap();
    std::fs::write(dir.0.join("models/python").join(model_file), models).unwrap();
    Kb::load_dir(&dir.0).unwrap()
}

const ALIAS_MODELS: &str = r#"- model: example-alpha
  required_module: alpha_pkg
  module_aliases:
    beta_pkg: alpha_pkg
    alpha_pkg.legacy: alpha_pkg.modern
    shared_alias: alpha_pkg
  library:
    ecosystem: python
    purl: pkg:pypi/alpha-example
  maturity: stable
  functions:
    alpha_pkg.mac.compute:
      symbols:
      - alpha_pkg.mac.compute
      operation: mac
      implies: hmac
      lifecycle: one_shot
      params:
      - index: 0
        keyword: key
        meaning: key
      - index: 1
        keyword: data
        meaning: data_in
      - index: 2
        keyword: hashmod
        meaning: hash
        optional: true
    alpha_pkg.hash.digest_fn:
      symbols:
      - alpha_pkg.hash.digest_fn
      operation: hash
      implies: sha-256
      lifecycle: factory
    alpha_pkg.modern.hash_fn:
      symbols:
      - alpha_pkg.modern.hash_fn
      operation: hash
      implies: sha-1
      lifecycle: factory
- model: example-gamma
  required_module: gamma_pkg
  module_aliases:
    shared_alias: gamma_pkg
  library:
    ecosystem: python
    purl: pkg:pypi/gamma-example
  maturity: stable
  functions:
    gamma_pkg.sub.gamma_fn:
      symbols:
      - gamma_pkg.sub.gamma_fn
      operation: hash
      implies: sha-256
      lifecycle: factory
"#;

#[test]
fn python_module_aliases_resolve_imports_arguments_and_conflicts_without_leakage() {
    let kb = python_model_kb("alias_models.yaml", ALIAS_MODELS);
    let program = br#"from beta_pkg.mac import compute
from beta_pkg.mac import compute as mac_alias
from beta_pkg import mac
import beta_pkg.mac as mac_mod
from beta_pkg.hash import digest_fn
from alpha_pkg.legacy import hash_fn
from shared_alias.sub import gamma_fn

def positive(key, data):
    compute(key, data, digest_fn)
    mac_alias(key, data)
    mac.compute(key, data)
    mac_mod.compute(key, data)
    hash_fn()
    gamma_fn()
"#;
    let report = scan(&[Source::new("positive.py", program)], &kb).unwrap();
    assert!(validate_document(&report).is_valid());
    let mut callees: Vec<&str> = report
        .facts
        .sites
        .iter()
        .filter_map(|site| site.api_call.as_ref()?.resolution.callee())
        .collect();
    callees.sort_unstable();
    assert_eq!(
        callees,
        [
            "alpha_pkg.mac.compute",
            "alpha_pkg.mac.compute",
            "alpha_pkg.mac.compute",
            "alpha_pkg.mac.compute",
            "alpha_pkg.modern.hash_fn",
            "gamma_pkg.sub.gamma_fn",
        ]
    );
    let mac_with_hash = report
        .facts
        .sites
        .iter()
        .filter_map(|site| site.api_call.as_ref())
        .find(|call| {
            call.resolution.callee() == Some("alpha_pkg.mac.compute")
                && call
                    .arguments
                    .contains_key(&qlens_core::ParamRole::from(qlens_kb::ParamMeaning::Hash))
        })
        .expect("compute call with hash argument");
    let hash_arg = mac_with_hash
        .arguments
        .get(&qlens_core::ParamRole::from(qlens_kb::ParamMeaning::Hash))
        .unwrap();
    assert_eq!(
        hash_arg.known(),
        Some(&qlens_core::ParamValue::String("sha-256".to_owned()))
    );

    // Non-matching prefixes, cross-model alias leakage, and unimported calls must not resolve.
    let negative = br#"from beta_pkg_other.mac import compute
from beta_pkg.sub import gamma_fn
from alpha_pkg.legacy_other import hash_fn

def neg(key, data):
    compute(key, data)
    gamma_fn()
    hash_fn()
"#;
    let neg_report = scan(&[Source::new("negative.py", negative)], &kb).unwrap();
    assert!(
        neg_report.facts.sites.is_empty(),
        "unexpected matches: {:?}",
        neg_report.facts.sites
    );
    assert!(
        neg_report.facts.usages.is_empty(),
        "unexpected usages: {:?}",
        neg_report.facts.usages
    );

    // An aliased module owner still flags unmodeled members.
    let unmodeled = br#"from beta_pkg import mac
mac.missing()
"#;
    let unmodeled_report = scan(&[Source::new("unmodeled.py", unmodeled)], &kb).unwrap();
    assert!(qlens_analysis::incomplete(&unmodeled_report));
    assert!(unmodeled_report.facts.usages.is_empty());

    // Unimported calls must not resolve.
    let unimported = b"compute(b'k', b'd')\n";
    let unimported_report = scan(&[Source::new("unimported.py", unimported)], &kb).unwrap();
    assert!(unimported_report.facts.sites.is_empty());

    // Both alpha_pkg and gamma_pkg declare shared_alias; verify each resolves strictly to its own
    // owning model.
    let matching_shared = br#"from shared_alias.hash import digest_fn
digest_fn()
"#;
    let shared_ok = scan(&[Source::new("shared_ok.py", matching_shared)], &kb).unwrap();
    assert_eq!(shared_ok.facts.sites.len(), 1);
    assert_eq!(
        shared_ok.facts.sites[0]
            .api_call
            .as_ref()
            .and_then(|c| c.resolution.callee()),
        Some("alpha_pkg.hash.digest_fn")
    );
}

const DESCRIPTOR_MODELS: &str = r#"- model: example-descriptors
  library:
    ecosystem: python
    purl: pkg:pypi/alpha-descriptors
  maturity: stable
  types:
    alpha_pkg.Container:
      default_lifecycle: parameter_descriptor
      factory:
      - symbol: alpha_pkg.NewContainer
        lifecycle: factory
      methods:
        Load:
          symbols:
          - alpha_pkg.Container.Load
          lifecycle: one_shot
          operation: key_load
          params:
          - index: 0
            meaning: data_in
        Option:
          symbols:
          - alpha_pkg.Container.Option
    alpha_pkg.ImpliedContainer:
      default_lifecycle: parameter_descriptor
      implies: sha-256
      factory:
      - symbol: alpha_pkg.NewImpliedContainer
        lifecycle: factory
  functions:
    alpha_pkg.OptionDesc:
      symbols:
      - alpha_pkg.OptionDesc
      lifecycle: parameter_descriptor
      implies: sha-256
    alpha_pkg.Consume:
      symbols:
      - alpha_pkg.Consume
      lifecycle: one_shot
      operation: hash
      params:
      - index: 0
        kind: descriptor_object
        meaning: algorithm
"#;

/// Verifies that `default_lifecycle: parameter_descriptor` preserves explicit factory and
/// method lifecycles, omits standalone configurations for pure descriptors and pure descriptor
/// factories, retains descriptor-to-consumer links, preserves configurations for factories with
/// algorithm semantics, and reconciles cleanly with no conflicts.
#[test]
fn parameter_descriptor_defaults_honor_explicit_lifecycles_and_omit_standalone_configs() {
    let kb = python_model_kb("descriptor_models.yaml", DESCRIPTOR_MODELS);

    // Unconsumed pure factory, inherited descriptor method, and standalone descriptor emit zero
    // configurations while retaining their accurate API call roles.
    let unconsumed_src = br#"from alpha_pkg import NewContainer, OptionDesc
item = NewContainer()
item.Option()
OptionDesc()
"#;
    let unconsumed = scan(&[Source::new("unconsumed.py", unconsumed_src)], &kb).unwrap();
    assert!(validate_document(&unconsumed).is_valid());
    assert!(unconsumed.facts.usages.is_empty());
    assert!(unconsumed
        .facts
        .sites
        .iter()
        .all(|site| site.configurations.is_empty()));
    let mut roles: Vec<_> = unconsumed
        .facts
        .sites
        .iter()
        .map(|site| {
            let call = site.api_call.as_ref().unwrap();
            (call.resolution.callee().unwrap(), call.role)
        })
        .collect();
    roles.sort_by_key(|(callee, _)| *callee);
    assert_eq!(
        roles,
        [
            (
                "alpha_pkg.Container.Option",
                ApiCallRole::ParameterDescriptor
            ),
            ("alpha_pkg.NewContainer", ApiCallRole::Factory),
            ("alpha_pkg.OptionDesc", ApiCallRole::ParameterDescriptor),
        ]
    );

    // Explicit `one_shot` (`key_load`) method on a descriptor-default type still emits a usage
    // linked to its explicit factory call, with zero standalone configurations.
    let loaded_src = br#"from alpha_pkg import NewContainer
item = NewContainer()
item.Load(payload)
"#;
    let loaded = scan(&[Source::new("loaded.py", loaded_src)], &kb).unwrap();
    assert!(validate_document(&loaded).is_valid());
    assert!(loaded
        .facts
        .sites
        .iter()
        .all(|site| site.configurations.is_empty()));
    assert_eq!(loaded.facts.usages.len(), 1);
    let usage = &loaded.facts.usages[0];
    assert_eq!(usage.operation, Operation::KeyLoad);
    assert_eq!(usage.call_sites.len(), 2);
    let load_site = loaded
        .facts
        .sites
        .iter()
        .find(|s| s.id == usage.site)
        .unwrap();
    assert_eq!(
        load_site.api_call.as_ref().unwrap().role,
        ApiCallRole::OneShot
    );
    let new_site = loaded
        .facts
        .sites
        .iter()
        .find(|s| s.id != usage.site)
        .unwrap();
    assert_eq!(
        new_site.api_call.as_ref().unwrap().role,
        ApiCallRole::Factory
    );

    // Descriptor algorithm and site links survive into downstream consumers without leaving
    // standalone configurations.
    let linked_src = br#"from alpha_pkg import OptionDesc, Consume
Consume(OptionDesc())
"#;
    let linked = scan(&[Source::new("linked.py", linked_src)], &kb).unwrap();
    assert!(validate_document(&linked).is_valid());
    assert!(linked
        .facts
        .sites
        .iter()
        .all(|site| site.configurations.is_empty()));
    assert_eq!(linked.facts.usages.len(), 1);
    let linked_usage = &linked.facts.usages[0];
    assert_eq!(linked_usage.operation, Operation::Hash);
    assert_eq!(
        linked_usage.algorithm.known().unwrap().registry_id(),
        "sha-256"
    );
    assert_eq!(linked_usage.call_sites.len(), 2);

    // A factory on a descriptor-default type that still implies an algorithm retains its
    // standalone configuration when unconsumed.
    let implied_src = br#"from alpha_pkg import NewImpliedContainer
NewImpliedContainer()
"#;
    let implied = scan(&[Source::new("implied.py", implied_src)], &kb).unwrap();
    assert!(validate_document(&implied).is_valid());
    assert_eq!(implied.facts.sites.len(), 1);
    assert_eq!(
        implied.facts.sites[0].api_call.as_ref().unwrap().role,
        ApiCallRole::Factory
    );
    assert_eq!(implied.facts.sites[0].configurations.len(), 1);

    assert_descriptor_reconciliation(&kb, loaded_src, &loaded);
}

fn assert_descriptor_reconciliation(kb: &Kb, loaded_src: &[u8], loaded: &Document) {
    use qlens_analysis::decision::reconcile;
    use qlens_analysis::direct::{collect, Frontends};
    use qlens_analysis::engine::{application_component, FactBatch};
    use qlens_analysis::site_emit::SourceLineIndex;
    use qlens_core::RepoPath;
    use qlens_qlg::FactGraph;
    use std::collections::BTreeMap;

    // Reconciling a workspace that omits unconsumed descriptor configurations while retaining
    // call records and the `key_load` usage produces zero conflicts and passes graph checks.
    let (module, errors) = Frontends::new(kb)
        .lower(&RepoPath::new("reconcile.py").unwrap(), loaded_src)
        .unwrap();
    assert!(!errors);
    let direct = collect(
        kb,
        &module,
        application_component(".").id,
        &SourceLineIndex::from_bytes(loaded_src).unwrap(),
    )
    .unwrap();
    let mut batch = FactBatch::default();
    let report = reconcile([&direct], &mut batch, kb, &BTreeMap::new()).unwrap();
    assert!(!report.unresolved());
    assert!(batch
        .sites
        .values()
        .all(|site| site.configurations.is_empty()));
    assert_eq!(batch.usages.len(), 1);
    let mut graph = FactGraph::new();
    graph.insert_component(application_component(".")).unwrap();
    assert!(batch.insert(&mut graph).is_empty());
    assert!(graph.check_references().is_empty());
    let mut doc = Document::from_graph(&graph, loaded.header.clone()).unwrap();
    report.attach(&mut doc).unwrap();
    assert!(validate_document(&doc).is_valid());
}
