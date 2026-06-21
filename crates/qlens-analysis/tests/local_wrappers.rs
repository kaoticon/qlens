// Breadcrumb: crates/qlens-analysis/tests/local_wrappers.rs — Source-linked invocation evidence.
//! Local helper attribution retains the underlying operation and lexical origin.

use qlens_analysis::{scan, Source};
use qlens_core::DetailValue;
use qlens_kb::Kb;
use std::path::Path;

fn recorded(span: &DetailValue, source: &str) -> String {
    let DetailValue::Array(range) = span else {
        panic!("expected a byte range")
    };
    assert_eq!(range.len(), 2);
    let start = usize::try_from(range[0].as_u64().unwrap()).unwrap();
    let end = usize::try_from(range[1].as_u64().unwrap()).unwrap();
    source[start..end].to_owned()
}

#[test]
fn local_argument_origin_and_two_callers_survive_without_fabricating_providers() {
    let kb =
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap();
    let source = "function hash(data) { return crypto.subtle.digest('SHA-256', data); }\n\
                  hash(one); hash(two);\n\
                  function shadow(hash) { return hash(other); }";
    let report = scan(&[Source::new("hash.js", source.as_bytes())], &kb).unwrap();
    assert_eq!(report.facts.sites.len(), 1);
    assert_eq!(report.facts.usages.len(), 1);
    let proof = report
        .facts
        .evidence
        .iter()
        .find_map(|ev| ev.detail.get("local_wrappers"))
        .unwrap();
    let DetailValue::Array(chain) = proof else {
        panic!("wrapper list")
    };
    assert_eq!(chain.len(), 1);
    let DetailValue::Object(wrapper) = &chain[0] else {
        panic!("wrapper object")
    };
    assert_eq!(recorded(&wrapper["declaration"], source), "hash");
    let DetailValue::Array(callers) = &wrapper["callers"] else {
        panic!("callers")
    };
    assert_eq!(
        callers
            .iter()
            .map(|v| recorded(v, source))
            .collect::<Vec<_>>(),
        ["hash(one)", "hash(two)"]
    );
    let DetailValue::Array(arguments) = &wrapper["arguments"] else {
        panic!("arguments")
    };
    let DetailValue::Object(forwarded) = &arguments[1] else {
        panic!("argument")
    };
    assert_eq!(forwarded["parameter"].as_u64(), Some(0));
    assert_eq!(recorded(&forwarded["expression"], source), "data");
}

#[test]
fn a_receiver_needs_a_consistent_normal_return_path() {
    let kb =
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap();
    let source = "function helper() { return globalThis.crypto.subtle; }\n\
                  function use(data) { const crypto = helper(); return crypto.digest('SHA-256', data); }";
    let report = scan(&[Source::new("use.js", source.as_bytes())], &kb).unwrap();
    assert_eq!(report.facts.usages.len(), 1);
    let origin = report
        .facts
        .evidence
        .iter()
        .find_map(|ev| ev.detail.get("receiver_declaration"))
        .unwrap();
    assert_eq!(recorded(origin, source), "helper");

    let conflict = source.replace(
        "return globalThis",
        "if (flag) return other; return globalThis",
    );
    let report = scan(&[Source::new("use.js", conflict.as_bytes())], &kb).unwrap();
    assert!(report.facts.sites.is_empty());
}

#[test]
fn detached_export_requires_an_unshadowed_loader_and_a_matching_value() {
    use qlens_core::{ClassifiedFile, FileKind, Origin, RepoPath, Symbols};
    use qlens_frontend_js::JsFrontend;
    use qlens_ir::{CallTarget, Inst};

    let kb =
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap();
    let frontend = JsFrontend::with_kb(&kb);
    let calls = |file: &str, src: &str| {
        let bytes = src.as_bytes();
        let input = ClassifiedFile::new(
            RepoPath::new(file).unwrap(),
            FileKind::JavaScript,
            Origin::FirstParty,
            bytes,
        );
        let (module, errors) = frontend
            .lower_with_status(&input, bytes, &Symbols::new())
            .unwrap();
        assert!(!errors);
        module
            .functions
            .iter()
            .flat_map(|f| f.values.iter())
            .filter(|value| {
                let Inst::Call {
                    target: CallTarget::Static(path),
                    ..
                } = &value.inst
                else {
                    return false;
                };
                matches!(
                    path.as_str(),
                    "crypto.createHash" | "node:crypto.createHash"
                )
            })
            .count()
    };
    let load = "const obtain=(fallback=>typeof require==='function'?require:fallback)(other);";
    let invoke = "(0,tools.createHash)('sha256');";
    let valid = format!("{load} const tools=obtain('crypto'); {invoke}");
    assert_eq!(calls("lib.cjs", &valid), 1);
    assert_eq!(calls("lib.mjs", &valid), 0);
    let nested =
        format!("(()=>{{{load} const tools=obtain('crypto'); function process(){{{invoke}}}}})();");
    assert_eq!(calls("lib.cjs", &nested), 1);
    for invalid in [
        format!("function use(require){{ {valid} }}"),
        format!("{load} const tools=obtain('./crypto'); {invoke}"),
        format!("{load} const tools=obtain(name); {invoke}"),
        format!("{load} let tools=obtain('crypto'); tools=other; {invoke}"),
        format!("{load} const tools=obtain('crypto'); function process(tools){{{invoke}}}"),
        format!("function run(obtain){{const tools=obtain('crypto');{invoke}}}"),
        format!("class crypto {{}} const tools=new crypto(); {invoke}"),
        format!("const tools={{createHash:custom}}; {invoke}"),
        format!("const tools=unknown('crypto'); {invoke}"),
        format!("const tools=require('unrelated'); {invoke}"),
    ] {
        assert_eq!(calls("lib.cjs", &invalid), 0, "{invalid}");
    }
}
