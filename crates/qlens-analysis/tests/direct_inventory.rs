// Breadcrumb: crates/qlens-analysis/tests/direct_inventory.rs — End-to-end local inventory and evidence tests against reviewed models.
//! End-to-end local inventory and evidence against a small, independently
//! loadable selection of reviewed models. Each model cites its source cases.

use qlens_analysis::{incomplete, scan, Source};
use qlens_core::{ApiCallCoverageStatus, ApiCallRole, Operation};
use qlens_kb::Kb;
use qlens_qlg::{validate_document, write_json, Document};
use std::path::Path;
use std::sync::OnceLock;

fn catalog() -> &'static Kb {
    static CATALOG: OnceLock<Kb> = OnceLock::new();
    CATALOG.get_or_init(|| {
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap()
    })
}

fn inventory(doc: &Document) -> &qlens_core::ApiCallInventory {
    doc.header
        .scope
        .as_ref()
        .unwrap()
        .api_call_inventory
        .as_ref()
        .unwrap()
}

#[test]
fn examples_preserve_span_algorithm_and_model_evidence() {
    let mut files = vec![
        Source::new(
            "checksum.go",
            include_bytes!("fixtures/checksums/checksum.go"),
        ),
        Source::new(
            "checksum.py",
            include_bytes!("fixtures/checksums/checksum.py"),
        ),
        Source::new(
            "checksum.js",
            include_bytes!("fixtures/checksums/checksum.js"),
        ),
        Source::new(
            "checksum.ts",
            include_bytes!("fixtures/checksums/checksum.ts"),
        ),
    ];
    let doc = scan(&files, catalog()).unwrap();
    assert!(!incomplete(&doc), "{:?}", doc.diagnostics);
    assert!(validate_document(&doc).is_valid());
    assert_eq!(inventory(&doc).operations, 4);
    assert_eq!(inventory(&doc).call_sites, 9);
    assert_eq!(inventory(&doc).configurations, 0);
    assert_eq!(
        doc.header.scope.as_ref().unwrap().languages,
        ["go", "javascript", "python", "typescript"]
    );
    for usage in &doc.facts.usages {
        let site = doc.facts.sites.iter().find(|s| s.id == usage.site).unwrap();
        let bytes = site.bytes.unwrap();
        assert!(bytes.end > bytes.start);
        assert_eq!(usage.operation, Operation::Hash);
        let expected = if site.file.as_str() == "checksum.py" {
            "sha-1"
        } else {
            "sha-256"
        };
        assert_eq!(usage.algorithm.known().unwrap().registry_id(), expected);
        assert!(usage.call_sites.contains(&usage.site));
        for id in &usage.call_sites {
            let matched = doc
                .facts
                .evidence
                .iter()
                .find(|e| e.site == Some(*id))
                .unwrap();
            assert!(usage.evidence.contains(&matched.id));
            assert_eq!(matched.model.as_ref().unwrap().version, catalog().version());
        }
    }
    files.reverse();
    let reordered = scan(&files, catalog()).unwrap();
    assert_eq!(doc.header.id, reordered.header.id);
    assert_eq!(doc.facts, reordered.facts);
    doc.into_graph().unwrap();
}

#[test]
fn javascript_and_typescript_preserve_complete_call_ranges() {
    let files = [
        Source::new(
            "checksum.js",
            include_bytes!("fixtures/checksums/checksum.js"),
        ),
        Source::new(
            "checksum.ts",
            include_bytes!("fixtures/checksums/checksum.ts"),
        ),
    ];
    let doc = scan(&files, catalog()).unwrap();
    let mut ranges = doc
        .facts
        .sites
        .iter()
        .map(|site| {
            let bytes = site.bytes.unwrap();
            let start = site.range.start;
            let end = site.range.end;
            (
                site.file.as_str(),
                bytes.start,
                bytes.end,
                start.line,
                start.column,
                end.line,
                end.column,
            )
        })
        .collect::<Vec<_>>();
    ranges.sort_unstable();
    assert_eq!(
        ranges,
        [
            ("checksum.js", 75, 102, 4, 10, 4, 37),
            ("checksum.js", 75, 115, 4, 10, 4, 50),
            ("checksum.js", 75, 129, 4, 10, 4, 64),
            ("checksum.ts", 105, 125, 4, 10, 4, 30),
            ("checksum.ts", 105, 138, 4, 10, 4, 43),
            ("checksum.ts", 105, 152, 4, 10, 4, 57),
        ]
    );
}

#[test]
fn factory_without_a_terminal_is_configuration_only() {
    let input = b"import hashlib as h\nctx = h.sha256(b'private-content')\n";
    let doc = scan(&[Source::new("src/hash.py", input)], catalog()).unwrap();
    assert_eq!(inventory(&doc).configurations, 1);
    assert_eq!(inventory(&doc).operations, 0);
    let site = &doc.facts.sites[0];
    assert_eq!(site.range.start.line, 2);
    assert_eq!(site.range.start.column, 7);
    assert_eq!(site.api_call.as_ref().unwrap().role, ApiCallRole::Factory);
    let span = site.bytes.unwrap();
    assert_eq!(
        &input[span.start as usize..span.end as usize],
        b"h.sha256(b'private-content')"
    );
    let mut bytes = Vec::new();
    write_json(&doc, &mut bytes).unwrap();
    assert!(!String::from_utf8(bytes)
        .unwrap()
        .contains("private-content"));
}

#[test]
fn shadowed_bindings_do_not_borrow_a_model_from_imports() {
    let files = [
        Source::new("example.py", b"import hashlib\ndef call(hashlib):\n    return hashlib.sha1(data).digest()\n"),
        Source::new("example.go", b"package example\nimport \"crypto/sha256\"\nfunc f(sha256 T) { sha256.Sum256(buf) }\n"),
        Source::new("example.js", b"import crypto from 'node:crypto'; function f(crypto) { crypto.createHash('sha256').digest() }"),
        Source::new("example.ts", b"function f(crypto: any) { return crypto.subtle.digest('SHA-256', data) }"),
    ];
    let doc = scan(&files, catalog()).unwrap();
    assert!(!incomplete(&doc), "{:?}", doc.diagnostics);
    assert!(doc.facts.sites.is_empty());
    assert!(doc.facts.usages.is_empty());
}

#[test]
fn dynamic_algorithm_stays_unresolved_and_invalid_arity_cannot_emit_an_operation() {
    let files = [
        Source::new(
            "example.ts",
            b"const result = crypto.subtle.digest(selected, input);",
        ),
        Source::new(
            "example.go",
            b"package example\nimport \"crypto/sha256\"\nfunc f() { sha256.Sum256() }\n",
        ),
    ];
    let doc = scan(&files, catalog()).unwrap();
    assert!(incomplete(&doc));
    assert_eq!(doc.facts.usages.len(), 1);
    assert!(doc.facts.usages[0].algorithm.is_unresolved());
    assert_eq!(doc.diagnostics.len(), 2);
}

#[test]
fn missing_or_invalid_input_cannot_report_complete_coverage() {
    for files in [
        vec![],
        vec![Source::new("example.cpp", b"int main() {}")],
        vec![Source::new("example.js", &[255])],
    ] {
        let doc = scan(&files, catalog()).unwrap();
        assert!(incomplete(&doc));
        assert_eq!(inventory(&doc).status, ApiCallCoverageStatus::NotCollected);
        assert!(!inventory(&doc).collected);
        assert_eq!(doc.diagnostics.len(), 1);
    }
    let files = [
        Source::new("example.py", b"pass\n"),
        Source::new("broken.js", b"function ( {"),
    ];
    let doc = scan(&files, catalog()).unwrap();
    assert!(incomplete(&doc));
    assert_eq!(inventory(&doc).status, ApiCallCoverageStatus::Partial);
    assert_eq!(
        doc.diagnostics[0].file.as_ref().unwrap().as_str(),
        "broken.js"
    );
    assert!(scan(&[files[0].clone(), files[0].clone()], catalog()).is_err());
}

#[test]
fn imported_constructor_parameters_require_a_lexical_binding() {
    let imported = b"import hmac\nimport hashlib as algorithms\nresult = hmac.new(private, msg, digestmod=algorithms.sha256).digest()\n";
    let unbound =
        b"import hmac\nresult = hmac.new(private, msg, digestmod=hashlib.sha256).digest()\n";
    let hash = qlens_core::ParamRole::new(qlens_core::ParamRole::HASH).unwrap();
    let report = scan(&[Source::new("example.py", imported)], catalog()).unwrap();
    assert!(!incomplete(&report), "{:?}", report.diagnostics);
    assert_eq!(report.facts.usages.len(), 1);
    assert_eq!(
        report.facts.usages[0].params[&hash].known(),
        Some(&qlens_core::ParamValue::String("sha-256".into()))
    );
    let missing = scan(&[Source::new("example.py", unbound)], catalog()).unwrap();
    assert!(incomplete(&missing));
    assert!(missing.facts.usages[0].params[&hash].is_unresolved());

    let (lowered, recovered) = qlens_analysis::direct::Frontends::new(catalog())
        .lower(&qlens_core::RepoPath::new("example.py").unwrap(), imported)
        .unwrap();
    assert!(!recovered);
    let digestmod_inst = lowered
        .functions
        .iter()
        .find_map(|f| {
            f.values.iter().find_map(|v| match &v.inst {
                qlens_ir::Inst::Call { kwargs, .. } => kwargs
                    .iter()
                    .find(|(k, _)| k == "digestmod")
                    .map(|(_, val)| &f.values[*val].inst),
                _ => None,
            })
        })
        .unwrap();
    assert_eq!(
        digestmod_inst,
        &qlens_ir::Inst::GlobalRef(qlens_ir::GlobalTarget::Symbol(qlens_ir::SymbolPath::new(
            "hashlib.sha256"
        )))
    );

    let aliased_shadowed_canonical = b"import hmac\nimport hashlib as algorithms\ndef run(hashlib, private, msg):\n    return hmac.new(private, msg, digestmod=algorithms.sha256).digest()\n";
    let ok_shadow = scan(
        &[Source::new("alias_ok.py", aliased_shadowed_canonical)],
        catalog(),
    )
    .unwrap();
    assert!(!incomplete(&ok_shadow), "{:?}", ok_shadow.diagnostics);
    assert_eq!(
        ok_shadow.facts.usages[0].params[&hash].known(),
        Some(&qlens_core::ParamValue::String("sha-256".into()))
    );

    let aliased_shadowed_local = b"import hmac\nimport hashlib as algorithms\ndef run(algorithms, private, msg):\n    return hmac.new(private, msg, digestmod=algorithms.sha256).digest()\n";
    let blocked = scan(
        &[Source::new("alias_shadowed.py", aliased_shadowed_local)],
        catalog(),
    )
    .unwrap();
    assert!(incomplete(&blocked));
    assert!(blocked.facts.usages[0].params[&hash].is_unresolved());
}

#[test]
fn an_unmodeled_member_of_a_known_api_is_unevaluated() {
    let input = b"import hashlib as alg\nresult = alg.sha512(data).digest()\n";
    let report = scan(&[Source::new("example.py", input)], catalog()).unwrap();
    assert!(incomplete(&report));
    assert!(report.facts.usages.is_empty());
    assert_eq!(report.diagnostics[0].code, "unresolved");
}

#[test]
fn python_multi_target_callable_candidates_stay_unknown_without_guessing() {
    use qlens_core::{ComponentId, RepoPath, Span, Symbols};
    use qlens_ir::{
        CallTarget, FunctionBuilder, Import, Inst, Language, Module, SymbolPath, Terminator,
    };

    let src = b"import hashlib\ndef run(cond):\n    ctor = hashlib.sha1 if cond else hashlib.sha256\n    return ctor()\n";
    let lines = qlens_analysis::site_emit::SourceLineIndex::from_bytes(src).unwrap();
    let repo_path = RepoPath::new("multi.py").unwrap();
    let symbols = Symbols::new();
    let file_sym = symbols.intern("multi.py");
    let full_span = Span {
        file: file_sym,
        byte_start: 0,
        byte_end: src.len() as u32,
    };
    let call_start = src
        .windows(b"ctor()".len())
        .position(|w| w == b"ctor()")
        .unwrap() as u32;
    let call_span = Span {
        file: file_sym,
        byte_start: call_start,
        byte_end: call_start + 6,
    };

    for (candidates, expected) in [
        (
            vec!["hashlib.sha1".to_owned(), "hashlib.sha256".to_owned()],
            vec![
                "python-stdlib-hashlib:hashlib.sha1".to_owned(),
                "python-stdlib-hashlib:hashlib.sha256".to_owned(),
            ],
        ),
        (
            vec!["hashlib.sha256".to_owned(), "hashlib.sha512".to_owned()],
            vec![
                "hashlib.sha512".to_owned(),
                "python-stdlib-hashlib:hashlib.sha256".to_owned(),
            ],
        ),
    ] {
        let mut module = Module::new(repo_path.clone(), Language::Python);
        module.imports.push(Import {
            path: SymbolPath::new("hashlib"),
            alias: None,
            is_wildcard: false,
            span: Span {
                file: file_sym,
                byte_start: 0,
                byte_end: 14,
            },
        });
        let mut builder = FunctionBuilder::new("run", full_span);
        let entry = builder.new_block();
        builder.switch_to(entry);
        let res = builder.emit(
            Inst::Call {
                target: CallTarget::Candidates(
                    candidates.into_iter().map(SymbolPath::new).collect(),
                ),
                recv: None,
                args: Vec::new(),
                kwargs: Vec::new(),
            },
            call_span,
        );
        builder.terminate(Terminator::Return(Some(res)));
        builder.seal_block(entry);
        module.functions.push(builder.finish().unwrap());

        let direct = qlens_analysis::direct::collect(
            catalog(),
            &module,
            ComponentId::derive_root("multi-test"),
            &lines,
        )
        .unwrap();
        assert!(direct.facts().usages.is_empty());
        assert!(direct.issues().contains("Multiple candidate models"));
        assert_eq!(direct.facts().sites.len(), 1);
        let api_call = direct
            .facts()
            .sites
            .values()
            .next()
            .unwrap()
            .api_call
            .as_ref()
            .unwrap();
        assert_eq!(api_call.role, ApiCallRole::Unknown);
        assert_eq!(api_call.resolution.candidates(), expected.as_slice());
    }
}

/// Verifies end-to-end Go import-path attribution when a third-party import shares its short
/// package name with a colliding unqualified alias, and ensures unmodeled imports do not borrow
/// the colliding model.
#[test]
fn go_full_import_path_prevents_colliding_short_package_misattribution() {
    let unique = format!(
        "qlens-go-import-path-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos()
    );
    let kb_dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(kb_dir.join("models/go")).unwrap();
    std::fs::write(
        kb_dir.join("models/go/base.yaml"),
        r#"model: go-base-pkg
library:
  ecosystem: go
  purl: pkg:golang/base/pkg
maturity: stable
functions:
  base/pkg.Func:
    symbols:
      - base/pkg.Func
      - pkg.Func
    operation: verify
"#,
    )
    .unwrap();
    std::fs::write(
        kb_dir.join("models/go/vendor.yaml"),
        r#"model: go-vendor-pkg
library:
  ecosystem: go
  purl: pkg:golang/example.com/vendor
maturity: stable
functions:
  example.com/vendor/pkg.Func:
    symbols:
      - example.com/vendor/pkg.Func
    operation: verify
"#,
    )
    .unwrap();
    std::fs::write(
        kb_dir.join("manifest.yaml"),
        r#"kb_version: 1.0.0
schema_version: 1
min_schema_version: 1
created: '2026-06-19T00:00:00Z'
files:
  - models/go/base.yaml
  - models/go/vendor.yaml
"#,
    )
    .unwrap();
    let loaded = Kb::load_dir(&kb_dir);
    let _ = std::fs::remove_dir_all(&kb_dir);
    let kb = loaded.expect("load synthetic Go KB");

    let vendor_src = b"package demo\nimport \"example.com/vendor/pkg\"\nfunc f() { pkg.Func() }\n";
    let vendor_doc = scan(&[Source::new("vendor.go", vendor_src)], &kb).unwrap();
    assert_eq!(vendor_doc.facts.sites.len(), 1);
    let vendor_call = vendor_doc.facts.sites[0].api_call.as_ref().unwrap();
    assert_eq!(
        vendor_call.resolution.callee(),
        Some("example.com/vendor/pkg.Func")
    );
    assert_eq!(vendor_call.model.as_ref().unwrap().id, "go-vendor-pkg");

    let unmodeled_src =
        b"package demo\nimport \"example.com/unmodeled/pkg\"\nfunc f() { pkg.Func() }\n";
    let unmodeled_doc = scan(&[Source::new("unmodeled.go", unmodeled_src)], &kb).unwrap();
    assert!(unmodeled_doc.facts.sites.is_empty());
}

/// Verifies `qlens-analysis` resolves receiver-free `CallTarget::Dynamic` calls from closed
/// `GlobalTarget::Symbol` / `Phi` provenance while refusing mixed, rebound, or global-shadowed cases.
#[test]
fn dynamic_calls_resolve_closed_global_symbol_provenance_in_analysis() {
    let single = b"import hashlib\ndef run(data):\n    ctor = hashlib.sha256\n    h = ctor(data)\n    return h.digest()\n";
    let single_doc = scan(&[Source::new("single.py", single)], catalog()).unwrap();
    assert!(!incomplete(&single_doc), "{:?}", single_doc.diagnostics);
    assert_eq!(single_doc.facts.usages.len(), 1);
    assert_eq!(single_doc.facts.usages[0].operation, Operation::Hash);
    assert_eq!(
        single_doc.facts.usages[0]
            .algorithm
            .known()
            .unwrap()
            .registry_id(),
        "sha-256"
    );

    for (name, src) in [
        (
            "branch.py",
            &b"import hashlib\ndef run(cond, data):\n    if cond:\n        ctor = hashlib.sha256\n    else:\n        ctor = hashlib.sha1\n    h = ctor(data)\n    return h.digest()\n"[..],
        ),
        (
            "ternary.py",
            &b"import hashlib\ndef run(cond, data):\n    ctor = hashlib.sha256 if cond else hashlib.sha1\n    h = ctor(data)\n    return h.digest()\n"[..],
        ),
    ] {
        let doc = scan(&[Source::new(name, src)], catalog()).unwrap();
        assert!(incomplete(&doc), "{name}");
        assert!(doc.facts.usages.is_empty(), "{name}");
        assert_eq!(doc.facts.sites.len(), 1, "{name}");
        let api_call = doc.facts.sites[0].api_call.as_ref().unwrap();
        assert_eq!(api_call.role, ApiCallRole::Unknown, "{name}");
        assert_eq!(
            api_call.resolution.candidates(),
            [
                "python-stdlib-hashlib:hashlib.sha1",
                "python-stdlib-hashlib:hashlib.sha256",
            ],
            "{name}"
        );
    }

    let mixed = b"import hashlib\ndef run(cond, other, data):\n    ctor = hashlib.sha256 if cond else other\n    return ctor(data)\n";
    let mixed_doc = scan(&[Source::new("mixed.py", mixed)], catalog()).unwrap();
    assert!(mixed_doc.facts.sites.is_empty());
    assert!(mixed_doc.facts.usages.is_empty());

    let rebound =
        b"import hashlib\nhashlib = other\ndef run(data):\n    return hashlib.sha256(data)\n";
    let rebound_doc = scan(&[Source::new("rebound.py", rebound)], catalog()).unwrap();
    assert!(rebound_doc.facts.sites.is_empty());
    assert!(rebound_doc.facts.usages.is_empty());

    let hash = qlens_core::ParamRole::new(qlens_core::ParamRole::HASH).unwrap();
    let shadowed_global = b"import hmac\nfrom hashlib import sha256\nsha256 = 'not-a-hash'\ndef run(private, msg):\n    return hmac.new(private, msg, digestmod=sha256).digest()\n";
    let shadowed_doc = scan(
        &[Source::new("global_shadow.py", shadowed_global)],
        catalog(),
    )
    .unwrap();
    assert!(incomplete(&shadowed_doc));
    assert_eq!(shadowed_doc.facts.usages.len(), 1);
    assert!(shadowed_doc.facts.usages[0].params[&hash].is_unresolved());
}

#[test]
fn typed_helpers_and_declared_fields_prove_only_their_own_methods() {
    let source = br#"package sample
import (
    "github.com/theupdateframework/go-tuf/v2/metadata"
    "time"
)
type record struct {
    root *metadata.Metadata[metadata.RootType]
    other interface{ VerifyDelegate(string, any) error }
}
func check(r record, unknown interface{ VerifyDelegate(string, any) error }) {
    root := metadata.Root(time.Now())
    root.VerifyDelegate("root", root)
    r.root.VerifyDelegate("root", root)
    r.other.VerifyDelegate("root", root)
    unknown.VerifyDelegate("root", root)
    metadata.Root()
}
"#;
    let report = scan(&[Source::new("metadata.go", source)], catalog()).unwrap();
    let counts = inventory(&report);
    assert_eq!(counts.call_sites, 2);
    assert_eq!(counts.operations, 2);
    assert_eq!(counts.configurations, 0);
    let mut lines = vec![];
    for usage in &report.facts.usages {
        assert_eq!(usage.operation, Operation::Verify);
        assert!(usage.algorithm.is_unresolved());
        assert_eq!(usage.call_sites, [usage.site]);
        let site = report
            .facts
            .sites
            .iter()
            .find(|s| s.id == usage.site)
            .unwrap();
        assert_eq!(site.api_call.as_ref().unwrap().role, ApiCallRole::Terminal);
        lines.push(site.range.start.line);
    }
    lines.sort_unstable();
    assert_eq!(lines, [12, 13]);
}
