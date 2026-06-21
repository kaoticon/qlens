// Breadcrumb: crates/qlens-analysis/tests/direct_collection.rs — Direct source identities.
//! Direct evidence remains comparable across independently materialized scans.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

use qlens_analysis::direct::{collect, DirectModule, Frontends};
use qlens_analysis::engine::application_component;
use qlens_analysis::site_emit::SourceLineIndex;
use qlens_analysis::{scan, Source};
use qlens_core::RepoPath;
use qlens_ir::{CallTarget, Inst, Language, Module, ValueIdx};
use qlens_kb::Kb;

fn catalog() -> &'static Kb {
    static CATALOG: OnceLock<Kb> = OnceLock::new();
    CATALOG.get_or_init(|| {
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap()
    })
}

fn observations(module: &Module, subject: &str, bytes: &[u8]) -> DirectModule {
    collect(
        catalog(),
        module,
        application_component(subject).id,
        &SourceLineIndex::from_bytes(bytes).unwrap(),
    )
    .unwrap()
}

fn lower(path: &str, bytes: &[u8]) -> Module {
    let (module, errors) = Frontends::new(catalog())
        .lower(&RepoPath::new(path).unwrap(), bytes)
        .unwrap();
    assert!(!errors);
    module
}

#[test]
fn direct_sources_match_materialized_facts_and_keep_unmodeled_instructions() {
    for (path, bytes) in [
        (
            "sample.py",
            include_bytes!("fixtures/checksums/checksum.py").as_slice(),
        ),
        (
            "sample.js",
            include_bytes!("fixtures/checksums/checksum.js").as_slice(),
        ),
        (
            "sample.ts",
            include_bytes!("fixtures/checksums/checksum.ts").as_slice(),
        ),
        (
            "sample.go",
            include_bytes!("fixtures/checksums/checksum.go").as_slice(),
        ),
    ] {
        let module = lower(path, bytes);
        let direct = observations(&module, ".", bytes);
        assert!(direct.issues().is_empty());
        let report = scan(&[Source::new(path, bytes)], catalog())
            .unwrap()
            .into_graph()
            .unwrap();
        assert_eq!(direct.file().as_str(), path);
        assert_eq!(direct.language(), module.language);
        assert_eq!(direct.handles().len(), report.sites().count());
        assert_eq!(direct.facts().usages.len(), 1);
        for site in report.sites() {
            assert_eq!(&direct.facts().sites[&site.id], site);
            assert!(direct.handles().contains_key(&site.id));
        }
        for usage in report.usages() {
            let mut original = direct.facts().usages[&usage.id].clone();
            // Serialization sorts evidence IDs while member calls retain execution order.
            original.evidence.sort_unstable();
            assert_eq!(&original, usage);
            for member in &usage.call_sites {
                assert!(direct.handles().contains_key(member));
            }
        }
        for item in report.evidence() {
            assert_eq!(&direct.facts().evidence[&item.id], item);
        }
        let mut seen = BTreeSet::new();
        let mut functions = BTreeSet::new();
        let mut sites = BTreeSet::new();
        for (idx, func) in module.functions.iter_enumerated() {
            for (value, data) in func.values.iter_enumerated() {
                let handle = direct.instruction(idx, value).unwrap();
                assert_eq!(handle.span().start, u64::from(data.span.byte_start));
                assert_eq!(handle.declaration().end, u64::from(func.span.byte_end));
                assert!(seen.insert(handle.digest().bytes));
                if let Some(site) = direct.site(idx, value) {
                    functions.insert(idx);
                    sites.insert(site.id);
                    assert_eq!(handle, &direct.handles()[&site.id]);
                }
            }
            assert!(direct
                .instruction(idx, ValueIdx::new(func.values.len()))
                .is_none());
        }
        assert_eq!(sites.len(), direct.handles().len());
        assert_eq!(
            direct.matched_functions().collect::<BTreeSet<_>>(),
            functions
        );
        assert_eq!(direct.instructions().len(), seen.len());
        assert!(seen.len() > sites.len());
    }
}

#[test]
fn identity_ignores_component_and_qualified_target_but_checks_multiplicity() {
    let source = b"import hashlib\na = hashlib.sha256(data); b = hashlib.sha256(data)\n";
    let mut module = lower("hash.py", source);
    let direct = observations(&module, ".", source);
    let other = observations(&module, "project", source);
    assert_eq!(direct.instructions(), other.instructions());
    assert_eq!(direct.input_digest(), other.input_digest());
    assert_eq!(direct.handles().len(), 2);
    assert!(direct
        .handles()
        .keys()
        .all(|id| !other.handles().contains_key(id)));
    let component = application_component("project").id;
    assert_eq!(
        &direct.workspace_handles(&module, component).unwrap(),
        other.handles()
    );

    let function = direct.matched_functions().next().unwrap();
    let values = &mut module.functions[function].values;
    let calls = values
        .iter_enumerated()
        .filter_map(|(value, _)| direct.site(function, value).map(|_| value))
        .collect::<Vec<_>>();
    let first = calls[0];
    let second = calls[1];
    let original = values[first].inst.clone();
    let Inst::Call { target, .. } = &mut values[first].inst else {
        panic!("expected a call");
    };
    *target = CallTarget::Static("qualified.target".into());
    let qualified = direct.workspace_handles(&module, component).unwrap();
    assert_ne!(&qualified, other.handles());
    assert_eq!(
        qualified.values().collect::<BTreeSet<_>>(),
        other.handles().values().collect()
    );

    let repeated = module.functions[function].values[first].clone();
    module.functions[function].values.push(repeated.clone());
    assert!(direct.workspace_handles(&module, component).is_err());
    module.functions[function].values.pop();
    module.functions[function].values[second].span = repeated.span;
    assert!(direct.workspace_handles(&module, component).is_err());
    module.functions[function].values[first].inst = original;
    let coincident = observations(&module, "project", source);
    let a = coincident.instruction(function, first).unwrap();
    let b = coincident.instruction(function, second).unwrap();
    assert_eq!(a.span(), b.span());
    assert_eq!((a.occurrence(), b.occurrence()), (0, 1));
    assert_ne!(a.digest(), b.digest());
    assert_eq!(coincident.handles().len(), 2);
    assert_eq!(
        &coincident.workspace_handles(&module, component).unwrap(),
        coincident.handles()
    );
}

#[test]
fn unresolved_inputs_and_empty_modules_have_independent_snapshot_identities() {
    let module = Module::new(RepoPath::new("empty.js").unwrap(), Language::JavaScript);
    let digest = observations(&module, ".", b"").input_digest();
    let moved = Module::new(RepoPath::new("other.js").unwrap(), Language::JavaScript);
    assert_ne!(digest, observations(&moved, ".", b"").input_digest());
    assert_ne!(digest, observations(&module, ".", b" ").input_digest());

    let source = b"function unknown(item) { return item.read(); }";
    let module = lower("test/reader.js", source);
    let direct = observations(&module, ".", source);
    assert!(direct.facts().sites.is_empty());
    let (function, value) = module
        .functions
        .iter_enumerated()
        .find_map(|(function, f)| {
            f.values.iter_enumerated().find_map(|(value, data)| {
                matches!(data.inst, Inst::Call { .. }).then_some((function, value))
            })
        })
        .unwrap();
    assert!(direct.instruction(function, value).is_some());
    assert!(direct.site(function, value).is_none());
    assert!(collect(
        catalog(),
        &module,
        application_component(".").id,
        &SourceLineIndex::from_bytes(b"short").unwrap()
    )
    .is_err());
}

#[test]
fn presentation_ranges_do_not_replace_member_coordinates() {
    let source = include_bytes!("fixtures/checksums/checksum.ts");
    let module = lower("hash.ts", source);
    let direct = observations(&module, ".", source);
    let mut ranges = direct
        .handles()
        .iter()
        .map(|(id, handle)| {
            let presentation = direct.facts().sites[id].bytes.unwrap();
            (handle.span(), presentation)
        })
        .collect::<Vec<_>>();
    ranges.sort();
    assert_eq!(ranges.len(), 3);
    assert_eq!(ranges[0].0, ranges[0].1);
    for (member, presentation) in &ranges[1..] {
        assert!(member.start > presentation.start);
        assert_eq!(member.end, presentation.end);
    }
}

/// Verifies that values marked in `api_call_only_vals` retain their syntactic
/// `ApiCallRecord` and handle while skipping `Usage`, `Configuration`, asset,
/// and receiver-state emission.
#[test]
fn api_call_only_vals_keep_api_call_and_skip_usage_and_configuration() {
    use qlens_core::ApiCallRole;

    // One-shot call: keeps ApiCallRecord, drops Usage and algorithm asset.
    let go_bytes = include_bytes!("fixtures/checksums/checksum.go");
    let mut go_module = lower("checksum.go", go_bytes);
    let go_baseline = observations(&go_module, ".", go_bytes);
    assert_eq!(go_baseline.facts().usages.len(), 1);
    assert_eq!(go_baseline.assets().len(), 1);
    let (go_fn, go_val) = go_module
        .functions
        .iter_enumerated()
        .find_map(|(f, func)| {
            func.values
                .iter_enumerated()
                .find_map(|(v, _)| go_baseline.site(f, v).map(|_| (f, v)))
        })
        .unwrap();
    let expected_go_call = go_baseline
        .site(go_fn, go_val)
        .unwrap()
        .api_call
        .clone()
        .unwrap();
    assert_eq!(expected_go_call.role, ApiCallRole::OneShot);
    go_module.functions[go_fn]
        .attrs
        .api_call_only_vals
        .insert(go_val);
    let go_marked = observations(&go_module, ".", go_bytes);
    assert!(go_marked.issues().is_empty());
    assert_eq!(go_marked.facts().sites.len(), 1);
    assert_eq!(go_marked.handles().len(), 1);
    let go_site = go_marked.site(go_fn, go_val).unwrap();
    assert_eq!(go_site.api_call.as_ref(), Some(&expected_go_call));
    assert!(go_site.configurations.is_empty());
    assert!(go_marked.facts().usages.is_empty());
    assert!(go_marked.assets().is_empty());

    // Factory + terminal pair: verify each role independently.
    let py_bytes = include_bytes!("fixtures/checksums/checksum.py");
    let py_base_module = lower("checksum.py", py_bytes);
    let py_baseline = observations(&py_base_module, ".", py_bytes);
    let py_baseline_ref = &py_baseline;
    let py_sites = py_base_module
        .functions
        .iter_enumerated()
        .flat_map(|(f, func)| {
            func.values.iter_enumerated().filter_map(move |(v, _)| {
                py_baseline_ref
                    .site(f, v)
                    .map(|s| (f, v, s.api_call.clone().unwrap()))
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(py_sites.len(), 2);
    let (fac_fn, fac_val, _) = py_sites
        .iter()
        .find(|(_, _, call)| call.role == ApiCallRole::Factory)
        .unwrap();
    let (term_fn, term_val, term_call) = py_sites
        .iter()
        .find(|(_, _, call)| call.role == ApiCallRole::Terminal)
        .unwrap();

    // Terminal marked api_call_only: keeps both ApiCallRecords, skips Usage, leaves Factory config.
    let mut py_term_only = py_base_module;
    py_term_only.functions[*term_fn]
        .attrs
        .api_call_only_vals
        .insert(*term_val);
    let py_term_marked = observations(&py_term_only, ".", py_bytes);
    assert!(py_term_marked.issues().is_empty());
    assert_eq!(py_term_marked.facts().sites.len(), 2);
    assert_eq!(py_term_marked.handles().len(), 2);
    assert_eq!(
        py_term_marked
            .site(*term_fn, *term_val)
            .unwrap()
            .api_call
            .as_ref(),
        Some(term_call)
    );
    assert!(py_term_marked.facts().usages.is_empty());
    assert_eq!(
        py_term_marked
            .site(*fac_fn, *fac_val)
            .unwrap()
            .configurations
            .len(),
        1
    );

    // Standalone factory marked api_call_only: keeps Factory ApiCallRecord, skips Configuration and assets.
    let fac_bytes = b"import hashlib as h\nctx = h.sha256(data)\n";
    let mut fac_module = lower("factory.py", fac_bytes);
    let fac_baseline = observations(&fac_module, ".", fac_bytes);
    assert_eq!(fac_baseline.facts().sites.len(), 1);
    assert_eq!(fac_baseline.assets().len(), 1);
    let (only_fac_fn, only_fac_val) = fac_module
        .functions
        .iter_enumerated()
        .find_map(|(f, func)| {
            func.values
                .iter_enumerated()
                .find_map(|(v, _)| fac_baseline.site(f, v).map(|_| (f, v)))
        })
        .unwrap();
    let expected_fac_call = fac_baseline
        .site(only_fac_fn, only_fac_val)
        .unwrap()
        .api_call
        .clone()
        .unwrap();
    assert_eq!(expected_fac_call.role, ApiCallRole::Factory);
    assert_eq!(
        fac_baseline
            .site(only_fac_fn, only_fac_val)
            .unwrap()
            .configurations
            .len(),
        1
    );
    fac_module.functions[only_fac_fn]
        .attrs
        .api_call_only_vals
        .insert(only_fac_val);
    let fac_marked = observations(&fac_module, ".", fac_bytes);
    assert!(fac_marked.issues().is_empty());
    assert_eq!(fac_marked.facts().sites.len(), 1);
    assert_eq!(fac_marked.handles().len(), 1);
    let fac_site = fac_marked.site(only_fac_fn, only_fac_val).unwrap();
    assert_eq!(fac_site.api_call.as_ref(), Some(&expected_fac_call));
    assert!(fac_site.configurations.is_empty());
    assert!(fac_marked.facts().usages.is_empty());
    assert!(fac_marked.assets().is_empty());
}

#[test]
fn duplicate_python_function_declarations_have_distinct_direct_and_workspace_sites() {
    let source = b"import hashlib\ndef alpha():\n    return hashlib.sha256(b'a').hexdigest()\ndef alpha():\n    return hashlib.sha256(b'a').hexdigest()\n";
    let module = lower("dup.py", source);
    let direct = observations(&module, ".", source);
    assert_eq!(direct.handles().len(), 4);
    assert_eq!(direct.facts().sites.len(), 4);
    assert_eq!(direct.facts().usages.len(), 2);
    for site in direct.facts().sites.values() {
        assert_eq!(site.symbol.as_deref(), Some("alpha"));
    }
    let component = application_component("project").id;
    let workspace = direct.workspace_handles(&module, component).unwrap();
    assert_eq!(workspace.len(), 4);
}
