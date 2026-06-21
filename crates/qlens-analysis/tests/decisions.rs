// Breadcrumb: crates/qlens-analysis/tests/decisions.rs — Reconciliation and QLG preservation.
//! Exercise direct calls and setup across independently populated workspaces.

use qlens_analysis::decision::{direct_assertions, direct_summary, reconcile};
use qlens_analysis::direct::{collect, DirectModule, Frontends};
use qlens_analysis::engine::{application_component, FactBatch};
use qlens_analysis::site_emit::SourceLineIndex;
use qlens_analysis::{scan, Source};
use qlens_core::{
    ApiCallCoverageStatus, ConfigurationAnchorKind, DetailValue, Digest, EvidenceId, EvidenceKind,
    ParamRole, ParamValue, RepoPath, SiteId, Value,
};
use qlens_kb::Kb;
use qlens_qlg::analysis::{AnalysisReport, Outcome, EXTENSION_KEY};
use qlens_qlg::{
    canonical_digest, read, validate, validate_document, write_json, write_ndjson, Document,
    Evidence, FactGraph,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

const CHAIN: &[u8] = include_bytes!("fixtures/checksums/checksum.js");
const OPERATION: &[u8] = include_bytes!("fixtures/checksums/checksum.go");
const SETUP: &[u8] = b"import hashlib as h\nctx = h.sha256(b'private-content')\n";

fn kb() -> &'static Kb {
    static KB: OnceLock<Kb> = OnceLock::new();
    KB.get_or_init(|| {
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap()
    })
}

fn lower(file: &str, source: &[u8], name: &str) -> DirectModule {
    let path = RepoPath::new(file.to_owned()).unwrap();
    let (module, errors) = Frontends::new(kb()).lower(&path, source).unwrap();
    assert!(!errors);
    let lines = SourceLineIndex::from_bytes(source).unwrap();
    collect(kb(), &module, application_component(name).id, &lines).unwrap()
}

fn scan_header() -> qlens_qlg::Header {
    scan(&[Source::new("check.js", CHAIN)], kb())
        .unwrap()
        .header
}

fn document(batch: FactBatch, header: qlens_qlg::Header) -> Document {
    let mut graph = FactGraph::new();
    graph.insert_component(application_component(".")).unwrap();
    let errors = batch.insert(&mut graph);
    assert!(errors.is_empty(), "{errors:?}");
    let references = graph.check_references();
    assert!(references.is_empty(), "{references:?}");
    Document::from_graph(&graph, header).expect("valid decision test graph")
}

fn workspace(module: &DirectModule) -> FactBatch {
    let mut batch = FactBatch::default();
    reconcile([module], &mut batch, kb(), &BTreeMap::new()).unwrap();
    batch
}

#[test]
fn direct_projection_is_order_and_component_independent() {
    let a = lower("check.js", CHAIN, ".");
    let b = lower("check.go", OPERATION, ".");
    let other = lower("check.js", CHAIN, "app");
    let baseline = direct_summary([&a, &b]).unwrap();
    assert_eq!(baseline, direct_summary([&b, &other]).unwrap());
    assert_eq!(
        direct_assertions([&a]).unwrap(),
        direct_assertions([&other]).unwrap()
    );
    assert!(direct_summary([&a, &other]).is_err());
    assert_ne!(
        direct_summary([&a]).unwrap(),
        direct_summary([&lower("other.js", CHAIN, ".")]).unwrap()
    );
    let mut batch = FactBatch::default();
    let report = reconcile([&b, &a], &mut batch, kb(), &BTreeMap::new()).unwrap();
    assert_eq!(
        (report.input_digest, report.observation_digest, report.total),
        baseline
    );
    assert_eq!(report.counts.retained, 6);
    assert!(report.decisions.is_empty());
    assert_eq!(batch.sites.len(), 4);
    assert_eq!(batch.usages.len(), 2);
}

#[test]
fn recovered_calls_and_derived_claims_survive_json_ndjson_and_attestation() {
    let module = lower("check.js", CHAIN, ".");
    let mut batch = workspace(&module);
    let usage = batch.usages.values_mut().next().unwrap();
    let old = usage.site;
    usage.site = usage.call_sites[0];
    assert_ne!(old, usage.site);
    let report = reconcile([&module], &mut batch, kb(), module.handles()).unwrap();
    assert_eq!(report.counts.refined, 1);
    assert_eq!(report.counts.retained, 3);
    let mut doc = document(batch, scan_header());
    let legacy = doc.clone();
    let statement = qlens_qlg::attestation_statement(&doc).unwrap();
    assert!(AnalysisReport::read(&doc).unwrap().is_none());
    assert!(report.attach_with_limit(&mut doc, 1).is_err());
    assert!(doc.extensions.is_empty());
    report.attach(&mut doc).unwrap();
    assert!(report.attach(&mut doc).is_err());
    assert_ne!(
        canonical_digest(&legacy).unwrap(),
        canonical_digest(&doc).unwrap()
    );
    assert!(qlens_qlg::check_attestation_subject(&doc, &statement).is_err());
    let statement = qlens_qlg::attestation_statement(&doc).unwrap();
    assert!(qlens_qlg::diff(&legacy, &doc).is_ok());
    assert!(validate_document(&doc).is_valid());
    let mut json = vec![];
    let mut stream = vec![];
    write_json(&doc, &mut json).unwrap();
    write_ndjson(&doc, &mut stream).unwrap();
    for bytes in [json, stream] {
        let decoded = read(bytes.as_slice()).unwrap();
        assert_eq!(decoded.extensions, doc.extensions);
        assert_eq!(
            AnalysisReport::read(&decoded).unwrap().unwrap().decisions,
            report.decisions
        );
        qlens_qlg::check_attestation_subject(&decoded, &statement).unwrap();
    }
    let mut raw = serde_json::to_value(&doc).unwrap();
    assert!(validate(&raw).is_valid());
    raw["extensions"][EXTENSION_KEY]["decisions"][0]["proof"] = serde_json::json!([]);
    assert!(!validate(&raw).is_valid());
    assert!(read(serde_json::to_vec(&raw).unwrap().as_slice()).is_err());
    doc.facts.usages.clear();
    assert!(!validate_document(&doc).is_valid());
    assert!(write_ndjson(&doc, Vec::new()).is_err());
    assert!(write_json(&doc, Vec::new()).is_err());
}

#[test]
fn setup_proof_is_preserved_when_a_consumer_is_linked() {
    let module = lower("setup.py", SETUP, ".");
    let linked = lower("linked.go", OPERATION, ".");
    let mut batch = workspace(&linked);
    let id = *module.facts().sites.keys().next().unwrap();
    let usage = batch.usages.values_mut().next().unwrap();
    usage.call_sites.insert(0, id);
    let target = usage.id;
    let report = reconcile([&module], &mut batch, kb(), &BTreeMap::new()).unwrap();
    assert_eq!(report.counts.linked, 1);
    assert!(batch.sites[&id].configurations.is_empty());
    assert_eq!(report.decisions[0].usages, [target]);
    let mut doc = document(batch, scan_header());
    report.attach(&mut doc).unwrap();
    assert!(!doc.extensions[EXTENSION_KEY]
        .to_string()
        .contains("private-content"));
    doc.facts.usages[0].call_sites.retain(|s| *s != id);
    assert!(AnalysisReport::read(&doc).is_err());
}

#[test]
fn conflicting_callees_require_partial_coverage() {
    let module = lower("check.go", OPERATION, ".");
    let mut batch = workspace(&module);
    batch
        .sites
        .values_mut()
        .next()
        .unwrap()
        .api_call
        .as_mut()
        .unwrap()
        .resolution = qlens_core::CalleeResolution::Resolved {
        callee: "another.declaration".to_owned(),
    };
    let report = reconcile([&module], &mut batch, kb(), module.handles()).unwrap();
    assert!(report.unresolved());
    assert_eq!(report.decisions[0].outcome, Outcome::Unresolved);
    let mut doc = document(batch, scan_header());
    assert!(report.attach(&mut doc).is_err());
    doc.header
        .scope
        .as_mut()
        .unwrap()
        .api_call_inventory
        .as_mut()
        .unwrap()
        .status = ApiCallCoverageStatus::Partial;
    report.attach(&mut doc).unwrap();
    doc.extensions.get_mut(EXTENSION_KEY).unwrap()["decisions"][0]["prior"]["source"] =
        "unredacted".into();
    assert!(AnalysisReport::read(&doc).is_err());
}

#[test]
fn only_explicit_declaration_evidence_can_reject_an_attribution() {
    let module = lower("check.go", OPERATION, ".");
    for kind in [EvidenceKind::ScipSymbol, EvidenceKind::AliasMatch] {
        let mut batch = FactBatch::default();
        let mut site = module.facts().sites.values().next().unwrap().clone();
        site.api_call = None;
        let mut declaration = site.clone();
        declaration.id = SiteId::from_bytes([15; 16]);
        declaration.symbol = Some("local".to_owned());
        let id = EvidenceId::from_bytes([14; 16]);
        batch.evidence.insert(
            id,
            Evidence {
                id,
                kind,
                site: Some(site.id),
                model: None,
                detail: BTreeMap::from([
                    (
                        "binding".to_owned(),
                        DetailValue::String("local_declaration".to_owned()),
                    ),
                    (
                        "declaration_site".to_owned(),
                        DetailValue::String(declaration.id.to_string()),
                    ),
                ]),
                extra: BTreeMap::new(),
            },
        );
        for key in [
            "index_digest",
            "symbol_digest",
            "source_digest",
            "declaration_digest",
        ] {
            batch.evidence.get_mut(&id).unwrap().detail.insert(
                key.to_owned(),
                DetailValue::String(Digest::blake3_of(key.as_bytes()).to_canonical_string()),
            );
        }
        batch.sites.insert(site.id, site);
        batch.sites.insert(declaration.id, declaration);
        let report = reconcile([&module], &mut batch, kb(), module.handles()).unwrap();
        if kind == EvidenceKind::ScipSymbol {
            assert_eq!(report.counts.superseded, 2);
            assert!(batch.usages.is_empty());
            let mut doc = document(batch, scan_header());
            report.attach(&mut doc).unwrap();
            let mut malformed = doc.clone();
            malformed
                .facts
                .evidence
                .iter_mut()
                .find(|ev| ev.id == id)
                .unwrap()
                .detail
                .remove("source_digest");
            assert!(AnalysisReport::read(&malformed).is_err());
            doc.facts.evidence.retain(|ev| ev.id != id);
            assert!(AnalysisReport::read(&doc).is_err());
        } else {
            assert_eq!(report.counts.retained, 2);
            assert_eq!(batch.usages.len(), 1);
        }
    }
}

#[test]
fn reject_ambiguous_identity_cycles_and_disappearing_evidence() {
    let module = lower("check.js", CHAIN, ".");
    let mut ambig = module.handles().clone();
    ambig.insert(
        SiteId::from_bytes([1; 16]),
        module.handles().values().next().unwrap().clone(),
    );
    assert!(reconcile([&module], &mut FactBatch::default(), kb(), &ambig).is_err());
    let mut batch = workspace(&module);
    let usage = batch.usages.values_mut().next().unwrap();
    usage.exposure_basis.push(usage.id);
    assert!(reconcile([&module], &mut batch, kb(), module.handles()).is_err());
    let mut batch = workspace(&module);
    let report = reconcile([&module], &mut batch, kb(), module.handles()).unwrap();
    let mut doc = document(batch, scan_header());
    doc.facts.evidence.clear();
    assert!(report.attach(&mut doc).is_err());
}

#[test]
fn alias_spelling_is_compatible_but_a_different_algorithm_is_a_conflict() {
    let module = lower("check.js", CHAIN, ".");
    let key = ParamRole::new(ParamRole::ALGORITHM).unwrap();
    for (name, conflict) in [("sha256", false), ("another-algorithm", true)] {
        let mut batch = workspace(&module);
        let call = batch
            .sites
            .values_mut()
            .find_map(|s| {
                s.api_call
                    .as_mut()
                    .filter(|c| c.arguments.contains_key(&key))
            })
            .unwrap();
        call.arguments.insert(
            key.clone(),
            Value::Resolved {
                value: ParamValue::String(name.to_owned()),
                flows: vec![],
            },
        );
        let report = reconcile([&module], &mut batch, kb(), module.handles()).unwrap();
        assert_eq!(report.unresolved(), conflict);
        assert_eq!(report.decisions.len(), 1);
    }
}

#[test]
fn qualification_remaps_direct_evidence_and_usage_references() {
    let module = lower("check.js", CHAIN, ".");
    let remap = module
        .handles()
        .values()
        .zip(1u8..)
        .map(|(handle, n)| (SiteId::from_bytes([n; 16]), handle.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut batch = FactBatch::default();
    let report = reconcile([&module], &mut batch, kb(), &remap).unwrap();
    assert_eq!(report.counts.retained, 4);
    assert!(batch.sites.keys().eq(remap.keys()));
    assert!(batch
        .evidence
        .values()
        .all(|ev| remap.contains_key(&ev.site.unwrap())));
    let usage = batch.usages.values().next().unwrap();
    assert!(remap.contains_key(&usage.site));
    assert!(usage.call_sites.iter().all(|id| remap.contains_key(id)));
    let mut doc = document(batch, scan_header());
    report.attach(&mut doc).unwrap();
    doc.extensions.clear();
    doc.facts.usages[0].call_sites.reverse();
    assert!(report.attach(&mut doc).is_err());
    doc.facts.usages[0].call_sites.reverse();
    doc.facts.sites[0].api_call.as_mut().unwrap().resolution =
        qlens_core::CalleeResolution::Resolved {
            callee: "replacement".to_owned(),
        };
    assert!(report.attach(&mut doc).is_err());
}

#[test]
fn composite_configuration_cannot_become_its_own_invocation() {
    let module = lower("setup.py", SETUP, ".");
    let mut batch = workspace(&module);
    let site = batch.sites.values_mut().next().unwrap();
    site.api_call = None;
    let cfg = &mut site.configurations[0];
    cfg.anchor_kind = ConfigurationAnchorKind::CompositeLiteral;
    cfg.member_sites.clear();
    let report = reconcile([&module], &mut batch, kb(), module.handles()).unwrap();
    assert_eq!(report.counts.superseded, 2);
    let mut doc = document(batch, scan_header());
    let anchor = &doc.facts.sites[0];
    assert!(anchor.api_call.is_none());
    assert!(anchor.configurations[0].member_sites.is_empty());
    report.attach(&mut doc).unwrap();
    doc.facts.sites[0].configurations[0].anchor_kind = ConfigurationAnchorKind::Call;
    assert!(AnalysisReport::read(&doc).is_err());
}

#[test]
fn composite_owns_setup_anchored_at_its_last_method() {
    let module = lower(
        "setup.py",
        b"import hashlib as h\nctx = h.sha256()\nctx.update(data)\n",
        ".",
    );
    let mut batch = workspace(&module);
    let method = batch
        .sites
        .values_mut()
        .find(|s| !s.configurations.is_empty())
        .unwrap();
    let mut cfg = method.configurations.pop().unwrap();
    let [owner, call] = cfg.member_sites[..] else {
        panic!("expected a receiver and one method");
    };
    assert_eq!(method.id, call);
    let literal = batch.sites.get_mut(&owner).unwrap();
    literal.api_call = None;
    cfg.id = qlens_core::ConfigId::derive_from_parts(&owner, 0, cfg.condition.as_deref());
    cfg.anchor_kind = ConfigurationAnchorKind::CompositeLiteral;
    cfg.member_sites = vec![call];
    literal.configurations.push(cfg);

    let report = reconcile([&module], &mut batch, kb(), module.handles()).unwrap();
    assert_eq!(report.counts.superseded, 2);
    assert_eq!(report.counts.retained, 1);
    assert!(batch.sites[&owner].api_call.is_none());
    assert!(batch.sites[&call].api_call.is_some());
    assert!(batch.sites[&call].configurations.is_empty());
    assert_eq!(batch.sites[&owner].configurations[0].member_sites, [call]);

    let mut doc = document(batch, scan_header());
    report.attach(&mut doc).unwrap();
    let literal = doc.facts.sites.iter_mut().find(|s| s.id == owner).unwrap();
    literal.configurations[0].member_sites.clear();
    assert!(AnalysisReport::read(&doc).is_err());
}

#[test]
fn unsupported_workspace_value_preserves_direct_resolution_and_dependencies() {
    let module = lower("check.go", OPERATION, ".");
    let linked = lower("linked.js", CHAIN, ".");
    let mut batch = FactBatch::default();
    reconcile([&module, &linked], &mut batch, kb(), &BTreeMap::new()).unwrap();
    let expected = module.facts().usages.values().next().unwrap();
    let mut unresolved = batch.usages.remove(&expected.id).unwrap();
    unresolved.algorithm = Value::Unresolved {
        reason: qlens_core::UnresolvedReason::UnsupportedConstruct,
        candidates: vec![],
    };
    unresolved.id = qlens_core::UsageId::derive_from_parts_with_condition(
        &unresolved.site,
        unresolved.operation.as_str(),
        &unresolved.via,
        unresolved.env_profile.as_deref(),
        unresolved.condition.as_deref(),
    );
    let prior = unresolved.id;
    assert_eq!(prior, expected.id);
    let dependent = batch.usages.values_mut().next().unwrap();
    dependent.exposure_basis.push(prior);
    dependent.derivation.push(qlens_core::DerivationStep {
        kind: qlens_core::DerivationKind::Fact,
        reference: prior.to_canonical_string(),
        version: None,
    });
    let dependent = dependent.id;
    batch.usages.insert(prior, unresolved);
    let report = reconcile([&module], &mut batch, kb(), module.handles()).unwrap();
    assert!(!report.unresolved());
    assert!(batch.usages.contains_key(&prior));
    assert_eq!(batch.usages.len(), 2);
    assert_eq!(batch.usages[&expected.id].algorithm, expected.algorithm);
    assert_eq!(batch.usages[&dependent].exposure_basis, [expected.id]);
    assert_eq!(
        batch.usages[&dependent]
            .derivation
            .last()
            .unwrap()
            .reference,
        expected.id.to_canonical_string()
    );
    let mut doc = document(batch, scan_header());
    report.attach(&mut doc).unwrap();
}

#[test]
fn requalified_local_exposure_names_its_final_operation() {
    let module = lower(
        "keys.py",
        b"from authlib.jose import OKPKey\nOKPKey.generate_key('Ed25519')\n",
        ".",
    );
    let original = module.facts().usages.values().next().unwrap();
    assert_eq!(original.exposure, qlens_core::Exposure::ForgeryFuture);
    assert_eq!(original.exposure_basis, [original.id]);

    let anchor = SiteId::from_bytes([12; 16]);
    let handles = BTreeMap::from([(anchor, module.handles()[&original.site].clone())]);
    let mut batch = FactBatch::default();
    let report = reconcile([&module], &mut batch, kb(), &handles).unwrap();
    let current = batch.usages.values().next().unwrap();
    assert_ne!(current.id, original.id);
    assert_eq!(current.site, anchor);
    assert_eq!(current.exposure, original.exposure);
    assert_eq!(current.exposure_basis, [current.id]);
    let mut doc = document(batch, scan_header());
    report.attach(&mut doc).unwrap();
    assert!(validate_document(&doc).is_valid());

    // The same anchor still requires a verified local exposure. A fabricated
    // judgment or extra dependency cannot authorize a cycle.
    let mut batch = workspace(&module);
    batch.usages.get_mut(&original.id).unwrap().exposure = qlens_core::Exposure::Hndl;
    assert!(reconcile([&module], &mut batch, kb(), module.handles()).is_err());

    let mut batch = workspace(&module);
    batch
        .usages
        .get_mut(&original.id)
        .unwrap()
        .derivation
        .push(qlens_core::DerivationStep {
            kind: qlens_core::DerivationKind::Fact,
            reference: original.id.to_canonical_string(),
            version: None,
        });
    assert!(reconcile([&module], &mut batch, kb(), module.handles()).is_err());

    let second = lower("check.go", OPERATION, ".");
    let mut batch = workspace(&module);
    reconcile([&second], &mut batch, kb(), second.handles()).unwrap();
    let other = second.facts().usages.values().next().unwrap().id;
    batch.usages.get_mut(&original.id).unwrap().exposure_basis = vec![other];
    batch
        .usages
        .get_mut(&other)
        .unwrap()
        .exposure_basis
        .push(original.id);
    assert!(reconcile([&module, &second], &mut batch, kb(), &BTreeMap::new()).is_err());
}
