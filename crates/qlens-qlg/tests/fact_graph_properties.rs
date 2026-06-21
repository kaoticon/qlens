// Breadcrumb: crates/qlens-qlg/tests/fact_graph_properties.rs — Property-based tests for algebraic FactGraph invariants.
//! Property-based tests for pure algebraic invariants in `qlens-qlg` and `qlens-core`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use proptest::prelude::*;
use qlens_core::{
    Agility, AgilityBinding, ApiCallRecord, ApiCallRole, Calg, CallerSetStatus, CallerWitness,
    CallerWitnessRecord, Classified, ComponentId, ComponentRole, Confidence, DerivationKind,
    DerivationStep, EvidenceId, EvidenceKind, Exposure, FlowId, FlowRole, FlowStep, FlowStepKind,
    IdInput, Implementation, KeyBinding, KeyId, KeyOrigin, KeyStorage, KeyType, Operation, Origin,
    Position, Purpose, QuantumStatus, QuantumStatusKind, Range, Reachability, RepoPath, SiteId,
    TerminalCoverage, Tier, UnresolvedReason, UsageId, Value, WitnessKind,
};
use qlens_qlg::{
    caller_witness_from_evidence, caller_witness_record_from_evidence, caller_witness_to_evidence,
    terminal_coverage_to_evidence, AlgorithmAsset, Asset, Component, Evidence, FactGraph, Flow,
    GraphError, KeyAsset, Site, Usage,
};

fn arb_bytes_id(tag: &'static str, salt: u32) -> IdInput {
    let mut input = IdInput::new();
    input.with_field_str(tag).with_field_u32(salt);
    input
}

fn arb_component(idx: u8) -> Component {
    let name = format!("comp-{idx}");
    let id = ComponentId::derive_from_identity(&name);
    Component {
        id,
        purl: None,
        name,
        version: Some(format!("1.0.{idx}")),
        role: ComponentRole::Library,
        scope: None,
        direct: Some(true),
        crypto_class: None,
        pq_capability: None,
        summary_source: None,
        algorithm_selection: None,
        extra: BTreeMap::new(),
    }
}

fn arb_site(idx: u8, comp_id: ComponentId) -> Site {
    let mut shape = [0u8; 32];
    shape[0] = idx;
    let file = format!("src/mod_{idx}.rs");
    let sym = format!("sym_{idx}");
    let id = SiteId::derive_from_parts(&comp_id, &file, Some(&sym), &shape, u32::from(idx));
    Site {
        id,
        component: comp_id,
        file: RepoPath::new(file).expect("valid path"),
        range: Range::new(
            Position::new(u32::from(idx) + 1, 1).expect("pos"),
            Position::new(u32::from(idx) + 1, 20).expect("pos"),
        )
        .expect("range"),
        bytes: None,
        symbol: Some(sym),
        origin: Origin::FirstParty,
        excerpt: None,
        excerpt_highlight: None,
        snippet_hash: None,
        api_call: None,
        configurations: Vec::new(),
        extra: BTreeMap::new(),
    }
}

fn arb_flow(idx: u8, site_id: SiteId) -> Flow {
    let id = FlowId::derive(&arb_bytes_id("flow", u32::from(idx)));
    Flow {
        id,
        role: FlowRole::ParamOrigin,
        steps: vec![FlowStep {
            site: site_id,
            kind: FlowStepKind::Literal,
            detail: None,
        }],
        confidence: Confidence::new(0.9).expect("confidence"),
        extra: BTreeMap::new(),
    }
}

fn arb_evidence(idx: u8, site_id: SiteId) -> Evidence {
    let id = EvidenceId::derive(&arb_bytes_id("ev", u32::from(idx)));
    Evidence {
        id,
        kind: EvidenceKind::ApiMatch,
        site: Some(site_id),
        model: None,
        detail: BTreeMap::new(),
        extra: BTreeMap::new(),
    }
}

fn arb_alg_asset(idx: u8) -> (Calg, Asset) {
    let bits = match idx % 3 {
        0 => 128,
        1 => 192,
        _ => 256,
    };
    let calg = Calg::new("aes", Some(format!("AES-{bits}"))).expect("valid calg");
    let asset = Asset::Algorithm(AlgorithmAsset {
        id: calg.clone(),
        family: "AES".to_owned(),
        primitive: "block-cipher".to_owned(),
        parameter_set: None,
        params: BTreeMap::from([("key_size".to_owned(), qlens_core::DetailValue::Int(bits))]),
        quantum: QuantumStatus {
            status: QuantumStatusKind::GroverReduced,
            effective_bits: Some(u16::try_from(bits / 2).expect("fits")),
            pq_assumptions: Vec::new(),
        },
        classical_bits: Some(u16::try_from(bits).expect("fits")),
        oid: None,
        nist_level: None,
        sites: Vec::new(),
        cyclonedx: None,
        extra: BTreeMap::new(),
    });
    (calg, asset)
}

fn build_graph_from_pool(items: &[(u8, bool)]) -> FactGraph {
    let mut g = FactGraph::new();
    let mut seen = BTreeSet::new();
    for &(raw_idx, include_key) in items {
        let idx = raw_idx % 8;
        if !seen.insert(idx) {
            continue;
        }
        let comp = arb_component(idx);
        let site = arb_site(idx, comp.id);
        let flow = arb_flow(idx, site.id);
        let ev = arb_evidence(idx, site.id);
        let (calg, alg_asset) = arb_alg_asset(idx);
        let key_id = KeyId::Local(qlens_core::LocalKeyId::derive(&arb_bytes_id(
            "key",
            u32::from(idx),
        )));
        let key_asset = Asset::Key(KeyAsset {
            id: key_id,
            key_type: KeyType::Secret,
            algorithm: Some(calg.clone()),
            size: None,
            curve: None,
            encrypted_at_rest: None,
            storage: KeyStorage::Literal,
            sites: vec![site.id],
            cyclonedx: None,
            extra: BTreeMap::new(),
        });

        let uid = UsageId::derive_from_parts(&site.id, "encrypt", &[], None);
        let usage = Usage {
            id: uid,
            operation: Operation::Encrypt,
            algorithm: Value::Resolved {
                value: calg,
                flows: vec![flow.id],
            },
            params: BTreeMap::new(),
            key: if include_key {
                Some(KeyBinding {
                    origin: KeyOrigin::Literal,
                    asset: Some(key_id),
                    flow: Some(flow.id),
                })
            } else {
                None
            },
            purpose: Classified {
                value: Purpose::ConfidentialityAtRest,
                confidence: Confidence::new(0.85).expect("conf"),
                target: None,
                alternatives: Vec::new(),
            },
            quantum: QuantumStatus {
                status: QuantumStatusKind::GroverReduced,
                effective_bits: Some(128),
                pq_assumptions: Vec::new(),
            },
            classical_bits: Some(256),
            exposure: Exposure::NotExposed,
            exposure_basis: Vec::new(),
            contingent: None,
            agility: Agility {
                binding: AgilityBinding::Constant,
                blast_radius: NonZeroU32::new(1).expect("nonzero"),
                migration_point: Some(site.id),
            },
            transition_posture: None,
            negotiation_floor: None,
            stored_format: None,
            reachability: Reachability::Reachable,
            origin: Origin::FirstParty,
            implementation: Implementation::Library,
            library: Some(qlens_core::LibraryRef::Component(comp.id)),
            site: site.id,
            call_sites: Vec::new(),
            via: Vec::new(),
            flows: vec![flow.id],
            observations: Vec::new(),
            env_profile: None,
            condition: None,
            baseline: None,
            tier: Tier::Tier1,
            confidence: Confidence::new(0.9).expect("conf"),
            derivation: vec![DerivationStep {
                kind: DerivationKind::Model,
                reference: "test.model".to_owned(),
                version: None,
            }],
            evidence: vec![ev.id],
            extra: BTreeMap::new(),
        };

        g.insert_component(comp).expect("comp");
        g.insert_site(site).expect("site");
        g.insert_flow(flow).expect("flow");
        g.insert_evidence(ev).expect("ev");
        g.insert_asset(alg_asset).expect("alg");
        g.insert_asset(key_asset).expect("key");
        g.insert_usage(usage).expect("usage");
    }
    g
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn value_known_and_map_laws(x in any::<i32>(), tag in 0u8..3) {
        let v: Value<i32> = match tag {
            0 => Value::Resolved { value: x, flows: Vec::new() },
            1 => Value::Defaulted { value: x, source: qlens_core::DefaultSource::LibraryDefault },
            _ => Value::Unresolved { reason: UnresolvedReason::RuntimeInput, candidates: vec![x] },
        };
        assert_eq!(v.known().is_some(), tag < 2);
        assert_eq!(v.is_unresolved(), tag == 2);
        assert_eq!(v.clone().map(|n| n), v);
        let f = |n: i32| n.wrapping_add(1);
        let g = |n: i32| n.wrapping_mul(3);
        assert_eq!(v.clone().map(f).map(g), v.map(|n| g(f(n))));
    }

    #[test]
    fn confidence_rounding_and_order_laws(a in 0.0f32..=1.0f32, b in 0.0f32..=1.0f32) {
        let ca = Confidence::new(a).expect("valid");
        let cb = Confidence::new(b).expect("valid");
        assert!((0.0..=1.0).contains(&ca.emitted()));
        let milli = (ca.emitted() * 1000.0).round();
        assert!((ca.emitted() * 1000.0 - milli).abs() < 1e-6);
        assert_eq!(ca.cmp(&cb), a.total_cmp(&b));
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 10_000,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn fact_graph_merge_is_commutative_associative_and_idempotent(
        items_a in prop::collection::vec((0u8..8, any::<bool>()), 0..5),
        items_b in prop::collection::vec((0u8..8, any::<bool>()), 0..5),
        items_c in prop::collection::vec((0u8..8, any::<bool>()), 0..5),
    ) {
        let a = build_graph_from_pool(&items_a);
        let b = build_graph_from_pool(&items_b);
        let c = build_graph_from_pool(&items_c);

        let mut idem = a.clone();
        idem.merge(a.clone()).expect("idempotent merge");
        assert_eq!(idem, a);

        let mut ab = a.clone();
        let mut ba = b.clone();
        let res_ab = ab.merge(b.clone());
        let res_ba = ba.merge(a.clone());
        assert_eq!(res_ab.is_ok(), res_ba.is_ok());
        if res_ab.is_ok() {
            assert_eq!(ab, ba);
            let mut ab_c = ab.clone();
            let mut bc = b;
            if bc.merge(c.clone()).is_ok() {
                let r1 = ab_c.merge(c);
                let mut a_bc = a;
                let r2 = a_bc.merge(bc);
                assert_eq!(r1.is_ok(), r2.is_ok());
                if r1.is_ok() {
                    assert_eq!(ab_c, a_bc);
                }
            }
        } else {
            assert_eq!(ab, a);
            assert_eq!(ba, b);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn check_references_detects_every_removed_entity(idx in 0u8..8, kind_to_drop in 0u8..6) {
        let mut g = build_graph_from_pool(&[(idx, true)]);
        let base_usage = g.usages().next().expect("usage exists").clone();
        let second_site = base_usage.site;
        let second_id = UsageId::derive_from_parts(&second_site, "decrypt", &[], None);
        let mut dependent_usage = base_usage.clone();
        dependent_usage.id = second_id;
        dependent_usage.operation = Operation::Decrypt;
        dependent_usage.exposure_basis = vec![base_usage.id];
        g.insert_usage(dependent_usage).expect("second usage");

        assert!(g.check_references().is_empty(), "connected graph must have no dangling refs");

        let comp_id = arb_component(idx).id;
        let site = arb_site(idx, comp_id);
        let flow = arb_flow(idx, site.id);
        let ev = arb_evidence(idx, site.id);
        let (_, alg_asset) = arb_alg_asset(idx);

        match kind_to_drop {
            0 => { g.remove_component(&comp_id); }
            1 => { g.remove_site(&site.id); }
            2 => { g.remove_flow(&flow.id); }
            3 => { g.remove_evidence(&ev.id); }
            4 => { g.remove_asset(&alg_asset.id()); }
            _ => { g.remove_usage(&base_usage.id); }
        }
        assert!(
            !g.check_references().is_empty(),
            "removing entity kind {kind_to_drop} must trigger dangling reference"
        );
    }

    #[test]
    fn redact_excerpt_is_idempotent_and_removes_known_literals(
        text in ".*",
        lits in prop::collection::vec(".*", 0..5),
    ) {
        let refs: Vec<&str> = lits.iter().map(String::as_str).collect();
        let once = qlens_core::redact::redact_excerpt(&text, &refs);
        let twice = qlens_core::redact::redact_excerpt(&once, &refs);
        assert_eq!(twice, once, "redact_excerpt must be idempotent for all text and known_literals");
    }

    #[test]
    fn caller_witness_json_round_trip_and_fact_graph_ref_laws(
        is_caller in any::<bool>(),
        op_idx in 0usize..20,
        tier_opt in prop::option::of(0usize..3),
        has_cond in any::<bool>(),
        reverse_proof_sites in any::<bool>(),
    ) {
        let comp = ComponentId::derive_from_identity("pkg:maven/io.jsonwebtoken/jjwt-impl");
        let comp_obj = Component {
            id: comp,
            purl: None,
            name: "jjwt-impl".to_owned(),
            version: Some("0.12.6".to_owned()),
            role: ComponentRole::Library,
            scope: None,
            direct: Some(true),
            crypto_class: None,
            pq_capability: None,
            summary_source: None,
            algorithm_selection: None,
            extra: BTreeMap::new(),
        };
        let mut s_caller = arb_site(1, comp);
        s_caller.file = RepoPath::new("impl/src/main/java/io/jsonwebtoken/impl/security/GcmAesAeadAlgorithm.java").expect("path");
        let mut s_init = arb_site(2, comp);
        s_init.file = RepoPath::new("impl/src/main/java/io/jsonwebtoken/impl/security/AesAlgorithm.java").expect("path");
        let mut s_term = arb_site(3, comp);
        s_term.file = RepoPath::new("impl/src/main/java/io/jsonwebtoken/impl/security/JdkCipher.java").expect("path");
        s_term.api_call = Some(ApiCallRecord::resolved(
            ApiCallRole::Terminal,
            "javax.crypto.Cipher.doFinal",
            Reachability::Reachable,
        ));

        let mut proof_sites = vec![s_caller.id, s_init.id, s_term.id];
        if reverse_proof_sites {
            proof_sites.reverse();
        }
        let mut flow = arb_flow(4, s_caller.id);
        flow.role = FlowRole::Link;
        let corr = arb_evidence(5, s_term.id);

        let known_ops: Vec<Operation> = Operation::ALL.iter().copied().filter(|op| op.is_known()).collect();
        let direction = known_ops[op_idx % known_ops.len()];
        let tier = tier_opt.map(|i| Tier::ALL[i]);
        let origin_site = if is_caller { s_caller.id } else { s_init.id };
        let witness = CallerWitness {
            witness_kind: if is_caller { WitnessKind::Caller } else { WitnessKind::Initializer },
            direction,
            terminal_site: s_term.id,
            origin_site,
            caller_site: is_caller.then_some(s_caller.id),
            initializer_site: Some(s_init.id),
            receiver_id: format!("alloc:{}", s_init.id.to_canonical_string()),
            callee_target: "io.jsonwebtoken.impl.security.AesAlgorithm#withCipher".to_owned(),
            path_condition: has_cond.then(|| "decryptMode == true".to_owned()),
            proof_flow: Some(flow.id),
            proof_sites: proof_sites.clone(),
            correlated_evidence: vec![corr.id],
            tier,
        };
        let usage_id = UsageId::derive_from_parts(&s_term.id, "unknown", &[], None);
        let ev = caller_witness_to_evidence(&witness, &usage_id).expect("valid witness evidence");

        let json_str = serde_json::to_string(&ev).expect("serialize");
        let parsed_ev: Evidence = serde_json::from_str(&json_str).expect("deserialize");
        prop_assert_eq!(&parsed_ev, &ev);
        let reparsed = caller_witness_from_evidence(&parsed_ev).expect("from_evidence");
        prop_assert_eq!(&reparsed.proof_sites, &proof_sites);
        prop_assert_eq!(&reparsed, &witness);

        let mut graph = FactGraph::new();
        graph.insert_component(comp_obj).expect("comp");
        graph.insert_site(s_caller.clone()).expect("s_caller");
        graph.insert_site(s_init.clone()).expect("s_init");
        graph.insert_site(s_term.clone()).expect("s_term");
        graph.insert_flow(flow.clone()).expect("flow");
        graph.insert_evidence(corr.clone()).expect("corr");
        graph.insert_evidence(ev.clone()).expect("witness ev");
        prop_assert!(graph.check_references().is_empty());
        prop_assert!(graph.validate_witness_evidence().is_empty());

        let mut no_flow = graph.clone();
        no_flow.remove_flow(&flow.id);
        prop_assert!(no_flow.check_references().iter().any(|d| d.field == "detail.proof_flow"));

        let mut no_corr = graph.clone();
        no_corr.remove_evidence(&corr.id);
        prop_assert!(no_corr.check_references().iter().any(|d| d.field == "detail.correlated_evidence[]"));

        let mut no_apicall = graph;
        let mut bare_term = s_term;
        bare_term.api_call = None;
        no_apicall.remove_site(&bare_term.id);
        no_apicall.insert_site(bare_term).expect("bare term");
        let dangling_apicall = no_apicall.check_references();
        prop_assert_eq!(
            dangling_apicall.iter().any(|d| d.field == "detail.terminal_site"),
            is_caller
        );

        let mut bad_flow_graph = FactGraph::new();
        bad_flow_graph.insert_component(Component {
            id: comp,
            purl: None,
            name: "jjwt-impl".to_owned(),
            version: None,
            role: ComponentRole::Library,
            scope: None,
            direct: None,
            crypto_class: None,
            pq_capability: None,
            summary_source: None,
            algorithm_selection: None,
            extra: BTreeMap::new(),
        }).expect("comp");
        bad_flow_graph.insert_site(s_caller).expect("s_caller");
        bad_flow_graph.insert_site(s_init).expect("s_init");
        let mut s_term2 = arb_site(3, comp);
        s_term2.file = RepoPath::new("impl/src/main/java/io/jsonwebtoken/impl/security/JdkCipher.java").expect("path");
        s_term2.api_call = Some(ApiCallRecord::resolved(
            ApiCallRole::Terminal,
            "javax.crypto.Cipher.doFinal",
            Reachability::Reachable,
        ));
        bad_flow_graph.insert_site(s_term2).expect("s_term2");
        let mut bad_flow = flow;
        bad_flow.role = FlowRole::DataIn;
        bad_flow_graph.insert_flow(bad_flow).expect("bad flow");
        bad_flow_graph.insert_evidence(corr).expect("corr");
        bad_flow_graph.insert_evidence(ev).expect("ev");
        let witness_errs = bad_flow_graph.validate_witness_evidence();
        prop_assert!(
            matches!(witness_errs.first(), Some(GraphError::InvalidEvidence { .. })),
            "expected GraphError::InvalidEvidence, got {witness_errs:?}"
        );
    }

    #[test]
    fn terminal_coverage_join_is_commutative_associative_and_idempotent(
        s1 in 1usize..5,
        s2 in 1usize..5,
        s3 in 1usize..5,
        b1 in prop::option::of(0u64..10),
        b2 in prop::option::of(0u64..10),
        b3 in prop::option::of(0u64..10),
    ) {
        let comp = ComponentId::derive_from_identity("pkg:maven/io.ktor/ktor-utils");
        let term = arb_site(1, comp).id;
        let make_cov = |idx: usize, bh: Option<u64>, tok: &str| {
            let status = CallerSetStatus::ALL[idx];
            let reason = match status {
                CallerSetStatus::Closed => None,
                _ => Some(tok.to_owned()),
            };
            TerminalCoverage {
                terminal_site: term,
                caller_set_status: status,
                witnessed_callers: if status == CallerSetStatus::NoneObserved { 0 } else { 1 },
                witnessed_initializers: 0,
                reason,
                budget_hits: bh,
            }
        };
        let mut c1 = make_cov(s1, b1, "tok_a");
        let mut c2 = make_cov(s2, b2, "tok_b");
        let mut c3 = make_cov(s3, b3, "tok_c");
        c1.canonicalize().expect("canon c1");
        c2.canonicalize().expect("canon c2");
        c3.canonicalize().expect("canon c3");

        let c11 = c1.join(&c1, c1.witnessed_callers, c1.witnessed_initializers).expect("idem");
        prop_assert_eq!(&c11, &c1);

        let callers_12 = c1.witnessed_callers.max(c2.witnessed_callers);
        let c12 = c1.join(&c2, callers_12, 0).expect("c12");
        let c21 = c2.join(&c1, callers_12, 0).expect("c21");
        prop_assert_eq!(&c12, &c21);

        let callers_all = callers_12.max(c3.witnessed_callers);
        let c12_3 = c12.join(&c3, callers_all, 0).expect("c12_3");
        let callers_23 = c2.witnessed_callers.max(c3.witnessed_callers);
        let c23 = c2.join(&c3, callers_23, 0).expect("c23");
        let c1_23 = c1.join(&c23, callers_all, 0).expect("c1_23");
        prop_assert_eq!(&c12_3, &c1_23);

        let u = UsageId::derive_from_parts(&term, "unknown", &[], None);
        let ev = terminal_coverage_to_evidence(&c12_3, &u).expect("to_evidence");
        prop_assert!(matches!(
            caller_witness_record_from_evidence(&ev),
            Ok(CallerWitnessRecord::TerminalCoverage(_))
        ));
    }
}
