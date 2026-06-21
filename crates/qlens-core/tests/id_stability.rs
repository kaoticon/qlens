// Breadcrumb: crates/qlens-core/tests/id_stability.rs — Cross-platform deterministic ID derivation and calg validation tests.
//! Cross-platform deterministic ID derivation and `calg` validation tests.

use qlens_core::{
    AlgorithmSelection, AssetId, Calg, CallerSetStatus, CallerWitness, CertId, ComponentId, Digest,
    EvidenceId, FlowId, IdInput, KeyId, LibId, LocalKeyId, NegotiationFloor, Operation, ProtoId,
    SiteId, StoredFormat, TerminalCoverage, Tier, TransitionPosture, UsageId, WitnessKind,
};

#[test]
fn component_site_usage_and_lib_ids_match_pinned_reference() {
    let c_kc = ComponentId::derive_from_identity("keycloak");
    let c_sant = ComponentId::derive_from_identity("pkg:maven/org.apache.santuario/xmlsec");
    let c_go = ComponentId::derive_from_identity("pkg:golang/stdlib");
    let c_rustls = ComponentId::derive_from_identity("pkg:cargo/rustls");

    assert_eq!(c_kc.to_canonical_string(), "c:dgjzik7sq7dnp5mczi5bhbqn6e");
    assert_eq!(c_sant.to_canonical_string(), "c:hghpwejvjdnooe3ofskui5xjai");
    assert_eq!(c_go.to_canonical_string(), "c:32q2a4kl23aow2jpqr54atrd4y");
    assert_eq!(
        c_rustls.to_canonical_string(),
        "c:p24jeupvpv5vygyqrv33leookm"
    );

    // Canonical ASCII base32 order: '3' < 'd' < 'h' < 'p', even though raw digest byte for '3' (0xde) > 'd' (0x19).
    let mut ids = [c_kc, c_sant, c_go, c_rustls];
    ids.sort();
    let ordered: Vec<String> = ids.iter().map(ComponentId::to_canonical_string).collect();
    assert_eq!(
        ordered,
        vec![
            c_go.to_canonical_string(),
            c_kc.to_canonical_string(),
            c_sant.to_canonical_string(),
            c_rustls.to_canonical_string()
        ]
    );

    let s_kc = SiteId::derive_from_parts(
        &c_kc,
        "crypto/default/src/main/java/org/keycloak/crypto/AesCbcHmacSha256ContentEncryptionProvider.java",
        Some("org.keycloak.crypto.AesCbcHmacSha256ContentEncryptionProvider#getCipher"),
        &[0x11; 32],
        0,
    );
    let s_sant = SiteId::derive_from_parts(
        &c_sant,
        "src/main/java/org/apache/xml/security/encryption/XMLCipher.java",
        Some("org.apache.xml.security.encryption.XMLCipher#encryptData"),
        &[0x22; 32],
        0,
    );
    assert_eq!(s_kc.to_canonical_string(), "s:f6banwdj3q3u632atlkupslt5u");
    assert_eq!(s_sant.to_canonical_string(), "s:rdzfyldzdtteaeffxbbkvjucsq");

    let u_kc = UsageId::derive_from_parts(&s_kc, "encrypt", &[], None);
    let u_sant = UsageId::derive_from_parts(&s_sant, "encrypt", &[], Some("prod"));
    assert_eq!(u_kc.to_canonical_string(), "u:tzfacawkmk5fgagyqph7imdqpu");
    assert_eq!(u_sant.to_canonical_string(), "u:iwwv3e2qipcof43qyaw3u4u47e");

    let lib_sant = LibId::derive_from_parts(
        "santuario-java",
        "org.apache.xml.security.encryption.XMLCipher#encryptData",
    );
    assert_eq!(
        lib_sant.to_canonical_string(),
        "lib:5o6z3kdrddepyk2nnwin65ybii"
    );
}

#[test]
fn id_input_length_prefix_prevents_concatenation_collisions() {
    let mut a = IdInput::new();
    a.with_field_str("ab").with_field_str("c");

    let mut b = IdInput::new();
    b.with_field_str("a").with_field_str("bc");

    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_ne!(FlowId::derive(&a), FlowId::derive(&b));
}

#[test]
fn id_round_trip_and_rejection() {
    let mut input = IdInput::new();
    input.with_field_str("proto:tls:server");
    let proto = ProtoId::derive(&input);
    assert_eq!(ProtoId::parse(&proto.to_canonical_string()), Ok(proto));

    assert!(ProtoId::parse("s:aaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
    assert!(ProtoId::parse("proto:short").is_err());
    assert!(ProtoId::parse("proto:AAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
    assert!(ProtoId::parse("proto:invalid!chars!1234567890").is_err());

    let local_key = KeyId::Local(LocalKeyId::derive(&input));
    assert_eq!(
        KeyId::parse(&local_key.to_canonical_string()),
        Ok(local_key)
    );

    let spki = KeyId::SpkiSha256([0xab; 32]);
    assert_eq!(KeyId::parse(&spki.to_canonical_string()), Ok(spki));
    assert!(KeyId::parse(&spki.to_canonical_string().to_uppercase()).is_err());
    assert!(local_key < spki);

    let cert = CertId::from_sha256([0x42; 32]);
    assert_eq!(CertId::parse(&cert.to_canonical_string()), Ok(cert));
    assert!(CertId::parse("cert:sha256:abcd").is_err());

    let digest = Digest::blake3_of(b"");
    assert_eq!(
        digest.to_canonical_string(),
        "blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    assert_eq!(Digest::parse(&digest.to_canonical_string()), Ok(digest));
    let sha_digest = Digest::sha256_of(b"");
    assert!(digest < sha_digest);
}

#[test]
fn calg_parse_format_and_validation() {
    let canonical_uris = [
        "calg:aes",
        "calg:rsa-oaep",
        "calg:ecdsa",
        "calg:ml-kem@ML-KEM-512",
        "calg:ml-kem@ML-KEM-768",
        "calg:ml-kem@ML-KEM-1024",
        "calg:ml-dsa@ML-DSA-65",
        "calg:slh-dsa@SLH-DSA-SHA2-128s",
        "calg:x25519mlkem768",
        "calg:pbkdf2",
        "calg:sha-256",
    ];

    for uri in canonical_uris {
        let parsed = Calg::parse(uri).unwrap_or_else(|e| panic!("failed to parse {uri}: {e}"));
        assert_eq!(parsed.to_canonical(), uri);
        let asset = AssetId::parse(uri).expect("asset id parses calg");
        assert_eq!(asset.to_canonical_string(), uri);
    }

    // Rejections: missing prefix, uppercase registry, query strings, invalid delimiters.
    let invalid = [
        "aes",
        "aes?key_size=256",
        "calg:AES",
        "calg:aes?key_size=128&mode=gcm",
        "calg:aes?mode=gcm&key_size=256",
        "calg:aes?",
        "calg:aes?key_size=",
        "calg:-aes",
        "calg:ml-kem@",
        "calg:ml-kem@ML-KEM-768@extra",
    ];
    for bad in invalid {
        assert!(
            Calg::parse(bad).is_err(),
            "must reject invalid calg `{bad}`"
        );
    }

    let built = Calg::new("aes", None).expect("valid calg");
    assert_eq!(built.registry_id(), "aes");
    assert_eq!(built.parameter_set(), None);
    assert_eq!(built.to_canonical(), "calg:aes");

    let with_ps = Calg::new("ml-kem", Some("ML-KEM-768".to_owned())).expect("valid calg");
    assert_eq!(with_ps.registry_id(), "ml-kem");
    assert_eq!(with_ps.parameter_set(), Some("ML-KEM-768"));
    assert_eq!(with_ps.to_canonical(), "calg:ml-kem@ML-KEM-768");
    assert!(built < with_ps);
}

#[test]
fn usage_id_is_stable_across_algorithm_and_parameter_changes() {
    let comp = ComponentId::derive_from_identity("pkg:cargo/example");
    let site = SiteId::derive_from_parts(&comp, "src/lib.rs", Some("encrypt"), &[0x33; 32], 0);
    let via_site = SiteId::derive_from_parts(&comp, "src/caller.rs", Some("run"), &[0x34; 32], 0);

    // Changing key size, resolving an unresolved argument, or changing algorithm at the same
    // (site, operation, via, env_profile, condition) preserves UsageId.
    let base = UsageId::derive_from_parts(&site, "encrypt", &[via_site], Some("prod"));
    let with_none_cond = UsageId::derive_from_parts_with_condition(
        &site,
        "encrypt",
        &[via_site],
        Some("prod"),
        None,
    );
    assert_eq!(base, with_none_cond);

    // Different operation, via chain, env_profile, or condition still produces distinct IDs.
    assert_ne!(
        base,
        UsageId::derive_from_parts(&site, "decrypt", &[via_site], Some("prod"))
    );
    assert_ne!(
        base,
        UsageId::derive_from_parts(&site, "encrypt", &[], Some("prod"))
    );
    assert_ne!(
        base,
        UsageId::derive_from_parts(&site, "encrypt", &[via_site], None)
    );
    assert_ne!(
        base,
        UsageId::derive_from_parts_with_condition(
            &site,
            "encrypt",
            &[via_site],
            Some("prod"),
            Some("fips == true")
        )
    );
}

/// Verifies that derived `EvidenceId`s for `CallerWitness` and `TerminalCoverage` match caller evidence expectations.
#[test]
fn caller_witness_and_terminal_coverage_evidence_ids_are_stable() {
    let comp_ktor = ComponentId::derive_from_identity("pkg:maven/io.ktor/ktor-utils-jvm");
    let s_caller = SiteId::derive_from_parts(
        &comp_ktor,
        "ktor-utils/jvm/src/io/ktor/util/CryptoJvm.kt",
        Some("io.ktor.util.CryptoJvm#buildEncryptor"),
        &[0x41; 32],
        0,
    );
    let s_init = SiteId::derive_from_parts(
        &comp_ktor,
        "ktor-utils/jvm/src/io/ktor/util/JdkAesEcb.kt",
        Some("io.ktor.util.JdkAesEcb#encrypt"),
        &[0x42; 32],
        0,
    );
    let s_terminal = SiteId::derive_from_parts(
        &comp_ktor,
        "ktor-utils/jvm/src/io/ktor/util/JdkCipherFunction.kt",
        Some("io.ktor.util.JdkCipherFunction#invoke"),
        &[0x43; 32],
        0,
    );
    let u_terminal = UsageId::derive_from_parts(&s_terminal, "unknown", &[], None);

    let mut flow_in = IdInput::new();
    flow_in
        .with_field_str("flow")
        .with_field_str("link")
        .with_field_str(&s_caller.to_canonical_string())
        .with_field_str(&s_terminal.to_canonical_string());
    let f_link = FlowId::derive(&flow_in);

    let mut ev_in1 = IdInput::new();
    ev_in1
        .with_field_str("ev")
        .with_field_str("jdk-cipher-init");
    let e_1 = EvidenceId::derive(&ev_in1);
    let mut ev_in2 = IdInput::new();
    ev_in2
        .with_field_str("ev")
        .with_field_str("jdk-cipher-dofinal");
    let e_2 = EvidenceId::derive(&ev_in2);

    let w_caller = CallerWitness {
        witness_kind: WitnessKind::Caller,
        direction: Operation::Encrypt,
        terminal_site: s_terminal,
        origin_site: s_caller,
        caller_site: Some(s_caller),
        initializer_site: Some(s_init),
        receiver_id: format!("returned:{}", s_init.to_canonical_string()),
        callee_target: "io.ktor.util.JdkCipherFunction#invoke(byte[])".to_owned(),
        path_condition: None,
        proof_flow: Some(f_link),
        proof_sites: vec![s_caller, s_init, s_terminal],
        correlated_evidence: vec![e_2, e_1, e_2],
        tier: Some(Tier::Tier2),
    };

    // Changing proof_sites or tier or permuting/duplicating correlated_evidence preserves EvidenceId.
    let w_caller_reordered = CallerWitness {
        proof_sites: vec![s_terminal, s_caller],
        correlated_evidence: vec![e_1, e_2],
        tier: Some(Tier::Tier1),
        ..w_caller.clone()
    };
    let id_a = w_caller.derive_evidence_id(&u_terminal);
    let id_b = w_caller_reordered.derive_evidence_id(&u_terminal);
    assert_eq!(id_a, id_b);

    // Manually verify exact the caller evidence tuple layout via IdInput.
    let mut sorted_corr = vec![e_1.to_canonical_string(), e_2.to_canonical_string()];
    sorted_corr.sort();
    let mut manual_in = IdInput::new();
    manual_in
        .with_field_str("evidence")
        .with_field_str("caller_witness")
        .with_field_str("caller-witness-v1")
        .with_field_str(&u_terminal.to_canonical_string())
        .with_field_str("caller")
        .with_field_str("encrypt")
        .with_field_str(&s_caller.to_canonical_string())
        .with_field_str(&s_terminal.to_canonical_string())
        .with_field_opt_str(Some(&s_init.to_canonical_string()))
        .with_field_str(&format!("returned:{}", s_init.to_canonical_string()))
        .with_field_str("io.ktor.util.JdkCipherFunction#invoke(byte[])")
        .with_field_opt_str(None)
        .with_field_opt_str(Some(&f_link.to_canonical_string()))
        .with_field_list(&sorted_corr);
    assert_eq!(id_a, EvidenceId::derive(&manual_in));

    // Presence markers differentiate optional fields even with identical string slices.
    let mut w_with_cond = w_caller;
    w_with_cond.path_condition = Some("mode == ENCRYPT".to_owned());
    assert_ne!(w_with_cond.derive_evidence_id(&u_terminal), id_a);

    // Initializer witness ID differs from Caller witness ID.
    let w_init = CallerWitness {
        witness_kind: WitnessKind::Initializer,
        direction: Operation::Encrypt,
        terminal_site: s_terminal,
        origin_site: s_init,
        caller_site: None,
        initializer_site: Some(s_init),
        receiver_id: format!("alloc:{}", s_init.to_canonical_string()),
        callee_target: "io.ktor.util.JdkAesEcb#encrypt".to_owned(),
        path_condition: None,
        proof_flow: None,
        proof_sites: vec![s_init, s_terminal],
        correlated_evidence: Vec::new(),
        tier: Some(Tier::Tier2),
    };
    assert_ne!(w_init.derive_evidence_id(&u_terminal), id_a);

    // Terminal coverage ID hashes strictly (owner_usage_id, terminal_site).
    let cov_closed = TerminalCoverage {
        terminal_site: s_terminal,
        caller_set_status: CallerSetStatus::Closed,
        witnessed_callers: 1,
        witnessed_initializers: 1,
        reason: None,
        budget_hits: None,
    };
    let cov_open = TerminalCoverage {
        terminal_site: s_terminal,
        caller_set_status: CallerSetStatus::Open,
        witnessed_callers: 2,
        witnessed_initializers: 0,
        reason: Some("public_exported_helper".to_owned()),
        budget_hits: Some(1),
    };
    assert_eq!(
        cov_closed.derive_evidence_id(&u_terminal),
        cov_open.derive_evidence_id(&u_terminal)
    );
    let mut cov_manual_in = IdInput::new();
    cov_manual_in
        .with_field_str("evidence")
        .with_field_str("terminal_coverage")
        .with_field_str("caller-witness-v1")
        .with_field_str(&u_terminal.to_canonical_string())
        .with_field_str(&s_terminal.to_canonical_string());
    assert_eq!(
        cov_closed.derive_evidence_id(&u_terminal),
        EvidenceId::derive(&cov_manual_in)
    );
}

#[test]
fn agility_context_enums_match_as_str_and_serde_roundtrip() {
    fn check_enum<T>(all: &[T], as_str: fn(T) -> &'static str)
    where
        T: Copy + PartialEq + std::fmt::Debug + serde::Serialize + serde::de::DeserializeOwned,
    {
        for &variant in all {
            let wire = as_str(variant);
            let encoded = serde_json::to_string(&variant).expect("serialize variant");
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: T = serde_json::from_str(&encoded).expect("deserialize variant");
            assert_eq!(decoded, variant);
        }
    }

    assert_eq!(TransitionPosture::ALL.len(), 4);
    check_enum(TransitionPosture::ALL, TransitionPosture::as_str);

    assert_eq!(NegotiationFloor::ALL.len(), 3);
    check_enum(NegotiationFloor::ALL, NegotiationFloor::as_str);

    assert_eq!(StoredFormat::ALL.len(), 3);
    check_enum(StoredFormat::ALL, StoredFormat::as_str);

    assert_eq!(AlgorithmSelection::ALL.len(), 3);
    check_enum(AlgorithmSelection::ALL, AlgorithmSelection::as_str);
}
