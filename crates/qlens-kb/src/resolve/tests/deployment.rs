// Breadcrumb: crates/qlens-kb/src/resolve/tests/deployment.rs — Archive trust and ordered activation tests.
//! QLens › Knowledge base › Archive trust and activation tests.

use super::*;
use crate::ext::{Extension, ExtensionNamespace};
use crate::{attach_signatures_to_bundle, extract_bundle_entry, kb_info, KbTrust};
use qlens_core::Digest;
use qlens_trust::PqSignature;

fn pin(file: &Path) -> String {
    Digest::sha256_of(&fs::read(file).unwrap()).to_canonical_string()
}

fn pinned(file: &Path) -> DeploymentPolicy {
    DeploymentPolicy::new(KbTrust::Pinned, Some(&pin(file)), TrustPolicy::default()).unwrap()
}

#[test]
fn deployment_requires_exact_pins_and_strict_signing_settings() {
    assert_eq!(KbTrust::default(), KbTrust::Pinned);
    for mode in ["", "unsigned", "Pinned", " signed", "signed,pinned"] {
        assert!(mode.parse::<KbTrust>().is_err());
    }
    let trust = TrustPolicy::default();
    assert!(DeploymentPolicy::new(KbTrust::Pinned, None, trust.clone()).is_err());
    assert!(DeploymentPolicy::new(KbTrust::Signed, None, trust.clone()).is_ok());
    let key =
        qlens_trust::pq_keypair_from_seed(qlens_trust::PqAlgorithm::MlDsa87, &[0x55; 32]).unwrap();
    let valid = format!("sha256:{}", "a".repeat(64));
    for mode in [KbTrust::Pinned, KbTrust::Signed] {
        for bad in [
            "",
            "sha256:00",
            &valid[7..],
            &valid.to_uppercase(),
            &format!("{valid} "),
        ] {
            assert!(DeploymentPolicy::new(mode, Some(bad), trust.clone()).is_err());
        }
        let mut weak = trust.clone();
        weak.pq_trust
            .trusted_keys
            .push(qlens_trust::PqTrustedKey::from_spki_der(
                qlens_trust::PqAlgorithm::MlDsa87,
                key.spki_der().to_vec(),
            ));
        weak.pq_trust.require_pq_signature = false;
        assert!(DeploymentPolicy::new(mode, Some(&valid), weak).is_err());
        assert!(
            DeploymentPolicy::new(mode, Some(&valid), TrustPolicy::allow_unsigned_dev()).is_err()
        );
    }
}

#[test]
fn only_the_verified_copy_can_be_loaded_or_installed() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let source = root.join("source");
    let base = root.join("base.tar");
    let dest = root.join("installed.tar");
    let opts = BundleBuildOptions::default();
    model_source(&source, "1.0", None);
    let original = build_release_bundle(&source, &base, &opts, None).unwrap();
    let policy = pinned(&base);
    let wrong = DeploymentPolicy::new(
        KbTrust::Pinned,
        Some(&original.content_digest),
        TrustPolicy::default(),
    )
    .unwrap();
    assert!(matches!(
        wrong.import_new(&base, &dest),
        Err(KbError::Bundle(BundleError::DigestMismatch { .. }))
    ));
    assert!(!dest.exists());
    let kb = policy.import_new(&base, &dest).unwrap();
    assert_eq!(pin(&dest), pin(&base));
    assert!(!kb.is_signed());
    assert!(kb.signer_subject().is_none());
    assert!(policy.matches(&kb, &[]));
    assert!(!wrong.matches(&kb, &[]));
    assert!(policy.import_new(&base, &dest).is_err());
    let copy = snapshot(&base, None, Some(&pin(&base))).unwrap();
    // Replace the original with a different, internally consistent archive.
    model_source(&source, "2.0", None);
    build_release_bundle(&source, &base, &opts, None).unwrap();
    let (verified, _) = copy
        .verify(&TrustPolicy::default(), Some(KbTrust::Pinned))
        .unwrap();
    assert_eq!(verified.manifest, original);
    assert!(policy.load(&base, &[]).is_err());
    assert_eq!(policy.load(&dest, &[]).unwrap().digest(), kb.digest());
    let bytes = fs::read(&base).unwrap();
    fs::write(&base, &bytes[..bytes.len() - 512]).unwrap();
    assert!(matches!(
        pinned(&base).load(&base, &[]),
        Err(KbError::Bundle(BundleError::InvalidArchive(_)))
    ));
}

#[test]
fn operator_pin_survives_cache_and_pointer_substitution() {
    let tmp = tempdir().unwrap();
    let source = tmp.path().join("source");
    let base = tmp.path().join("base.tar");
    let cache = tmp.path().join("cache");
    let pointer = cache.join("current.json");
    model_source(&source, "1.0", None);
    let mut opts = BundleBuildOptions::default();
    let original = build_release_bundle(&source, &base, &opts, None).unwrap();
    let prior = pinned(&base);
    let installed = prior.import_ordered(&base, &cache, "base", &[]).unwrap();
    let read = || prior.load_cached(&cache, "base", &[]);
    assert_eq!(kb_info(&read().unwrap()), installed.snapshot);
    let mut legacy: crate::KbCachePointer =
        serde_json::from_slice(&fs::read(&pointer).unwrap()).unwrap();
    legacy.archive_digest = None;
    fs::write(&pointer, serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(read().is_err());
    prior.import_ordered(&base, &cache, "base", &[]).unwrap();
    // Same content digest, different transport bytes. Even replacing the
    // pointer, exact archive and all cache metadata cannot confer authority.
    opts.created = Some("2026-05-01T00:00:00Z".into());
    let replacement = build_release_bundle(&source, &base, &opts, None).unwrap();
    assert_eq!(replacement.content_digest, original.content_digest);
    assert_ne!(pin(&base), pin(&installed.cached_bundle_path));
    let active = fs::read(&pointer).unwrap();
    assert!(prior.import_ordered(&base, &cache, "base", &[]).is_err());
    assert_eq!(fs::read(&pointer).unwrap(), active);
    assert_eq!(read().unwrap().digest(), installed.snapshot.digest);
    fs::copy(&base, &installed.cached_bundle_path).unwrap();
    assert!(read().is_err());
    let next = pinned(&base);
    next.import_ordered(&base, &cache, "base", &[]).unwrap();
    assert!(read().is_err());
    assert!(next.load_cached(&cache, "base", &[]).is_ok());
}

#[test]
fn ordered_deployment_binds_pins_and_namespaces() {
    let tmp = tempdir().unwrap();
    let source = tmp.path().join("source");
    let base = tmp.path().join("base.tar");
    let layer = tmp.path().join("layer.tar");
    let cache = tmp.path().join("cache");
    let options = BundleBuildOptions::default();
    model_source(&source, "1.0", None);
    let original = build_release_bundle(&source, &base, &options, None).unwrap();
    model_source(&source, "1.1", Some(&extension(&original)));
    build_release_bundle(
        &source,
        &layer,
        &options,
        Some((&base, &TrustPolicy::allow_unsigned_dev())),
    )
    .unwrap();
    let ext = Extension::new(
        layer.clone(),
        Digest::parse(&pin(&layer)).unwrap(),
        ExtensionNamespace::parse("extension").unwrap(),
        TrustPolicy::strict(vec![]),
    );
    let exts = std::slice::from_ref(&ext);
    let policy = pinned(&base);
    let kb = policy.load(&base, exts).unwrap();
    assert!(policy.matches(&kb, exts));
    assert!(policy.matches(kb.direct(), &[]));
    assert!(!policy.matches(&kb, &[]));
    assert_eq!(
        json!(kb.deployment()),
        json!({
            "trust":"pinned",
            "archives":[
                {"expected_sha256":pin(&base),"actual_sha256":pin(&base),"signed":false,"namespace":null},
                {"expected_sha256":pin(&layer),"actual_sha256":pin(&layer),"signed":false,"namespace":"extension"}
            ]
        })
    );
    assert!(pinned(&layer).load(&layer, &[]).is_err());
    let installed = policy.import_ordered(&base, &cache, "set", exts).unwrap();
    let active = fs::read(cache.join("current.json")).unwrap();
    assert_eq!(installed.snapshot, kb_info(&kb));
    assert!(pinned(&layer).load_cached(&cache, "set", exts).is_err());
    assert!(policy.load_cached(&cache, "set", &[]).is_err());
    for bad in [
        Extension::new(
            layer.clone(),
            Digest::parse(&pin(&base)).unwrap(),
            ext.namespace.clone(),
            ext.trust.clone(),
        ),
        Extension::new(
            layer.clone(),
            ext.digest,
            ExtensionNamespace::parse("another").unwrap(),
            ext.trust.clone(),
        ),
        Extension::new(
            layer.clone(),
            ext.digest,
            ext.namespace.clone(),
            TrustPolicy::allow_unsigned_dev(),
        ),
    ] {
        let denied = std::slice::from_ref(&bad);
        assert!(!policy.matches(&kb, denied));
        assert!(policy.load(&base, denied).is_err());
        assert!(policy.import_ordered(&base, &cache, "set", denied).is_err());
        assert!(policy.load_cached(&cache, "set", denied).is_err());
    }
    assert_eq!(fs::read(cache.join("current.json")).unwrap(), active);
    fs::remove_file(&layer).unwrap();
    let cached = policy.load_cached(&cache, "set", exts).unwrap();
    assert_eq!(kb_info(&cached), kb_info(&kb));
}

#[test]
fn both_modes_require_complete_valid_signatures_whenever_present() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let source = root.join("source");
    let base = root.join("base.tar");
    let signed = root.join("signed.tar");
    let changed = root.join("changed.tar");
    model_source(&source, "1.0", None);
    build_release_bundle(&source, &base, &BundleBuildOptions::default(), None).unwrap();
    let publisher = sign_test_archive(&base, &signed, "approved");
    let unsigned = pinned(&base).load(&base, &[]).unwrap();
    let read = |path: &Path, mode: KbTrust, trust: &TrustPolicy| {
        DeploymentPolicy::new(mode, Some(&pin(path)), trust.clone())
            .unwrap()
            .load(path, &[])
    };
    let mut revoked = publisher.clone();
    revoked
        .pq_trust
        .revoked_key_ids
        .push(publisher.pq_trust.trusted_keys[0].key_id.clone());
    let mut denied = publisher.clone();
    denied.identities[0].subject = "different".into();
    for mode in [KbTrust::Signed, KbTrust::Pinned] {
        let loaded = read(&signed, mode, &publisher).unwrap();
        assert_eq!(unsigned.digest(), loaded.digest());
        assert!(loaded.is_signed());
        assert_eq!(loaded.signer_subject(), Some("approved"));
        let evidence = loaded.deployment().unwrap();
        assert_eq!(evidence.trust, mode);
        assert!(evidence.archives[0].signed);
        assert_eq!(evidence.archives[0].actual_sha256, pin(&signed));
        assert!(matches!(
            read(&signed, mode, &revoked),
            Err(KbError::Bundle(BundleError::InvalidSignature(_)))
        ));
        assert!(matches!(
            read(&signed, mode, &denied),
            Err(KbError::Bundle(BundleError::IdentityMismatch { .. }))
        ));
        let original = DeploymentPolicy::new(mode, Some(&pin(&signed)), publisher.clone()).unwrap();
        assert!(matches!(
            original.load(&base, &[]),
            Err(KbError::Bundle(BundleError::DigestMismatch { .. }))
        ));
    }
    assert!(matches!(
        read(&base, KbTrust::Signed, &publisher),
        Err(KbError::Bundle(BundleError::UnsignedBundle))
    ));
    let sig = extract_bundle_entry(&signed, crate::SIGNATURE_ENTRY_PATH)
        .unwrap()
        .unwrap();
    let pq_bytes = extract_bundle_entry(&signed, crate::PQ_SIGNATURE_ENTRY_PATH)
        .unwrap()
        .unwrap();
    let pq = PqSignature::from_json_slice(&pq_bytes).unwrap();
    let reject = |classical: Option<&[u8]>, quantum: Option<&PqSignature>| {
        attach_signatures_to_bundle(&base, &changed, classical, quantum).unwrap();
        for mode in [KbTrust::Signed, KbTrust::Pinned] {
            assert!(matches!(
                read(&changed, mode, &publisher),
                Err(KbError::Bundle(
                    BundleError::InvalidSignature(_) | BundleError::UnsignedBundle
                ))
            ));
        }
    };
    let mut no_pq_keys = publisher.clone();
    no_pq_keys.pq_trust.trusted_keys.clear();
    no_pq_keys.pq_trust.require_pq_signature = false;
    attach_signatures_to_bundle(&base, &changed, Some(&sig), None).unwrap();
    let loaded_sigstore_only = DeploymentPolicy::new(KbTrust::Signed, None, no_pq_keys)
        .unwrap()
        .load(&changed, &[])
        .unwrap();
    assert!(loaded_sigstore_only.is_signed());
    assert_eq!(
        loaded_sigstore_only.pq_signature_status(),
        Some("not_configured")
    );
    reject(None, Some(&pq));
    reject(Some(&sig), None);
    let mut wrong_context = pq.clone();
    wrong_context.context = "qlens-release-v1".into();
    reject(Some(&sig), Some(&wrong_context));
    let mut broken = pq.clone();
    broken.signature = "AA==".into();
    reject(Some(&sig), Some(&broken));
    let mut classical: crate::SigstoreBundle = serde_json::from_slice(&sig).unwrap();
    classical.message_signature.signature = "AA==".into();
    reject(Some(&serde_json::to_vec(&classical).unwrap()), Some(&pq));
}
