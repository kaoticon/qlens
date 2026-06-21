// Breadcrumb: crates/qlens-kb/tests/ext_custom_kind.rs — Real-data test for custom KbDocumentKind registration, KbCache, and ext validation.
//! Public integration tests for `qlens_kb::ext` using checked-in repository KB fixtures.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use qlens_core::Digest;
use qlens_kb::ext::{
    BaseTrust, CoreIndexes, Ecosystem, Extension, ExtensionNamespace, KbCache, KbDocument,
    KbDocumentKind,
};
use qlens_kb::{Kb, KbError, TrustPolicy};

const POLICY_NOTES_SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["kind", "algorithm", "alias_ecosystem", "alias", "note"],
  "additionalProperties": false,
  "properties": {
    "kind": { "const": "example.policy-notes" },
    "algorithm": { "type": "string", "minLength": 1 },
    "alias_ecosystem": { "type": "string", "pattern": "^[a-z][a-z0-9-]*$" },
    "alias": { "type": "string", "minLength": 1 },
    "note": { "type": "string", "minLength": 1 }
  }
}"#;

struct PolicyNotes;

impl KbDocumentKind for PolicyNotes {
    const ID: &'static str = "example.policy-notes";
    const SCHEMA: &'static str = POLICY_NOTES_SCHEMA;
    type Index = BTreeMap<String, String>;

    fn index(docs: &[KbDocument], core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut out = Self::Index::new();
        for doc in docs {
            let alg = doc.value["algorithm"]
                .as_str()
                .ok_or_else(|| KbError::Schema(format!("{}: missing algorithm", doc.path)))?;
            let eco_raw = doc.value["alias_ecosystem"]
                .as_str()
                .ok_or_else(|| KbError::Schema(format!("{}: missing alias_ecosystem", doc.path)))?;
            let alias = doc.value["alias"]
                .as_str()
                .ok_or_else(|| KbError::Schema(format!("{}: missing alias", doc.path)))?;
            let eco = Ecosystem::parse(eco_raw)?;
            if !core.algorithms.contains_key(alg) {
                return Err(KbError::Schema(format!(
                    "{}: unknown algorithm `{alg}`",
                    doc.path
                )));
            }
            let table = core.aliases.get(&eco).ok_or_else(|| {
                KbError::Schema(format!("{}: missing ecosystem `{eco}`", doc.path))
            })?;
            let has_alias = table
                .entries
                .iter()
                .any(|entry| matches!(&entry.matcher, qlens_kb::AliasMatch::Literal(lit) if lit == alias));
            if !has_alias {
                return Err(KbError::Schema(format!(
                    "{}: missing alias `{alias}` in `{eco}`",
                    doc.path
                )));
            }
            let note = doc.value["note"]
                .as_str()
                .ok_or_else(|| KbError::Schema(format!("{}: missing note", doc.path)))?;
            out.insert(alg.to_owned(), note.to_owned());
        }
        Ok(out)
    }
}

struct DuplicatePolicyNotes;

impl KbDocumentKind for DuplicatePolicyNotes {
    const ID: &'static str = "example.policy-notes";
    const SCHEMA: &'static str = POLICY_NOTES_SCHEMA;
    type Index = ();

    fn index(_docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        Ok(())
    }
}

struct UnregisteredKind;

impl KbDocumentKind for UnregisteredKind {
    const ID: &'static str = "example.unregistered";
    const SCHEMA: &'static str = r#"{"type":"object"}"#;
    type Index = ();

    fn index(_docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        Ok(())
    }
}

/// Recursively copies `src` into `dst`.
fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create fixture dir");
    for entry in fs::read_dir(src).expect("read fixture dir") {
        let entry = entry.expect("dir entry");
        let target = dst.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy fixture file");
        }
    }
}

/// Copies the checked-in analysis KB fixture, hygiene policy, and linked recipe into a temp dir.
fn stage_real_kb_fixture() -> tempfile::TempDir {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let analysis_kb = manifest_dir.join("tests/fixtures/kb");
    let hygiene_policy = manifest_dir.join("tests/fixtures/cli/policies/hygiene.yaml");
    let digest_recipe = manifest_dir.join("tests/fixtures/cli/recipes/digest.yaml");
    let tmp = tempfile::tempdir().expect("tempdir");
    copy_dir(&analysis_kb, tmp.path());
    fs::create_dir_all(tmp.path().join("policies")).expect("create policies dir");
    fs::create_dir_all(tmp.path().join("recipes")).expect("create recipes dir");
    fs::copy(hygiene_policy, tmp.path().join("policies/hygiene.yaml")).expect("copy policy");
    fs::copy(digest_recipe, tmp.path().join("recipes/digest.yaml")).expect("copy recipe");
    tmp
}

#[test]
fn custom_kind_indexes_real_fixture_and_reuses_cache() {
    let staged = stage_real_kb_fixture();
    let ext_dir = staged.path().join("extensions");
    fs::create_dir_all(&ext_dir).expect("create extensions dir");
    fs::write(
        ext_dir.join("policy-notes.yaml"),
        concat!(
            "kind: example.policy-notes\n",
            "algorithm: sha-256\n",
            "alias_ecosystem: node\n",
            "alias: sha256\n",
            "note: Preferred over weak-hash in hygiene.yaml\n",
        ),
    )
    .expect("write custom kind document");

    let cache = KbCache::new(None);
    let kb_with_notes = Kb::builder()
        .register::<PolicyNotes>()
        .trust(BaseTrust::Development)
        .base(staged.path())
        .cache(cache.clone())
        .load()
        .expect("load KB with custom kind");

    let notes = kb_with_notes
        .index::<PolicyNotes>()
        .expect("registered kind index present");
    assert_eq!(
        notes.get("sha-256").map(String::as_str),
        Some("Preferred over weak-hash in hygiene.yaml")
    );
    assert!(kb_with_notes.index::<UnregisteredKind>().is_none());

    let cached = Kb::builder()
        .register::<PolicyNotes>()
        .trust(BaseTrust::Development)
        .base(staged.path())
        .cache(cache.clone())
        .load()
        .expect("reload KB from cache");
    assert_eq!(cached.digest(), kb_with_notes.digest());
    assert!(cached.index::<PolicyNotes>().is_some());

    let without_custom = Kb::builder()
        .trust(BaseTrust::Development)
        .base(staged.path())
        .cache(cache)
        .load()
        .expect("load KB without custom kind");
    assert!(without_custom.index::<PolicyNotes>().is_none());
    assert_ne!(without_custom.digest(), kb_with_notes.digest());

    let path = ext_dir.join("policy-notes.yaml");
    let load = || {
        Kb::builder()
            .register::<PolicyNotes>()
            .trust(BaseTrust::Development)
            .base(staged.path())
            .load()
    };
    let original = fs::read_to_string(&path).expect("read notes");
    fs::write(&path, format!("# Documentation\n{original}")).expect("add comment");
    assert_eq!(
        load().expect("reload notes").digest(),
        kb_with_notes.digest()
    );
    fs::write(&path, original.replace("Preferred", "Recommended")).expect("edit note");
    assert_ne!(
        load().expect("load changed note").digest(),
        kb_with_notes.digest()
    );
    fs::copy(&path, ext_dir.join("policy-notes.yml")).expect("duplicate normalized name");
    assert!(load().is_err_and(|error| error.to_string().contains("two source files normalize")));
}

#[test]
fn invalid_custom_document_and_duplicate_kind_fail_closed() {
    let staged = stage_real_kb_fixture();
    let ext_dir = staged.path().join("extensions");
    fs::create_dir_all(&ext_dir).expect("create extensions dir");
    fs::write(
        ext_dir.join("policy-notes.yaml"),
        "kind: example.policy-notes\nalgorithm: sha-256\n",
    )
    .expect("write invalid custom document");

    let err = Kb::builder()
        .register::<PolicyNotes>()
        .trust(BaseTrust::Development)
        .base(staged.path())
        .load()
        .expect_err("schema violation must fail");
    assert!(matches!(err, KbError::Schema(_)), "unexpected error: {err}");

    let dup_err = Kb::builder()
        .register::<PolicyNotes>()
        .register::<DuplicatePolicyNotes>()
        .trust(BaseTrust::Development)
        .base(staged.path())
        .load()
        .expect_err("duplicate kind ID must fail");
    assert!(
        matches!(dup_err, KbError::Schema(_)),
        "unexpected error: {dup_err}"
    );
}

#[test]
fn malformed_extension_yaml_fails_closed() {
    let staged = stage_real_kb_fixture();
    let ext_dir = staged.path().join("extensions");
    fs::create_dir_all(&ext_dir).expect("create extensions dir");
    fs::write(ext_dir.join("broken.yaml"), "kind: [unterminated\n").expect("write broken yaml");

    let err = Kb::builder()
        .register::<PolicyNotes>()
        .trust(BaseTrust::Development)
        .base(staged.path())
        .load()
        .expect_err("malformed yaml must fail closed");
    assert!(matches!(err, KbError::Bundle(_)), "unexpected error: {err}");
}

#[test]
fn validates_extension_namespace_ecosystem_and_builder_guards() {
    let ns = ExtensionNamespace::parse("vendor.crypto-1").expect("valid namespace");
    assert_eq!(ns.as_str(), "vendor.crypto-1");
    for bad in ["", "Vendor", "1abc", "bad_ns", "bad/ns"] {
        assert!(ExtensionNamespace::parse(bad).is_err(), "accepted {bad}");
    }

    let eco = Ecosystem::parse("node-crypto").expect("valid ecosystem");
    assert_eq!(eco.as_str(), "node-crypto");
    for bad in ["", "Node", "node_crypto", "node.crypto", "9js"] {
        assert!(Ecosystem::parse(bad).is_err(), "accepted {bad}");
    }

    let staged = stage_real_kb_fixture();
    let dummy_ext = Extension::new(
        staged.path().join("missing.tar"),
        Digest::sha256_of(b"real-extension-guard-check"),
        ns,
        TrustPolicy::default(),
    );
    let dev_ext_err = Kb::builder()
        .trust(BaseTrust::Development)
        .base(staged.path())
        .extensions([dummy_ext])
        .load()
        .expect_err("development base must reject extensions");
    assert!(matches!(dev_ext_err, KbError::Schema(_)));

    let blake_err = Kb::builder()
        .trust(BaseTrust::Pinned {
            digest: Digest::blake3_of(b"wrong-algorithm"),
            trust: TrustPolicy::default(),
        })
        .base(staged.path())
        .load()
        .expect_err("blake3 pin must fail");
    assert!(matches!(blake_err, KbError::Schema(_)));
}

#[derive(Debug, PartialEq, Eq)]
struct DerivedNoteCount(usize);

struct TestSymbolLookup;

impl qlens_kb::ext::SymbolLookup for TestSymbolLookup {
    fn constant_entry(
        &self,
        _kb: &Kb,
        ecosystem: &str,
        pkg: &str,
        _has_import: bool,
        member: &str,
    ) -> Option<qlens_kb::ext::SymbolConstant> {
        (ecosystem == "go" && pkg == "crypto/sha256" && member == "Size").then(|| {
            qlens_kb::ext::SymbolConstant {
                role: "int".into(),
                value: "32".into(),
            }
        })
    }

    fn is_suite_name(&self, _kb: &Kb, name: &str) -> bool {
        name == "TLS_AES_256_GCM_SHA384"
    }
}

fn build_archive_with_custom_entry(
    staged: &Path,
    out: &Path,
    entry_path: &str,
    entry_kind: &str,
    entry_bytes: &[u8],
) -> Digest {
    let base_tar = staged.join("base-only.tar");
    let manifest_yaml_path = staged.join("manifest.yaml");
    let manifest_yaml = fs::read_to_string(&manifest_yaml_path).expect("read fixture manifest");
    if !manifest_yaml.contains("policies/hygiene.yaml") {
        fs::write(
            &manifest_yaml_path,
            format!(
                "{}\n- policies/hygiene.yaml\n- recipes/digest.yaml\n",
                manifest_yaml.trim_end()
            ),
        )
        .expect("append policy and recipe entries");
    }
    let base_manifest = qlens_kb::build_release_bundle(
        staged,
        &base_tar,
        &qlens_kb::BundleBuildOptions::default(),
        None,
    )
    .expect("build base archive");

    let mut files = base_manifest.files.clone();
    let sha_hex = Digest::sha256_of(entry_bytes).to_canonical_string();
    let sha_raw = sha_hex
        .strip_prefix("sha256:")
        .expect("sha256 prefix")
        .to_owned();
    files.push(qlens_kb::ManifestFileEntry {
        path: entry_path.to_owned(),
        kind: entry_kind.to_owned(),
        sha256: sha_raw,
        size: entry_bytes.len() as u64,
    });
    files.sort_by(|a, b| a.path.cmp(&b.path));

    let content_digest = qlens_kb::bundle::compute_manifest_content_digest(
        &base_manifest.kb_version,
        base_manifest.schema_version,
        base_manifest.min_schema_version,
        &files,
    )
    .expect("recompute content digest");
    let manifest = qlens_kb::BundleManifest {
        kb_version: base_manifest.kb_version,
        schema_version: base_manifest.schema_version,
        min_schema_version: base_manifest.min_schema_version,
        created: base_manifest.created,
        content_digest,
        extension: None,
        files,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).expect("encode manifest");

    let mut tar_entries = BTreeMap::new();
    let mut reader = tar::Archive::new(fs::File::open(&base_tar).expect("open base tar"));
    for item in reader.entries().expect("tar entries") {
        let mut entry = item.expect("tar entry");
        let path = entry
            .path()
            .expect("entry path")
            .to_string_lossy()
            .into_owned();
        if path == qlens_kb::MANIFEST_ENTRY_PATH {
            continue;
        }
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut buf).expect("read entry");
        tar_entries.insert(path, buf);
    }
    tar_entries.insert(entry_path.to_owned(), entry_bytes.to_vec());
    tar_entries.insert(qlens_kb::MANIFEST_ENTRY_PATH.to_owned(), manifest_bytes);

    let out_file = fs::File::create(out).expect("create custom archive");
    let mut builder = tar::Builder::new(out_file);
    for (path, bytes) in tar_entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, bytes.as_slice())
            .expect("append entry");
    }
    builder.finish().expect("finish tar");
    Digest::sha256_of(&fs::read(out).expect("read archive"))
}

#[test]
fn pinned_archive_loads_registered_custom_kind_and_rejects_unregistered() {
    let staged = stage_real_kb_fixture();
    let archive = staged.path().join("with-custom.tar");
    let doc_bytes = serde_json::json!({
        "kind": "example.policy-notes",
        "algorithm": "sha-256",
        "alias_ecosystem": "node",
        "alias": "sha256",
        "note": "Verified inside pinned archive"
    })
    .to_string();
    let pin = build_archive_with_custom_entry(
        staged.path(),
        &archive,
        "notes/policy-notes.json",
        "example.policy-notes",
        doc_bytes.as_bytes(),
    );

    let loaded = Kb::builder()
        .register::<PolicyNotes>()
        .derive(|kb| DerivedNoteCount(kb.index::<PolicyNotes>().map_or(0, BTreeMap::len)))
        .symbol_lookup(std::sync::Arc::new(TestSymbolLookup))
        .trust(BaseTrust::Pinned {
            digest: pin,
            trust: TrustPolicy::default(),
        })
        .base(&archive)
        .load()
        .expect("load pinned archive with registered custom kind");

    assert_eq!(
        loaded
            .index::<PolicyNotes>()
            .and_then(|m| m.get("sha-256"))
            .map(String::as_str),
        Some("Verified inside pinned archive")
    );
    assert_eq!(
        loaded.ext_index::<DerivedNoteCount>(),
        Some(&DerivedNoteCount(1))
    );
    assert_eq!(
        loaded
            .constant_entry("go", "crypto/sha256", true, "Size")
            .map(|c| (c.role, c.value)),
        Some(("int".into(), "32".into()))
    );
    assert!(loaded.is_tls_ciphersuite_name("TLS_AES_256_GCM_SHA384"));

    // Verify Pinned honors the supplied operator TrustPolicy rather than overriding it.
    let weak_policy_err = Kb::builder()
        .register::<PolicyNotes>()
        .trust(BaseTrust::Pinned {
            digest: pin,
            trust: TrustPolicy::allow_unsigned_dev(),
        })
        .base(&archive)
        .load()
        .expect_err("pinned mode must reject development signature overrides");
    assert!(
        weak_policy_err
            .to_string()
            .contains("development signature overrides"),
        "unexpected error: {weak_policy_err}"
    );

    // Verify cached archive loading keeps custom kinds, derived indexes, and symbol lookup.
    let cache_dir = staged.path().join("cache");
    std::fs::create_dir_all(&cache_dir).expect("cache dir");
    let archive_name = format!(
        "qlens-kb-{}.tar",
        pin.to_canonical_string().trim_start_matches("sha256:")
    );
    std::fs::copy(&archive, cache_dir.join(&archive_name)).expect("stage cached archive");
    let reference = "example.org/kb/custom:pinned";
    let pointer = serde_json::json!({
        "kb_version": loaded.version(),
        "content_digest": loaded.digest().to_canonical_string(),
        "archive_digest": pin.to_canonical_string(),
        "supplement_digests": [],
        "bundle_file": archive_name,
        "signed": loaded.is_signed(),
        "reference": reference,
    });
    std::fs::write(
        cache_dir.join("current.json"),
        serde_json::to_vec(&pointer).expect("serialize pointer"),
    )
    .expect("write current.json");
    let cached = Kb::builder()
        .register::<PolicyNotes>()
        .derive(|kb| DerivedNoteCount(kb.index::<PolicyNotes>().map_or(0, BTreeMap::len)))
        .symbol_lookup(std::sync::Arc::new(TestSymbolLookup))
        .trust(BaseTrust::Pinned {
            digest: pin,
            trust: TrustPolicy::default(),
        })
        .load_cached(&cache_dir, reference)
        .expect("load cached pinned archive with custom kind");
    assert_eq!(
        cached.ext_index::<DerivedNoteCount>(),
        Some(&DerivedNoteCount(1))
    );
    assert!(cached.is_tls_ciphersuite_name("TLS_AES_256_GCM_SHA384"));

    let dev_cached_err = Kb::builder()
        .trust(BaseTrust::Development)
        .load_cached(&cache_dir, reference)
        .expect_err("development trust must reject load_cached");
    assert!(matches!(dev_cached_err, KbError::Schema(_)));

    let err = Kb::builder()
        .trust(BaseTrust::Pinned {
            digest: pin,
            trust: TrustPolicy::default(),
        })
        .base(&archive)
        .load()
        .expect_err("unregistered custom kind in archive must fail closed");
    assert!(
        err.to_string().contains("unknown document kind"),
        "unexpected error: {err}"
    );
}
