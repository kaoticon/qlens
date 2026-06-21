// Breadcrumb: crates/qlens-kb/src/resolve.rs — Ordered composition and caching of verified KB archives.
//! QLens › Knowledge base › Ordered composition of verified KB archives.
//!
//! Authenticate each layer before applying its declared extensions. Build
//! direct and workspace snapshots together without mutating an active index.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use qlens_core::Digest;
use serde_json::{json, Value};

use crate::bundle::{sha256_bytes, snapshot, Snapshot};
use crate::ext::Extension;
use crate::extension::compat::{self, Difference};
use crate::kb::build_kb_from_entries_with_custom;
use crate::{
    ArchiveEvidence, BundleVerification, DeploymentPolicy, Kb, KbError, KbFileKind, TrustPolicy,
};

pub(crate) fn digest(provenance: &Value) -> Result<Digest, KbError> {
    let canonical = serde_jcs::to_vec(provenance).map_err(|source| KbError::Json {
        path: "KB provenance".into(),
        source,
    })?;
    Ok(Digest::from_sha256(sha256_bytes(&canonical)))
}

/// Assembled core entries, custom documents, and model supplier digests for one resolved layer.
struct LayerResolutionInputs {
    resolved: Vec<(String, KbFileKind, Vec<u8>)>,
    custom_docs: BTreeMap<std::any::TypeId, Vec<crate::ext::KbDocument>>,
    suppliers: BTreeMap<String, String>,
}

/// Collects validated core entries, custom documents, and model suppliers from accumulated sources.
fn collect_layer_resolution_inputs(
    sources: &Sources,
    entries: &BTreeMap<String, Vec<u8>>,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<LayerResolutionInputs, KbError> {
    let mut resolved = Vec::with_capacity(sources.len());
    let mut custom_docs: BTreeMap<std::any::TypeId, Vec<crate::ext::KbDocument>> = BTreeMap::new();
    let mut suppliers = BTreeMap::new();
    for (path, (kind_id, supplier)) in sources {
        let bytes = entries
            .get(path)
            .ok_or_else(|| KbError::Schema(format!("missing {path}")))?;
        if let Some(core_kind) = KbFileKind::from_id(kind_id) {
            if core_kind == KbFileKind::ApiModel {
                let models: Value =
                    serde_json::from_slice(bytes).map_err(|source| KbError::Json {
                        path: path.clone(),
                        source,
                    })?;
                let rows = models
                    .as_array()
                    .map_or(std::slice::from_ref(&models), Vec::as_slice);
                for row in rows {
                    let id = row["model"]
                        .as_str()
                        .ok_or_else(|| KbError::Schema(format!("{path}: missing model ID")))?;
                    suppliers.insert(id.to_owned(), supplier.clone());
                }
            }
            resolved.push((path.clone(), core_kind, bytes.clone()));
        } else if let Some(kind) = custom_kinds.iter().find(|k| k.id == kind_id.as_str()) {
            let value = if path.ends_with(".j2") {
                let text = std::str::from_utf8(bytes).map_err(|err| {
                    KbError::Schema(format!("{path}: template is not valid UTF-8: {err}"))
                })?;
                Value::String(text.to_owned())
            } else {
                serde_json::from_slice(bytes).map_err(|source| KbError::Json {
                    path: path.clone(),
                    source,
                })?
            };
            custom_docs
                .entry(kind.type_id)
                .or_default()
                .push(crate::ext::KbDocument::new(path.clone(), kind.id, value));
        } else {
            return Err(KbError::Schema(format!(
                "unknown document kind `{kind_id}` for `{path}`"
            )));
        }
    }
    Ok(LayerResolutionInputs {
        resolved,
        custom_docs,
        suppliers,
    })
}

impl DeploymentPolicy {
    /// Reverify the cached selection under current requirements. A cache
    /// pointer can locate the bytes but cannot supply an operator pin.
    ///
    /// # Errors
    ///
    /// Rejects unapproved, stale, partial and damaged selections.
    pub fn load_cached(
        &self,
        cache: &Path,
        reference: &str,
        extensions: &[Extension],
    ) -> Result<Kb, KbError> {
        self.load_cached_with_kinds(cache, reference, extensions, ExtensionKinds::default())
    }

    /// Revalidate and load a cached archive with optional custom extension kinds.
    pub(crate) fn load_cached_with_kinds(
        &self,
        cache: &Path,
        reference: &str,
        extensions: &[Extension],
        kinds: ExtensionKinds<'_>,
    ) -> Result<Kb, KbError> {
        self.validate_extensions(extensions)?;
        let raw = std::fs::read(cache.join("current.json"))?;
        let pointer: crate::KbCachePointer =
            serde_json::from_slice(&raw).map_err(|source| KbError::Json {
                path: "current.json".into(),
                source,
            })?;
        if pointer.reference != reference {
            return Err(KbError::ReferenceNotCached);
        }
        if !pointer.supplement_digests.iter().eq(extensions
            .iter()
            .map(|ext| ext.digest.to_canonical_string())
            .collect::<Vec<_>>()
            .iter()
            .map(String::as_str))
        {
            return Err(KbError::Schema(
                "cached KB ordered extensions differ".into(),
            ));
        }
        let local = |name: &str| -> Result<PathBuf, KbError> {
            let file = cache.join(name);
            if Path::new(name).file_name() != Some(std::ffi::OsStr::new(name))
                || name.contains('\\')
                || !file.symlink_metadata()?.is_file()
            {
                return Err(KbError::Schema("expected a regular cached archive".into()));
            }
            Ok(file)
        };
        if self.pin.is_some() && self.pin != pointer.archive_digest {
            return Err(KbError::Schema(
                "cached KB base differs from operator pin".into(),
            ));
        }
        let mut resolved_exts = extensions.to_vec();
        let base = if let Some(digest) = &pointer.archive_digest {
            let name = crate::bundle::archive_name(digest)?;
            if (extensions.is_empty() && pointer.bundle_file != name)
                || (!extensions.is_empty() && !pointer.bundle_file.is_empty())
            {
                return Err(KbError::Schema("inconsistent cache selection".into()));
            }
            for ext in &mut resolved_exts {
                ext.path = local(&crate::bundle::archive_name(
                    &ext.digest.to_canonical_string(),
                )?)?;
            }
            local(&name)?
        } else if extensions.is_empty() {
            local(&pointer.bundle_file)?
        } else {
            return Err(KbError::Schema(
                "layered cache requires an archive pin".into(),
            ));
        };
        let resolved = self
            .resolve_with_kinds(&base, &resolved_exts, None, false, kinds)?
            .validated()?;
        let kb = resolved.kb;
        if pointer
            .archive_digest
            .is_some_and(|digest| digest != resolved.base.digest)
            || kb.digest().to_canonical_string() != pointer.content_digest
            || kb.version() != pointer.kb_version
            || kb.is_signed() != pointer.signed
        {
            return Err(KbError::Schema("cached KB metadata mismatch".into()));
        }
        Ok(kb)
    }

    /// Verify a base followed by ordered KB extensions, then rebuild the
    /// complete set of indexes from the combined documents.
    ///
    /// # Errors
    ///
    /// Fails as a unit on any invalid pin, trust claim, extension or reference.
    pub fn load(&self, base: &Path, extensions: &[Extension]) -> Result<Kb, KbError> {
        self.load_with_kinds(base, extensions, ExtensionKinds::default())
    }

    /// Verify and load a base and extensions with optional custom extension kinds.
    pub(crate) fn load_with_kinds(
        &self,
        base: &Path,
        extensions: &[Extension],
        kinds: ExtensionKinds<'_>,
    ) -> Result<Kb, KbError> {
        Ok(self
            .resolve_with_kinds(base, extensions, None, false, kinds)?
            .validated()?
            .kb)
    }

    /// Verify and install a standalone base without replacing an existing file.
    ///
    /// # Errors
    ///
    /// Rejects invalid archives, verification failures and occupied destinations.
    pub fn import_new(&self, input: &Path, out: &Path) -> Result<Kb, KbError> {
        let parent = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let resolved = self.resolve(input, &[], Some(parent), false)?.validated()?;
        resolved
            .base
            .file
            .persist_noclobber(out)
            .map_err(|e| e.error)?;
        Ok(resolved.kb)
    }
}

type Sources = BTreeMap<String, (String, String)>;
type Documents = BTreeMap<String, Vec<u8>>;

/// Intermediate results never cross the loader boundary. Diagnostics can
/// inspect incompatibilities without granting access to a rejected snapshot.
pub(crate) struct Resolution {
    pub(crate) kb: Kb,
    pub(crate) base: Snapshot,
    pub(crate) layers: Vec<Snapshot>,
    pub(crate) verification: BundleVerification,
    pub(crate) entries: Documents,
    pub(crate) sources: Sources,
    pub(crate) effective_schema: u32,
    pub(crate) effective_min_schema: u32,
    pub(crate) effective_created: String,
    pub(crate) differences: Vec<Difference>,
}

impl Resolution {
    /// Rejects the resolution if any incompatible difference was recorded.
    pub(crate) fn validated(self) -> Result<Self, KbError> {
        if let Some(first) = self.differences.first() {
            return Err(KbError::Schema(format!(
                "{} incompatible KB changes, first in {} at {}{} ({})",
                self.differences.len(),
                first.namespace,
                first.document,
                first.field,
                first.reason
            )));
        }
        Ok(self)
    }

    /// Emits a canonical standalone `manifest.json` describing the resolved effective entries and
    /// inserts it into the returned map.
    ///
    /// Extension claims are omitted so the exported directory can be loaded as a standalone KB
    /// directory with its effective `kb_version`, schema bounds, creation timestamp, sorted file
    /// inventory, and flattened content digest.
    pub(crate) fn into_entries_with_manifest(mut self) -> Result<Documents, KbError> {
        let mut manifest_files = Vec::with_capacity(self.entries.len());
        for (path, bytes) in &self.entries {
            let (kind, _) = self
                .sources
                .get(path)
                .ok_or_else(|| KbError::Schema(format!("missing source kind for `{path}`")))?;
            let size = u64::try_from(bytes.len()).map_err(|_| {
                KbError::Schema(format!("export entry `{path}` exceeds u64::MAX bytes"))
            })?;
            manifest_files.push(crate::ManifestFileEntry {
                path: path.clone(),
                kind: kind.clone(),
                sha256: crate::bundle::sha256_hex(bytes),
                size,
            });
        }
        let kb_version = self.kb.version().to_owned();
        let content_digest = crate::compute_manifest_content_digest(
            &kb_version,
            self.effective_schema,
            self.effective_min_schema,
            &manifest_files,
        )?;
        let manifest = crate::BundleManifest {
            kb_version,
            schema_version: self.effective_schema,
            min_schema_version: self.effective_min_schema,
            created: self.effective_created,
            content_digest,
            files: manifest_files,
            extension: None,
        };
        let manifest_bytes = crate::bundle::encode_manifest_json(&manifest)?;
        self.entries
            .insert(crate::MANIFEST_ENTRY_PATH.to_owned(), manifest_bytes);
        Ok(self.entries)
    }
}

/// Custom extension registrations, derived indexes, and symbol-lookup hook passed during loading.
#[derive(Clone, Copy, Default)]
pub(crate) struct ExtensionKinds<'a> {
    pub(crate) custom_kinds: &'a [crate::ext::RegisteredKind],
    pub(crate) custom_specs: &'a [(std::any::TypeId, &'static str, crate::ext::IndexBuilderFn)],
    pub(crate) derived: &'a [(std::any::TypeId, crate::ext::DerivedBuilderFn)],
    pub(crate) symbol_lookup: Option<&'a Arc<dyn crate::ext::SymbolLookup>>,
}

impl DeploymentPolicy {
    pub(crate) fn resolve(
        &self,
        base: &Path,
        extensions: &[Extension],
        destination: Option<&Path>,
        building: bool,
    ) -> Result<Resolution, KbError> {
        self.resolve_with_kinds(
            base,
            extensions,
            destination,
            building,
            ExtensionKinds::default(),
        )
    }

    /// Resolves a base archive and ordered extensions using caller-supplied [`ExtensionKinds`].
    pub(crate) fn resolve_with_kinds(
        &self,
        base: &Path,
        extensions: &[Extension],
        destination: Option<&Path>,
        building: bool,
        kinds: ExtensionKinds<'_>,
    ) -> Result<Resolution, KbError> {
        let custom_kinds = kinds.custom_kinds;
        let custom_specs = kinds.custom_specs;
        let derived = kinds.derived;
        let symbol_lookup = kinds.symbol_lookup;
        self.validate_extensions(extensions)?;
        let base = snapshot(base, destination, self.pin.as_deref())?;
        let (verified, mut entries) =
            base.verify_with_kinds(&self.trust, self.mode, custom_kinds)?;
        let mut direct = Kb::from_verified_base_with_kinds(
            &verified,
            &entries,
            custom_kinds,
            custom_specs,
            derived,
            symbol_lookup,
        )?;
        let mut archives = vec![ArchiveEvidence {
            expected_sha256: self.pin.clone(),
            actual_sha256: base.digest.clone(),
            signed: verified.signed,
            namespace: None,
        }];
        self.record(&mut direct, &[], archives.clone(), verified.pq_verified);
        let direct = Arc::new(direct);
        let manifest = &verified.manifest;
        let mut sources = Sources::new();
        for file in &manifest.files {
            sources.insert(
                file.path.clone(),
                (file.kind.clone(), manifest.content_digest.clone()),
            );
        }
        let effective_schema = manifest.schema_version;
        let effective_min_schema = manifest.min_schema_version;
        let effective_created = manifest.created.clone();
        // Exclude the manifest and its signature material from the composition.
        entries.retain(|path, _| sources.contains_key(path));
        let mut result = Resolution {
            kb: (*direct).clone(),
            entries,
            sources,
            effective_schema,
            effective_min_schema,
            effective_created,
            differences: Vec::new(),
            base,
            layers: Vec::new(),
            verification: verified,
        };
        let manifest = &result.verification.manifest;
        let mut dependencies = Vec::new();
        let mut layers = Vec::new();
        let mut signed = result.verification.signed;
        let mut pq_verified = result.verification.pq_verified;
        for ext in extensions {
            let ext_digest = ext.digest.to_canonical_string();
            let copy = snapshot(&ext.path, destination, Some(&ext_digest))?;
            let (next, mut data) = copy.verify_with_kinds(&ext.trust, self.mode, custom_kinds)?;
            pq_verified &= next.pq_verified;
            archives.push(ArchiveEvidence {
                expected_sha256: Some(ext_digest),
                actual_sha256: copy.digest.clone(),
                signed: next.signed,
                namespace: Some(ext.namespace.as_str().to_owned()),
            });
            if destination.is_some() {
                result.layers.push(copy);
            }
            let layer = next.manifest;
            if layer.content_digest == manifest.content_digest
                || dependencies.contains(&layer.content_digest)
            {
                return Err(KbError::Schema("repeated extension".into()));
            }
            if signed != next.signed && !building {
                return Err(KbError::Schema(
                    "signed and unsigned extensions cannot be mixed".into(),
                ));
            }
            crate::extension::apply_extension(
                &layer,
                &manifest.content_digest,
                ext.namespace.as_str(),
                &dependencies,
                &result.entries,
                &mut data,
            )?;
            dependencies.push(layer.content_digest.clone());
            // QLG 1.0 requires each layer to report replacements. Typed additions replace nothing.
            layers.push(
                json!({"digest":layer.content_digest,"namespace":ext.namespace.as_str(),"replaces":[]}),
            );
            signed &= next.signed;
            for file in layer.files {
                let bytes = data
                    .remove(&file.path)
                    .ok_or_else(|| KbError::Schema(format!("missing {}", file.path)))?;
                if let Some(previous) = result.entries.get(&file.path) {
                    if result.sources[&file.path].0 != file.kind {
                        return Err(KbError::Schema(format!("schema change for {}", file.path)));
                    }
                    if let Some(core_kind) = KbFileKind::from_id(&file.kind) {
                        result.differences.extend(compat::compare_document(
                            ext.namespace.as_str(),
                            &file.path,
                            core_kind,
                            previous,
                            &bytes,
                        )?);
                    }
                }
                result
                    .sources
                    .insert(file.path.clone(), (file.kind, layer.content_digest.clone()));
                result.entries.insert(file.path, bytes);
            }

            // Validate each intermediate state. A later layer cannot conceal a
            // removed capability, broken cross-reference or ambiguous binding.
            let provenance =
                json!({"version":1,"base":manifest.content_digest,"layers":layers,"local":[]});
            let inputs =
                collect_layer_resolution_inputs(&result.sources, &result.entries, custom_kinds)?;
            result.effective_schema = layer.schema_version;
            result.effective_min_schema = layer.min_schema_version;
            result.effective_created = layer.created;
            let mut kb = build_kb_from_entries_with_custom(
                layer.kb_version,
                digest(&provenance)?,
                signed,
                direct.signer_subject().map(str::to_owned),
                &inputs.resolved,
                custom_specs,
                &inputs.custom_docs,
            )?;
            crate::ext::finalize_extensions(&mut kb, derived, symbol_lookup);
            kb.check_model_suppliers(&inputs.suppliers)?;
            result
                .differences
                .extend(result.kb.compare_indexes(ext.namespace.as_str(), &kb));
            kb.provenance = Some(provenance);
            kb.direct = Some(Arc::clone(&direct));
            result.kb = kb;
        }
        result.differences.sort();
        if !extensions.is_empty() {
            self.record(&mut result.kb, extensions, archives, pq_verified);
        }
        Ok(result)
    }
}

/// Validate an unsigned extension archive containing registered custom document kinds
/// against an authenticated base archive without mutating any cache.
///
/// # Errors
///
/// Fails closed on invalid manifests, stale claims, schema errors, or incompatible changes.
pub fn validate_candidate_with_kinds(
    base: &Path,
    trust: &TrustPolicy,
    ext: Extension,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<(), KbError> {
    let custom_specs: Vec<_> = custom_kinds
        .iter()
        .map(|k| (k.type_id, k.id, k.index_fn))
        .collect();
    DeploymentPolicy::internal(trust)
        .resolve_with_kinds(
            base,
            &[ext],
            None,
            true,
            ExtensionKinds {
                custom_kinds,
                custom_specs: &custom_specs,
                derived: &[],
                symbol_lookup: None,
            },
        )?
        .validated()
        .map(drop)
}

#[cfg(test)]
mod tests {
    mod deployment;

    use super::*;
    use crate::extension::{ExtensionManifest, ExtensionTarget};
    use crate::{build_release_bundle, kb_import, BundleBuildOptions, BundleError, BundleManifest};
    use std::fs;
    use tempfile::tempdir;

    fn source_manifest(
        path: &Path,
        version: &str,
        file: &str,
        extension: Option<&ExtensionManifest>,
    ) {
        source_manifest_files(path, version, &[file], extension);
    }

    fn source_manifest_files(
        path: &Path,
        version: &str,
        files: &[&str],
        extension: Option<&ExtensionManifest>,
    ) {
        let mut metadata = json!({
            "kb_version":version,
            "schema_version":1,
            "min_schema_version":1,
            "created":"2026-01-01T00:00:00Z",
            "files":files,
        });
        if let Some(claims) = extension {
            metadata["extension"] = json!(claims);
        }
        fs::write(path.join("manifest.yaml"), metadata.to_string()).unwrap();
    }

    fn model_source(path: &Path, version: &str, extension: Option<&ExtensionManifest>) {
        fs::create_dir_all(path.join("models/python")).unwrap();
        let file = "models/python/vault.yaml";
        source_manifest(path, version, file, extension);
        let mut model = json!({
            "model":"vault",
            "library":{"ecosystem":"python","purl":"pkg:pypi/vault"},
            "maturity":"stable",
            "functions":{"load":{"symbols":["vault.load"],"operation":"key_load"}}
        });
        if extension.is_some() {
            model["functions"]["load"]["key_origin"] = json!("kms");
        }
        fs::write(path.join(file), model.to_string()).unwrap();
    }

    fn extension(base: &BundleManifest) -> ExtensionManifest {
        let file = &base.files[0];
        ExtensionManifest {
            namespace: "extension".into(),
            base_digest: base.content_digest.clone(),
            dependencies: vec![],
            extensions: vec![ExtensionTarget {
                id: file.path.clone(),
                kind: file.file_kind().unwrap(),
                predecessor: format!("sha256:{}", file.sha256),
            }],
        }
    }

    fn curve_source(path: &Path) {
        fs::create_dir_all(path.join("algorithms")).unwrap();
        source_manifest_files(
            path,
            "1.0",
            &["algorithms/curves.yaml", "algorithms/families.yaml"],
            None,
        );
        fs::write(
            path.join("algorithms/families.yaml"),
            r#"
- id: ec
  family: EC
  primitive: key-agree
  maturity: stable
  quantum: { status: shor_broken, effective_bits: 0 }
  refs: ["RFC 5480"]
"#,
        )
        .unwrap();
        fs::write(
            path.join("algorithms/curves.yaml"),
            r#"
- id: secp256r1
  family: NIST-P
  algorithm: ec
  field_bits: 256
  classical_bits: 128
  quantum: { status: shor_broken, effective_bits: 0 }
  maturity: stable
  refs: ["RFC 5480"]
"#,
        )
        .unwrap();
    }

    #[test]
    fn ordered_snapshot_requires_pins_namespace_and_current_document() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let src = root.join("input");
        let base = root.join("base.tar");
        let layer = root.join("layer.tar");
        let options = BundleBuildOptions::default();
        let dev = TrustPolicy::allow_unsigned_dev();
        model_source(&src, "1.0", None);
        let original = build_release_bundle(&src, &base, &options, None).unwrap();
        let single = DeploymentPolicy::internal(&dev).load(&base, &[]).unwrap();
        assert_eq!(
            single.digest().to_canonical_string(),
            original.content_digest
        );
        assert!(single.provenance().is_none());
        assert!(Kb::load_bundle(&base, &TrustPolicy::default()).is_err());
        let mut dependency = extension(&original);
        let targets = std::mem::take(&mut dependency.extensions);
        model_source(&src, "1.1", Some(&dependency));
        assert!(build_release_bundle(&src, &layer, &options, Some((&base, &dev))).is_err());
        assert!(!layer.exists());
        dependency.extensions = targets;
        model_source(&src, "1.1", Some(&dependency));
        let built = build_release_bundle(&src, &layer, &options, Some((&base, &dev))).unwrap();
        let bytes = fs::read(&layer).unwrap();
        let ext = Extension::new(
            &layer,
            Digest::sha256_of(&bytes),
            crate::ext::ExtensionNamespace::parse(&dependency.namespace).unwrap(),
            dev.clone(),
        );
        let loaded = DeploymentPolicy::internal(&dev)
            .load(&base, std::slice::from_ref(&ext))
            .unwrap();
        assert_ne!(loaded.digest(), single.digest());
        assert_eq!(loaded.direct().digest(), single.digest());
        assert_eq!(loaded.direct().version(), "1.0");
        assert!(std::ptr::eq(single.direct(), &single));
        assert!(loaded.direct().provenance().is_none());
        let exports = compat::export_ordered(&base, &dev, std::slice::from_ref(&ext)).unwrap();
        assert_eq!(exports.len(), 1);
        let path = &original.files[0].path;
        let with_manifest =
            compat::export_ordered_with_manifest(&base, &dev, std::slice::from_ref(&ext)).unwrap();
        assert_eq!(with_manifest.len(), 2);
        assert_eq!(with_manifest[path], exports[path]);
        let manifest_bytes = &with_manifest[crate::MANIFEST_ENTRY_PATH];
        assert_eq!(manifest_bytes.last(), Some(&b'\n'));
        let manifest_val: Value = serde_json::from_slice(manifest_bytes).unwrap();
        assert!(manifest_val.get("extension").is_none());
        assert_eq!(
            manifest_bytes.as_slice(),
            [serde_jcs::to_vec(&manifest_val).unwrap(), b"\n".to_vec()].concat()
        );
        crate::validate_kb_value(
            KbFileKind::Manifest,
            crate::MANIFEST_ENTRY_PATH,
            &manifest_val,
        )
        .unwrap();
        let exported_manifest: BundleManifest = serde_json::from_value(manifest_val).unwrap();
        assert_eq!(exported_manifest.kb_version, "1.1");
        assert_eq!(exported_manifest.schema_version, built.schema_version);
        assert_eq!(
            exported_manifest.min_schema_version,
            built.min_schema_version
        );
        assert_eq!(exported_manifest.created, built.created);
        assert!(exported_manifest.extension.is_none());
        let export_dir = root.join("exported");
        for (rel, content) in &with_manifest {
            let target = export_dir.join(rel);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(target, content).unwrap();
        }
        let dir_kb = Kb::load_dir(&export_dir).unwrap();
        assert_eq!(dir_kb.version(), "1.1");
        assert_eq!(
            dir_kb.digest().to_canonical_string(),
            exported_manifest.content_digest
        );
        let base_with_manifest = compat::export_ordered_with_manifest(&base, &dev, &[]).unwrap();
        let base_manifest: BundleManifest =
            serde_json::from_slice(&base_with_manifest[crate::MANIFEST_ENTRY_PATH]).unwrap();
        assert_eq!(base_manifest, original);
        let direct = crate::extract_bundle_entry(&base, path).unwrap().unwrap();
        let mut expected: Value = serde_json::from_slice(&direct).unwrap();
        assert!(expected["functions"]["load"].get("key_origin").is_none());
        expected["functions"]["load"]["key_origin"] = json!("kms");
        assert_eq!(
            serde_json::from_slice::<Value>(&exports[path]).unwrap(),
            expected
        );
        assert_eq!(built.extension.as_ref(), Some(&dependency));
        let provenance = json!({
            "version":1,"base":original.content_digest,
            "layers":[{"digest":built.content_digest,"namespace":ext.namespace.as_str(),"replaces":[]}],
            "local":[]
        });
        assert_eq!(loaded.provenance(), Some(&provenance));
        assert_eq!(loaded.digest(), digest(&provenance).unwrap());
        assert_eq!(loaded.version(), "1.1");
        assert!(Kb::load_bundle(&layer, &dev).is_err());
        assert!(Kb::load_dir(&src).is_err());
        let mut other = ext.clone();
        other.namespace = crate::ext::ExtensionNamespace::parse("another").unwrap();
        let internal = DeploymentPolicy::internal(&dev);
        assert!(internal.load(&base, &[other]).is_err());
        assert!(internal.load(&base, &[ext.clone(), ext.clone()]).is_err());
        // The base content digest cannot stand in for the prior document hash.
        dependency.extensions[0].predecessor = original.content_digest.clone();
        model_source(&src, "1.2", Some(&dependency));
        assert!(build_release_bundle(&src, &layer, &options, Some((&base, &dev))).is_err());
        assert_eq!(fs::read(&layer).unwrap(), bytes);
        let cache = root.join("cache");
        kb_import(&base, &cache, &dev, "local").unwrap();
        let active = fs::read(cache.join("current.json")).unwrap();
        assert!(kb_import(&layer, &cache, &dev, "local").is_err());
        assert_eq!(fs::read(cache.join("current.json")).unwrap(), active);
        fs::copy(&base, &layer).unwrap();
        assert!(matches!(
            internal.load(&base, &[ext]),
            Err(KbError::Bundle(BundleError::DigestMismatch { .. }))
        ));
    }

    #[test]
    fn valid_predecessor_grant_cannot_overwrite_a_registry_declaration() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let src = root.join("source");
        let base = root.join("base.tar");
        let layer = root.join("layer.tar");
        let dev = TrustPolicy::allow_unsigned_dev();
        let opts = BundleBuildOptions::default();
        curve_source(&src);
        let original = build_release_bundle(&src, &base, &opts, None).unwrap();
        source_manifest_files(
            &src,
            "1.1",
            &["algorithms/curves.yaml", "algorithms/families.yaml"],
            Some(&extension(&original)),
        );
        let curves = src.join("algorithms/curves.yaml");
        let modified = fs::read_to_string(&curves)
            .unwrap()
            .replace("classical_bits: 128", "classical_bits: 100");
        fs::write(curves, modified).unwrap();
        assert!(build_release_bundle(&src, &layer, &opts, Some((&base, &dev))).is_err());
        assert!(!layer.exists());
        // A standalone archive is valid by itself but cannot act as a layer.
        source_manifest_files(
            &src,
            "1.1",
            &["algorithms/curves.yaml", "algorithms/families.yaml"],
            None,
        );
        build_release_bundle(&src, &layer, &opts, None).unwrap();
        let path = &original.files[0].path;
        let changes = compat::compare_document(
            "extension",
            path,
            KbFileKind::Curves,
            &crate::extract_bundle_entry(&base, path).unwrap().unwrap(),
            &crate::extract_bundle_entry(&layer, path).unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(changes[0].field, "/0/classical_bits");
        let exts = [Extension::new(
            &layer,
            Digest::sha256_of(&fs::read(&layer).unwrap()),
            crate::ext::ExtensionNamespace::parse("extension").unwrap(),
            dev.clone(),
        )];
        let internal = DeploymentPolicy::internal(&dev);
        assert!(compat::compare_ordered(&base, &dev, &exts).is_err());
        assert!(internal.load(&base, &exts).is_err());
        assert!(compat::export_ordered(&base, &dev, &exts).is_err());
        assert!(compat::export_ordered_with_manifest(&base, &dev, &exts).is_err());
        let cache = root.join("cache");
        kb_import(&base, &cache, &dev, "prior").unwrap();
        let active = fs::read(cache.join("current.json")).unwrap();
        assert!(internal
            .import_ordered(&base, &cache, "rejected", &exts)
            .is_err());
        assert_eq!(fs::read(cache.join("current.json")).unwrap(), active);
    }

    #[test]
    fn source_inventory_rejects_extra_missing_and_duplicate_input() {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("source");
        curve_source(&src);
        let out = tmp.path().join("base.tar");
        let build = || build_release_bundle(&src, &out, &BundleBuildOptions::default(), None);
        build().unwrap();
        let before = fs::read(&out).unwrap();
        build().unwrap();
        assert_eq!(before, fs::read(&out).unwrap());
        let path = src.join("algorithms/curves.yaml");
        fs::rename(&path, src.join("algorithms/curves.yml")).unwrap();
        assert!(build().is_err());
        fs::remove_file(src.join("algorithms/curves.yml")).unwrap();
        assert!(build().is_err());
        fs::write(&path, "id: one\nid: two\n").unwrap();
        assert!(build().unwrap_err().to_string().contains("duplicate key"));
        assert_eq!(before, fs::read(&out).unwrap());
    }

    fn sign_test_archive(archive: &Path, signed: &Path, subject: &str) -> TrustPolicy {
        use p256::ecdsa::SigningKey;
        use p256::elliptic_curve::rand_core::{OsRng, RngCore};
        use p256::pkcs8::{EncodePublicKey, LineEnding};
        use qlens_trust::{
            pq_keypair_from_seed, sign_pq_payload, PqAlgorithm, PqTrust, PqTrustedKey, CTX_KB_V1,
        };

        let key = SigningKey::random(&mut OsRng);
        let pem = key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let publisher = crate::SigstoreIdentity::new("https://issuer.invalid", subject)
            .with_public_key_pem(pem);
        let first = signed.with_extension("intermediate");
        crate::sign_bundle_with_p256(archive, &first, &key, &publisher).unwrap();
        let manifest = crate::extract_bundle_entry(&first, crate::MANIFEST_ENTRY_PATH)
            .unwrap()
            .unwrap();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let pq = pq_keypair_from_seed(PqAlgorithm::MlDsa87, &seed).unwrap();
        let signature = sign_pq_payload(&pq, CTX_KB_V1, &manifest).unwrap();
        crate::attach_signatures_to_bundle(&first, signed, None, Some(&signature)).unwrap();
        TrustPolicy::strict(vec![publisher]).with_pq_trust(PqTrust {
            require_pq_signature: true,
            allow_classical_pinned_keys: true,
            trusted_keys: vec![PqTrustedKey::from_spki_der(
                PqAlgorithm::MlDsa87,
                pq.spki_der().to_vec(),
            )],
            revoked_key_ids: Vec::new(),
        })
    }

    #[test]
    fn publishers_are_independent_and_mixed_signatures_are_rejected() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let src = root.join("source");
        let options = BundleBuildOptions::default();
        model_source(&src, "1.0", None);
        let base = root.join("base.tar");
        let original = build_release_bundle(&src, &base, &options, None).unwrap();
        let signed = root.join("signed.tar");
        let trust = sign_test_archive(&base, &signed, "base");
        model_source(&src, "1.1", Some(&extension(&original)));
        let extra = root.join("extra.tar");
        build_release_bundle(&src, &extra, &options, Some((&signed, &trust))).unwrap();
        let mut ext = Extension::new(
            &extra,
            Digest::sha256_of(&fs::read(&extra).unwrap()),
            crate::ext::ExtensionNamespace::parse("extension").unwrap(),
            TrustPolicy::allow_unsigned_dev(),
        );
        let policy = DeploymentPolicy::internal(&trust);
        let load = |e: &Extension| policy.load(&signed, std::slice::from_ref(e));
        assert!(matches!(load(&ext), Err(KbError::Schema(e)) if e.contains("signed and unsigned")));
        ext.path = root.join("signed-extra.tar");
        let publisher = sign_test_archive(&extra, &ext.path, "extension");
        ext.digest = Digest::sha256_of(&fs::read(&ext.path).unwrap());
        ext.trust = trust;
        assert!(load(&ext).is_err());
        ext.trust = publisher;
        assert!(load(&ext).unwrap().is_signed());
        let cache = root.join("cache");
        let import = |e: &Extension| {
            policy.import_ordered(&signed, &cache, "pinned", std::slice::from_ref(e))
        };
        let read = |e: &Extension| policy.load_cached(&cache, "pinned", std::slice::from_ref(e));
        let imported = import(&ext).unwrap();
        let before = fs::read(cache.join("current.json")).unwrap();
        assert_eq!(read(&ext).unwrap().digest(), imported.snapshot.digest);
        assert!(matches!(
            policy.load_cached(&cache, "other", std::slice::from_ref(&ext)),
            Err(KbError::ReferenceNotCached)
        ));
        assert!(matches!(
            policy.load_cached(&cache, "pinned", &[]),
            Err(KbError::Schema(message)) if message.contains("ordered extensions")
        ));
        assert_eq!(before, fs::read(cache.join("current.json")).unwrap());
        let mut wrong = ext.clone();
        wrong.namespace = crate::ext::ExtensionNamespace::parse("denied").unwrap();
        assert!(import(&wrong).is_err());
        assert_eq!(before, fs::read(cache.join("current.json")).unwrap());
        wrong.path = root.join("unavailable.tar");
        wrong.namespace.clone_from(&ext.namespace);
        assert_eq!(read(&wrong).unwrap().digest(), imported.snapshot.digest);
        let key_id = ext.trust.pq_trust.trusted_keys[0].key_id.clone();
        ext.trust.pq_trust.revoked_key_ids.push(key_id);
        assert!(load(&ext).is_err());
        assert!(read(&ext).is_err());
        fs::write(
            cache.join(crate::bundle::archive_name(&wrong.digest.to_canonical_string()).unwrap()),
            b"damaged",
        )
        .unwrap();
        assert!(read(&wrong).is_err());
    }

    #[test]
    fn wide_integer_parameters_round_trip_exactly() {
        let value =
            json!({"params":{"upper":1u64 << 62,"lower":-(1i64 << 60),"next":(1u64 << 62)+1}});
        let normalized = crate::bundle::normalized_bytes(&value).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&normalized).unwrap(), value);
        let narrow = json!({"params":{"upper":4096,"lower":-1}});
        assert_eq!(
            crate::bundle::normalized_bytes(&narrow).unwrap(),
            serde_jcs::to_vec(&narrow).unwrap()
        );
    }

    #[test]
    fn provenance_hash_tracks_order_and_local_inputs() {
        let mut record =
            json!({"version":1,"base":"a","layers":[{"digest":"b"},{"digest":"c"}],"local":[]});
        let first = digest(&record).unwrap();
        record["layers"].as_array_mut().unwrap().reverse();
        let second = digest(&record).unwrap();
        assert_ne!(first, second);
        record["local"] = json!([{"kind":"qlens.api-model","digest":"d"}]);
        assert_ne!(second, digest(&record).unwrap());
    }
}
