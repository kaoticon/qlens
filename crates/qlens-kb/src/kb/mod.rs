// Breadcrumb: crates/qlens-kb/src/kb/mod.rs — In-memory indexed Knowledge Base loader, core types, and query API exports.
//! In-memory indexed Knowledge Base loader and query API.

// Extension lookup compatibility lives in `crate::extension::lookup_compat`.

mod decode;
mod index;
mod query;
mod validate;

#[cfg(test)]
mod tests;

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::Arc;

use qlens_core::Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;

use crate::bundle::{collect_normalized_kb_files, BundleError, SUPPORTED_KB_SCHEMA_VERSION};
#[cfg(feature = "verify")]
use crate::bundle::{read_and_verify_bundle, TrustPolicy};
use crate::model::{
    AlgorithmDef, ApiModel, CurveDef, Ecosystem, ModelEntry, ModelId, OidResolution, ParserSpec,
    PolicyPackDef, RecipeDef, SinkDef,
};

pub(crate) use self::decode::{
    decode_api_models, decode_recipes, directory_digest, load_dir_with_disk_cache,
    read_base_metadata,
};
pub(crate) use self::index::alias::AliasIndex;
pub use self::index::types::{
    canonicalize_required_module_path, is_required_module_alias, strip_go_vendor_prefix,
};
pub(crate) use self::index::{
    build_kb_from_entries_with_custom, build_kb_from_json_entries, FixedHashBuilder, FxMap,
};
pub use self::query::models::is_placeholder_return_token;

#[cfg(feature = "verify")]
use self::decode::parse_digest_str;
use self::index::types::ModelSymbolIndex;

/// Summary metadata reported by [`kb_info`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbInfo {
    /// KB release version (`"2026.05.1"`).
    pub version: String,
    /// Schema format version.
    pub schema_version: u32,
    /// Content digest recorded in QLG `tool.kb`.
    pub digest: Digest,
    /// Whether loaded from a verified signed bundle.
    pub signed: bool,
    /// Matched signer identity if loaded from a signed bundle.
    pub signer_subject: Option<String>,
    /// Redacted operator verification evidence for an unmodified deployment.
    #[cfg(feature = "verify")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<crate::DeploymentEvidence>,
    /// Number of indexed canonical algorithm definitions.
    pub algorithm_count: usize,
    /// Number of indexed elliptic curves.
    pub curve_count: usize,
    /// Total alias entries across all ecosystems.
    pub alias_count: usize,
    /// Number of indexed API models.
    pub api_model_count: usize,
    /// Number of indexed OID mappings.
    pub oid_count: usize,
    /// Number of loaded policy packs.
    pub policy_pack_count: usize,
}

/// Errors returned while loading, indexing, or merging Knowledge Base files.
#[derive(Debug, Error)]
pub enum KbError {
    /// Bundle or archive error.
    #[error(transparent)]
    Bundle(#[from] BundleError),

    /// Underlying filesystem error.
    #[error("KB I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON deserialization error on a KB document.
    #[error("failed to decode KB JSON `{path}`: {source}")]
    Json {
        /// Archive or file path.
        path: String,
        /// Underlying serde error.
        source: serde_json::Error,
    },

    /// YAML deserialization error on a KB or local model file.
    #[error("failed to decode KB YAML `{path}`: {source}")]
    Yaml {
        /// File path.
        path: String,
        /// Underlying serde error.
        source: serde_yml::Error,
    },

    /// The selected reference has no matching entry in the local KB cache.
    #[error("the requested KB reference is not cached")]
    ReferenceNotCached,

    /// Schema validation error.
    #[error("KB schema validation failed: {0}")]
    Schema(String),

    /// Invalid regular expression in an alias table.
    #[error("invalid regex `{pattern}` in `{ecosystem}` alias table: {source}")]
    InvalidAliasRegex {
        /// Owning ecosystem.
        ecosystem: Ecosystem,
        /// Regex pattern string.
        pattern: String,
        /// Underlying regex error.
        source: regex::Error,
    },

    /// Invalid canonical `calg` referenced by a KB entry.
    #[error("invalid calg `{calg}` in KB: {source}")]
    InvalidCalg {
        /// Offending `calg` string.
        calg: String,
        /// Underlying `CalgError`.
        source: qlens_core::CalgError,
    },

    /// Invalid algorithm reference in a KB document.
    #[error("invalid algorithm reference `{value}` in `{file}` at `{pointer}`")]
    InvalidAlgorithmReference {
        /// KB document path or logical identifier.
        file: String,
        /// JSON Pointer locating the offending reference.
        pointer: String,
        /// Offending algorithm identifier or `calg:` URI string.
        value: String,
    },

    /// Invalid bare `implies` target (must follow canonical grammar without `calg:` prefix).
    #[error("invalid implies value `{value}` in `{file}` at `{pointer}`")]
    InvalidImplies {
        /// Source file path.
        file: String,
        /// JSON pointer to the offending field.
        pointer: String,
        /// Raw `implies` value.
        value: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct KbInner {
    pub(in crate::kb) version: String,
    pub(in crate::kb) digest: Digest,
    pub(in crate::kb) signed: bool,
    pub(in crate::kb) signer_subject: Option<String>,
    pub(in crate::kb) algorithms: Vec<AlgorithmDef>,
    pub(in crate::kb) alg_by_id: FxMap<String, usize>,
    pub(crate) curves: Vec<CurveDef>,
    pub(crate) curve_by_key: FxMap<String, usize>,
    pub(crate) aliases_by_ecosystem: BTreeMap<Ecosystem, AliasIndex>,
    pub(in crate::kb) declared_ecosystems: BTreeSet<Ecosystem>,
    pub(in crate::kb) ecosystem_fallbacks: FxMap<Ecosystem, Vec<Ecosystem>>,
    pub(in crate::kb) language_ecosystems: FxMap<String, Vec<Ecosystem>>,
    pub(in crate::kb) protocol_alias_to_canonical: FxMap<String, String>,
    pub(in crate::kb) mode_properties: FxMap<String, crate::ModeProperties>,
    pub(in crate::kb) pq_assumptions: BTreeMap<qlens_core::PqAssumption, Vec<String>>,
    pub(in crate::kb) pq_assumption_tokens: BTreeSet<String>,
    pub(in crate::kb) parsers_by_ecosystem: FxMap<Ecosystem, Vec<ParserSpec>>,
    pub(in crate::kb) alias_literals: Vec<String>,
    pub(in crate::kb) oid_to_alg: FxMap<String, usize>,
    pub(crate) oid_to_curve: FxMap<String, usize>,
    pub(crate) oid_resolutions: FxMap<String, OidResolution>,
    pub(in crate::kb) pgp_pubkey_alg_to_alg: FxMap<u8, usize>,
    pub(in crate::kb) models: BTreeMap<ModelId, ApiModel>,
    pub(in crate::kb) model_type_names: HashSet<String, FixedHashBuilder>,
    pub(in crate::kb) static_symbol_owners: FxMap<String, bool>,
    pub(crate) models_by_symbol: FxMap<String, Vec<ModelEntry>>,
    pub(in crate::kb) sinks: Vec<SinkDef>,
    pub(in crate::kb) sinks_by_symbol: FxMap<String, Vec<SinkDef>>,
    pub(in crate::kb) recipes: BTreeMap<String, RecipeDef>,
    pub(in crate::kb) policy_packs: BTreeMap<String, PolicyPackDef>,
    pub(in crate::kb) model_index: ModelSymbolIndex,
    pub(in crate::kb) ext_indexes: BTreeMap<TypeId, Arc<dyn Any + Send + Sync>>,
    pub(in crate::kb) symbol_lookup: Option<crate::ext::SymbolLookupSlot>,
}

/// Immutable, thread-safe, `Arc`-shared Knowledge Base.
#[derive(Debug, Clone)]
pub struct Kb {
    pub(crate) inner: Arc<KbInner>,
    pub(crate) direct: Option<Arc<Kb>>,
    pub(crate) provenance: Option<JsonValue>,
    #[cfg(feature = "verify")]
    pub(crate) deployment: Option<Arc<crate::deployment::VerifiedDeployment>>,
}

impl Kb {
    /// Starts configuring a KB load with registered document kinds and KB extensions.
    #[must_use]
    pub fn builder() -> crate::ext::KbBuilder {
        crate::ext::KbBuilder::new()
    }

    /// Returns the built index for a registered [`crate::ext::KbDocumentKind`], if registered.
    #[must_use]
    pub fn index<K: crate::ext::KbDocumentKind>(&self) -> Option<&K::Index> {
        self.inner
            .ext_indexes
            .get(&TypeId::of::<K>())
            .and_then(|boxed| boxed.downcast_ref::<K::Index>())
    }

    /// Returns a derived extension index registered via [`crate::ext::KbBuilder::derive`].
    #[must_use]
    pub fn ext_index<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.inner
            .ext_indexes
            .get(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_ref::<T>())
    }

    pub(crate) fn insert_ext_indexes(&mut self, extra: Vec<(TypeId, Arc<dyn Any + Send + Sync>)>) {
        let inner = Arc::make_mut(&mut self.inner);
        for (type_id, index) in extra {
            inner.ext_indexes.insert(type_id, index);
        }
    }

    pub(crate) fn set_symbol_lookup(&mut self, lookup: Arc<dyn crate::ext::SymbolLookup>) {
        Arc::make_mut(&mut self.inner).symbol_lookup = Some(crate::ext::SymbolLookupSlot(lookup));
    }

    /// Loads, validates against the embedded schemas, and indexes a development KB source directory.
    ///
    /// # Errors
    ///
    /// Returns [`KbError`] if any file fails schema validation, YAML/JSON parsing, or regex/calg
    /// compilation.
    pub fn load_dir(path: &Path) -> Result<Self, KbError> {
        let meta = read_base_metadata(path)?;
        let entries = collect_normalized_kb_files(path)?;
        let digest = directory_digest(&meta, &entries, [])?;
        build_kb_from_json_entries(meta.kb_version, digest, false, None, &entries)
    }

    /// Verifies and loads a signed (or dev `allow_unsigned`) KB tarball bundle.
    ///
    /// # Errors
    ///
    /// Returns [`KbError`] if archive integrity, SHA-256 manifest verification, schema compatibility,
    /// signature verification, or JSON indexing fails.
    #[cfg(feature = "verify")]
    pub fn load_bundle(path: &Path, trust: &TrustPolicy) -> Result<Self, KbError> {
        let (verification, entries_map) = read_and_verify_bundle(path, trust)?;
        Self::from_verified_base(&verification, &entries_map)
    }

    /// Use the same authenticated bytes for the independent and workspace views.
    #[cfg(feature = "verify")]
    pub(crate) fn from_verified_base(
        verification: &crate::BundleVerification,
        entries_map: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, KbError> {
        Self::from_verified_base_with_kinds(verification, entries_map, &[], &[], &[], None)
    }

    #[cfg(feature = "verify")]
    pub(crate) fn from_verified_base_with_kinds(
        verification: &crate::BundleVerification,
        entries_map: &BTreeMap<String, Vec<u8>>,
        custom_kinds: &[crate::ext::RegisteredKind],
        custom_specs: &[(TypeId, &'static str, crate::ext::IndexBuilderFn)],
        derived: &[(TypeId, crate::ext::DerivedBuilderFn)],
        symbol_lookup: Option<&Arc<dyn crate::ext::SymbolLookup>>,
    ) -> Result<Self, KbError> {
        if verification.manifest.extension.is_some() {
            return Err(KbError::Schema(
                "cannot load a KB extension as a base".into(),
            ));
        }
        let digest = parse_digest_str(&verification.manifest.content_digest)?;
        let mut typed_entries = Vec::with_capacity(verification.manifest.files.len());
        let mut custom_docs: BTreeMap<TypeId, Vec<crate::ext::KbDocument>> = BTreeMap::new();

        for f in &verification.manifest.files {
            let bytes = entries_map
                .get(&f.path)
                .ok_or_else(|| {
                    KbError::Bundle(BundleError::InvalidArchive(format!(
                        "missing verified file `{}`",
                        f.path
                    )))
                })?
                .clone();
            if let Some(core_kind) = f.file_kind() {
                typed_entries.push((f.path.clone(), core_kind, bytes));
            } else if let Some(kind) = custom_kinds.iter().find(|k| k.id == f.kind.as_str()) {
                let value = if f.path.ends_with(".j2") {
                    let text = std::str::from_utf8(&bytes).map_err(|err| {
                        KbError::Schema(format!("{}: template is not valid UTF-8: {err}", f.path))
                    })?;
                    JsonValue::String(text.to_owned())
                } else {
                    serde_json::from_slice(&bytes).map_err(|source| KbError::Json {
                        path: f.path.clone(),
                        source,
                    })?
                };
                custom_docs
                    .entry(kind.type_id)
                    .or_default()
                    .push(crate::ext::KbDocument::new(f.path.clone(), kind.id, value));
            } else {
                return Err(KbError::Schema(format!(
                    "unknown document kind `{}` for `{}`",
                    f.kind, f.path
                )));
            }
        }

        let signer_subject = verification
            .verified_identity
            .as_ref()
            .map(|id| id.subject.clone());

        let mut kb = build_kb_from_entries_with_custom(
            verification.manifest.kb_version.clone(),
            digest,
            verification.signed,
            signer_subject,
            &typed_entries,
            custom_specs,
            &custom_docs,
        )?;
        crate::ext::finalize_extensions(&mut kb, derived, symbol_lookup);
        Ok(kb)
    }

    /// The independent KB used to collect direct source evidence.
    ///
    /// Standalone loads return this snapshot. For a layered load this is the
    /// verified base, before publisher additions or workspace-local overrides.
    /// Its identity and signing status are independent of the workspace view.
    #[must_use]
    pub fn direct(&self) -> &Self {
        self.direct.as_deref().unwrap_or(self)
    }

    /// Redacted effective inputs in application order. An unchanged base has no overlay.
    #[must_use]
    pub fn provenance(&self) -> Option<&JsonValue> {
        self.provenance.as_ref()
    }

    /// Verification evidence for this exact selection, absent after local changes.
    #[cfg(feature = "verify")]
    #[must_use]
    pub fn deployment(&self) -> Option<&crate::DeploymentEvidence> {
        self.deployment
            .as_ref()
            .filter(|verified| verified.digest == self.digest())
            .map(|verified| &verified.evidence)
    }

    /// Post-quantum signature outcome for an unmodified archive deployment (`"verified"`,
    /// `"not_configured"` for `signed` mode without configured PQ keys, or `None` otherwise).
    #[cfg(feature = "verify")]
    #[must_use]
    pub fn pq_signature_status(&self) -> Option<&'static str> {
        let verified = self
            .deployment
            .as_ref()
            .filter(|verified| verified.digest == self.digest())?;
        if verified.pq_verified {
            Some("verified")
        } else if verified.evidence.trust == crate::KbTrust::Signed {
            Some("not_configured")
        } else {
            None
        }
    }

    #[cfg(feature = "verify")]
    pub(crate) fn record_deployment(&mut self, verified: crate::deployment::VerifiedDeployment) {
        self.deployment = Some(Arc::new(verified));
    }

    /// Returns the deterministic SHA-256 content digest recorded in QLG `tool.kb.digest`.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.inner.digest
    }

    /// Returns the KB release version string (recorded in QLG `tool.kb.version`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.inner.version
    }

    /// Returns whether this KB was loaded from a signature-verified bundle.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.inner.signed
    }

    /// Returns the matched signer identity subject when loaded from a signed bundle.
    #[must_use]
    pub fn signer_subject(&self) -> Option<&str> {
        self.inner.signer_subject.as_deref()
    }

    /// An overload set may belong to one reviewed supplier only.
    #[cfg(feature = "verify")]
    pub(crate) fn check_model_suppliers(
        &self,
        sources: &BTreeMap<String, String>,
    ) -> Result<(), KbError> {
        for (symbol, entries) in &self.inner.models_by_symbol {
            let mut owners = BTreeMap::new();
            for entry in entries {
                let source = sources.get(&entry.model_id.0).ok_or_else(|| {
                    KbError::Schema(format!("unknown supplier for {}", entry.model_id))
                })?;
                if owners
                    .insert(entry.library.ecosystem, source)
                    .is_some_and(|owner| owner != source)
                {
                    return Err(KbError::Schema(format!(
                        "ambiguous symbol `{symbol}` supplied by multiple layers"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Returns structured summary metadata for an already loaded [`Kb`] (`qlens kb info`).
#[must_use]
pub fn kb_info(kb: &Kb) -> KbInfo {
    let alias_count = kb
        .inner
        .aliases_by_ecosystem
        .values()
        .map(|idx| idx.literals.len() + idx.patterns.len() + idx.regex_entries.len())
        .sum();
    KbInfo {
        version: kb.inner.version.clone(),
        schema_version: SUPPORTED_KB_SCHEMA_VERSION,
        digest: kb.inner.digest,
        signed: kb.inner.signed,
        signer_subject: kb.inner.signer_subject.clone(),
        #[cfg(feature = "verify")]
        deployment: kb.deployment().cloned(),
        algorithm_count: kb.inner.algorithms.len(),
        curve_count: kb.inner.curves.len(),
        alias_count,
        api_model_count: kb.inner.models.len(),
        oid_count: kb.inner.oid_resolutions.len(),
        policy_pack_count: kb.inner.policy_packs.len(),
    }
}
