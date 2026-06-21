// Breadcrumb: crates/qlens-kb/src/ext.rs — Public document-kind registry, open ecosystem identifiers, cache handle, and KB builder API.
//! Extension points for registering Knowledge Base (KB) document kinds, loading
//! verified base and extension archives, and managing caller-owned caches.

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use jsonschema::Validator;
#[cfg(feature = "verify")]
use qlens_core::{Digest, DigestAlgorithm};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

#[cfg(feature = "verify")]
use crate::bundle::TrustPolicy;
use crate::bundle::{
    collect_files_recursive, collect_normalized_kb_files, parse_kb_doc_value, MANIFEST_ENTRY_PATH,
};
use crate::kb::{
    build_kb_from_entries_with_custom, decode_api_models, decode_recipes, directory_digest,
    load_dir_with_disk_cache, read_base_metadata, Kb, KbError,
};
use crate::model::{
    AlgorithmDef, AliasTable, ApiModel, CurveDef, EcosystemsDef, ModelId, PolicyPackDef, RecipeDef,
    SinkDef,
};
use crate::schema::{self, classify_kb_rel_path};
#[cfg(feature = "verify")]
use crate::{DeploymentPolicy, KbTrust};

/// A validated KB document loaded from a base archive, extension archive, or dev directory.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KbDocument {
    /// Stable normalized archive-relative path (for example `models/node-crypto.yaml`).
    pub path: String,
    /// Namespaced kind identifier declared in the manifest or document.
    pub kind: String,
    /// Parsed JSON representation validated against the kind's schema.
    pub value: Value,
}

impl KbDocument {
    /// Constructs a validated KB document record.
    #[must_use]
    pub fn new(path: impl Into<String>, kind: impl Into<String>, value: Value) -> Self {
        Self {
            path: path.into(),
            kind: kind.into(),
            value,
        }
    }
}

/// Core KB indexes supplied when building custom document-kind indexes.
#[derive(Debug)]
#[non_exhaustive]
pub struct CoreIndexes<'a> {
    /// Algorithm definitions keyed by canonical lowercase identifier.
    pub algorithms: &'a BTreeMap<String, AlgorithmDef>,
    /// Curve definitions keyed by canonical lowercase identifier.
    pub curves: &'a BTreeMap<String, CurveDef>,
    /// Ecosystem alias tables keyed by validated ecosystem identifier.
    pub aliases: &'a BTreeMap<Ecosystem, AliasTable>,
    /// API models keyed by canonical [`ModelId`] (populated for custom document kinds).
    pub models: &'a BTreeMap<ModelId, ApiModel>,
}

/// A family of KB documents with its own schema and derived index.
pub trait KbDocumentKind: Send + Sync + 'static {
    /// Namespaced identifier, for example `qlens.api-model` or `example.policy-notes`.
    const ID: &'static str;
    /// Embedded JSON Schema (Draft 2020-12).
    const SCHEMA: &'static str;
    /// Immutable index built from all documents of this kind.
    type Index: Send + Sync + 'static;

    /// Builds the index, reporting errors with file path and JSON pointer.
    ///
    /// # Errors
    ///
    /// Returns [`KbError`] if any document fails semantic validation.
    fn index(docs: &[KbDocument], core: &CoreIndexes<'_>) -> Result<Self::Index, KbError>;
}

/// How the base KB input is authenticated before loading extensions.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum BaseTrust {
    /// Verify Sigstore publisher identity (and ML-DSA co-signature when PQ keys are configured).
    #[cfg(feature = "verify")]
    Signed(TrustPolicy),
    /// Require an exact archive SHA-256 digest and verify any signatures present using `trust`.
    #[cfg(feature = "verify")]
    Pinned {
        /// Expected SHA-256 digest of the complete base archive.
        digest: Digest,
        /// Operator signature policy enforced on any signatures present on the base archive.
        trust: TrustPolicy,
    },
    /// Load an unpacked directory for local development and tests; emits a report warning.
    Development,
}

#[derive(Debug)]
struct KbCacheInner {
    snapshot_dir: Option<PathBuf>,
    entries: Mutex<HashMap<(PathBuf, Vec<&'static str>), Kb>>,
}

/// Caller-owned, cheaply cloneable in-memory and optional on-disk snapshot cache.
///
/// Internally reference-counted; replaces process-global caching and implicit
/// environment-variable lookups.
#[derive(Clone, Debug)]
pub struct KbCache {
    inner: Arc<KbCacheInner>,
}

impl KbCache {
    /// Creates an empty cache with an optional snapshot directory.
    #[must_use]
    pub fn new(snapshot_dir: Option<&Path>) -> Self {
        Self {
            inner: Arc::new(KbCacheInner {
                snapshot_dir: snapshot_dir.map(Path::to_path_buf),
                entries: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub(crate) fn snapshot_dir(&self) -> Option<&Path> {
        self.inner.snapshot_dir.as_deref()
    }

    fn get(&self, key: &(PathBuf, Vec<&'static str>)) -> Option<Kb> {
        self.inner.entries.lock().ok()?.get(key).cloned()
    }

    fn insert(&self, key: (PathBuf, Vec<&'static str>), kb: Kb) {
        if let Ok(mut guard) = self.inner.entries.lock() {
            guard.insert(key, kb);
        }
    }
}

/// Validated publisher namespace identifier authorized for a KB extension digest.
///
/// Matches `^[a-z][a-z0-9.-]{0,127}$`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtensionNamespace(Box<str>);

impl ExtensionNamespace {
    /// Validates and constructs an [`ExtensionNamespace`].
    ///
    /// # Errors
    ///
    /// Returns [`KbError::Schema`] if `value` does not match `^[a-z][a-z0-9.-]{0,127}$`.
    pub fn parse(value: impl AsRef<str>) -> Result<Self, KbError> {
        let raw = value.as_ref();
        let bytes = raw.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 128
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        if !valid {
            return Err(KbError::Schema(format!(
                "invalid extension namespace `{raw}`: expected ^[a-z][a-z0-9.-]{{0,127}}$"
            )));
        }
        Ok(Self(raw.into()))
    }

    /// Returns the validated namespace string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ExtensionNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ExtensionNamespace {
    type Err = KbError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for ExtensionNamespace {
    type Error = KbError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl Serialize for ExtensionNamespace {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ExtensionNamespace {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(de::Error::custom)
    }
}

/// Trusted operator input describing one ordered KB extension archive.
#[cfg(feature = "verify")]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Extension {
    /// Local archive path. No network fetching occurs during loading.
    pub path: PathBuf,
    /// Required digest of the complete archive, including signatures.
    pub digest: Digest,
    /// Validated publisher namespace authorized for this exact digest.
    pub namespace: ExtensionNamespace,
    /// Signature policy enforced on this extension archive.
    pub trust: TrustPolicy,
}

#[cfg(feature = "verify")]
impl Extension {
    /// Constructs a trusted KB extension descriptor.
    #[must_use]
    pub fn new(
        path: impl Into<PathBuf>,
        digest: Digest,
        namespace: ExtensionNamespace,
        trust: TrustPolicy,
    ) -> Self {
        Self {
            path: path.into(),
            digest,
            namespace,
            trust,
        }
    }
}

/// Validated ecosystem identifier matching `^[a-z][a-z0-9-]*$` and declared in KB ecosystem metadata.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ecosystem(Box<str>);

impl Ecosystem {
    /// JSON Schema pattern enforced on ecosystem identifiers.
    pub const PATTERN: &'static str = r"^[a-z][a-z0-9-]*$";

    /// Validates and constructs an [`Ecosystem`] identifier.
    ///
    /// # Errors
    ///
    /// Returns [`KbError::Schema`] if `value` does not match `^[a-z][a-z0-9-]*$`.
    pub fn parse(value: impl AsRef<str>) -> Result<Self, KbError> {
        let raw = value.as_ref();
        let bytes = raw.as_bytes();
        let valid = !bytes.is_empty()
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return Err(KbError::Schema(format!(
                "invalid ecosystem identifier `{raw}`: expected ^[a-z][a-z0-9-]*$"
            )));
        }
        Ok(Self(raw.into()))
    }

    /// Returns the validated ecosystem identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Ecosystem {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for Ecosystem {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl FromStr for Ecosystem {
    type Err = KbError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for Ecosystem {
    type Error = KbError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl Serialize for Ecosystem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Ecosystem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Ecosystem {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Ecosystem")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": Self::PATTERN,
            "description": "Validated cryptographic ecosystem namespace identifier (`^[a-z][a-z0-9-]*$`)."
        })
    }
}

/// Constant symbol mapping returned by a registered [`SymbolLookup`] extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolConstant {
    /// Semantic constant classification declared by the extension table.
    pub role: String,
    /// Raw constant value string.
    pub value: String,
}

/// Optional extension hook queried for language constants and protocol suite names.
pub trait SymbolLookup: Send + Sync + 'static {
    /// Resolves a symbolic constant mapping in `ecosystem`.
    fn constant_entry(
        &self,
        kb: &Kb,
        ecosystem: &str,
        pkg: &str,
        has_import: bool,
        member: &str,
    ) -> Option<SymbolConstant>;

    /// Returns `true` when `name` matches an extension-defined protocol suite name.
    fn is_suite_name(&self, _kb: &Kb, _name: &str) -> bool {
        false
    }
}

#[derive(Clone)]
pub(crate) struct SymbolLookupSlot(pub(crate) Arc<dyn SymbolLookup>);

impl fmt::Debug for SymbolLookupSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymbolLookupSlot(..)")
    }
}

pub(crate) type IndexBuilderFn =
    fn(&[KbDocument], &CoreIndexes<'_>) -> Result<Arc<dyn Any + Send + Sync>, KbError>;

pub(crate) type DerivedBuilderFn = Arc<dyn Fn(&Kb) -> Arc<dyn Any + Send + Sync> + Send + Sync>;

/// Descriptor for a registered custom [`KbDocumentKind`] used by loaders and packagers.
#[derive(Clone, Copy)]
pub struct RegisteredKind {
    pub(crate) id: &'static str,
    pub(crate) type_id: TypeId,
    pub(crate) schema: &'static str,
    pub(crate) index_fn: IndexBuilderFn,
    pub(crate) path_matcher: fn(&str) -> bool,
}

fn no_path_match(_rel: &str) -> bool {
    false
}

impl RegisteredKind {
    /// Builds a descriptor for custom document kind `K`.
    #[must_use]
    pub fn of<K: KbDocumentKind>() -> Self {
        Self {
            id: K::ID,
            type_id: TypeId::of::<K>(),
            schema: K::SCHEMA,
            index_fn: |docs, core| Ok(Arc::new(K::index(docs, core)?)),
            path_matcher: no_path_match,
        }
    }

    /// Associates a normalized relative-path matcher used when discovering and packaging files.
    #[must_use]
    pub const fn with_path_matcher(mut self, matcher: fn(&str) -> bool) -> Self {
        self.path_matcher = matcher;
        self
    }

    /// Returns the namespaced document kind identifier.
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }
}

/// Core algorithm registry index built through [`KbDocumentKind`].
#[derive(Debug)]
pub(crate) struct AlgorithmsIndex {
    pub(crate) items: Vec<AlgorithmDef>,
    pub(crate) by_id: BTreeMap<String, AlgorithmDef>,
}

pub(crate) struct AlgorithmsKind;

impl KbDocumentKind for AlgorithmsKind {
    const ID: &'static str = "qlens.algorithms";
    const SCHEMA: &'static str = schema::ALGORITHM_REGISTRY_SCHEMA_JSON;
    type Index = AlgorithmsIndex;

    fn index(docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut items = Vec::new();
        let mut by_id = BTreeMap::new();
        for doc in docs {
            let decoded: Vec<AlgorithmDef> =
                serde_json::from_value(doc.value.clone()).map_err(|source| KbError::Json {
                    path: doc.path.clone(),
                    source,
                })?;
            for alg in decoded {
                let key = alg.id.to_ascii_lowercase();
                if by_id.insert(key, alg.clone()).is_some() {
                    return Err(KbError::Schema(format!(
                        "duplicate algorithm ID `{}`",
                        alg.id
                    )));
                }
                items.push(alg);
            }
        }
        Ok(AlgorithmsIndex { items, by_id })
    }
}

/// Core elliptic curve registry index built through [`KbDocumentKind`].
#[derive(Debug)]
pub(crate) struct CurvesIndex {
    pub(crate) items: Vec<CurveDef>,
    pub(crate) by_id: BTreeMap<String, CurveDef>,
}

pub(crate) struct CurvesKind;

impl KbDocumentKind for CurvesKind {
    const ID: &'static str = "qlens.curves";
    const SCHEMA: &'static str = schema::CURVES_SCHEMA_JSON;
    type Index = CurvesIndex;

    fn index(docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut items = Vec::new();
        let mut by_id = BTreeMap::new();
        for doc in docs {
            let decoded: Vec<CurveDef> =
                serde_json::from_value(doc.value.clone()).map_err(|source| KbError::Json {
                    path: doc.path.clone(),
                    source,
                })?;
            for curve in decoded {
                by_id
                    .entry(curve.id.to_ascii_lowercase())
                    .or_insert_with(|| curve.clone());
                items.push(curve);
            }
        }
        Ok(CurvesIndex { items, by_id })
    }
}

/// Core ecosystem alias table index built through [`KbDocumentKind`].
#[derive(Debug)]
pub(crate) struct AliasesIndex {
    pub(crate) tables: Vec<AliasTable>,
    pub(crate) by_ecosystem: BTreeMap<Ecosystem, AliasTable>,
}

pub(crate) struct AliasesKind;

impl KbDocumentKind for AliasesKind {
    const ID: &'static str = "qlens.aliases";
    const SCHEMA: &'static str = schema::ALIAS_TABLE_SCHEMA_JSON;
    type Index = AliasesIndex;

    fn index(docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut tables = Vec::new();
        let mut by_ecosystem: BTreeMap<Ecosystem, AliasTable> = BTreeMap::new();
        for doc in docs {
            let table: AliasTable =
                serde_json::from_value(doc.value.clone()).map_err(|source| KbError::Json {
                    path: doc.path.clone(),
                    source,
                })?;
            match by_ecosystem.get_mut(&table.ecosystem) {
                Some(existing) => existing.entries.extend(table.entries.clone()),
                None => {
                    by_ecosystem.insert(table.ecosystem.clone(), table.clone());
                }
            }
            tables.push(table);
        }
        Ok(AliasesIndex {
            tables,
            by_ecosystem,
        })
    }
}

pub(crate) struct ApiModelsKind;

impl KbDocumentKind for ApiModelsKind {
    const ID: &'static str = "qlens.api-model";
    const SCHEMA: &'static str = schema::API_MODEL_SCHEMA_JSON;
    type Index = Vec<ApiModel>;

    fn index(docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut out = Vec::new();
        for doc in docs {
            out.extend(decode_api_models(&doc.path, &doc.value)?);
        }
        Ok(out)
    }
}

pub(crate) struct RecipesKind;

impl KbDocumentKind for RecipesKind {
    const ID: &'static str = "qlens.recipe";
    const SCHEMA: &'static str = schema::RECIPE_SCHEMA_JSON;
    type Index = Vec<RecipeDef>;

    fn index(docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut out = Vec::new();
        for doc in docs {
            out.extend(decode_recipes(&doc.path, doc.value.clone())?);
        }
        Ok(out)
    }
}

pub(crate) struct PolicyPacksKind;

impl KbDocumentKind for PolicyPacksKind {
    const ID: &'static str = "qlens.policy-pack";
    const SCHEMA: &'static str = schema::POLICY_PACK_SCHEMA_JSON;
    type Index = Vec<PolicyPackDef>;

    fn index(docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut out = Vec::with_capacity(docs.len());
        for doc in docs {
            let pack: PolicyPackDef =
                serde_json::from_value(doc.value.clone()).map_err(|source| KbError::Json {
                    path: doc.path.clone(),
                    source,
                })?;
            out.push(pack);
        }
        Ok(out)
    }
}

pub(crate) struct SinksKind;

impl KbDocumentKind for SinksKind {
    const ID: &'static str = "qlens.sinks";
    const SCHEMA: &'static str = schema::SINK_MODEL_SCHEMA_JSON;
    type Index = Vec<SinkDef>;

    fn index(docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut out = Vec::new();
        for doc in docs {
            let items: Vec<SinkDef> =
                serde_json::from_value(doc.value.clone()).map_err(|source| KbError::Json {
                    path: doc.path.clone(),
                    source,
                })?;
            out.extend(items);
        }
        Ok(out)
    }
}

pub(crate) struct EcosystemsKind;

impl KbDocumentKind for EcosystemsKind {
    const ID: &'static str = "qlens.ecosystems";
    const SCHEMA: &'static str = schema::ECOSYSTEMS_SCHEMA_JSON;
    type Index = EcosystemsDef;

    fn index(docs: &[KbDocument], _core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut combined = EcosystemsDef::default();
        for doc in docs {
            let parsed: EcosystemsDef =
                serde_json::from_value(doc.value.clone()).map_err(|source| KbError::Json {
                    path: doc.path.clone(),
                    source,
                })?;
            for eco in parsed.ecosystems {
                if !combined.ecosystems.contains(&eco) {
                    combined.ecosystems.push(eco);
                }
            }
            for (eco, fallbacks) in parsed.fallbacks {
                if combined.fallbacks.insert(eco.clone(), fallbacks).is_some() {
                    return Err(KbError::Schema(format!(
                        "duplicate ecosystem fallbacks entry for `{eco}` in {}",
                        doc.path
                    )));
                }
            }
            for (lang, ecosystems) in parsed.languages {
                let key = lang.trim().to_ascii_lowercase();
                if combined.languages.insert(key.clone(), ecosystems).is_some() {
                    return Err(KbError::Schema(format!(
                        "duplicate language ecosystem entry for `{key}` in {}",
                        doc.path
                    )));
                }
            }
            for (canonical, aliases) in parsed.protocol_aliases {
                let key = canonical.trim().to_ascii_lowercase();
                if combined
                    .protocol_aliases
                    .insert(key.clone(), aliases)
                    .is_some()
                {
                    return Err(KbError::Schema(format!(
                        "duplicate protocol_aliases entry for `{key}` in {}",
                        doc.path
                    )));
                }
            }
            for (assumption, ancestors) in parsed.pq_assumptions {
                if combined
                    .pq_assumptions
                    .insert(assumption.clone(), ancestors)
                    .is_some()
                {
                    return Err(KbError::Schema(format!(
                        "duplicate pq_assumptions entry for `{assumption}` in {}",
                        doc.path
                    )));
                }
            }
        }
        Ok(combined)
    }
}

fn core_kind_ids() -> [&'static str; 8] {
    [
        AlgorithmsKind::ID,
        CurvesKind::ID,
        EcosystemsKind::ID,
        AliasesKind::ID,
        ApiModelsKind::ID,
        RecipesKind::ID,
        PolicyPacksKind::ID,
        SinksKind::ID,
    ]
}

fn core_type_ids() -> [TypeId; 8] {
    [
        TypeId::of::<AlgorithmsKind>(),
        TypeId::of::<CurvesKind>(),
        TypeId::of::<EcosystemsKind>(),
        TypeId::of::<AliasesKind>(),
        TypeId::of::<ApiModelsKind>(),
        TypeId::of::<RecipesKind>(),
        TypeId::of::<PolicyPacksKind>(),
        TypeId::of::<SinksKind>(),
    ]
}

fn empty_core_indexes<'a>(
    algs: &'a BTreeMap<String, AlgorithmDef>,
    curves: &'a BTreeMap<String, CurveDef>,
    aliases: &'a BTreeMap<Ecosystem, AliasTable>,
    models: &'a BTreeMap<ModelId, ApiModel>,
) -> CoreIndexes<'a> {
    CoreIndexes {
        algorithms: algs,
        curves,
        aliases,
        models,
    }
}

/// Grouped raw core KB documents passed into [`index_core_and_custom`].
#[derive(Clone, Copy)]
pub(crate) struct CoreDocSet<'a> {
    pub(crate) algorithms: &'a [KbDocument],
    pub(crate) curves: &'a [KbDocument],
    pub(crate) ecosystems: &'a [KbDocument],
    pub(crate) aliases: &'a [KbDocument],
    pub(crate) api_models: &'a [KbDocument],
    pub(crate) recipes: &'a [KbDocument],
    pub(crate) policy_packs: &'a [KbDocument],
    pub(crate) sinks: &'a [KbDocument],
}

/// Built core indexes plus the unified extension-index map.
pub(crate) struct IndexedCore {
    pub(crate) algorithms: Arc<AlgorithmsIndex>,
    pub(crate) curves: Arc<CurvesIndex>,
    pub(crate) ecosystems: Arc<EcosystemsDef>,
    pub(crate) aliases: Arc<AliasesIndex>,
    pub(crate) api_models: Arc<Vec<ApiModel>>,
    pub(crate) recipes: Arc<Vec<RecipeDef>>,
    pub(crate) policy_packs: Arc<Vec<PolicyPackDef>>,
    pub(crate) sinks: Arc<Vec<SinkDef>>,
    pub(crate) ext_indexes: BTreeMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

/// Builds core indexes and custom registered-kind indexes through [`KbDocumentKind`].
pub(crate) fn index_core_and_custom(
    core_docs: CoreDocSet<'_>,
    custom: &[(TypeId, &'static str, IndexBuilderFn)],
    custom_docs: &BTreeMap<TypeId, Vec<KbDocument>>,
) -> Result<IndexedCore, KbError> {
    let empty_algs = BTreeMap::new();
    let empty_curves = BTreeMap::new();
    let empty_aliases = BTreeMap::new();
    let empty_models = BTreeMap::new();
    let bootstrap_core =
        empty_core_indexes(&empty_algs, &empty_curves, &empty_aliases, &empty_models);

    let algorithms = Arc::new(AlgorithmsKind::index(
        core_docs.algorithms,
        &bootstrap_core,
    )?);
    let curves = Arc::new(CurvesKind::index(core_docs.curves, &bootstrap_core)?);
    let ecosystems = Arc::new(EcosystemsKind::index(
        core_docs.ecosystems,
        &bootstrap_core,
    )?);
    let aliases = Arc::new(AliasesKind::index(core_docs.aliases, &bootstrap_core)?);

    let core = CoreIndexes {
        algorithms: &algorithms.by_id,
        curves: &curves.by_id,
        aliases: &aliases.by_ecosystem,
        models: &empty_models,
    };

    let api_models = Arc::new(ApiModelsKind::index(core_docs.api_models, &core)?);
    let recipes = Arc::new(RecipesKind::index(core_docs.recipes, &core)?);
    let policy_packs = Arc::new(PolicyPacksKind::index(core_docs.policy_packs, &core)?);
    let sinks = Arc::new(SinksKind::index(core_docs.sinks, &core)?);

    let models_by_id: BTreeMap<ModelId, ApiModel> = api_models
        .iter()
        .map(|model| (model.model.clone(), model.clone()))
        .collect();
    let custom_core = CoreIndexes {
        algorithms: &algorithms.by_id,
        curves: &curves.by_id,
        aliases: &aliases.by_ecosystem,
        models: &models_by_id,
    };

    let mut ext_indexes: BTreeMap<TypeId, Arc<dyn Any + Send + Sync>> = BTreeMap::new();
    ext_indexes.insert(TypeId::of::<AlgorithmsKind>(), Arc::clone(&algorithms) as _);
    ext_indexes.insert(TypeId::of::<CurvesKind>(), Arc::clone(&curves) as _);
    ext_indexes.insert(TypeId::of::<EcosystemsKind>(), Arc::clone(&ecosystems) as _);
    ext_indexes.insert(TypeId::of::<AliasesKind>(), Arc::clone(&aliases) as _);
    ext_indexes.insert(TypeId::of::<ApiModelsKind>(), Arc::clone(&api_models) as _);
    ext_indexes.insert(TypeId::of::<RecipesKind>(), Arc::clone(&recipes) as _);
    ext_indexes.insert(
        TypeId::of::<PolicyPacksKind>(),
        Arc::clone(&policy_packs) as _,
    );
    ext_indexes.insert(TypeId::of::<SinksKind>(), Arc::clone(&sinks) as _);

    for &(type_id, _id, index_fn) in custom {
        let docs = custom_docs.get(&type_id).map_or(&[][..], Vec::as_slice);
        let built = index_fn(docs, &custom_core)?;
        ext_indexes.insert(type_id, built);
    }

    Ok(IndexedCore {
        algorithms,
        curves,
        ecosystems,
        aliases,
        api_models,
        recipes,
        policy_packs,
        sinks,
        ext_indexes,
    })
}

pub(crate) fn compile_custom_validator(
    kind_id: &str,
    schema_json: &str,
) -> Result<Validator, KbError> {
    let parsed: Value = serde_json::from_str(schema_json).map_err(|source| {
        KbError::Schema(format!(
            "document kind `{kind_id}` schema is invalid JSON: {source}"
        ))
    })?;
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&parsed)
        .map_err(|err| {
            KbError::Schema(format!(
                "document kind `{kind_id}` schema failed Draft 2020-12 compilation: {err}"
            ))
        })
}

fn collect_custom_docs_from_dir(
    kb_dir: &Path,
    custom: &[RegisteredKind],
) -> Result<BTreeMap<TypeId, Vec<KbDocument>>, KbError> {
    let mut docs_by_type: BTreeMap<TypeId, Vec<KbDocument>> = BTreeMap::new();
    if custom.is_empty() {
        return Ok(docs_by_type);
    }
    let mut by_id: BTreeMap<&'static str, (TypeId, Validator)> = BTreeMap::new();
    for kind in custom {
        let validator = compile_custom_validator(kind.id, kind.schema)?;
        by_id.insert(kind.id, (kind.type_id, validator));
    }

    let mut raw_paths = Vec::new();
    collect_files_recursive(kb_dir, kb_dir, &mut raw_paths)?;
    raw_paths.sort();

    for (rel, full_path) in raw_paths {
        if rel.starts_with("schema/")
            || rel.starts_with("signatures/")
            || rel.starts_with("scripts/")
            || rel.starts_with("tests/")
            || rel == "manifest.yaml"
            || rel == "manifest.yml"
            || rel == MANIFEST_ENTRY_PATH
            || classify_kb_rel_path(&rel).is_some()
        {
            continue;
        }
        let is_j2 = rel.ends_with(".j2");
        let is_data =
            is_j2 || rel.ends_with(".yaml") || rel.ends_with(".yml") || rel.ends_with(".json");
        if !is_data {
            continue;
        }
        let value = if is_j2 {
            let text = std::fs::read_to_string(&full_path)?;
            Value::String(text)
        } else {
            parse_kb_doc_value(&full_path)?
        };
        let matched = value
            .get("kind")
            .and_then(Value::as_str)
            .and_then(|kind_id| by_id.get_key_value(kind_id))
            .or_else(|| {
                custom
                    .iter()
                    .find(|kind| (kind.path_matcher)(&rel))
                    .and_then(|kind| by_id.get_key_value(kind.id))
            });
        let Some((&static_kind_id, (type_id, validator))) = matched else {
            continue;
        };
        let errs: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| format!("{rel} ({static_kind_id}) at `{}`: {e}", e.instance_path()))
            .collect();
        if !errs.is_empty() {
            return Err(KbError::Schema(errs.join("; ")));
        }
        docs_by_type
            .entry(*type_id)
            .or_default()
            .push(KbDocument::new(rel, static_kind_id, value));
    }
    Ok(docs_by_type)
}

#[cfg(feature = "verify")]
fn require_sha256_digest(digest: Digest, context: &str) -> Result<String, KbError> {
    if digest.algorithm != DigestAlgorithm::Sha256 {
        return Err(KbError::Schema(format!(
            "{context} requires a sha256 digest, got `{}`",
            digest.to_canonical_string()
        )));
    }
    Ok(digest.to_canonical_string())
}

/// Builder for loading a verified base KB and optional ordered KB extensions.
pub struct KbBuilder {
    custom_kinds: Vec<RegisteredKind>,
    derived: Vec<(TypeId, DerivedBuilderFn)>,
    symbol_lookup: Option<Arc<dyn SymbolLookup>>,
    trust: Option<BaseTrust>,
    base: Option<PathBuf>,
    #[cfg(feature = "verify")]
    extensions: Vec<Extension>,
    cache: Option<KbCache>,
}

impl Default for KbBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl KbBuilder {
    /// Creates a builder with the core KB document kinds registered.
    #[must_use]
    pub fn new() -> Self {
        Self {
            custom_kinds: Vec::new(),
            derived: Vec::new(),
            symbol_lookup: None,
            trust: None,
            base: None,
            #[cfg(feature = "verify")]
            extensions: Vec::new(),
            cache: None,
        }
    }

    /// Registers a document kind schema and index builder.
    #[must_use]
    pub fn register<K: KbDocumentKind>(self) -> Self {
        self.register_kind(RegisteredKind::of::<K>())
    }

    /// Registers a prebuilt [`RegisteredKind`] descriptor (including an optional source-path matcher).
    #[must_use]
    pub fn register_kind(mut self, entry: RegisteredKind) -> Self {
        if let Some(slot) = self
            .custom_kinds
            .iter_mut()
            .find(|existing| existing.type_id == entry.type_id)
        {
            *slot = entry;
        } else {
            self.custom_kinds.push(entry);
        }
        self
    }

    /// Registers a derived index computed once from the fully loaded [`Kb`].
    #[must_use]
    pub fn derive<T: Send + Sync + 'static>(mut self, build: fn(&Kb) -> T) -> Self {
        let type_id = TypeId::of::<T>();
        let erased: DerivedBuilderFn = Arc::new(move |kb| Arc::new(build(kb)));
        if let Some(slot) = self.derived.iter_mut().find(|(id, _)| *id == type_id) {
            slot.1 = erased;
        } else {
            self.derived.push((type_id, erased));
        }
        self
    }

    /// Attaches an optional [`SymbolLookup`] hook queried by generic scanner helpers.
    #[must_use]
    pub fn symbol_lookup(mut self, lookup: Arc<dyn SymbolLookup>) -> Self {
        self.symbol_lookup = Some(lookup);
        self
    }

    /// Sets authentication policy for the base input.
    #[must_use]
    pub fn trust(mut self, policy: BaseTrust) -> Self {
        self.trust = Some(policy);
        self
    }

    /// Sets the base archive or (under [`BaseTrust::Development`]) source directory path.
    #[must_use]
    pub fn base(mut self, path: impl Into<PathBuf>) -> Self {
        self.base = Some(path.into());
        self
    }

    /// Supplies ordered KB extension archives bound to the base digest.
    #[cfg(feature = "verify")]
    #[must_use]
    pub fn extensions(mut self, extensions: impl IntoIterator<Item = Extension>) -> Self {
        self.extensions.extend(extensions);
        self
    }

    /// Attaches a caller-owned cloneable cache handle.
    #[must_use]
    pub fn cache(mut self, cache: KbCache) -> Self {
        self.cache = Some(cache);
        self
    }

    fn validate_registrations(
        &self,
    ) -> Result<Vec<(TypeId, &'static str, IndexBuilderFn)>, KbError> {
        let mut seen_ids = BTreeMap::new();
        for core_id in core_kind_ids() {
            seen_ids.insert(core_id, None);
        }
        let mut custom = Vec::with_capacity(self.custom_kinds.len());
        for kind in &self.custom_kinds {
            if core_type_ids().contains(&kind.type_id) {
                continue;
            }
            if let Some(prev) = seen_ids.insert(kind.id, Some(kind.type_id)) {
                if prev != Some(kind.type_id) {
                    return Err(KbError::Schema(format!(
                        "duplicate document kind identifier `{}`",
                        kind.id
                    )));
                }
            }
            compile_custom_validator(kind.id, kind.schema)?;
            custom.push((kind.type_id, kind.id, kind.index_fn));
        }
        Ok(custom)
    }

    /// Validates and loads all registered kinds as one immutable [`Kb`].
    ///
    /// # Errors
    ///
    /// Fails closed on missing base/trust settings, duplicate kind IDs, invalid custom schemas,
    /// unknown manifest kinds, bad digests/signatures, or incompatible additions.
    pub fn load(self) -> Result<Kb, KbError> {
        let custom_specs = self.validate_registrations()?;
        let base = self
            .base
            .ok_or_else(|| KbError::Schema("KB builder requires a base path".into()))?;
        let trust = self
            .trust
            .ok_or_else(|| KbError::Schema("KB builder requires a base trust policy".into()))?;

        let mut kind_ids: Vec<&'static str> = custom_specs.iter().map(|&(_, id, _)| id).collect();
        kind_ids.sort_unstable();

        match trust {
            BaseTrust::Development => {
                #[cfg(feature = "verify")]
                if !self.extensions.is_empty() {
                    return Err(KbError::Schema(
                        "KB extensions require an authenticated base archive".into(),
                    ));
                }
                let canonical = std::fs::canonicalize(&base)?;
                let cache_key = (canonical.clone(), kind_ids);
                if let Some(cache) = &self.cache {
                    if let Some(hit) = cache.get(&cache_key) {
                        return Ok(hit);
                    }
                }
                let mut kb = if custom_specs.is_empty()
                    && self.derived.is_empty()
                    && self.symbol_lookup.is_none()
                {
                    if let Some(snapshot_dir) = self.cache.as_ref().and_then(KbCache::snapshot_dir)
                    {
                        load_dir_with_disk_cache(&canonical, snapshot_dir)?
                    } else {
                        Kb::load_dir(&canonical)?
                    }
                } else {
                    let meta = read_base_metadata(&canonical)?;
                    let entries = collect_normalized_kb_files(&canonical)?;
                    let custom_docs = collect_custom_docs_from_dir(&canonical, &self.custom_kinds)?;
                    let digest = directory_digest(&meta, &entries, custom_docs.values().flatten())?;
                    build_kb_from_entries_with_custom(
                        meta.kb_version,
                        digest,
                        false,
                        None,
                        &entries,
                        &custom_specs,
                        &custom_docs,
                    )?
                };
                finalize_extensions(&mut kb, &self.derived, self.symbol_lookup.as_ref());
                if let Some(cache) = &self.cache {
                    cache.insert(cache_key, kb.clone());
                }
                Ok(kb)
            }
            #[cfg(feature = "verify")]
            BaseTrust::Signed(policy) => {
                validate_extension_digests(&self.extensions)?;
                let deployment = DeploymentPolicy::new(KbTrust::Signed, None, policy)?;
                deployment.load_with_kinds(
                    &base,
                    &self.extensions,
                    crate::resolve::ExtensionKinds {
                        custom_kinds: &self.custom_kinds,
                        custom_specs: &custom_specs,
                        derived: &self.derived,
                        symbol_lookup: self.symbol_lookup.as_ref(),
                    },
                )
            }
            #[cfg(feature = "verify")]
            BaseTrust::Pinned { digest, trust } => {
                let pin_str = require_sha256_digest(digest, "BaseTrust::Pinned")?;
                validate_extension_digests(&self.extensions)?;
                let deployment = DeploymentPolicy::new(KbTrust::Pinned, Some(&pin_str), trust)?;
                deployment.load_with_kinds(
                    &base,
                    &self.extensions,
                    crate::resolve::ExtensionKinds {
                        custom_kinds: &self.custom_kinds,
                        custom_specs: &custom_specs,
                        derived: &self.derived,
                        symbol_lookup: self.symbol_lookup.as_ref(),
                    },
                )
            }
        }
    }

    /// Revalidates and loads a cached OCI archive with all registered kinds, derived indexes,
    /// and symbol lookup hooks under the configured operator trust policy.
    ///
    /// # Errors
    ///
    /// Fails closed on missing or development trust policy, duplicate kind IDs, invalid custom
    /// schemas, unknown manifest kinds, bad pins/signatures, or incompatible extensions.
    #[cfg(feature = "verify")]
    pub fn load_cached(self, cache_dir: &Path, reference: &str) -> Result<Kb, KbError> {
        let custom_specs = self.validate_registrations()?;
        let trust = self
            .trust
            .ok_or_else(|| KbError::Schema("KB builder requires a base trust policy".into()))?;
        validate_extension_digests(&self.extensions)?;
        let deployment = match trust {
            BaseTrust::Signed(policy) => DeploymentPolicy::new(KbTrust::Signed, None, policy)?,
            BaseTrust::Pinned { digest, trust } => {
                let pin_str = require_sha256_digest(digest, "BaseTrust::Pinned")?;
                DeploymentPolicy::new(KbTrust::Pinned, Some(&pin_str), trust)?
            }
            BaseTrust::Development => {
                return Err(KbError::Schema(
                    "cached archive loading requires Signed or Pinned trust".into(),
                ));
            }
        };
        deployment.load_cached_with_kinds(
            cache_dir,
            reference,
            &self.extensions,
            crate::resolve::ExtensionKinds {
                custom_kinds: &self.custom_kinds,
                custom_specs: &custom_specs,
                derived: &self.derived,
                symbol_lookup: self.symbol_lookup.as_ref(),
            },
        )
    }
}

pub(crate) fn finalize_extensions(
    kb: &mut Kb,
    derived: &[(TypeId, DerivedBuilderFn)],
    symbol_lookup: Option<&Arc<dyn SymbolLookup>>,
) {
    if let Some(lookup) = symbol_lookup {
        kb.set_symbol_lookup(Arc::clone(lookup));
    }
    if !derived.is_empty() {
        let built: Vec<_> = derived
            .iter()
            .map(|(type_id, f)| (*type_id, f(kb)))
            .collect();
        kb.insert_ext_indexes(built);
    }
}

#[cfg(feature = "verify")]
fn validate_extension_digests(extensions: &[Extension]) -> Result<(), KbError> {
    for ext in extensions {
        require_sha256_digest(ext.digest, "Extension::digest")?;
    }
    Ok(())
}
