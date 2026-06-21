// Breadcrumb: crates/qlens-kb/src/kb/index/mod.rs — Knowledge Base index assembly and deterministic map hasher.
//! Builds indexed in-memory tables from validated KB document collections.

pub(super) mod alias;
pub(super) mod oid;
pub(super) mod symbols;
pub(super) mod types;

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;

use qlens_core::Digest;

use crate::ext::{CoreDocSet, KbDocument};
use crate::model::{Ecosystem, PolicyPackDef, RecipeDef};
use crate::schema::KbFileKind;

use super::decode::collect_kb_documents;
use super::validate::{
    validate_algorithm_mode_properties, validate_algorithm_param_bindings,
    validate_and_index_protocol_aliases, validate_api_model_implies, validate_declared_ecosystems,
    validate_policy_pack_refs, validate_pq_assumptions, validate_recipe_contracts,
    ParamRegistryContext,
};
use super::{Kb, KbError, KbInner};

// Retain the zero-dependency deterministic FNV-1a hasher because no external fast-hash crate is
// vendored in the workspace lockfile.
/// Deterministic FNV-1a hasher ensuring fixed, process-independent hash map buckets.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FixedHashBuilder;

#[derive(Debug, Clone)]
pub(crate) struct FnvHasher(u64);

impl Default for FnvHasher {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for FnvHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }
}

impl BuildHasher for FixedHashBuilder {
    type Hasher = FnvHasher;

    fn build_hasher(&self) -> Self::Hasher {
        FnvHasher::default()
    }
}

/// Convenience type alias for maps using the deterministic FNV-1a hasher.
pub(crate) type FxMap<K, V> = HashMap<K, V, FixedHashBuilder>;

/// Builds a [`Kb`] from normalized core KB JSON entries without custom document kinds.
pub(crate) fn build_kb_from_json_entries(
    version: String,
    digest: Digest,
    signed: bool,
    signer_subject: Option<String>,
    entries: &[(String, KbFileKind, Vec<u8>)],
) -> Result<Kb, KbError> {
    build_kb_from_entries_with_custom(
        version,
        digest,
        signed,
        signer_subject,
        entries,
        &[],
        &BTreeMap::new(),
    )
}

/// Builds a [`Kb`] from normalized core entries plus optional registered custom document kinds.
#[expect(
    clippy::type_complexity,
    reason = "custom document registration callbacks carry TypeId, kind id, and builder function pointer directly"
)]
pub(crate) fn build_kb_from_entries_with_custom(
    version: String,
    digest: Digest,
    signed: bool,
    signer_subject: Option<String>,
    entries: &[(String, KbFileKind, Vec<u8>)],
    custom_specs: &[(
        TypeId,
        &'static str,
        fn(
            &[KbDocument],
            &crate::ext::CoreIndexes<'_>,
        ) -> Result<Arc<dyn Any + Send + Sync>, KbError>,
    )],
    custom_docs: &BTreeMap<TypeId, Vec<KbDocument>>,
) -> Result<Kb, KbError> {
    let decoded = collect_kb_documents(entries)?;
    let indexed = crate::ext::index_core_and_custom(
        CoreDocSet {
            algorithms: &decoded.algorithms,
            curves: &decoded.curves,
            ecosystems: &decoded.ecosystems,
            aliases: &decoded.aliases,
            api_models: &decoded.api_models,
            recipes: &decoded.recipes,
            policy_packs: &decoded.policy_packs,
            sinks: &decoded.sinks,
        },
        custom_specs,
        custom_docs,
    )?;
    let algorithms = indexed.algorithms.items.clone();
    let curves = indexed.curves.items.clone();
    let ecosystem_fallbacks = indexed
        .ecosystems
        .fallbacks
        .iter()
        .map(|(eco, list)| (eco.clone(), list.clone()))
        .collect();
    let language_ecosystems = indexed
        .ecosystems
        .languages
        .iter()
        .map(|(lang, list)| (lang.clone(), list.clone()))
        .collect();
    let protocol_alias_to_canonical =
        validate_and_index_protocol_aliases(&indexed.ecosystems.protocol_aliases)?
            .into_iter()
            .collect();
    let mode_properties = validate_algorithm_mode_properties(&algorithms)?
        .into_iter()
        .collect();
    let (pq_assumptions, pq_assumption_tokens) =
        validate_pq_assumptions(&indexed.ecosystems.pq_assumptions)?;
    let alias_tables = indexed.aliases.tables.clone();
    let declared_ecosystems: BTreeSet<Ecosystem> = validate_declared_ecosystems(
        &indexed.ecosystems.ecosystems,
        &indexed.ecosystems.languages,
        &indexed.ecosystems.fallbacks,
        &alias_tables,
    )?;
    let api_models = indexed.api_models.as_ref().clone();
    let recipes = indexed.recipes.as_ref().clone();
    let policy_packs = indexed.policy_packs.as_ref().clone();
    let sinks = indexed.sinks.as_ref().clone();
    let ext_indexes = indexed.ext_indexes;

    let mut alg_oid = oid::build_algorithm_and_oid_index(&algorithms, &pq_assumptions)?;
    let curve_idx = oid::index_curves(
        &curves,
        &alg_oid.alg_by_id,
        &mut alg_oid.oid_to_alg,
        &mut alg_oid.oid_resolutions,
    )?;
    let param_ctx = ParamRegistryContext {
        algorithms: &algorithms,
        alg_by_id: &alg_oid.alg_by_id,
        curve_by_key: &curve_idx.curve_by_key,
        mode_properties: &mode_properties,
    };
    validate_algorithm_param_bindings(&param_ctx)?;
    let alias_idx = alias::build_alias_indexes(
        alias_tables,
        &param_ctx,
        &mut alg_oid.oid_to_alg,
        &mut alg_oid.oid_resolutions,
    )?;

    let mut models = BTreeMap::new();
    let mut models_by_symbol = FxMap::default();
    for model in api_models {
        validate_api_model_implies(&model, &param_ctx)?;
        symbols::index_api_model(&model, &mut models_by_symbol);
        let id = model.model.clone();
        if models.insert(id.clone(), model).is_some() {
            return Err(KbError::Schema(format!("duplicate model ID `{id}`")));
        }
    }
    let model_type_names = symbols::collect_model_type_names(&models);
    let parsers_by_ecosystem =
        alias::collect_parsers_by_ecosystem(&models, &language_ecosystems, &ecosystem_fallbacks);
    let sinks_by_symbol = symbols::index_sinks(&sinks);
    let static_symbol_owners =
        symbols::collect_static_symbol_owners(&models, &models_by_symbol, &sinks_by_symbol);

    let mut recipe_map: BTreeMap<String, RecipeDef> = BTreeMap::new();
    for r in recipes {
        validate_recipe_contracts(&r, &param_ctx)?;
        if recipe_map.contains_key(&r.recipe) {
            return Err(KbError::Schema(format!(
                "duplicate recipe ID `{}`",
                r.recipe
            )));
        }
        recipe_map.insert(r.recipe.clone(), r);
    }
    let mut policy_map: BTreeMap<String, PolicyPackDef> = BTreeMap::new();
    for pack in policy_packs {
        validate_policy_pack_refs(&pack, &recipe_map)?;
        let id = pack.policy.clone();
        if policy_map.insert(id.clone(), pack).is_some() {
            return Err(KbError::Schema(format!("duplicate policy pack `{id}`")));
        }
    }

    let model_index = types::build_model_symbol_index(&models);

    Ok(Kb {
        direct: None,
        provenance: None,
        #[cfg(feature = "verify")]
        deployment: None,
        inner: Arc::new(KbInner {
            version,
            digest,
            signed,
            signer_subject,
            algorithms,
            alg_by_id: alg_oid.alg_by_id,
            curves,
            curve_by_key: curve_idx.curve_by_key,
            aliases_by_ecosystem: alias_idx.aliases_by_ecosystem,
            declared_ecosystems,
            ecosystem_fallbacks,
            language_ecosystems,
            protocol_alias_to_canonical,
            mode_properties,
            pq_assumptions,
            pq_assumption_tokens,
            parsers_by_ecosystem,
            alias_literals: alias_idx.alias_literals,
            oid_to_alg: alg_oid.oid_to_alg,
            oid_to_curve: curve_idx.oid_to_curve,
            oid_resolutions: alg_oid.oid_resolutions,
            pgp_pubkey_alg_to_alg: alg_oid.pgp_pubkey_alg_to_alg,
            models,
            model_type_names,
            static_symbol_owners,
            models_by_symbol,
            sinks,
            sinks_by_symbol,
            recipes: recipe_map,
            policy_packs: policy_map,
            model_index,
            ext_indexes,
            symbol_lookup: None,
        }),
    })
}
