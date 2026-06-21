// Breadcrumb: crates/qlens-kb/src/kb/decode.rs — Directory caching, digest calculation, and KB document decoders.
//! Knowledge Base directory loading, snapshot caching, and document decoding.

use std::path::Path;

use qlens_core::Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::bundle::{
    check_schema_range, collect_files_recursive, collect_normalized_kb_files,
    compute_manifest_content_digest, read_dev_metadata, sha256_hex, BundleError, DevKbMetadata,
    ManifestFileEntry, SUPPORTED_KB_SCHEMA_VERSION,
};
use crate::ext::KbDocument;
use crate::model::{
    ApiModel, CallLifecycle, MethodModel, OperationKindSource, ParamMeaning, RecipeDef, ReturnSpec,
    TypeModel,
};
use crate::schema::{validate_kb_value, KbFileKind};

use super::index::build_kb_from_json_entries;
use super::index::symbols::c_arity_contract;
use super::validate::{
    validate_emission_prerequisites, validate_kb_key_origin, validate_method_extensions,
    validate_recipe_patch, validate_return_spec, validate_when_arg_rules, validate_when_selectors,
};
use super::{Kb, KbError};

/// Parsed core KB documents grouped by document family before indexing.
pub(super) struct DecodedKbDocuments {
    pub(super) algorithms: Vec<KbDocument>,
    pub(super) curves: Vec<KbDocument>,
    pub(super) ecosystems: Vec<KbDocument>,
    pub(super) aliases: Vec<KbDocument>,
    pub(super) api_models: Vec<KbDocument>,
    pub(super) recipes: Vec<KbDocument>,
    pub(super) policy_packs: Vec<KbDocument>,
    pub(super) sinks: Vec<KbDocument>,
}

/// Parses raw normalized KB JSON entries into typed [`KbDocument`] segments.
pub(super) fn collect_kb_documents(
    entries: &[(String, KbFileKind, Vec<u8>)],
) -> Result<DecodedKbDocuments, KbError> {
    let mut alg_docs = Vec::new();
    let mut curve_docs = Vec::new();
    let mut ecosystem_docs = Vec::new();
    let mut alias_docs = Vec::new();
    let mut api_model_docs = Vec::new();
    let mut recipe_docs = Vec::new();
    let mut policy_pack_docs = Vec::new();
    let mut sink_docs = Vec::new();

    for (path, kind, bytes) in entries {
        let decode_err = |source| KbError::Json {
            path: path.clone(),
            source,
        };
        match kind {
            KbFileKind::AlgorithmRegistry => {
                let value: JsonValue = serde_json::from_slice(bytes).map_err(decode_err)?;
                alg_docs.push(KbDocument::new(path.clone(), "qlens.algorithms", value));
            }
            KbFileKind::Curves => {
                let value: JsonValue = serde_json::from_slice(bytes).map_err(decode_err)?;
                curve_docs.push(KbDocument::new(path.clone(), "qlens.curves", value));
            }
            KbFileKind::Ecosystems => {
                let value: JsonValue = serde_json::from_slice(bytes).map_err(decode_err)?;
                ecosystem_docs.push(KbDocument::new(path.clone(), "qlens.ecosystems", value));
            }
            KbFileKind::AliasTable => {
                let value: JsonValue = serde_json::from_slice(bytes).map_err(decode_err)?;
                alias_docs.push(KbDocument::new(path.clone(), "qlens.aliases", value));
            }
            KbFileKind::ApiModel => {
                let value: JsonValue = serde_json::from_slice(bytes).map_err(decode_err)?;
                api_model_docs.push(KbDocument::new(path.clone(), "qlens.api-model", value));
            }
            KbFileKind::SinkModel => {
                let value: JsonValue = serde_json::from_slice(bytes).map_err(decode_err)?;
                sink_docs.push(KbDocument::new(path.clone(), "qlens.sinks", value));
            }
            KbFileKind::Recipe => {
                let value: JsonValue = serde_json::from_slice(bytes).map_err(decode_err)?;
                recipe_docs.push(KbDocument::new(path.clone(), "qlens.recipe", value));
            }
            KbFileKind::PolicyPack => {
                let value: JsonValue = serde_json::from_slice(bytes).map_err(decode_err)?;
                policy_pack_docs.push(KbDocument::new(path.clone(), "qlens.policy-pack", value));
            }
            KbFileKind::Manifest => {}
        }
    }

    Ok(DecodedKbDocuments {
        algorithms: alg_docs,
        curves: curve_docs,
        ecosystems: ecosystem_docs,
        aliases: alias_docs,
        api_models: api_model_docs,
        recipes: recipe_docs,
        policy_packs: policy_pack_docs,
        sinks: sink_docs,
    })
}

/// Validated normalized KB directory snapshot cached by content hash across test processes.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct CachedDirKbSnapshot {
    kb_version: String,
    schema_version: u32,
    min_schema_version: u32,
    digest: Digest,
    pub(super) entries: Vec<(String, KbFileKind, String)>,
}

/// Validate the source header even when the directory has a cached snapshot.
pub(crate) fn read_base_metadata(path: &Path) -> Result<DevKbMetadata, KbError> {
    let meta = read_dev_metadata(path)?;
    check_schema_range(meta.schema_version, meta.min_schema_version)?;
    if meta.extension.is_some() {
        return Err(KbError::Schema(
            "a KB extension requires an authenticated base archive".into(),
        ));
    }
    Ok(meta)
}

/// Computes the canonical manifest content digest for a normalized KB directory entry list.
pub(crate) fn directory_digest<'a>(
    meta: &DevKbMetadata,
    entries: &[(String, KbFileKind, Vec<u8>)],
    custom: impl IntoIterator<Item = &'a KbDocument>,
) -> Result<Digest, KbError> {
    let mut files: Vec<_> = entries
        .iter()
        .map(|(path, kind, bytes)| ManifestFileEntry {
            path: path.clone(),
            kind: kind.as_str().to_owned(),
            sha256: sha256_hex(bytes),
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        })
        .collect();
    for doc in custom {
        let (path, bytes) = crate::bundle::custom_member(&doc.path, &doc.value)?;
        files.push(ManifestFileEntry {
            path,
            kind: doc.kind.clone(),
            sha256: sha256_hex(&bytes),
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        });
    }
    if files.len() != entries.len() {
        files.sort_by(|a, b| a.path.cmp(&b.path));
        if let Some(pair) = files.windows(2).find(|w| w[0].path == w[1].path) {
            return Err(KbError::Schema(format!(
                "two source files normalize to `{}`",
                pair[0].path
            )));
        }
    }
    let digest = compute_manifest_content_digest(
        &meta.kb_version,
        meta.schema_version,
        meta.min_schema_version,
        &files,
    )?;
    parse_digest_str(&digest)
}

/// Computes a cryptographic fingerprint of all non-hidden files inside `path` for KB snapshot caching.
pub(super) fn fingerprint_kb_dir(path: &Path) -> Result<String, KbError> {
    let mut raw_paths = Vec::new();
    collect_files_recursive(path, path, &mut raw_paths)?;
    raw_paths.sort();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"qlens-kb-dir-cache-v2\0");
    hasher.update(&SUPPORTED_KB_SCHEMA_VERSION.to_le_bytes());
    for (rel, full_path) in raw_paths {
        let bytes = std::fs::read(&full_path).map_err(BundleError::Io)?;
        hasher.update(rel.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Writes a serialized directory KB cache snapshot atomically via a temp file in `cache_dir`.
pub(super) fn write_dir_cache_snapshot(
    cache_dir: &Path,
    snapshot_path: &Path,
    meta: &DevKbMetadata,
    digest: Digest,
    entries: &[(String, KbFileKind, Vec<u8>)],
) -> Result<(), KbError> {
    use std::io::Write as _;

    std::fs::create_dir_all(cache_dir)?;
    let mut cached_entries = Vec::with_capacity(entries.len());
    for (p, k, bytes) in entries {
        let text = String::from_utf8(bytes.clone())
            .map_err(|err| KbError::Schema(format!("KB cache entry `{p}` is not UTF-8: {err}")))?;
        cached_entries.push((p.clone(), *k, text));
    }
    let snapshot = CachedDirKbSnapshot {
        kb_version: meta.kb_version.clone(),
        schema_version: meta.schema_version,
        min_schema_version: meta.min_schema_version,
        digest,
        entries: cached_entries,
    };
    let encoded = serde_json::to_vec(&snapshot).map_err(|source| KbError::Json {
        path: snapshot_path.display().to_string(),
        source,
    })?;
    let mut tmp = tempfile::NamedTempFile::new_in(cache_dir)?;
    tmp.write_all(&encoded)?;
    tmp.persist(snapshot_path).map_err(|err| err.error)?;
    Ok(())
}

/// Loads a KB directory using a verified cross-process snapshot in `cache_dir` keyed by full directory BLAKE3 hash.
pub(crate) fn load_dir_with_disk_cache(path: &Path, cache_dir: &Path) -> Result<Kb, KbError> {
    let meta = read_base_metadata(path)?;
    let fingerprint = fingerprint_kb_dir(path)?;
    let snapshot_path = cache_dir.join(format!("kb-{fingerprint}.json"));

    if let Ok(raw) = std::fs::read(&snapshot_path) {
        if let Ok(snapshot) = serde_json::from_slice::<CachedDirKbSnapshot>(&raw) {
            if snapshot.kb_version == meta.kb_version
                && snapshot.schema_version == meta.schema_version
                && snapshot.min_schema_version == meta.min_schema_version
            {
                let entries: Vec<(String, KbFileKind, Vec<u8>)> = snapshot
                    .entries
                    .into_iter()
                    .map(|(p, k, text)| (p, k, text.into_bytes()))
                    .collect();
                if directory_digest(&meta, &entries, [])? == snapshot.digest {
                    return build_kb_from_json_entries(
                        snapshot.kb_version,
                        snapshot.digest,
                        false,
                        None,
                        &entries,
                    );
                }
            }
        }
    }

    let entries = collect_normalized_kb_files(path)?;
    let digest = directory_digest(&meta, &entries, [])?;
    if let Err(err) = write_dir_cache_snapshot(cache_dir, &snapshot_path, &meta, digest, &entries) {
        eprintln!(
            "warning: failed to persist KB directory cache snapshot `{}`: {err}",
            snapshot_path.display()
        );
    }

    build_kb_from_json_entries(meta.kb_version, digest, false, None, &entries)
}

/// Parses a serialized SHA-256 content digest string into a [`Digest`].
pub(super) fn parse_digest_str(digest_str: &str) -> Result<Digest, KbError> {
    Digest::parse(digest_str).map_err(|error| KbError::Schema(error.to_string()))
}

/// Validates factories and methods declared on a single API model type.
fn validate_api_type_model(
    path: &str,
    model: &ApiModel,
    type_name: &str,
    type_model: &TypeModel,
) -> Result<(), KbError> {
    for factory in &type_model.factory {
        if let Some(origin) = factory.key_origin {
            validate_kb_key_origin(path, &factory.symbol, origin)?;
        }
        for param in &factory.params {
            if !param.is_valid() {
                return Err(KbError::Schema(format!(
                    "invalid param in {path}: must have index, keyword, or both"
                )));
            }
        }
        if let Some(ret) = &factory.returns {
            validate_return_spec(path, &factory.symbol, ret)?;
        }
        validate_when_arg_rules(path, &factory.symbol, &factory.when_arg)?;
    }
    for (method_name, method) in &type_model.methods {
        let loc = format!("{type_name}.{method_name}");
        if let Some(origin) = method.key_origin {
            validate_kb_key_origin(path, &loc, origin)?;
        }
        if let Some(ret) = &method.returns {
            validate_return_spec(path, &loc, ret)?;
        }
        validate_when_arg_rules(path, &loc, &method.when_arg)?;
        validate_method_extensions(path, &loc, method, false)?;
        if let Some(condition) = &method.emits_when {
            validate_emission_prerequisites(
                path,
                type_name,
                type_model,
                method_name,
                method,
                condition,
            )?;
        }
        if method.returns_operation.is_some()
            && !method
                .returns
                .as_ref()
                .and_then(ReturnSpec::as_fixed)
                .is_some_and(|ty| {
                    model
                        .types
                        .get(ty)
                        .and_then(|target| target.operation_from.as_ref())
                        .and_then(|op| op.kind_from)
                        == Some(OperationKindSource::CreatorOperation)
                        && type_model.returned_operation(method_name, ty).is_some()
                })
        {
            return Err(KbError::Schema(format!(
                "invalid factory return-operation contract for {type_name}.{method_name} in {path}"
            )));
        }
        if method.returns_key_field.is_some()
            && !type_model.is_key_field_accessor(type_name, method_name)
        {
            return Err(KbError::Schema(format!(
                "invalid key field accessor {type_name}.{method_name} in {path}: expected a zero-argument field read with a matching key field and return type"
            )));
        }
        if method.implicit && (method.operation.is_none() || !method.params.is_empty()) {
            return Err(KbError::Schema(format!(
                "invalid implicit method in {path}: implicit entries must declare `operation` and have empty `params`"
            )));
        }
        for param in &method.params {
            if !param.is_valid() {
                return Err(KbError::Schema(format!(
                    "invalid param in {path}: must have index, keyword, or both"
                )));
            }
        }
    }
    Ok(())
}

/// Validates non-arity contracts on a top-level API model function entry.
fn validate_api_function_model(
    path: &str,
    model: &ApiModel,
    producer: &str,
    func_model: &MethodModel,
) -> Result<(), KbError> {
    if func_model.emits_when.is_some() {
        return Err(KbError::Schema(format!(
            "emits_when on {producer} in {path} requires a typed lifecycle method"
        )));
    }
    if func_model
        .params
        .iter()
        .any(|p| p.parse.as_deref() == Some("x509_der_subject"))
    {
        let mut data = func_model
            .params
            .iter()
            .filter(|p| p.meaning == ParamMeaning::DataIn);
        let mut lengths = func_model
            .params
            .iter()
            .filter(|p| p.meaning == ParamMeaning::InputLength);
        let input = data
            .next()
            .filter(|p| p.parse.as_deref() == Some("x509_der_subject"))
            .and_then(|p| p.index);
        let length = lengths.next().and_then(|p| p.index);
        if model.library.ecosystem != crate::ModelLanguage::C
            || func_model.operation != Some(qlens_core::Operation::KeyLoad)
            || input.is_none()
            || length.is_none()
            || input == length
            || data.next().is_some()
            || lengths.next().is_some()
        {
            return Err(KbError::Schema(format!(
                "x509_der_subject on {producer} in {path} requires a C key_load function with distinct positional data_in and input_length operands"
            )));
        }
    }
    if let Some(ret) = &func_model.returns {
        validate_return_spec(path, producer, ret)?;
    }
    validate_when_arg_rules(path, producer, &func_model.when_arg)?;
    validate_method_extensions(path, producer, func_model, true)?;
    for (symbol, consumer) in &func_model.return_consumers {
        let return_type = func_model
            .returns
            .as_ref()
            .and_then(ReturnSpec::as_fixed)
            .unwrap_or_default();
        let valid_owner = consumer.argument.is_some()
            || symbol
                .rsplit_once('.')
                .is_some_and(|(owner, _)| owner == return_type);
        if model.library.ecosystem != crate::ModelLanguage::Go
            || return_type.is_empty()
            || (consumer.operation == qlens_core::Operation::Unknown
                && consumer.lifecycle != Some(CallLifecycle::Update))
            || !valid_owner
            || consumer.minimum.is_some() && consumer.output_buffer.is_none()
        {
            return Err(KbError::Schema(format!(
                "invalid return consumer {symbol} for {producer} in {path}"
            )));
        }
    }
    if func_model.implicit && (func_model.operation.is_none() || !func_model.params.is_empty()) {
        return Err(KbError::Schema(format!(
            "invalid implicit function in {path}: implicit entries must declare `operation` and have empty `params`"
        )));
    }
    for param in &func_model.params {
        if !param.is_valid() {
            return Err(KbError::Schema(format!(
                "invalid param in {path}: must have index, keyword, or both"
            )));
        }
    }
    Ok(())
}

/// Decodes and validates one or more API model documents from JSON.
pub(crate) fn decode_api_models(path: &str, value: &JsonValue) -> Result<Vec<ApiModel>, KbError> {
    let models: Vec<ApiModel> = if value.is_array() {
        serde_json::from_value::<Vec<ApiModel>>(value.clone()).map_err(|source| KbError::Json {
            path: path.to_owned(),
            source,
        })?
    } else {
        let single =
            serde_json::from_value::<ApiModel>(value.clone()).map_err(|source| KbError::Json {
                path: path.to_owned(),
                source,
            })?;
        vec![single]
    };

    for model in &models {
        for (type_name, type_model) in &model.types {
            validate_api_type_model(path, model, type_name, type_model)?;
        }
        for (producer, func_model) in &model.functions {
            if model.library.ecosystem == crate::ModelLanguage::C {
                for symbol in &func_model.symbols {
                    if symbol.contains("(arity=") {
                        let Some((_, arity)) = c_arity_contract(symbol) else {
                            return Err(KbError::Schema(format!(
                                "invalid C arity contract {symbol} in {path}"
                            )));
                        };
                        if func_model
                            .params
                            .iter()
                            .filter_map(|p| p.index)
                            .any(|index| index >= arity)
                        {
                            return Err(KbError::Schema(format!(
                                "parameter exceeds arity in {symbol} in {path}"
                            )));
                        }
                    }
                }
            }
            validate_api_function_model(path, model, producer, func_model)?;
        }
    }
    Ok(models)
}

/// Validate directory, archive and local recipe data against the same contract.
pub(crate) fn decode_recipes(path: &str, value: JsonValue) -> Result<Vec<RecipeDef>, KbError> {
    validate_kb_value(KbFileKind::Recipe, path, &value).map_err(|errors| {
        KbError::Schema(
            errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "),
        )
    })?;
    let recipes: Vec<RecipeDef> =
        serde_json::from_value(value).map_err(|source| KbError::Json {
            path: path.to_owned(),
            source,
        })?;
    for recipe in &recipes {
        let mut ids = std::collections::BTreeSet::new();
        for strategy in &recipe.strategies {
            if !ids.insert(&strategy.id) {
                return Err(KbError::Schema(format!(
                    "duplicate strategy ID `{}` in recipe `{}`",
                    strategy.id, recipe.recipe
                )));
            }
            validate_when_selectors(&strategy.when, &recipe.recipe, &strategy.id)?;
            for snippet in &strategy.snippets {
                validate_when_selectors(&snippet.when, &recipe.recipe, &strategy.id)?;
            }
            if let Some(ref patch) = strategy.patch {
                validate_recipe_patch(patch, &recipe.recipe, &strategy.id)?;
            }
            let mut prev_stage_order: Option<u32> = None;
            for stage in &strategy.stages {
                let order = stage.kind.stage_number();
                if prev_stage_order.is_some_and(|p| order <= p) {
                    return Err(KbError::Schema(format!(
                        "recipe `{}` strategy `{}` stage `{}` violates fixed stage order",
                        recipe.recipe,
                        strategy.id,
                        stage.kind.as_str()
                    )));
                }
                prev_stage_order = Some(order);
                if let Some(ref patch) = stage.patch {
                    validate_recipe_patch(patch, &recipe.recipe, &strategy.id)?;
                }
            }
        }
    }
    Ok(recipes)
}
