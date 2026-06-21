// Breadcrumb: crates/qlens-kb/src/extension.rs — Typed KB extension manifests, validation, and encoding.
//! A signed KB extension carries only new documents and typed additions to named
//! declarations. The predecessor hash covers the complete declaration context.
//! No JSON pointers, array offsets, or user-supplied field paths are accepted.

#[cfg(feature = "verify")]
mod annotations;
#[cfg(feature = "verify")]
pub mod compat;
#[cfg(feature = "verify")]
mod guidance;
#[cfg(feature = "verify")]
mod lookup_compat;

#[cfg(feature = "verify")]
use crate::bundle::{
    normalized_bytes, read_and_verify_bundle, sha256_hex, BundleError, BundleManifest, TrustPolicy,
    MAX_ENTRY_BYTES, MAX_TOTAL_BYTES,
};
#[cfg(feature = "verify")]
use crate::schema::validate_kb_value;
use crate::schema::KbFileKind;
#[cfg(feature = "verify")]
use crate::unique::Document;
#[cfg(feature = "verify")]
use annotations::Addition;
#[cfg(feature = "verify")]
use guidance::RecipeItem;
use serde::{Deserialize, Serialize};
#[cfg(feature = "verify")]
use serde_json::Value;
#[cfg(feature = "verify")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "verify")]
use std::path::Path;

#[cfg(feature = "verify")]
type Result<T> = std::result::Result<T, BundleError>;
#[cfg(feature = "verify")]
type Entries = BTreeMap<String, Vec<u8>>;

/// Signed dependencies and extension inventory for a KB extension archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    /// Approved namespace of the extension publisher.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[a-z][a-z0-9.-]{0,127}$"))
    )]
    pub namespace: String,
    /// Verified original base content digest.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^sha256:[0-9a-f]{64}$"))
    )]
    pub base_digest: String,
    /// Earlier extension content digests, in application order.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::digest_array_schema")
    )]
    pub dependencies: Vec<String>,
    /// Sorted, unique extension targets. All other files must be new.
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub extensions: Vec<ExtensionTarget>,
}

/// A single typed extension, bound to the exact normalized prior document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExtensionTarget {
    /// Stable normalized document path in both the base and the layer.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub id: String,
    /// Document family, validated independently against the path.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::extensible_kind_schema")
    )]
    pub kind: KbFileKind,
    /// SHA-256 of the prior document including its final newline.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^sha256:[0-9a-f]{64}$"))
    )]
    pub predecessor: String,
}

#[cfg(feature = "verify")]
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ExtensionPayload {
    ApiModel {
        additions: Vec<Addition>,
    },
    Recipe {
        items: Vec<RecipeItem>,
    },
    PolicyPack {
        policy: String,
        version: String,
        params: Value,
        rules: Vec<Value>,
    },
}

#[cfg(feature = "verify")]
fn invalid(message: &str) -> BundleError {
    BundleError::Schema(format!("KB extension: {message}"))
}

#[cfg(feature = "verify")]
fn text<'a>(item: &'a Value, key: &str) -> Result<&'a str> {
    item.get(key)
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| invalid(&format!("missing or invalid {key}")))
}

#[cfg(feature = "verify")]
fn document(path: &str, bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice::<Document>(bytes)
        .map(|d| d.0)
        .map_err(|source| BundleError::Json {
            path: path.into(),
            source,
        })
}

#[cfg(feature = "verify")]
fn canonical(path: &str, value: &Value) -> Result<Vec<u8>> {
    let mut bytes = normalized_bytes(value).map_err(|source| BundleError::Json {
        path: path.into(),
        source,
    })?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_ENTRY_BYTES {
        return Err(invalid("expanded document exceeds size limit"));
    }
    Ok(bytes)
}

#[cfg(feature = "verify")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorPolicyPack {
    kind: String,
    policy: String,
    version: String,
    params: Value,
    rules: Vec<Value>,
}

/// Returns `true` when `value` uses the author-facing typed extension format for `kind`.
#[cfg(feature = "verify")]
pub(crate) fn is_author_extension(kind: KbFileKind, value: &Value) -> bool {
    match kind {
        KbFileKind::ApiModel => annotations::is_author_format(value),
        KbFileKind::Recipe => guidance::is_author_format(value),
        KbFileKind::PolicyPack => value
            .as_object()
            .is_some_and(|obj| obj.contains_key("kind")),
        _ => false,
    }
}

/// Returns whether a policy pack extension carries a distinct identity and non-empty params or rules.
#[cfg(feature = "verify")]
fn valid_policy_pack_payload(policy: &str, version: &str, params: &Value, rules: &[Value]) -> bool {
    !policy.is_empty()
        && !version.is_empty()
        && params
            .as_object()
            .is_some_and(|map| !map.is_empty() || !rules.is_empty())
}

#[cfg(feature = "verify")]
impl ExtensionPayload {
    /// Decodes an author-facing typed extension YAML/JSON document directly into a payload.
    fn decode_author(kind: KbFileKind, value: Value, path: &str) -> Result<Self> {
        let payload = match kind {
            KbFileKind::ApiModel => Self::ApiModel {
                additions: annotations::decode_author(value, path)?,
            },
            KbFileKind::Recipe => Self::Recipe {
                items: guidance::decode_author(value, path)?,
            },
            KbFileKind::PolicyPack => {
                let pack: AuthorPolicyPack =
                    serde_json::from_value(value).map_err(|source| BundleError::Json {
                        path: path.into(),
                        source,
                    })?;
                if pack.kind != "policy_pack"
                    || !valid_policy_pack_payload(
                        &pack.policy,
                        &pack.version,
                        &pack.params,
                        &pack.rules,
                    )
                {
                    return Err(invalid(&format!(
                        "invalid policy pack extension for {path}"
                    )));
                }
                Self::PolicyPack {
                    policy: pack.policy,
                    version: pack.version,
                    params: pack.params,
                    rules: pack.rules,
                }
            }
            _ => return Err(invalid("document family does not allow extensions")),
        };
        Ok(payload)
    }

    fn derive(kind: KbFileKind, base: &Value, next: &Value) -> Result<Self> {
        match kind {
            KbFileKind::ApiModel => Ok(Self::ApiModel {
                additions: annotations::derive(base, next)?,
            }),
            KbFileKind::Recipe => Ok(Self::Recipe {
                items: guidance::derive(base, next)?,
            }),
            KbFileKind::PolicyPack => Ok(Self::PolicyPack {
                policy: text(next, "policy")?.to_owned(),
                version: text(next, "version")?.to_owned(),
                params: next["params"].clone(),
                rules: next["rules"]
                    .as_array()
                    .ok_or_else(|| invalid("missing rules"))?
                    .clone(),
            }),
            _ => Err(invalid("document family does not allow extensions")),
        }
    }

    fn decode(kind: KbFileKind, value: Value, path: &str) -> Result<Self> {
        let extension: Self =
            serde_json::from_value(value).map_err(|source| BundleError::Json {
                path: path.into(),
                source,
            })?;
        match (&extension, kind) {
            (Self::ApiModel { additions }, KbFileKind::ApiModel) => {
                annotations::validate(additions)?;
            }
            (Self::Recipe { items }, KbFileKind::Recipe) => guidance::validate(items)?,
            (
                Self::PolicyPack {
                    policy,
                    version,
                    params,
                    rules,
                },
                KbFileKind::PolicyPack,
            ) if valid_policy_pack_payload(policy, version, params, rules) => {}
            _ => return Err(invalid(&format!("invalid extension for {path}"))),
        }
        Ok(extension)
    }

    fn materialize(self, mut base: Value) -> Result<Value> {
        match self {
            Self::ApiModel { additions } => annotations::apply(&mut base, additions)?,
            Self::Recipe { items } => return guidance::apply(base, items),
            Self::PolicyPack {
                policy,
                version,
                params,
                rules,
            } => {
                // A separately versioned assessment. The original pack remains
                // in the direct view and is never modified.
                if text(&base, "policy")? != policy || text(&base, "version")? == version {
                    return Err(invalid("expected a distinct qualified policy"));
                }
                base["version"] = version.into();
                let Value::Object(ext_params) = params else {
                    return Err(invalid("expected policy params object"));
                };
                match base.get_mut("params") {
                    Some(Value::Object(base_params)) => base_params.extend(ext_params),
                    None => base["params"] = Value::Object(ext_params),
                    Some(_) => return Err(invalid("expected policy params object")),
                }
                let base_rules = base
                    .get_mut("rules")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| invalid("missing base policy rules"))?;
                let mut base_positions = BTreeMap::new();
                for (index, rule) in base_rules.iter().enumerate() {
                    let id = text(rule, "id")?;
                    if base_positions.insert(id.to_owned(), index).is_some() {
                        return Err(invalid(&format!("duplicate base policy rule id: {id}")));
                    }
                }
                let mut seen_ext = BTreeSet::new();
                for rule in rules {
                    let id = text(&rule, "id")?.to_owned();
                    if !seen_ext.insert(id.clone()) {
                        return Err(invalid(&format!("duplicate policy rule id: {id}")));
                    }
                    if let Some(&index) = base_positions.get(&id) {
                        base_rules[index] = rule;
                    } else {
                        base_rules.push(rule);
                    }
                }
            }
        }
        Ok(base)
    }
}

#[cfg(feature = "verify")]
pub(crate) fn validate_extension(kind: KbFileKind, value: Value, path: &str) -> Result<()> {
    ExtensionPayload::decode(kind, value, path).map(drop)
}

#[cfg(feature = "verify")]
pub(crate) fn extension_paths(manifest: &BundleManifest) -> Result<BTreeSet<&str>> {
    let Some(layer) = &manifest.extension else {
        return Ok(BTreeSet::new());
    };
    if layer.dependencies.contains(&layer.base_digest)
        || layer.dependencies.contains(&manifest.content_digest)
        || layer.extensions.windows(2).any(|w| w[0].id >= w[1].id)
    {
        return Err(invalid(
            "cyclic dependency or unordered extension inventory",
        ));
    }
    let mut ids = BTreeSet::new();
    for target in &layer.extensions {
        let file = manifest
            .files
            .binary_search_by(|f| f.path.cmp(&target.id))
            .ok()
            .map(|i| &manifest.files[i]);
        if file.and_then(crate::bundle::ManifestFileEntry::file_kind) != Some(target.kind) {
            return Err(invalid("extension target has no corresponding payload"));
        }
        ids.insert(target.id.as_str());
    }
    Ok(ids)
}

// Transform only explicitly claimed, existing documents. Comparing the
// reconstructed bytes catches every unsupported input change, including
// removals that a traversal of the new fields alone could miss.
#[cfg(feature = "verify")]
pub(crate) fn encode(
    claims: &ExtensionManifest,
    base: &Path,
    trust: &TrustPolicy,
    files: &mut [(String, KbFileKind, Vec<u8>)],
    typed_only: bool,
) -> Result<()> {
    let (verified, entries) = read_and_verify_bundle(base, trust)?;
    let manifest = verified.manifest;
    if manifest.extension.is_some()
        || claims.base_digest != manifest.content_digest
        || !claims.dependencies.is_empty()
    {
        return Err(invalid("expected a direct extension of the verified base"));
    }
    // Source files are sorted by normalized path, so consuming the declarations
    // in lockstep enforces order, uniqueness and an exact match on all overlaps.
    let mut targets = claims.extensions.iter();
    for (path, kind, bytes) in files {
        let Some(prior) = entries.get(path) else {
            continue;
        };
        let target = targets
            .next()
            .filter(|target| target.id == *path && target.kind == *kind)
            .ok_or_else(|| invalid(&format!("unclaimed or out-of-order extension at {path}")))?;
        if target.predecessor != format!("sha256:{}", sha256_hex(prior)) {
            return Err(invalid(&format!("stale predecessor for {path}")));
        }
        let original = document(path, prior)?;
        let next = document(path, bytes)?;
        let is_author = is_author_extension(*kind, &next);
        if typed_only && !is_author {
            return Err(invalid(&format!(
                "expected author-facing typed extension document at {path}"
            )));
        }
        let extension = if is_author {
            ExtensionPayload::decode_author(*kind, next, path)?
        } else {
            ExtensionPayload::derive(*kind, &original, &next)?
        };
        let encoded = serde_json::to_value(&extension).map_err(|source| BundleError::Json {
            path: path.clone(),
            source,
        })?;
        let restored = extension.materialize(original)?;
        if is_author {
            validate_kb_value(*kind, path, &restored).map_err(|errors| {
                BundleError::Schema(
                    errors
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; "),
                )
            })?;
            let restored_bytes = canonical(path, &restored)?;
            if restored_bytes == *prior {
                return Err(invalid(&format!("empty extension at {path}")));
            }
        } else if canonical(path, &restored)? != *bytes {
            return Err(invalid(&format!(
                "destructive or unsupported changes in {path}"
            )));
        }
        *bytes = canonical(path, &encoded)?;
    }
    if targets.next().is_some() {
        return Err(invalid("unused source declarations"));
    }
    Ok(())
}

/// Expand authenticated extension payloads in the incoming scratch map. The
/// active catalog and earlier extensions stay unchanged on every error path.
#[cfg(feature = "verify")]
pub(crate) fn apply_extension(
    manifest: &BundleManifest,
    base_digest: &str,
    namespace: &str,
    dependencies: &[String],
    prior: &Entries,
    incoming: &mut Entries,
) -> Result<()> {
    let header = manifest
        .extension
        .as_ref()
        .ok_or_else(|| invalid("missing header"))?;
    if header.namespace != namespace
        || header.base_digest != base_digest
        || header.dependencies != dependencies
    {
        return Err(invalid("namespace or ordered dependencies differ"));
    }
    let extensions = extension_paths(manifest)?;
    if manifest
        .files
        .iter()
        .any(|f| prior.contains_key(&f.path) != extensions.contains(f.path.as_str()))
    {
        return Err(invalid("implicit replacement or missing predecessor"));
    }
    for target in &header.extensions {
        let path = &target.id;
        let source = prior
            .get(path)
            .ok_or_else(|| invalid("missing predecessor"))?;
        if format!("sha256:{}", sha256_hex(source)) != target.predecessor {
            return Err(invalid(&format!("stale predecessor for {path}")));
        }
        let bytes = incoming
            .get_mut(path)
            .ok_or_else(|| invalid("missing extension"))?;
        let extension = ExtensionPayload::decode(target.kind, document(path, bytes)?, path)?;
        let result = extension.materialize(document(path, source)?)?;
        validate_kb_value(target.kind, path, &result).map_err(|errors| {
            BundleError::Schema(
                errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        })?;
        *bytes = canonical(path, &result)?;
        if bytes == source {
            return Err(invalid("empty extension"));
        }
    }
    let total: u64 = prior
        .iter()
        .filter(|(path, _)| !incoming.contains_key(*path))
        .map(|(_, bytes)| bytes.len() as u64)
        .chain(incoming.values().map(|bytes| bytes.len() as u64))
        .sum();
    if total > MAX_TOTAL_BYTES {
        return Err(invalid("expanded catalog exceeds size limit"));
    }
    Ok(())
}

#[cfg(all(test, feature = "verify"))]
mod tests;
