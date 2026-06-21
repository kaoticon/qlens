// Breadcrumb: qlens-kb / bundle / Schema 1 declaration annotations with namespace rules.
//! A model and a typed declaration key identify each immutable target.
//! Core public contract fields remain protected; typed `hints` objects and
//! namespaced extension annotations (`<namespace>:<key>` or `<namespace>.<key>`)
//! are validated by scope, namespace prefix, and typed schema.

use super::{invalid, text, Result};
use crate::model::{ConsolidateKind, MethodHints, TypeHints};
use qlens_core::{KeyOrigin, StoredFormat};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
enum Target {
    Model {},
    Function { name: String },
    Type { name: String },
    Method { owner: String, name: String },
    Factory { owner: String, symbol: String },
}

/// JSON/YAML key name for optional serialized format metadata on models, types, factories, functions, and methods.
pub(super) const STORED_FORMAT_KEY: &str = "stored_format";
/// JSON/YAML key name for short alias exclusions on an API model.
pub(super) const EXCLUDE_UNIMPORTED_SHORT_ALIASES_KEY: &str = "exclude_unimported_short_aliases";
/// JSON/YAML key name for grouped analyzer hints on types, methods, and functions.
pub(super) const HINTS_KEY: &str = "hints";

/// Protected core declaration keys that extensions may never inject or overwrite.
const PROTECTED_CORE_KEYS: &[&str] = &[
    "model",
    "library",
    "maturity",
    "required_module",
    "module_aliases",
    "module_root",
    "precedence",
    "parsers",
    "implies",
    "implies_any",
    "types",
    "functions",
    "refs",
    "factory",
    "methods",
    "fields",
    "params",
    "returns",
    "selector",
    "returns_operation",
    "return_consumers",
    "returns_key_field",
    "operation",
    "operation_from",
    "allowed_opmodes",
    "lifecycle",
    "default_lifecycle",
    "reinitializes",
    "implicit",
    "when_arg",
    "type_params",
    "companion_operations",
    "inherit_factory_operation",
    "emits_when",
    "element_type",
    "extends",
    "stateful_engine",
    "virtual_wrapper",
    "constants",
    "symbol",
];

/// Returns `true` when `key` uses a valid `<namespace>:<name>` or `<namespace>.<name>` prefix
/// that does not collide with any protected core field.
pub(super) fn is_namespaced_extension_key(key: &str) -> bool {
    if PROTECTED_CORE_KEYS.contains(&key) {
        return false;
    }
    let Some((ns, name)) = key.split_once(':').or_else(|| key.split_once('.')) else {
        return false;
    };
    let valid_ns = !ns.is_empty()
        && ns.as_bytes()[0].is_ascii_lowercase()
        && ns
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    let valid_name = !name.is_empty()
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'));
    valid_ns && valid_name
}

/// Returns whether `key` is an annotation field permitted to be added on a model declaration.
pub(super) fn permits_model_extension_key(key: &str) -> bool {
    matches!(
        key,
        "tests"
            | "observations"
            | STORED_FORMAT_KEY
            | EXCLUDE_UNIMPORTED_SHORT_ALIASES_KEY
            | "seed_unimported_shorts"
    ) || is_namespaced_extension_key(key)
}

/// Returns whether `key` is an annotation field permitted to be added on a type declaration.
pub(super) fn permits_type_extension_key(key: &str) -> bool {
    matches!(
        key,
        "observations"
            | HINTS_KEY
            | "key_object"
            | "consolidate_kind"
            | "config_consumer"
            | STORED_FORMAT_KEY
    ) || is_namespaced_extension_key(key)
}

/// Returns whether `key` is an annotation field permitted to be added on a factory declaration.
pub(super) fn permits_factory_extension_key(key: &str) -> bool {
    matches!(key, "anchor_kind" | "key_origin" | STORED_FORMAT_KEY)
        || is_namespaced_extension_key(key)
}

/// Returns whether `key` is an annotation field permitted to be added on a call declaration.
pub(super) fn permits_call_extension_key(key: &str) -> bool {
    matches!(
        key,
        "observations"
            | "symbols"
            | "key_origin"
            | HINTS_KEY
            | STORED_FORMAT_KEY
            | "consolidate_kind"
            | "spawns_child_handle"
            | "inherits_receiver_algorithm"
            | "config_consumer"
    ) || is_namespaced_extension_key(key)
}

/// Returns `true` when `key` accepts array prefix appends rather than write-once assignment.
fn is_appendable_field(key: &str) -> bool {
    matches!(
        key,
        "tests" | "symbols" | EXCLUDE_UNIMPORTED_SHORT_ALIASES_KEY
    )
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Addition {
    model: String,
    target: Target,
    field: String,
    value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
enum AuthorTarget {
    Model {
        model: String,
    },
    Function {
        model: String,
        name: String,
    },
    Type {
        model: String,
        name: String,
    },
    Method {
        model: String,
        owner: String,
        name: String,
    },
    Factory {
        model: String,
        owner: String,
        symbol: String,
    },
}

impl AuthorTarget {
    /// Splits the owning model identifier from the declaration target key.
    fn into_parts(self) -> (String, Target) {
        match self {
            Self::Model { model } => (model, Target::Model {}),
            Self::Function { model, name } => (model, Target::Function { name }),
            Self::Type { model, name } => (model, Target::Type { name }),
            Self::Method { model, owner, name } => (model, Target::Method { owner, name }),
            Self::Factory {
                model,
                owner,
                symbol,
            } => (model, Target::Factory { owner, symbol }),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorEntry {
    target: AuthorTarget,
    add: BTreeMap<String, Value>,
}

/// Returns `true` when `value` uses the author-facing typed model extension shape.
pub(super) fn is_author_format(value: &Value) -> bool {
    value.as_array().is_some_and(|rows| {
        !rows.is_empty()
            && rows.iter().any(|row| {
                row.as_object()
                    .is_some_and(|obj| obj.contains_key("target") || obj.contains_key("add"))
            })
    })
}

/// Decodes author-facing `{ target, add }` entries into validated canonical additions.
pub(super) fn decode_author(value: Value, path: &str) -> Result<Vec<Addition>> {
    let entries: Vec<AuthorEntry> =
        serde_json::from_value(value).map_err(|source| crate::bundle::BundleError::Json {
            path: path.into(),
            source,
        })?;
    if entries.is_empty() {
        return Err(invalid("empty model extension"));
    }
    let mut additions = Vec::new();
    for entry in entries {
        if entry.add.is_empty() {
            return Err(invalid("empty addition mapping"));
        }
        let (model, target) = entry.target.into_parts();
        for (field, field_value) in entry.add {
            additions.push(Addition {
                model: model.clone(),
                target: target.clone(),
                field,
                value: field_value,
            });
        }
    }
    validate(&additions)?;
    Ok(additions)
}

impl Target {
    /// Returns whether `field` is permitted on this target scope by namespace and scope rules.
    fn permits(&self, field: &str) -> bool {
        if PROTECTED_CORE_KEYS.contains(&field) {
            return false;
        }
        match self {
            Self::Model {} => permits_model_extension_key(field),
            Self::Type { .. } => permits_type_extension_key(field),
            Self::Function { .. } | Self::Method { .. } => {
                if matches!(self, Self::Method { .. }) && field == "key_origin" {
                    return false;
                }
                permits_call_extension_key(field)
            }
            Self::Factory { .. } => permits_factory_extension_key(field),
        }
    }

    fn resolve<'a>(&self, model: &'a mut Value) -> Result<&'a mut Value> {
        let target = match self {
            Self::Model {} => Some(model),
            Self::Function { name } => model.get_mut("functions").and_then(|m| m.get_mut(name)),
            Self::Type { name } => model.get_mut("types").and_then(|m| m.get_mut(name)),
            Self::Method { owner, name } => model
                .get_mut("types")
                .and_then(|m| m.get_mut(owner))
                .and_then(|t| t.get_mut("methods"))
                .and_then(|m| m.get_mut(name)),
            Self::Factory { owner, symbol } => {
                let rows = model
                    .get_mut("types")
                    .and_then(|m| m.get_mut(owner))
                    .and_then(|t| t.get_mut("factory"))
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| invalid("unknown factory owner"))?;
                let mut matches = rows.iter_mut().filter(|f| f["symbol"] == *symbol);
                let first = matches.next();
                if matches.next().is_some() {
                    return Err(invalid("ambiguous factory symbol"));
                }
                first
            }
        };
        target
            .filter(|row| row.is_object())
            .ok_or_else(|| invalid("missing declaration"))
    }
}

/// Validates a single annotation value against its target scope and typed schema.
fn validate_field_value(target: &Target, field: &str, value: &Value) -> bool {
    if is_namespaced_extension_key(field) {
        return !value.is_null();
    }
    match field {
        "tests" | "observations" => value
            .as_array()
            .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_object)),
        HINTS_KEY => match target {
            Target::Type { .. } => {
                value.is_object() && serde_json::from_value::<TypeHints>(value.clone()).is_ok()
            }
            Target::Function { .. } | Target::Method { .. } => {
                value.is_object() && serde_json::from_value::<MethodHints>(value.clone()).is_ok()
            }
            _ => false,
        },
        "key_origin" => value.as_str().is_some_and(|raw| {
            serde_json::from_value::<KeyOrigin>(Value::String(raw.to_owned())).is_ok_and(|origin| {
                matches!(
                    origin,
                    KeyOrigin::Kms | KeyOrigin::Hsm | KeyOrigin::Negotiated
                )
            })
        }),
        "anchor_kind" => value.as_str().is_some_and(|s| !s.is_empty()),
        "symbols" | EXCLUDE_UNIMPORTED_SHORT_ALIASES_KEY => value.as_array().is_some_and(|a| {
            let mut seen_vals = BTreeSet::new();
            !a.is_empty()
                && a.iter().all(|v| {
                    v.as_str().is_some_and(|s| {
                        !s.is_empty()
                            && (field != EXCLUDE_UNIMPORTED_SHORT_ALIASES_KEY
                                || seen_vals.insert(s))
                    })
                })
        }),
        STORED_FORMAT_KEY => value.as_str().is_some_and(|s| {
            StoredFormat::ALL
                .iter()
                .any(|variant| variant.as_str() == s)
        }),
        "consolidate_kind" => value
            .as_str()
            .is_some_and(|s| s.parse::<ConsolidateKind>().is_ok()),
        "seed_unimported_shorts"
        | "key_object"
        | "config_consumer"
        | "spawns_child_handle"
        | "inherits_receiver_algorithm" => value.is_boolean(),
        _ => false,
    }
}

/// Validates a batch of declaration annotations for uniqueness, scope, namespace, and schema.
pub(super) fn validate(additions: &[Addition]) -> Result<()> {
    if additions.is_empty() {
        return Err(invalid("empty model extension"));
    }
    let mut seen = BTreeSet::new();
    for item in additions {
        if item.model.is_empty()
            || !item.target.permits(&item.field)
            || !seen.insert((&item.model, &item.target, item.field.as_str()))
        {
            return Err(invalid("invalid or repeated annotation"));
        }
        if !validate_field_value(&item.target, &item.field, &item.value) {
            return Err(invalid("invalid annotation payload"));
        }
    }
    Ok(())
}

/// Applies validated additions to `base`, merging non-overlapping `hints` keys when present.
pub(super) fn apply(base: &mut Value, additions: Vec<Addition>) -> Result<()> {
    validate(&additions)?;
    let rows = match base {
        Value::Array(rows) => rows.as_mut_slice(),
        row => std::slice::from_mut(row),
    };
    let mut models = BTreeMap::new();
    for row in rows {
        if models.insert(text(row, "model")?.to_owned(), row).is_some() {
            return Err(invalid("ambiguous model identifier"));
        }
    }
    for item in additions {
        let model = models
            .get_mut(&item.model)
            .ok_or_else(|| invalid("unknown model"))?;
        let declaration = item.target.resolve(model)?;
        let field = item.field.as_str();
        if is_appendable_field(field) {
            let mut added = item.value;
            let rows = added
                .as_array_mut()
                .ok_or_else(|| invalid("expected array"))?;
            if field == "symbols" && declaration.get(field).is_none() {
                return Err(invalid("cannot hide implicit symbol binding"));
            }
            let existing = declaration
                .as_object_mut()
                .ok_or_else(|| invalid("missing declaration"))?
                .entry(field)
                .or_insert_with(|| Value::Array(vec![]))
                .as_array_mut()
                .ok_or_else(|| invalid("expected array"))?;
            if matches!(field, "symbols" | EXCLUDE_UNIMPORTED_SHORT_ALIASES_KEY) {
                let mut seen_items: BTreeSet<_> =
                    existing.iter().filter_map(Value::as_str).collect();
                for value in rows.iter() {
                    let entry = value.as_str().ok_or_else(|| invalid("invalid entry"))?;
                    if entry.is_empty() || !seen_items.insert(entry) {
                        return Err(invalid("empty or duplicate entry"));
                    }
                }
            }
            existing.append(rows);
        } else if field == HINTS_KEY {
            if let Some(existing_hints) = declaration.get_mut(HINTS_KEY) {
                let existing_obj = existing_hints
                    .as_object_mut()
                    .ok_or_else(|| invalid("expected hints object"))?;
                let added_obj = item
                    .value
                    .as_object()
                    .ok_or_else(|| invalid("expected hints object"))?;
                for (k, v) in added_obj {
                    if existing_obj.contains_key(k) {
                        return Err(invalid("occupied hints slot"));
                    }
                    existing_obj.insert(k.clone(), v.clone());
                }
            } else {
                declaration[HINTS_KEY] = item.value;
            }
        } else if declaration.get(field).is_none() {
            declaration[field] = item.value;
        } else {
            return Err(invalid("occupied annotation slot"));
        }
    }
    Ok(())
}

fn collect(
    model: &str,
    target: &Target,
    before: &Value,
    after: &Value,
    out: &mut Vec<Addition>,
) -> Result<()> {
    let Some(after_obj) = after.as_object() else {
        return Ok(());
    };
    if let Some(before_obj) = before.as_object() {
        for key in before_obj.keys() {
            if target.permits(key)
                && before_obj.get(key) != after_obj.get(key)
                && !after_obj.contains_key(key)
            {
                return Err(invalid("removed metadata"));
            }
        }
    }
    for (key, next_val) in after_obj {
        if !target.permits(key) {
            continue;
        }
        if before.get(key) == Some(next_val) {
            continue;
        }
        let mut value = next_val.clone();
        if let Some(existing) = before.get(key) {
            if key == HINTS_KEY {
                let old_hints = existing
                    .as_object()
                    .ok_or_else(|| invalid("expected hints object"))?;
                let new_hints = value
                    .as_object()
                    .ok_or_else(|| invalid("expected hints object"))?;
                let mut diff = serde_json::Map::new();
                for (hk, hv) in new_hints {
                    match old_hints.get(hk) {
                        Some(prev) if prev != hv => return Err(invalid("changed hints metadata")),
                        Some(_) => {}
                        None => {
                            diff.insert(hk.clone(), hv.clone());
                        }
                    }
                }
                for hk in old_hints.keys() {
                    if !new_hints.contains_key(hk) {
                        return Err(invalid("removed hints metadata"));
                    }
                }
                if diff.is_empty() {
                    continue;
                }
                value = Value::Object(diff);
            } else if is_appendable_field(key) {
                let prefix = existing
                    .as_array()
                    .ok_or_else(|| invalid("expected array"))?;
                let new = value
                    .as_array_mut()
                    .ok_or_else(|| invalid("expected array"))?;
                if !new.starts_with(prefix) {
                    return Err(invalid("removed or reordered metadata"));
                }
                new.drain(..prefix.len());
            } else {
                return Err(invalid("changed metadata"));
            }
        }
        out.push(Addition {
            model: model.to_owned(),
            target: target.clone(),
            field: key.clone(),
            value,
        });
    }
    Ok(())
}

fn rows(data: &Value) -> &[Value] {
    data.as_array()
        .map_or(std::slice::from_ref(data), Vec::as_slice)
}

pub(super) fn derive(base: &Value, next: &Value) -> Result<Vec<Addition>> {
    let mut out = Vec::new();
    for (old, row) in rows(base).iter().zip(rows(next)) {
        let id = text(old, "model")?;
        if text(row, "model")? != id {
            return Err(invalid("reordered or renamed model"));
        }
        collect(id, &Target::Model {}, old, row, &mut out)?;
        for (name, f) in old["functions"].as_object().into_iter().flatten() {
            collect(
                id,
                &Target::Function { name: name.clone() },
                f,
                &row["functions"][name],
                &mut out,
            )?;
        }
        for (owner, ty) in old["types"].as_object().into_iter().flatten() {
            let new = &row["types"][owner];
            collect(
                id,
                &Target::Type {
                    name: owner.clone(),
                },
                ty,
                new,
                &mut out,
            )?;
            for (name, method) in ty["methods"].as_object().into_iter().flatten() {
                collect(
                    id,
                    &Target::Method {
                        owner: owner.clone(),
                        name: name.clone(),
                    },
                    method,
                    &new["methods"][name],
                    &mut out,
                )?;
            }
            for factory in ty["factory"].as_array().into_iter().flatten() {
                let Some(symbol) = factory["symbol"].as_str() else {
                    continue;
                };
                let Some(updated) = new["factory"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|r| r["symbol"] == symbol)
                else {
                    return Err(invalid("unknown factory"));
                };
                collect(
                    id,
                    &Target::Factory {
                        owner: owner.clone(),
                        symbol: symbol.to_owned(),
                    },
                    factory,
                    updated,
                    &mut out,
                )?;
            }
        }
    }
    Ok(out)
}
