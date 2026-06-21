// Breadcrumb: crates/qlens-kb/src/extension/compat.rs — Structural compatibility checks for authenticated KB extensions.
//! QLens › Knowledge base › Structural compatibility of authenticated KB extensions.
//!
//! A signed predecessor claim authorizes a source, not a loss of evidence.
//! Check declarations before indexing, then check lookup behavior after
//! indexing. The packager and scanner enforce the same comparisons.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::{
    ext::{Extension, RegisteredKind},
    DeploymentPolicy, KbError, KbFileKind, TrustPolicy,
};

/// A rejected change, without either document's payload.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Difference {
    /// Publisher of the incompatible KB extension.
    pub namespace: String,
    /// Archive path or logical lookup index.
    pub document: String,
    /// Escaped field path. Keyed collections use their declaration identities.
    pub field: String,
    /// Invariant that failed.
    pub reason: &'static str,
}

/// Audit a set without activating it or exposing any rejected KB.
///
/// # Errors
///
/// Authentication, dependency, decoding or reference failures are fatal.
/// Incompatible declarations in otherwise valid inputs are returned in order.
pub fn compare_ordered(
    base: &Path,
    base_trust: &TrustPolicy,
    extensions: &[Extension],
) -> Result<Vec<Difference>, KbError> {
    compare_ordered_with_kinds(base, base_trust, extensions, &[])
}

/// Audit a set containing registered custom document kinds without activating it.
///
/// # Errors
///
/// Authentication, dependency, decoding or reference failures are fatal.
/// Incompatible declarations in otherwise valid inputs are returned in order.
pub fn compare_ordered_with_kinds(
    base: &Path,
    base_trust: &TrustPolicy,
    extensions: &[Extension],
    custom_kinds: &[RegisteredKind],
) -> Result<Vec<Difference>, KbError> {
    let custom_specs: Vec<_> = custom_kinds
        .iter()
        .map(|k| (k.type_id, k.id, k.index_fn))
        .collect();
    Ok(DeploymentPolicy::internal(base_trust)
        .resolve_with_kinds(
            base,
            extensions,
            None,
            false,
            crate::resolve::ExtensionKinds {
                custom_kinds,
                custom_specs: &custom_specs,
                derived: &[],
                symbol_lookup: None,
            },
        )?
        .differences)
}

/// Return the effective document bytes after strict verification of every extension.
///
/// # Errors
///
/// Fails under exactly the same conditions as [`crate::ext::KbBuilder::load`].
pub fn export_ordered(
    base: &Path,
    base_trust: &TrustPolicy,
    extensions: &[Extension],
) -> Result<BTreeMap<String, Vec<u8>>, KbError> {
    export_ordered_with_kinds(base, base_trust, extensions, &[])
}

/// Resolves and validates a base archive and ordered extensions with optional custom kinds.
fn resolve_validated(
    base: &Path,
    base_trust: &TrustPolicy,
    extensions: &[Extension],
    custom_kinds: &[RegisteredKind],
) -> Result<crate::resolve::Resolution, KbError> {
    let custom_specs: Vec<_> = custom_kinds
        .iter()
        .map(|k| (k.type_id, k.id, k.index_fn))
        .collect();
    DeploymentPolicy::internal(base_trust)
        .resolve_with_kinds(
            base,
            extensions,
            None,
            false,
            crate::resolve::ExtensionKinds {
                custom_kinds,
                custom_specs: &custom_specs,
                derived: &[],
                symbol_lookup: None,
            },
        )?
        .validated()
}

/// Return the effective document bytes after strict verification of extensions with custom kinds.
///
/// # Errors
///
/// Fails under exactly the same conditions as [`crate::ext::KbBuilder::load`].
pub fn export_ordered_with_kinds(
    base: &Path,
    base_trust: &TrustPolicy,
    extensions: &[Extension],
    custom_kinds: &[RegisteredKind],
) -> Result<BTreeMap<String, Vec<u8>>, KbError> {
    Ok(resolve_validated(base, base_trust, extensions, custom_kinds)?.entries)
}

/// Return the effective document bytes plus a canonical normalized standalone `manifest.json`
/// after strict verification of every extension.
///
/// # Errors
///
/// Fails under exactly the same conditions as [`crate::ext::KbBuilder::load`], or if the
/// synthesized manifest fails schema validation or serialization.
pub fn export_ordered_with_manifest(
    base: &Path,
    base_trust: &TrustPolicy,
    extensions: &[Extension],
) -> Result<BTreeMap<String, Vec<u8>>, KbError> {
    resolve_validated(base, base_trust, extensions, &[])?.into_entries_with_manifest()
}

/// Compare the normalized contents of two versions of a single declaration file.
/// This check is independent of the symbol-index and reference checks performed
/// by [`compare_ordered`]. Both inputs must first pass schema validation.
///
/// # Errors
///
/// Returns a decoding error for malformed JSON in a structured document.
pub fn compare_document(
    namespace: &str,
    document: &str,
    kind: KbFileKind,
    previous: &[u8],
    incoming: &[u8],
) -> Result<Vec<Difference>, KbError> {
    let mut review = Review::new(namespace, document);
    if previous != incoming {
        if document.ends_with(".j2") {
            review.reject("", "template changed");
        } else {
            let decode = |bytes: &[u8]| -> Result<Value, KbError> {
                serde_json::from_slice(bytes).map_err(|source| KbError::Json {
                    path: document.to_owned(),
                    source,
                })
            };
            let before = decode(previous)?;
            let after = decode(incoming)?;
            match kind {
                KbFileKind::ApiModel => review.keyed("", &before, &after, "model", Scope::Model),
                KbFileKind::Recipe => review.keyed("", &before, &after, "recipe", Scope::Recipe),
                // Distinct version-qualified packs live in separate views.
                // A layer cannot silently change rules under a published ID.
                KbFileKind::PolicyPack
                    if before["policy"] == after["policy"]
                        && before["version"] != after["version"] => {}
                _ => review.compare("", &before, &after, Scope::Exact),
            }
        }
    }
    review.differences.sort();
    Ok(review.differences)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Model,
    Types,
    Type,
    Calls,
    Call,
    Factory,
    Recipe,
    Strategy,
    Exact,
}

impl Scope {
    fn child(self, key: &str) -> Self {
        match (self, key) {
            (Self::Model, "types") => Self::Types,
            (Self::Types, _) => Self::Type,
            (Self::Model, "functions") | (Self::Type, "methods") => Self::Calls,
            (Self::Calls, _) => Self::Call,
            _ => Self::Exact,
        }
    }

    fn permits(self, key: &str) -> bool {
        matches!(
            (self, key),
            (Self::Model, "tests" | "observations")
                | (Self::Type, "observations" | "hints")
                | (
                    Self::Call,
                    "observations" | "key_origin" | "anchor_kind" | "hints"
                )
                | (Self::Factory, "observations" | "key_origin" | "anchor_kind")
                | (
                    Self::Strategy,
                    "patch" | "behavior_tests" | "tests" | "snippets"
                )
        ) || match self {
            Self::Model => super::annotations::permits_model_extension_key(key),
            Self::Type => super::annotations::permits_type_extension_key(key),
            Self::Call => super::annotations::permits_call_extension_key(key),
            Self::Factory => super::annotations::permits_factory_extension_key(key),
            _ => false,
        }
    }
}

pub(crate) struct Review<'a> {
    namespace: &'a str,
    document: &'a str,
    pub(crate) differences: Vec<Difference>,
}

pub(crate) fn field(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}

fn rows(value: &Value) -> &[Value] {
    value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice)
}

impl<'a> Review<'a> {
    pub(crate) fn new(namespace: &'a str, document: &'a str) -> Self {
        Self {
            namespace,
            document,
            differences: Vec::new(),
        }
    }

    pub(crate) fn reject(&mut self, path: &str, reason: &'static str) {
        self.differences.push(Difference {
            namespace: self.namespace.to_owned(),
            document: self.document.to_owned(),
            field: path.to_owned(),
            reason,
        });
    }

    // Match by declared identity, preserving relative order even when new
    // entries are interleaved. Factory symbols carry the overload signature.
    fn keyed(&mut self, path: &str, before: &Value, after: &Value, key: &str, scope: Scope) {
        let mut index = BTreeMap::new();
        for (position, row) in rows(after).iter().enumerate() {
            let Some(name) = row[key].as_str() else {
                self.reject(path, "missing declaration key");
                return;
            };
            if index.insert(name, (position, row)).is_some() {
                self.reject(&field(path, name), "ambiguous declaration");
            }
        }
        let mut last = None;
        for row in rows(before) {
            let Some(name) = row[key].as_str() else {
                self.reject(path, "missing predecessor key");
                return;
            };
            let member = field(path, &format!("{key}={name}"));
            if let Some((position, new)) = index.remove(name) {
                if last.is_some_and(|i| position <= i) {
                    self.reject(&member, "declaration reordered");
                }
                last = Some(position);
                self.compare(&member, row, new, scope);
            } else {
                self.removed(&member, row);
            }
        }
        if scope == Scope::Factory && !index.is_empty() {
            self.reject(path, "factory overload set changed");
        }
    }

    fn removed(&mut self, path: &str, before: &Value) {
        self.reject(path, "removed");
        match before {
            Value::Object(map) => {
                for (key, child) in map {
                    self.removed(&field(path, key), child);
                }
            }
            Value::Array(items) => {
                for (i, child) in items.iter().enumerate() {
                    self.removed(&format!("{path}/{i}"), child);
                }
            }
            _ => {}
        }
    }

    fn compare(&mut self, path: &str, before: &Value, after: &Value, scope: Scope) {
        if before == after {
            return;
        }
        match (before, after) {
            (Value::Object(old), Value::Object(new)) => {
                for (key, prior) in old {
                    let member = field(path, key);
                    // Examples are a single reviewed inventory. Keep the
                    // original prefix and avoid emitting fixture details.
                    if scope == Scope::Model && key == "tests" {
                        if !new
                            .get(key)
                            .is_some_and(|next| rows(next).starts_with(rows(prior)))
                        {
                            self.reject(&member, "example inventory changed");
                        }
                        continue;
                    }
                    let Some(next) = new.get(key) else {
                        self.removed(&member, prior);
                        continue;
                    };
                    if next == prior {
                        continue;
                    }
                    match (scope, key.as_str()) {
                        (Scope::Type, "factory") => {
                            self.keyed(&member, prior, next, "symbol", Scope::Factory);
                        }
                        (Scope::Recipe, "strategies") => {
                            self.keyed(&member, prior, next, "id", Scope::Strategy);
                        }
                        (Scope::Call, "symbols") => {
                            let added = rows(next);
                            let mut seen = BTreeSet::new();
                            if !added.starts_with(rows(prior))
                                || added.iter().any(|v| !seen.insert(v.as_str()))
                            {
                                self.reject(&member, "symbol binding changed");
                            }
                        }
                        (Scope::Model, k)
                            if k == super::annotations::EXCLUDE_UNIMPORTED_SHORT_ALIASES_KEY =>
                        {
                            let added = rows(next);
                            let mut seen = BTreeSet::new();
                            if !added.starts_with(rows(prior))
                                || added.iter().any(|v| {
                                    v.as_str().is_none_or(|s| s.is_empty() || !seen.insert(s))
                                })
                            {
                                self.reject(&member, "short alias exclusion changed");
                            }
                        }
                        (Scope::Strategy, "steps") if rows(next).starts_with(rows(prior)) => {}
                        _ => self.compare(&member, prior, next, scope.child(key)),
                    }
                }
                for key in new.keys() {
                    if !old.contains_key(key) && !scope.permits(key) {
                        self.reject(&field(path, key), "unsupported declaration change");
                    }
                }
            }
            // Ordered parameters, conditions and transitions have no
            // independent identity. Require the same complete sequence.
            (Value::Array(old), Value::Array(new)) => {
                for (i, prior) in old.iter().enumerate() {
                    let member = format!("{path}/{i}");
                    if let Some(next) = new.get(i) {
                        self.compare(&member, prior, next, Scope::Exact);
                    } else {
                        self.removed(&member, prior);
                    }
                }
                if new.len() > old.len() {
                    self.reject(path, "ordered contract extended");
                }
            }
            _ => self.reject(path, "value changed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_model() -> Value {
        json!({
            "model":"example",
            "library":{"ecosystem":"python","purl":"pkg:pypi/example"},
            "maturity":"stable",
            "functions":{"begin":{
                "symbols":["lib.begin"],"returns":{"type":"lib.State"},
                "params":[{"index":0,"meaning":"data_in","optional":true}],
                "when_arg":[
                    {"index":0,"equals":"a","then":{"operation":"hash"}},
                    {"index":0,"equals":"b","then":{"operation":"mac"}}
                ]
            }},
            "types":{"lib.State":{"methods":{"finish":{"symbols":["lib.State.finish"]}}}}
        })
    }

    fn audit(old: &Value, new: &Value) -> Vec<Difference> {
        compare_document(
            "publisher",
            "models/python/example.json",
            KbFileKind::ApiModel,
            old.to_string().as_bytes(),
            new.to_string().as_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn missing_declarations_include_each_removed_descendant() {
        let old = test_model();
        let mut new = old.clone();
        new["types"].as_object_mut().unwrap().remove("lib.State");
        new["functions"]["begin"]
            .as_object_mut()
            .unwrap()
            .remove("returns");
        let changes = audit(&old, &new);
        assert_eq!(changes, audit(&old, &new));
        assert!(changes
            .iter()
            .any(|d| d.field == "/model=example/functions/begin/returns"));
        assert!(changes
            .iter()
            .any(|d| d.field == "/model=example/types/lib.State/methods/finish/symbols/0"));
    }

    #[test]
    fn metadata_cannot_replace_a_default_condition_or_argument() {
        let old = test_model();
        let mut new = old.clone();
        new["functions"]["begin"]["params"][0]["optional"] = json!(false);
        new["functions"]["begin"]["implies"] = json!("unproven");
        new["functions"]["begin"]["when_arg"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let changes = audit(&old, &new);
        for suffix in ["/params/0/optional", "/implies", "/when_arg/0/equals"] {
            assert!(changes.iter().any(|d| d.field.ends_with(suffix)));
        }
    }

    #[test]
    fn review_allows_distinct_declaration_and_additional_aliases() {
        let old = test_model();
        let mut new = old.clone();
        new["functions"]["begin"]["symbols"] = json!(["lib.begin", "lib.start"]);
        new["observations"] = json!([{"id":"static_input","when":{"origin":"const"}}]);
        let mut extra = test_model();
        extra["model"] = json!("other");
        extra["library"]["ecosystem"] = json!("go");
        let mut candidate = json!([new, extra]);
        assert!(audit(&old, &candidate).is_empty());
        candidate[0]["functions"]["begin"]["symbols"] = json!(["lib.begin", "lib.begin"]);
        assert_eq!(audit(&old, &candidate)[0].reason, "symbol binding changed");
    }

    #[test]
    fn overload_identity_and_guidance_order_are_checked() {
        let mut model = test_model();
        model["types"]["lib.State"]["factory"] = json!([
            {"symbol":"begin(int)"}, {"symbol":"begin(bytes)"}
        ]);
        let mut edited = model.clone();
        edited["types"]["lib.State"]["factory"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert_eq!(audit(&model, &edited)[0].reason, "declaration reordered");
        let original = json!({"recipe":"example","strategies":[{"id":"first"},{"id":"last"}]});
        let mut more = original.clone();
        more["strategies"]
            .as_array_mut()
            .unwrap()
            .insert(1, json!({"id":"middle"}));
        let compare = |new: &Value| {
            compare_document(
                "publisher",
                "recipes/example.json",
                KbFileKind::Recipe,
                original.to_string().as_bytes(),
                new.to_string().as_bytes(),
            )
            .unwrap()
        };
        assert!(compare(&more).is_empty());
        more["strategies"].as_array_mut().unwrap().reverse();
        assert_eq!(compare(&more)[0].reason, "declaration reordered");
    }

    #[test]
    fn new_owner_cannot_redirect_an_existing_symbol_or_receiver() {
        let old = test_model();
        let mut extra = old.clone();
        extra["model"] = json!("a.second");
        let index = |models: &Value| {
            crate::kb::build_kb_from_json_entries(
                "1.0".to_string(),
                qlens_core::Digest::sha256_of(models.to_string().as_bytes()),
                false,
                None,
                &[(
                    "models/python/example.json".into(),
                    KbFileKind::ApiModel,
                    models.to_string().into_bytes(),
                )],
            )
            .unwrap()
        };
        let mut ambiguous = old.clone();
        ambiguous["functions"]["end"] = json!({"symbols":["lib.end"]});
        let before = index(&ambiguous);
        for name in ["begin", "end"] {
            ambiguous["functions"][name]["symbols"]
                .as_array_mut()
                .unwrap()
                .push(json!("lib.alias"));
        }
        assert!(before
            .compare_indexes("another", &index(&ambiguous))
            .iter()
            .any(|d| d.field.ends_with("/lib.alias")));
        let base = index(&old);
        let both = index(&json!([old, extra]));
        let differences = base.compare_indexes("another", &both);
        assert!(differences.iter().any(|d| d.field.ends_with("/lib.begin")));
        assert!(differences.iter().any(|d| d.field.ends_with("/lib.State")));
    }
}
