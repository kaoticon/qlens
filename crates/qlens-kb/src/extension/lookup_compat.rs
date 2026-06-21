// Breadcrumb: crates/qlens-kb/src/extension/lookup_compat.rs — Cross-document KB lookup compatibility verification after indexing.
//! QLens › Knowledge base › Verify cross-document lookups after indexing.

use std::collections::{BTreeMap, BTreeSet};

use super::compat::{field, Difference, Review};
use crate::kb::{AliasIndex, Kb};
use crate::model::ModelEntry;
use crate::{AliasEntry, AliasMatch, AliasResolution};

impl Kb {
    pub(crate) fn compare_indexes(&self, namespace: &str, next: &Self) -> Vec<Difference> {
        let mut review = Review::new(namespace, "indexes");
        self.compare_bindings(next, &mut review);
        self.compare_aliases(next, &mut review);
        self.compare_registry(next, &mut review);
        // The base pack remains available in the direct view. Once a
        // workspace pack is installed, a later layer needs a distinct ID.
        // Version changes cannot be chained to hide a reuse of a public ID.
        for pack in self.policy_packs() {
            if self.direct().policy_pack(&pack.policy) != Some(pack)
                && next.policy_pack(&pack.policy) != Some(pack)
            {
                review.reject(
                    &field("/policies", &pack.policy),
                    "workspace policy displaced",
                );
            }
        }
        review.differences
    }

    fn compare_bindings(&self, next: &Self, review: &mut Review<'_>) {
        // The caller also compares every field of the underlying declaration.
        // Check the candidate *set and order* here, including wildcard stems,
        // constructors and bare aliases synthesized by the common indexer.
        for (name, incoming) in &next.inner.models_by_symbol {
            let prior = self.lookup_symbol_bucket(name);
            let languages: BTreeSet<_> = prior
                .iter()
                .chain(incoming)
                .map(|e| e.library.ecosystem)
                .collect();
            for language in languages {
                let before = prior.iter().filter(|e| e.library.ecosystem == language);
                let after = incoming.iter().filter(|e| e.library.ecosystem == language);
                let changed = if before.clone().next().is_some() {
                    !before.map(binding).eq(after.map(binding))
                } else {
                    // Appending a previously unused spelling to two different
                    // public declarations creates ambiguity in a single layer.
                    let mut owners = after.map(|entry| {
                        (
                            &entry.model_id,
                            &entry.type_name,
                            entry.call_kind,
                            &entry.call_name,
                        )
                    });
                    let shared = owners
                        .clone()
                        .any(|(model, ..)| self.model(model).is_some());
                    shared
                        && owners
                            .next()
                            .is_some_and(|owner| owners.any(|other| other != owner))
                };
                if changed {
                    review.reject(
                        &field(&format!("/symbols/{language:?}"), name),
                        "binding set changed",
                    );
                }
            }
        }
        // A second receiver owner can change method lookup even when the
        // incoming methods have no exported symbols of their own.
        let old = type_owners(self);
        for (key, owners) in type_owners(next) {
            if old.get(&key).is_some_and(|previous| previous != &owners) {
                review.reject(
                    &field(&format!("/types/{:?}", key.0), key.1),
                    "receiver ownership changed",
                );
            }
        }
    }

    fn compare_aliases(&self, next: &Self, review: &mut Review<'_>) {
        for (ecosystem, table) in &next.inner.aliases_by_ecosystem {
            let prefix = format!("/aliases/{ecosystem}");
            for alias in aliases(table) {
                if !next.has_alias_targets(alias) {
                    let name = match &alias.matcher {
                        AliasMatch::Literal(v) | AliasMatch::Pattern(v) | AliasMatch::Regex(v) => v,
                        AliasMatch::Oid(oid) => oid.as_str(),
                    };
                    review.reject(&field(&prefix, name), "unknown alias target");
                }
            }
            let Some(prior) = self.inner.aliases_by_ecosystem.get(ecosystem) else {
                continue;
            };
            // Do not permit new regular expressions in an established
            // namespace. Arbitrary overlap cannot be established by samples.
            if !prior
                .regex_entries
                .iter()
                .map(|r| &r.entry)
                .eq(table.regex_entries.iter().map(|r| &r.entry))
            {
                review.reject(&prefix, "regular expression precedence changed");
            }
            for name in table.literals.keys().chain(table.patterns.keys()) {
                let before = self.resolve_alias_in_ecosystem(ecosystem, name);
                if before != AliasResolution::Unknown
                    && before != next.resolve_alias_in_ecosystem(ecosystem, name)
                {
                    review.reject(&field(&prefix, name), "existing alias redirected");
                }
            }
        }
    }

    fn has_alias_targets(&self, alias: &AliasEntry) -> bool {
        let known = |id: &str, parameter_set: Option<&str>| {
            self.algorithm(id).is_some_and(|algorithm| {
                parameter_set.is_none_or(|set| algorithm.parameter_sets.contains_key(set))
            })
        };
        known(&alias.to.algorithm, alias.to.parameter_set.as_deref())
            && alias
                .service_algorithms
                .values()
                .chain(alias.generic_algorithm.iter())
                .all(|name| known(name, None))
            && alias.to.candidates.iter().all(|candidate| {
                known(
                    candidate.calg().registry_id(),
                    candidate.calg().parameter_set(),
                )
            })
    }

    fn compare_registry(&self, next: &Self, review: &mut Review<'_>) {
        for (name, old) in &self.inner.curve_by_key {
            if next.curve(name) != self.inner.curves.get(*old) {
                review.reject(&field("/curves", name), "curve alias redirected");
            }
        }
        for (oid, old) in &self.inner.oid_to_curve {
            if next
                .inner
                .oid_to_curve
                .get(oid)
                .map(|index| &next.inner.curves[*index])
                != self.inner.curves.get(*old)
            {
                review.reject(&field("/curves/oids", oid), "curve OID redirected");
            }
        }
        for (oid, old) in &self.inner.oid_resolutions {
            // A new issuer may refine an unqualified registry OID with more
            // parameters, provided every existing assertion remains true.
            let preserved = next.inner.oid_resolutions.get(oid).is_some_and(|new| {
                old.algorithm == new.algorithm
                    && old
                        .parameter_set
                        .as_ref()
                        .is_none_or(|p| Some(p) == new.parameter_set.as_ref())
                    && old
                        .curve
                        .as_ref()
                        .is_none_or(|c| Some(c) == new.curve.as_ref())
                    && old.params.iter().all(|(k, v)| new.params.get(k) == Some(v))
            });
            if !preserved {
                review.reject(&field("/oids", oid), "registered OID redirected");
            }
        }
    }
}

fn binding(
    entry: &ModelEntry,
) -> (
    &crate::ModelId,
    &Option<String>,
    crate::ModelCallKind,
    &str,
    &str,
) {
    (
        &entry.model_id,
        &entry.type_name,
        entry.call_kind,
        &entry.call_name,
        &entry.symbol_pattern,
    )
}

fn type_owners(kb: &Kb) -> BTreeMap<(crate::ModelLanguage, &str), BTreeSet<&crate::ModelId>> {
    let mut owners = BTreeMap::new();
    for model in kb.all_models() {
        for name in model.types.keys() {
            owners
                .entry((model.library.ecosystem, name.as_str()))
                .or_insert_with(BTreeSet::new)
                .insert(&model.model);
        }
    }
    owners
}

fn aliases(index: &AliasIndex) -> impl Iterator<Item = &AliasEntry> {
    index
        .literals
        .values()
        .chain(index.patterns.values())
        .chain(index.regex_entries.iter().map(|r| &r.entry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KbFileKind;
    use serde_json::{json, Value};

    fn try_alias_index(entries: &Value) -> Result<Kb, crate::KbError> {
        let alias = json!({"ecosystem":"go", "maturity":"beta", "entries":entries});
        let algorithm = |name: &str| {
            json!({
                "id":name,"family":"Example","primitive":"hash","maturity":"stable",
                "quantum":{"status":"shor_broken"},"refs":[]
            })
        };
        let registry = json!([algorithm("first"), algorithm("second")]);
        crate::kb::build_kb_from_json_entries(
            "1.0".into(),
            qlens_core::Digest::sha256_of(alias.to_string().as_bytes()),
            false,
            None,
            &[
                (
                    "algorithms/families.json".into(),
                    KbFileKind::AlgorithmRegistry,
                    registry.to_string().into_bytes(),
                ),
                (
                    "algorithms/aliases/go.json".into(),
                    KbFileKind::AliasTable,
                    alias.to_string().into_bytes(),
                ),
            ],
        )
    }

    fn alias_index(entries: &Value) -> Kb {
        try_alias_index(entries).unwrap()
    }

    #[test]
    fn a_second_layer_cannot_reuse_a_public_policy_identity() {
        let index = |version: &str, verdict: &str| {
            let definition = json!({
                "policy":"example", "version": version, "maturity":"stable",
                "rules":[{"id":"r","match":"true","verdict":verdict}]
            });
            crate::kb::build_kb_from_json_entries(
                "1.0".into(),
                qlens_core::Digest::sha256_of(definition.to_string().as_bytes()),
                false,
                None,
                &[(
                    "policies/example.json".into(),
                    KbFileKind::PolicyPack,
                    definition.to_string().into_bytes(),
                )],
            )
            .unwrap()
        };
        let base = index("public", "disallowed");
        let mut private = index("workspace", "needs_review");
        assert!(base.compare_indexes("first", &private).is_empty());
        private.direct = Some(std::sync::Arc::new(base));
        let changed = index("public", "acceptable");
        let differences = private.compare_indexes("second", &changed);
        assert_eq!(differences[0].reason, "workspace policy displaced");
    }

    #[test]
    fn case_variant_cannot_redirect_an_established_alias() {
        let existing = json!({"match":{"literal":"Name"},"to":{"algorithm":"first"}});
        let other = json!({"match":{"literal":"name"},"to":{"algorithm":"second"}});
        let missing = json!({"match":{"literal":"Another"},"to":{"algorithm":"unknown"}});
        let base = alias_index(&json!([existing]));
        let next = alias_index(&json!([existing, other]));
        let differences = base.compare_indexes("provider", &next);
        assert!(differences
            .iter()
            .any(|d| d.reason == "existing alias redirected" && d.field.ends_with("/name")));
        assert!(matches!(
            try_alias_index(&json!([existing, missing])),
            Err(crate::KbError::InvalidAlgorithmReference { .. })
        ));
    }
}
