// Breadcrumb: crates/qlens-remediate/src/lib.rs — Recipe selection and manual guidance.
//! Bind manual migration steps to evidence. Recommendations carry their
//! source site, associated usage IDs, origin and safety classification.

#![deny(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use qlens_core::{FileKind, IdInput, Operation, ParamValue, RemediationId, SiteId, UsageId};
use qlens_kb::{Kb, RecipeChoice, RecipeDef, RecipeSelectors, RecipeStrategy};
use qlens_qlg::{
    AnyEntityId, Assessment, Document, Remediation, RemediationOrigin, RemediationSafety, Usage,
    Verdict,
};
use serde_json::Value;

/// Reasons a report cannot receive manual guidance.
#[derive(Debug, thiserror::Error)]
pub enum RemediationError {
    /// A selected recipe cannot be represented as manual instructions.
    #[error("unsupported safety or empty steps for strategy {0}")]
    InvalidStrategy(String),
    /// The report references an absent site.
    #[error("missing usage site {0}")]
    MissingSite(SiteId),
    /// A count cannot be represented by QLG.
    #[error("invalid usage count for remediation {0}")]
    InvalidCount(RemediationId),
    /// Guidance must refer to the same KB used to produce the facts.
    #[error("the guidance KB does not match the scan digest")]
    MismatchedKb,
    /// Replacing guidance would leave another judgment without its plan.
    #[error("cannot replace guidance referenced by existing patches or ranking data")]
    DependentJudgments,
    /// Invalid caller-witness evidence encountered while canonicalizing a document.
    #[error(transparent)]
    Witness(#[from] qlens_qlg::WitnessError),
}

/// Matches a string or a list of alternatives within one selector.
#[doc(hidden)]
#[must_use]
pub fn choice_matches(expected: &Value, actual: &str) -> bool {
    expected.as_str() == Some(actual)
        || expected
            .as_array()
            .is_some_and(|choices| choices.iter().any(|v| v.as_str() == Some(actual)))
}

fn parameter(expected: &Value, actual: &ParamValue) -> bool {
    match (expected, actual) {
        (Value::Array(list), _) => list.iter().any(|v| parameter(v, actual)),
        (Value::String(s), ParamValue::String(value)) => s == value,
        (Value::String(s), ParamValue::List(values)) => values.contains(s),
        (Value::String(s), ParamValue::Int(value)) => s.parse::<i64>().ok() == Some(*value),
        (Value::Number(n), ParamValue::Int(value)) => n.as_i64() == Some(*value),
        (Value::Bool(b), ParamValue::Bool(value)) => b == value,
        _ => false,
    }
}

/// Additional evidence available at the target of a recipe or strategy.
/// Unknown selectors and missing observations fail closed.
pub trait SelectorEvidence {
    /// Source language at the target site.
    fn language(&self) -> Option<&str>;

    /// Alternative name for an observed parameter on the usage.
    fn parameter_alias(&self, _name: &str) -> Option<&str> {
        None
    }

    /// Last resort for a parameter absent from both usage and algorithm.
    fn linked_parameter(&self, _name: &str) -> Option<ParamValue> {
        None
    }

    /// Additional predicates supported by this evidence source.
    fn matches_extra(&self, _name: &str, _expected: &Value) -> bool {
        false
    }
}

impl SelectorEvidence for FileKind {
    fn language(&self) -> Option<&str> {
        Some(self.as_str())
    }
}

/// Resolve a primitive from the selected KB, if one is available.
#[doc(hidden)]
#[must_use]
pub fn kb_primitive<'a>(usage: &Usage, kb: Option<&'a Kb>) -> Option<&'a str> {
    let algorithm = usage.algorithm.known()?;
    Some(kb?.algorithm(algorithm.registry_id())?.primitive.as_str())
}

fn parameter_matches(
    usage: &Usage,
    name: &str,
    expected: &Value,
    evidence: &impl SelectorEvidence,
) -> bool {
    let observed = |key: &str| usage.params.iter().find(|(r, _)| r.as_str() == key);
    // An unresolved observation blocks defaults, aliases and linked evidence.
    if let Some((_, value)) =
        observed(name).or_else(|| evidence.parameter_alias(name).and_then(observed))
    {
        return value.known().is_some_and(|p| parameter(expected, p));
    }
    let Some(algorithm) = usage.algorithm.known() else {
        return false;
    };
    if name == "parameter_set" {
        return algorithm
            .parameter_set()
            .is_some_and(|set| choice_matches(expected, set));
    }
    evidence
        .linked_parameter(name)
        .is_some_and(|p| parameter(expected, &p))
}

/// Match an algorithm selector choice whose entries may carry `?key=value` qualifiers.
fn algorithm_choice_matches(
    expected: &RecipeChoice,
    usage: &Usage,
    evidence: &impl SelectorEvidence,
) -> bool {
    let Some(algorithm) = usage.algorithm.known() else {
        return false;
    };
    expected.iter().any(|entry| {
        let (head, query) = entry
            .split_once('?')
            .map_or((entry, None), |(h, q)| (h, Some(q)));
        if algorithm.registry_id() != head {
            return false;
        }
        query.is_none_or(|q| {
            q.split('&').all(|pair| {
                let Some((key, val)) = pair.split_once('=') else {
                    return false;
                };
                parameter_matches(usage, key, &Value::String(val.to_owned()), evidence)
            })
        })
    })
}

/// Match the conjunction of validated recipe, strategy or example selectors.
/// The caller resolves the primitive for this usage and supplies target evidence.
#[doc(hidden)]
#[must_use]
pub fn selectors_match(
    selectors: &RecipeSelectors,
    usage: &Usage,
    primitive: Option<&str>,
    evidence: &impl SelectorEvidence,
) -> bool {
    let matches_choice = |opt: &Option<RecipeChoice>, actual: &str| {
        opt.as_ref().is_none_or(|expected| expected.matches(actual))
    };
    let alg_ok = selectors
        .algorithm
        .as_ref()
        .is_none_or(|expected| algorithm_choice_matches(expected, usage, evidence));
    let lang_ok = selectors.language.as_ref().is_none_or(|expected| {
        evidence
            .language()
            .is_some_and(|lang| expected.matches(lang))
    });
    let prim_ok = selectors
        .primitive
        .as_ref()
        .is_none_or(|expected| primitive.is_some_and(|p| expected.matches(p)));
    let obs_ok = selectors.observation.as_ref().is_none_or(|expected| {
        usage
            .observations
            .iter()
            .any(|o| expected.matches(o.id.as_str()))
    });
    let params_ok = selectors
        .params
        .iter()
        .all(|(name, value)| parameter_matches(usage, name, value, evidence));
    let protocol_ok = selectors.protocol.as_deref().is_none_or(|expected| {
        evidence.matches_extra("protocol", &Value::String(expected.to_owned()))
    });
    let provider_ok = selectors.provider.as_deref().is_none_or(|expected| {
        evidence.matches_extra("provider", &Value::String(expected.to_owned()))
    });
    let provider_version_ok = selectors
        .provider_version
        .as_deref()
        .is_none_or(|expected| {
            evidence.matches_extra("provider_version", &Value::String(expected.to_owned()))
        });
    let feature_ok = selectors.feature.as_deref().is_none_or(|expected| {
        evidence.matches_extra("feature", &Value::String(expected.to_owned()))
    });
    let dialect_ok = selectors.dialect.as_deref().is_none_or(|expected| {
        evidence.matches_extra("dialect", &Value::String(expected.to_owned()))
    });
    let ext_ok = selectors
        .ext
        .iter()
        .all(|(key, expected)| evidence.matches_extra(key, expected));

    alg_ok
        && matches_choice(&selectors.operation, usage.operation.as_str())
        && prim_ok
        && lang_ok
        && matches_choice(&selectors.purpose, usage.purpose.value.as_str())
        && matches_choice(&selectors.quantum_status, usage.quantum.status.as_str())
        && obs_ok
        && params_ok
        && protocol_ok
        && provider_ok
        && provider_version_ok
        && feature_ok
        && dialect_ok
        && ext_ok
}

/// Resolve one of the QLG safety classifications without inferring a default.
#[doc(hidden)]
#[must_use]
pub fn safety_class(name: &str) -> Option<RemediationSafety> {
    RemediationSafety::ALL
        .iter()
        .copied()
        .find(|s| s.as_str() == name)
}

fn safety(strategy: &RecipeStrategy) -> Result<RemediationSafety, RemediationError> {
    strategy
        .safety
        .as_str()
        .and_then(safety_class)
        .filter(|_| strategy.steps.iter().any(|step| !step.trim().is_empty()))
        .ok_or_else(|| RemediationError::InvalidStrategy(strategy.id.clone()))
}

fn plan_id(recipe: &str, strategy: &str, site: SiteId) -> RemediationId {
    let mut input = IdInput::new();
    input
        .with_field_str("remediation")
        .with_field_str(recipe)
        .with_field_str(strategy)
        .with_field_str(&site.to_canonical_string());
    RemediationId::derive(&input)
}

/// Whether an assessment may authorize a recommendation.
#[doc(hidden)]
#[must_use]
pub fn permitted(verdict: Verdict) -> bool {
    matches!(
        verdict,
        Verdict::NonCompliant | Verdict::Disallowed | Verdict::Deprecated
    )
}

/// Retain each rule's declared set independently, including explicit empty sets.
#[doc(hidden)]
#[must_use]
pub fn authorized_recipes(doc: &Document) -> BTreeMap<UsageId, BTreeSet<&[String]>> {
    let mut authorized = BTreeMap::<UsageId, BTreeSet<&[String]>>::new();
    for finding in &doc.judgments.assessments {
        if permitted(finding.verdict) {
            if let (AnyEntityId::Usage(id), Some(recipes)) =
                (&finding.subject, &finding.rule_recipes)
            {
                authorized.entry(*id).or_default().insert(recipes);
            }
        }
    }
    authorized
}

/// Recommendations grouped by the three inputs of their stable identifier.
#[derive(Default)]
pub struct GuidanceGroups<'a, T> {
    groups: BTreeMap<(&'a str, &'a str, SiteId), GuidanceGroup<'a, T>>,
}

/// All matches for a single recommendation.
pub struct GuidanceGroup<'a, T> {
    /// Matched recipe.
    pub recipe: &'a RecipeDef,
    /// Selected strategy.
    pub strategy: &'a RecipeStrategy,
    /// Shared source site.
    pub target: SiteId,
    /// Most restrictive classification among the matches.
    pub safety: RemediationSafety,
    /// Contributing evidence in discovery order.
    pub usages: Vec<&'a Usage>,
    /// Per-group state supplied by the caller.
    pub context: T,
}

impl<'a, T: Default> GuidanceGroups<'a, T> {
    /// Register a usage and return the caller's state for this recommendation.
    pub fn record(
        &mut self,
        usage: &'a Usage,
        recipe: &'a RecipeDef,
        strategy: &'a RecipeStrategy,
        target: SiteId,
        safety: RemediationSafety,
    ) -> &mut T {
        let group = self
            .groups
            .entry((&recipe.recipe, &strategy.id, target))
            .or_insert_with(|| GuidanceGroup {
                recipe,
                strategy,
                target,
                safety,
                usages: Vec::new(),
                context: T::default(),
            });
        group.safety = group.safety.max(safety);
        group.usages.push(usage);
        &mut group.context
    }

    /// Consume the groups in deterministic recipe, strategy and site order.
    pub fn into_groups(self) -> impl ExactSizeIterator<Item = GuidanceGroup<'a, T>> {
        self.groups.into_values()
    }
}

impl<T> GuidanceGroup<'_, T> {
    /// Construct a recommendation with sorted, unique usage links. Each usage
    /// contributes to the impact only once. No edit or verification is implied.
    ///
    /// # Errors
    ///
    /// Returns an error if the impact is zero or the usage count exceeds QLG limits.
    pub fn recommendation(
        &self,
        authorized: bool,
        weight: impl Fn(&Usage) -> u32,
    ) -> Result<Remediation, RemediationError> {
        let id = plan_id(&self.recipe.recipe, &self.strategy.id, self.target);
        let mut ids = BTreeSet::new();
        let mut count = 0u32;
        for usage in &self.usages {
            if ids.insert(usage.id) {
                count = count.saturating_add(weight(usage));
            }
        }
        let affected_usages = u32::try_from(ids.len())
            .ok()
            .and_then(|_| NonZeroU32::new(count))
            .ok_or(RemediationError::InvalidCount(id))?;
        let origin = if authorized {
            RemediationOrigin::PolicyAssessment
        } else {
            RemediationOrigin::UsageGuidance
        };
        Ok(Remediation {
            id,
            recipe: self.recipe.recipe.clone(),
            strategy: self.strategy.id.clone(),
            safety: self.safety,
            origin: Some(origin),
            migration_point: Some(self.target),
            affected_usages,
            usages: ids.into_iter().collect(),
            affected_sinks: Vec::new(),
            prerequisites: Vec::new(),
            steps: self.strategy.steps.clone(),
            patches: Vec::new(),
            snippet_hint: None,
            series: None,
            extra: BTreeMap::new(),
        })
    }
}

/// Index recommendations by affected usage without assuming authorization.
pub struct PlanLinks<'a>(BTreeMap<UsageId, Vec<&'a Remediation>>);

impl<'a> PlanLinks<'a> {
    /// Index the current plans.
    #[must_use]
    pub fn new(plans: &'a [Remediation]) -> Self {
        let mut by_usage = BTreeMap::<UsageId, Vec<&Remediation>>::new();
        for plan in plans {
            for id in &plan.usages {
                by_usage.entry(*id).or_default().push(plan);
            }
        }
        Self(by_usage)
    }

    /// Retrieve all plans for one usage, including unassigned guidance.
    pub fn for_usage(&self, id: &UsageId) -> impl Iterator<Item = &'a Remediation> + '_ {
        self.0.get(id).into_iter().flatten().copied()
    }

    /// Select only plans explicitly authorized by this finding.
    #[must_use]
    pub fn authorized(&self, finding: &Assessment) -> Vec<&'a Remediation> {
        if let (AnyEntityId::Usage(id), Some(allowed)) = (&finding.subject, &finding.rule_recipes) {
            if permitted(finding.verdict) {
                return self
                    .for_usage(id)
                    .filter(|r| allowed.contains(&r.recipe))
                    .collect();
            }
        }
        Vec::new()
    }
}

/// Assign sorted and deduplicated plan links after all selection is complete.
#[doc(hidden)]
pub fn link_plans(finding: &mut Assessment, matches: &mut Vec<&Remediation>) {
    matches.sort_by_key(|r| r.id);
    matches.dedup_by_key(|r| r.id);
    finding.remediation.clear();
    finding.remediation.extend(matches.iter().map(|r| r.id));
}

/// Bind manual guidance to direct evidence and record explicit policy origins.
///
/// # Errors
///
/// Returns an error on dangling site references or an invalid strategy.
pub fn plan(doc: &Document, kb: &Kb) -> Result<Vec<Remediation>, RemediationError> {
    if doc.header.tool.kb.digest != kb.digest() {
        return Err(RemediationError::MismatchedKb);
    }
    let sites: BTreeMap<_, _> = doc.facts.sites.iter().map(|s| (s.id, s)).collect();
    let authorized = authorized_recipes(doc);
    let mut groups = GuidanceGroups::<bool>::default();
    for usage in &doc.facts.usages {
        if usage.operation == Operation::Unknown || usage.algorithm.known().is_none() {
            continue;
        }
        let site = sites
            .get(&usage.site)
            .ok_or(RemediationError::MissingSite(usage.site))?;
        let language = FileKind::from_path(site.file.as_str());
        let primitive = kb_primitive(usage, Some(kb));
        for recipe in kb.recipes() {
            if !selectors_match(&recipe.applies_to, usage, primitive, &language) {
                continue;
            }
            let Some(strategy) = recipe.strategies.iter().find(|s| {
                s.requires.is_empty() && selectors_match(&s.when, usage, primitive, &language)
            }) else {
                continue;
            };
            let matched = groups.record(usage, recipe, strategy, site.id, safety(strategy)?);
            *matched |= authorized
                .get(&usage.id)
                .is_some_and(|sets| sets.iter().any(|ids| ids.contains(&recipe.recipe)));
        }
    }
    let mut plans = groups
        .into_groups()
        .map(|group| group.recommendation(group.context, |_| 1))
        .collect::<Result<Vec<_>, _>>()?;
    plans.sort_by_key(|plan| plan.id);
    Ok(plans)
}

/// Replace manual guidance and link findings to the recommendations their
/// rules authorize. Edit decisions remain unevaluated.
///
/// # Errors
///
/// Returns a planning error without changing the input document.
pub fn guide(doc: &mut Document, kb: &Kb) -> Result<(), RemediationError> {
    if !doc.judgments.patches.is_empty() || !doc.judgments.priorities.is_empty() {
        return Err(RemediationError::DependentJudgments);
    }
    let plans = plan(doc, kb)?;
    let links = PlanLinks::new(&plans);
    for finding in &mut doc.judgments.assessments {
        finding.decision = None;
        let mut matches = links.authorized(finding);
        link_plans(finding, &mut matches);
    }
    doc.judgments.remediations = plans;
    qlens_qlg::record_decision_counts(doc);
    doc.canonicalize()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn wrapping_usage(label: &str) -> Usage {
        let mut input = IdInput::new();
        input.with_field_str("wrap");
        let site = SiteId::derive(&input);
        input.with_field_str(label);
        serde_json::from_value(json!({
            "id": UsageId::derive(&input),
            "operation": "key_wrap",
            "algorithm": {"state": "resolved", "value": "calg:rsa-oaep"},
            "params": {"key_size": {"state": "resolved", "value": 2048}},
            "purpose": {"value": "key_establishment", "confidence": 0.95},
            "quantum": {"status": "shor_broken", "effective_bits": 0},
            "exposure": "hndl",
            "agility": {"binding": "constant", "blast_radius": 1},
            "reachability": "reachable",
            "origin": "first_party",
            "implementation": "library",
            "site": site,
            "tier": 2,
            "confidence": 0.93,
            "derivation": [{"kind": "model", "ref": "wrap"}],
            "evidence": [qlens_core::EvidenceId::derive(&input)]
        }))
        .expect("valid wrapping usage")
    }

    #[test]
    fn unresolved_observation_blocks_algorithm_parameter_fallback() {
        let mut usage = wrapping_usage("first");
        let selectors = RecipeSelectors {
            params: BTreeMap::from([("key_size".to_owned(), json!(2048))]),
            ..RecipeSelectors::default()
        };
        assert!(selectors_match(&selectors, &usage, None, &FileKind::Java));
        usage.params.insert(
            qlens_core::ParamRole::new("key_size").unwrap(),
            qlens_core::Value::Unresolved {
                reason: qlens_core::UnresolvedReason::RuntimeInput,
                candidates: vec![ParamValue::Int(2048)],
            },
        );
        assert!(!selectors_match(&selectors, &usage, None, &FileKind::Java));
    }

    #[test]
    fn grouped_guidance_counts_each_usage_once_and_keeps_the_strictest_safety() {
        let recipe: RecipeDef = serde_json::from_value(json!({
            "recipe": "update-wrapping",
            "maturity": "stable",
            "applies_to": {"operation": "key_wrap"},
            "strategies": [{
                "id": "change-key",
                "safety": "interop_change",
                "steps": ["Update the wrapping key."]
            }]
        }))
        .unwrap();
        let first = wrapping_usage("first");
        let second = wrapping_usage("second");
        let mut groups = GuidanceGroups::<()>::default();
        for (usage, safety) in [
            (&first, RemediationSafety::DropIn),
            (&second, RemediationSafety::DataMigration),
            (&first, RemediationSafety::InteropChange),
        ] {
            groups.record(usage, &recipe, &recipe.strategies[0], usage.site, safety);
        }
        let mut groups = groups.into_groups();
        assert_eq!(groups.len(), 1);
        let plan = groups.next().unwrap().recommendation(false, |_| 2).unwrap();
        let mut ids = vec![first.id, second.id];
        ids.sort_unstable();
        assert_eq!(plan.usages, ids);
        assert_eq!(plan.affected_usages.get(), 4);
        assert_eq!(plan.safety, RemediationSafety::DataMigration);
        assert_eq!(plan.origin, Some(RemediationOrigin::UsageGuidance));
        assert!(plan.patches.is_empty());
    }

    #[test]
    fn selector_matches_one_of_multiple_literal_values() {
        let expected = json!([128, 256]);
        assert!(parameter(&expected, &ParamValue::Int(256)));
        assert!(!parameter(&expected, &ParamValue::Int(192)));
        assert!(!parameter(&expected, &ParamValue::String("256".to_owned())));
    }

    #[test]
    fn unresolved_or_passing_finding_cannot_authorize_a_recipe() {
        assert!(permitted(Verdict::Disallowed));
        assert!(!permitted(Verdict::Acceptable));
        assert!(!permitted(Verdict::NeedsReview));
    }

    #[test]
    fn algorithm_selector_qualifier_matches_only_declared_parameter_value() {
        let mut usage = wrapping_usage("qualified");
        usage.algorithm = qlens_core::Value::Resolved {
            value: qlens_core::Calg::parse("calg:hmac").unwrap(),
            flows: Vec::new(),
        };
        usage.params.clear();
        let selectors = RecipeSelectors {
            algorithm: Some(RecipeChoice::Many(vec![
                "sha-1".to_owned(),
                "hmac?hash=sha-1".to_owned(),
            ])),
            ..RecipeSelectors::default()
        };
        assert!(!selectors_match(&selectors, &usage, None, &FileKind::Java));
        usage.params.insert(
            qlens_core::ParamRole::new("hash").unwrap(),
            qlens_core::Value::Resolved {
                value: ParamValue::String("sha-256".to_owned()),
                flows: Vec::new(),
            },
        );
        assert!(!selectors_match(&selectors, &usage, None, &FileKind::Java));
        usage.params.insert(
            qlens_core::ParamRole::new("hash").unwrap(),
            qlens_core::Value::Resolved {
                value: ParamValue::String("sha-1".to_owned()),
                flows: Vec::new(),
            },
        );
        assert!(selectors_match(&selectors, &usage, None, &FileKind::Java));
    }

    #[test]
    fn recommendation_identity_includes_the_source_site() {
        let mut input = IdInput::new();
        input.with_field_str("first");
        let first = SiteId::derive(&input);
        input.with_field_str("second");
        let second = SiteId::derive(&input);
        assert_ne!(plan_id("r", "s", first), plan_id("r", "s", second));
        assert_ne!(plan_id("r", "s", first), plan_id("r", "other", first));
    }
}
