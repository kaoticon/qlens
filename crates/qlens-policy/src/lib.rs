// Breadcrumb: crates/qlens-policy/src/lib.rs — Policy evaluation and assessment identity.
//! Evaluate direct-call hygiene rules from a loaded knowledge base.

#![deny(missing_docs)]

pub mod eval;
pub mod expr;
pub mod pack;

use std::collections::{BTreeMap, BTreeSet};

use pack::{parse_verdict, recipe_ids, PackCompiler, ResolvedRule, RuleError};
use qlens_core::{AssessmentId, IdInput};
use qlens_kb::{Kb, PolicyDeadline, PolicyPackDef, PolicyRuleDef};
use qlens_qlg::{
    AnyEntityId, Assessment, Date, DocKind, Document, Judgments, PolicyRef, ThenTransition, Verdict,
};

pub use eval::{eval, EvalEnv, EvalError, EvalValue, Tri};
pub use expr::{parse_expr, Expr, ExprError, FieldPath};

/// Failures while compiling or evaluating a public policy.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// Assessment needs facts from a single scan.
    #[error("policy assessment requires a scan document")]
    InvalidInput,
    /// Assessment must use the same knowledge base that supplied the facts.
    #[error("the assessment KB does not match the scan digest")]
    MismatchedKb,
    /// Replacing the judgments would discard attached evidence.
    #[error("reassessment would invalidate existing patches or ranking data")]
    DependentJudgments,
    /// A missing or unsupported rule must not result in a passing gate.
    #[error("invalid or unsupported policy definition: {0}")]
    InvalidDefinition(String),
    /// The parser rejected the policy selector.
    #[error(transparent)]
    Parse(#[from] ExprError),
    /// A selector was incompatible with a fact.
    #[error(transparent)]
    Evaluate(#[from] EvalError),
    /// Error computing a canonical digest.
    #[error("cannot encode policy: {0}")]
    Encoding(String),
    /// Invalid caller-witness evidence encountered while canonicalizing a document.
    #[error(transparent)]
    Witness(#[from] qlens_qlg::WitnessError),
}

struct Rule<'a> {
    definition: &'a PolicyRuleDef,
    matcher: Expr,
    verdict: Verdict,
    deadline: Option<Date>,
    then: Option<ThenTransition>,
    recipes: Vec<String>,
}

struct Pack<'a> {
    policy: PolicyRef,
    params: EvalValue,
    rules: Vec<Rule<'a>>,
}

/// Resolves a literal date or simple `${params.<key>}` placeholder into a validated [`Date`].
fn resolve_deadline(
    raw: &PolicyDeadline,
    params: &BTreeMap<String, serde_json::Value>,
    invalid: impl Fn() -> PolicyError,
) -> Result<Date, PolicyError> {
    let text = match raw {
        PolicyDeadline::Date(s) => s.as_str(),
        PolicyDeadline::Template(tpl) => {
            let key = tpl
                .strip_prefix("${params.")
                .and_then(|rest| rest.strip_suffix('}'))
                .ok_or_else(&invalid)?;
            params
                .get(key)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(&invalid)?
        }
    };
    Date::new(text).map_err(|_| invalid())
}

fn compile(definition: &PolicyPackDef) -> Result<Pack<'_>, PolicyError> {
    if !definition.extends.is_empty() || definition.rules.is_empty() {
        return Err(PolicyError::InvalidDefinition(definition.policy.clone()));
    }
    let mut seen = BTreeSet::new();
    let mut rules = Vec::new();
    let mut compiler = PackCompiler::default();
    for rule in &definition.rules {
        let invalid =
            || PolicyError::InvalidDefinition(format!("{}/{}", definition.policy, rule.id));
        if !seen.insert(&rule.id)
            || rule
                .rationale
                .as_deref()
                .is_some_and(|text| text.contains("${"))
        {
            return Err(invalid());
        }
        let verdict = parse_verdict(rule.verdict.as_str()).ok_or_else(invalid)?;
        let deadline = rule
            .deadline
            .as_ref()
            .map(|raw| resolve_deadline(raw, &definition.params, invalid))
            .transpose()?;
        let then = match &rule.then {
            Some(transition) => {
                let then_verdict =
                    parse_verdict(transition.verdict.as_str()).ok_or_else(invalid)?;
                let then_deadline = match &transition.deadline {
                    Some(raw) => resolve_deadline(raw, &definition.params, invalid)?,
                    None => deadline.clone().ok_or_else(invalid)?,
                };
                Some(ThenTransition {
                    verdict: then_verdict,
                    deadline: then_deadline,
                })
            }
            None => None,
        };
        let matcher = compiler
            .compile_rule(&ResolvedRule {
                id: &rule.id,
                title: rule.title.as_deref(),
                selector: &rule.matcher,
                verdict,
                deadline: deadline.as_ref(),
                then: then.as_ref(),
                rationale: rule.rationale.as_deref(),
                remediation: &rule.remediation,
            })
            .map_err(|err| match err {
                RuleError::Parse(source) => PolicyError::Parse(source),
                RuleError::InvalidRecipe(_) => invalid(),
            })?;
        rules.push(Rule {
            definition: rule,
            matcher,
            verdict,
            deadline,
            then,
            recipes: recipe_ids(rule.remediation.iter().map(String::as_str)),
        });
    }
    let digest = compiler
        .compute_pack_digest(
            &definition.policy,
            &definition.version,
            definition.title.as_ref().unwrap_or(&definition.policy),
            definition.maturity.as_str(),
            &definition.refs,
            &definition.extends,
            &definition.params,
        )
        .map_err(PolicyError::Encoding)?;
    let params = EvalValue::Map(
        definition
            .params
            .iter()
            .map(|(k, v)| (k.clone(), EvalValue::from_json(v)))
            .collect(),
    );
    Ok(Pack {
        policy: PolicyRef {
            id: definition.policy.clone(),
            version: definition.version.clone(),
            digest,
            extra: BTreeMap::new(),
        },
        params,
        rules,
    })
}

/// Evaluate every applicable rule once in pack order. The caller selects applicable
/// expressions and decides whether to retain all matches or rank their outcomes.
///
/// # Errors
///
/// Returns the failing rule and evaluation diagnostic without treating errors as non-matches.
#[doc(hidden)]
pub fn visit_matches<'a, R>(
    rules: &'a [R],
    env: &EvalEnv,
    selector: impl Fn(&'a R) -> Option<&'a Expr>,
    mut visit: impl FnMut(usize, &'a R, Tri),
) -> Result<(), (&'a R, EvalError)> {
    for (index, rule) in rules.iter().enumerate() {
        if let Some(matcher) = selector(rule) {
            let outcome = eval(matcher, env).map_err(|err| (rule, err))?;
            if !outcome.is_false() {
                visit(index, rule, outcome);
            }
        }
    }
    Ok(())
}

/// Construct an assessment with an identity derived from subject, policy and rule.
/// Consumers can attach transition and candidate evidence without changing its identity.
#[doc(hidden)]
#[must_use]
pub fn new_assessment(
    policy: &PolicyRef,
    subject: AnyEntityId,
    rule_id: String,
    verdict: Verdict,
    rationale: Option<String>,
    rule_recipes: Option<Vec<String>>,
) -> Assessment {
    let mut input = IdInput::new();
    input
        .with_field_str("assessment")
        .with_field_str(&subject.to_canonical_string())
        .with_field_str(&policy.id)
        .with_field_str(&policy.version)
        .with_field_str(&policy.digest.to_string())
        .with_field_str(&rule_id);
    Assessment {
        id: AssessmentId::derive(&input),
        subject,
        configuration_id: None,
        policy: policy.clone(),
        rule: rule_id,
        verdict,
        rationale,
        rule_recipes,
        cwe: Vec::new(),
        refs: Vec::new(),
        decision: None,
        deadline: None,
        then: None,
        candidate_verdicts: Vec::new(),
        remediation: Vec::new(),
        extra: BTreeMap::new(),
    }
}

fn assessment(
    policy: &PolicyRef,
    subject: AnyEntityId,
    rule: &Rule<'_>,
    matched: &Tri,
) -> Assessment {
    let (verdict, rationale, rule_recipes) = if matched.is_unknown() {
        let fields = matched
            .reads()
            .iter()
            .map(FieldPath::to_dotted)
            .collect::<Vec<_>>();
        (
            Verdict::NeedsReview,
            Some(format!("Unresolved evidence for {}", fields.join(", "))),
            Some(Vec::new()),
        )
    } else if rule.verdict == Verdict::NeedsReview {
        (
            rule.verdict,
            rule.definition.rationale.clone(),
            Some(Vec::new()),
        )
    } else {
        (
            rule.verdict,
            rule.definition.rationale.clone(),
            Some(rule.recipes.clone()),
        )
    };
    let mut out = new_assessment(
        policy,
        subject,
        rule.definition.id.clone(),
        verdict,
        rationale,
        rule_recipes,
    );
    if !matched.is_unknown() {
        out.deadline = rule.deadline.clone();
        out.then = rule.then.clone();
    }
    out
}

/// Evaluate all local policies against direct usage facts. Unsupported
/// definitions are rejected before changing any part of the report.
///
/// # Errors
///
/// Returns an error for absent rules, malformed selectors or non-scan inputs.
pub fn assess(doc: &mut Document, kb: &Kb) -> Result<(), PolicyError> {
    if doc.header.kind != DocKind::Scan {
        return Err(PolicyError::InvalidInput);
    }
    if doc.header.tool.kb.digest != kb.digest() {
        return Err(PolicyError::MismatchedKb);
    }
    if !doc.judgments.patches.is_empty() || !doc.judgments.priorities.is_empty() {
        return Err(PolicyError::DependentJudgments);
    }
    let mut packs = kb
        .policy_packs()
        .map(compile)
        .collect::<Result<Vec<_>, _>>()?;
    if packs.is_empty() {
        return Err(PolicyError::InvalidDefinition(
            "no policy packs loaded".to_owned(),
        ));
    }
    packs.sort_by(|left, right| left.policy.id.cmp(&right.policy.id));
    let mut unmatched = BTreeMap::new();
    let mut judgments = Judgments::default();
    for pack in &packs {
        if unmatched.insert(pack.policy.id.clone(), 0u64).is_some() {
            return Err(PolicyError::InvalidDefinition(pack.policy.id.clone()));
        }
        for rule in &pack.rules {
            for recipe in &rule.recipes {
                if kb.recipe(recipe).is_none() {
                    return Err(PolicyError::InvalidDefinition(format!(
                        "missing recipe {recipe}"
                    )));
                }
            }
        }
    }
    for usage in &doc.facts.usages {
        let base_env = EvalEnv::from_usage(usage, Some(kb));
        for pack in &packs {
            let env = base_env
                .overlay()
                .with_binding("params", pack.params.clone());
            let start = judgments.assessments.len();
            visit_matches(
                &pack.rules,
                &env,
                |rule| Some(&rule.matcher),
                |_, rule, matched| {
                    judgments.assessments.push(assessment(
                        &pack.policy,
                        AnyEntityId::Usage(usage.id),
                        rule,
                        &matched,
                    ));
                },
            )
            .map_err(|(_, err)| err)?;
            if judgments.assessments.len() == start {
                *unmatched.entry(pack.policy.id.clone()).or_default() += 1;
            }
        }
    }
    doc.header.tool.policies = packs.into_iter().map(|pack| pack.policy).collect();
    doc.stats.policy_unmatched = Some(unmatched);
    doc.judgments = judgments;
    doc.canonicalize()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_algorithm_is_reviewable_only_when_other_terms_hold() {
        let env = EvalEnv::new().with_binding("u", EvalValue::Map(BTreeMap::new()));
        let expr = parse_expr(r#"u.algorithm.id in ["weak"]"#).unwrap();
        assert!(eval(&expr, &env).unwrap().is_unknown());
        let impossible = parse_expr(r#"u.algorithm.id in ["weak"] && false"#).unwrap();
        assert!(eval(&impossible, &env).unwrap().is_false());
    }

    #[test]
    fn matches_preserve_rule_indices_and_report_the_failing_selector() {
        let env = EvalEnv::new().with_binding("u", EvalValue::Map(BTreeMap::new()));
        let selectors = ["false", "true", "u.missing", "other.id", "true"]
            .map(|source| parse_expr(source).unwrap());
        let mut matched = Vec::new();
        let (rule, err) = visit_matches(&selectors, &env, Some, |index, _, result| {
            matched.push((index, result));
        })
        .unwrap_err();
        assert_eq!(
            matched,
            [
                (1, Tri::True),
                (
                    2,
                    Tri::unknown_one(FieldPath::new(vec!["u".into(), "missing".into()]))
                ),
            ]
        );
        assert_eq!(rule, &selectors[3]);
        assert!(matches!(err, EvalError::UnknownIdentifier { .. }));
    }

    #[test]
    fn duplicate_rules_and_invalid_deadlines_are_rejected() {
        let mut pack: PolicyPackDef = serde_json::from_value(json!({
            "policy": "hygiene", "version": "1", "maturity": "stable",
            "params": {"deprecate_date": "2030-12-31", "disallow_date": "2035-12-31"},
            "rules": [{"id": "unsafe", "match": "true", "verdict": "disallowed"}]
        }))
        .unwrap();
        let initial = compile(&pack).unwrap().policy;
        pack.rules[0].verdict = qlens_kb::PolicyVerdict::NeedsReview;
        assert_ne!(initial.digest, compile(&pack).unwrap().policy.digest);
        pack.rules.push(pack.rules[0].clone());
        assert!(compile(&pack).is_err());
        pack.rules.pop();
        pack.rules[0].deadline = Some(qlens_kb::PolicyDeadline::Date("not-a-date".to_owned()));
        assert!(compile(&pack).is_err());
        pack.rules[0].deadline = Some(qlens_kb::PolicyDeadline::Template(
            "${params.missing}".to_owned(),
        ));
        assert!(compile(&pack).is_err());
        pack.rules[0].deadline = Some(qlens_kb::PolicyDeadline::Template(
            "${params.deprecate_date}".to_owned(),
        ));
        pack.rules[0].then = Some(qlens_kb::PolicyThen {
            verdict: qlens_kb::PolicyVerdict::Disallowed,
            deadline: Some(qlens_kb::PolicyDeadline::Template(
                "${params.disallow_date}".to_owned(),
            )),
        });
        let compiled = compile(&pack).unwrap();
        assert_eq!(
            compiled.rules[0].deadline.as_ref().map(Date::as_str),
            Some("2030-12-31")
        );
        assert_eq!(
            compiled.rules[0]
                .then
                .as_ref()
                .map(|t| (t.verdict, t.deadline.as_str())),
            Some((Verdict::Disallowed, "2035-12-31"))
        );
    }

    #[test]
    fn needs_review_assessments_do_not_attach_rule_recipes() {
        let pack_def: PolicyPackDef = serde_json::from_value(json!({
            "policy": "hygiene",
            "version": "1",
            "maturity": "stable",
            "rules": [{
                "id": "broken_alg",
                "match": "u.algorithm.id in [\"sha-1\"]",
                "verdict": "disallowed",
                "remediation": ["kb:recipe/sha1-to-sha256"]
            }]
        }))
        .unwrap();
        let pack = compile(&pack_def).unwrap();
        let subject = AnyEntityId::Usage(qlens_core::UsageId::derive(&IdInput::new()));
        let unknown = Tri::unknown_one(FieldPath::new(vec!["u".into(), "algorithm".into()]));

        let review = assessment(&pack.policy, subject.clone(), &pack.rules[0], &unknown);
        assert_eq!(review.verdict, Verdict::NeedsReview);
        assert_eq!(review.rule_recipes, Some(Vec::new()));

        let confirmed = assessment(&pack.policy, subject, &pack.rules[0], &Tri::True);
        assert_eq!(confirmed.verdict, Verdict::Disallowed);
        assert_eq!(confirmed.rule_recipes, Some(vec!["sha1-to-sha256".into()]));
    }
}
