// Breadcrumb: crates/qlens-policy/src/pack.rs — Resolved policy rules and content identity.
//! Compile the selected rules and hash exactly the expressions consumed by the evaluator.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::Digest;
use qlens_qlg::{Date, ThenTransition, Verdict};
use serde_json::{json, Value};

use crate::expr::{parse_expr, Expr, ExprError};

/// Resolve a canonical QLG verdict. Source-specific aliases must be normalized by the loader.
#[must_use]
pub fn parse_verdict(raw: &str) -> Option<Verdict> {
    Verdict::ALL.iter().copied().find(|v| v.as_str() == raw)
}

/// Extract a nonempty knowledge base recipe ID.
#[must_use]
fn recipe_id(uri: &str) -> Option<&str> {
    uri.strip_prefix("kb:recipe/").filter(|id| !id.is_empty())
}

/// Return the KB recipes referenced by a rule in canonical order.
#[must_use]
pub fn recipe_ids<'a>(references: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    references
        .into_iter()
        .filter_map(recipe_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Rule inputs after source-specific parameter substitution and validation.
pub struct ResolvedRule<'a> {
    /// Identifier within the policy.
    pub id: &'a str,
    /// Optional display title.
    pub title: Option<&'a str>,
    /// Exact expression to evaluate.
    pub selector: &'a str,
    /// Outcome on a match.
    pub verdict: Verdict,
    /// Optional final date of this outcome.
    pub deadline: Option<&'a Date>,
    /// Optional subsequent assessment.
    pub then: Option<&'a ThenTransition>,
    /// Explanatory text.
    pub rationale: Option<&'a str>,
    /// Ordered references as authored.
    pub remediation: &'a [String],
}

/// Invalid input to the shared rule compiler.
#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    /// The selector failed to parse.
    #[error(transparent)]
    Parse(#[from] ExprError),
    /// The reference is missing a nonempty KB recipe ID.
    #[error("invalid recipe reference '{0}'")]
    InvalidRecipe(String),
}

/// Accumulate digest inputs in evaluation order, omitting unset rule fields.
#[derive(Default)]
pub struct PackCompiler {
    rules: Vec<Value>,
}

impl PackCompiler {
    /// Compile a resolved selector and record the canonical rule only on success.
    ///
    /// # Errors
    ///
    /// Returns the invalid recipe reference or the diagnostic for a malformed selector.
    pub fn compile_rule(&mut self, rule: &ResolvedRule<'_>) -> Result<Expr, RuleError> {
        if let Some(uri) = rule.remediation.iter().find(|uri| recipe_id(uri).is_none()) {
            return Err(RuleError::InvalidRecipe(uri.clone()));
        }
        let matcher = parse_expr(rule.selector)?;
        let mut row = json!({"id": rule.id, "match": rule.selector, "verdict": rule.verdict});
        if let Some(title) = rule.title {
            row["title"] = json!(title);
        }
        if let Some(deadline) = rule.deadline {
            row["deadline"] = json!(deadline);
        }
        if let Some(transition) = rule.then {
            row["then"] = json!(transition);
        }
        if let Some(reason) = rule.rationale {
            row["rationale"] = json!(reason);
        }
        if !rule.remediation.is_empty() {
            row["remediation"] = json!(rule.remediation);
        }
        self.rules.push(row);
        Ok(matcher)
    }

    /// Derive a SHA-256 digest over the canonical pack and its compiled rules.
    ///
    /// # Errors
    ///
    /// Returns the encoding diagnostic if the resolved values cannot be canonicalized.
    #[expect(
        clippy::too_many_arguments,
        reason = "canonical pack digest accepts each top-level pack field explicitly"
    )]
    pub fn compute_pack_digest(
        self,
        policy: &str,
        version: &str,
        title: &str,
        maturity: &str,
        refs: &[String],
        extends: &[String],
        params: &BTreeMap<String, Value>,
    ) -> Result<Digest, String> {
        let mut root = json!({
            "policy": policy,
            "version": version,
            "title": title,
            "maturity": maturity,
            "refs": refs,
            "params": params,
            "rules": self.rules,
        });
        if !extends.is_empty() {
            root["extends"] = json!(extends);
        }
        let bytes = serde_jcs::to_vec(&root).map_err(|e| e.to_string())?;
        Ok(Digest::sha256_of(&bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_covers_only_compiled_rules_in_evaluation_order() {
        let mut compiler = PackCompiler::default();
        let date = Date::new("2030-01-01").unwrap();
        let then = ThenTransition {
            verdict: Verdict::Disallowed,
            deadline: date.clone(),
        };
        let first = ResolvedRule {
            id: "first",
            title: Some("Transition"),
            selector: "u.weak",
            verdict: Verdict::Deprecated,
            deadline: Some(&date),
            then: Some(&then),
            rationale: Some("Weak"),
            remediation: &["kb:recipe/update".into()],
        };
        let mut second = ResolvedRule {
            id: "second",
            title: None,
            selector: "u.",
            verdict: Verdict::NeedsReview,
            deadline: None,
            then: None,
            rationale: None,
            remediation: &[],
        };
        compiler.compile_rule(&first).unwrap();
        assert!(compiler.compile_rule(&second).is_err());
        second.selector = "true";
        let empty_id = ["kb:recipe/".to_owned()];
        second.remediation = &empty_id;
        assert!(matches!(
            compiler.compile_rule(&second),
            Err(RuleError::InvalidRecipe(_))
        ));
        second.remediation = &[];
        compiler.compile_rule(&second).unwrap();
        let digest = compiler
            .compute_pack_digest(
                "example",
                "1",
                "Example",
                "stable",
                &[],
                &["base".into()],
                &BTreeMap::new(),
            )
            .unwrap();
        let expected = concat!(
            r#"{"extends":["base"],"maturity":"stable","params":{},"policy":"example","refs":[],"rules":["#,
            r#"{"deadline":"2030-01-01","id":"first","match":"u.weak","rationale":"Weak","#,
            r#""remediation":["kb:recipe/update"],"then":{"deadline":"2030-01-01","verdict":"disallowed"},"#,
            r#""title":"Transition","verdict":"deprecated"},"#,
            r#"{"id":"second","match":"true","verdict":"needs_review"}],"title":"Example","version":"1"}"#
        );
        assert_eq!(digest, Digest::sha256_of(expected.as_bytes()));
    }
}
