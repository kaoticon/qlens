// Breadcrumb: crates/qlens-qlg/src/suppression.rs — Typed suppression matching and inclusive calendar-date activity checks.
//! Typed view of suppression annotations with calendar-date expiration checks.

use crate::model::{Annotation, AnnotationKind, AnyEntityId, Assessment};

/// Calendar date type from [`time`] used for typed expiration comparisons.
pub type CalendarDate = time::Date;

/// Policy rule scope targeted by a [`Suppression`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuppressionRule<'a> {
    /// Matches every policy rule (`None` or `"*"` on the QLG wire format).
    Any,
    /// Matches a single policy rule name or `<policy>/<rule>` identifier.
    Rule(&'a str),
}

impl<'a> SuppressionRule<'a> {
    /// Returns the wire representation (`"*"` for [`Self::Any`], or the rule string).
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        match self {
            Self::Any => "*",
            Self::Rule(rule) => rule,
        }
    }
}

/// Typed suppression record derived from an [`Annotation`] with [`AnnotationKind::Suppression`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suppression<'a> {
    /// Entity targeted by the suppression.
    pub subject: &'a AnyEntityId,
    /// Rule scope targeted by the suppression.
    pub rule: SuppressionRule<'a>,
    /// Optional inclusive expiration calendar date.
    pub expires: Option<time::Date>,
    /// Human-readable justification recorded on the annotation.
    pub justification: &'a str,
}

impl<'a> Suppression<'a> {
    /// Builds a typed [`Suppression`] from an [`Annotation`] when its kind is
    /// [`AnnotationKind::Suppression`] and any `expires` date parses cleanly.
    #[must_use]
    pub fn from_annotation(ann: &'a Annotation) -> Option<Self> {
        if ann.kind != AnnotationKind::Suppression {
            return None;
        }
        let expires = match &ann.expires {
            Some(date) => Some(date.to_time_date().ok()?),
            None => None,
        };
        let rule = match ann.rule.as_deref() {
            None | Some("*") => SuppressionRule::Any,
            Some(rule) => SuppressionRule::Rule(rule),
        };
        Some(Self {
            subject: &ann.subject,
            rule,
            expires,
            justification: &ann.body,
        })
    }

    /// Returns `true` when this suppression has not expired on calendar date `at`
    /// (expiration dates are inclusive).
    #[must_use]
    pub fn is_active(&self, at: time::Date) -> bool {
        self.expires.is_none_or(|exp| exp >= at)
    }

    /// Returns `true` when this suppression targets `subject`.
    #[must_use]
    pub fn matches_subject(&self, subject: &AnyEntityId) -> bool {
        self.subject == subject
    }

    /// Returns `true` when this suppression covers `rule` (or `<policy_id>/<rule>`).
    #[must_use]
    pub fn matches_rule(&self, policy_id: &str, rule: &str) -> bool {
        match self.rule {
            SuppressionRule::Any => true,
            SuppressionRule::Rule(target) => {
                target == rule
                    || target
                        .strip_prefix(policy_id)
                        .and_then(|rest| rest.strip_prefix('/'))
                        == Some(rule)
            }
        }
    }

    /// Returns `true` when this suppression is active on `at` and targets `subject`.
    #[must_use]
    pub fn is_active_for_subject(&self, at: time::Date, subject: &AnyEntityId) -> bool {
        self.is_active(at) && self.matches_subject(subject)
    }

    /// Returns `true` when this suppression is active on `at` and covers `assess`.
    #[must_use]
    pub fn is_active_for_assessment(&self, at: time::Date, assess: &Assessment) -> bool {
        self.is_active_for_subject(at, &assess.subject)
            && self.matches_rule(&assess.policy.id, &assess.rule)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use qlens_core::{AnnotationId, IdInput, UsageId};

    use super::*;
    use crate::model::{AnnotationAuthor, Date, Timestamp};

    /// Constructs a suppression annotation targeting a fixed usage ID for unit checks.
    fn make_annotation(
        kind: AnnotationKind,
        rule: Option<&str>,
        expires: Option<&str>,
    ) -> Annotation {
        let mut ann_in = IdInput::new();
        ann_in.with_field_str("test-annotation");
        let mut usage_in = IdInput::new();
        usage_in.with_field_str("test-usage");
        Annotation {
            id: AnnotationId::derive(&ann_in),
            subject: AnyEntityId::Usage(UsageId::derive(&usage_in)),
            kind,
            author: AnnotationAuthor::Human {
                name: "security-team".to_owned(),
            },
            body: "Accepted legacy risk during migration window".to_owned(),
            created: Timestamp::new("2026-01-15T12:00:00Z").expect("valid timestamp"),
            expires: expires.map(|d| Date::new(d).expect("valid date")),
            source: None,
            rule: rule.map(ToOwned::to_owned),
            attestation: None,
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn non_suppression_annotations_are_ignored() {
        let ann = make_annotation(AnnotationKind::Note, None, None);
        assert!(ann.as_suppression().is_none());
    }

    #[test]
    fn expiration_comparison_is_inclusive_and_uses_calendar_dates() {
        let ann = make_annotation(AnnotationKind::Suppression, Some("*"), Some("2024-02-29"));
        let supp = ann.as_suppression().expect("suppression");
        assert_eq!(supp.rule, SuppressionRule::Any);
        assert_eq!(supp.rule.as_str(), "*");

        let before = Timestamp::new("2024-02-28T23:59:59Z")
            .unwrap()
            .to_utc_date()
            .unwrap();
        let on_day = Timestamp::new("2024-02-29T18:00:00Z")
            .unwrap()
            .to_utc_date()
            .unwrap();
        let after = Timestamp::new("2024-03-01T00:00:00Z")
            .unwrap()
            .to_utc_date()
            .unwrap();
        let utc_rollover = Timestamp::new("2024-02-29T23:30:00-05:00")
            .unwrap()
            .to_utc_date()
            .unwrap();

        assert!(supp.is_active(before));
        assert!(supp.is_active(on_day));
        assert!(!supp.is_active(after));
        assert!(!supp.is_active(utc_rollover));
    }

    #[test]
    fn rule_matching_handles_wildcard_exact_and_policy_qualified_names() {
        let any_none = make_annotation(AnnotationKind::Suppression, None, None);
        let supp_any = any_none.as_suppression().unwrap();
        assert!(supp_any.matches_rule("baseline", "legacy-hash"));

        let exact = make_annotation(AnnotationKind::Suppression, Some("legacy-hash"), None);
        let supp_exact = exact.as_suppression().unwrap();
        assert!(supp_exact.matches_rule("baseline", "legacy-hash"));
        assert!(!supp_exact.matches_rule("baseline", "weak-key"));

        let qualified = make_annotation(
            AnnotationKind::Suppression,
            Some("baseline/legacy-hash"),
            None,
        );
        let supp_qual = qualified.as_suppression().unwrap();
        assert!(supp_qual.matches_rule("baseline", "legacy-hash"));
        assert!(!supp_qual.matches_rule("other", "legacy-hash"));
    }

    #[test]
    fn unexpired_suppression_without_deadline_is_always_active() {
        let ann = make_annotation(AnnotationKind::Suppression, Some("weak-key"), None);
        let supp = ann.as_suppression().unwrap();
        let date = Date::new("2099-12-31").unwrap().to_time_date().unwrap();
        assert!(supp.is_active(date));
    }
}
