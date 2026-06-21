// Breadcrumb: crates/qlens-driver/src/gate.rs
//! Three-valued gates for complete source scans and comparable report pairs.

use std::collections::BTreeSet;
use std::str::FromStr;

use qlens_core::DiagnosticLevel;
use qlens_qlg::{AnyEntityId, Assessment, DocKind, Document, QlgError, Verdict};
use thiserror::Error;

const COVERAGE: &str = "com.kaoticon.qlens.diff-evaluated";

/// Errors produced when parsing gate thresholds or comparing reports.
#[derive(Debug, Error)]
pub enum GateError {
    /// Threshold string outside the supported threshold names.
    #[error(
        "unrecognized --fail-on value `{0}` (expected `disallowed`, `deprecated`, `needs-review` (`needs_review`), or `none`)"
    )]
    UnrecognizedThreshold(String),
    /// Input documents could not be diffed.
    #[error(transparent)]
    Diff(#[from] QlgError),
}

/// Minimum policy result treated as a violation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Threshold {
    /// Reject disallowed and non-compliant uses.
    Disallowed,
    /// Also reject deprecated uses.
    Deprecated,
    /// Also reject rules requiring review.
    NeedsReview,
}

impl Threshold {
    /// Numeric severity rank corresponding to this threshold.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::NeedsReview => Verdict::NeedsReview.gate_rank(),
            Self::Deprecated => Verdict::Deprecated.gate_rank(),
            Self::Disallowed => Verdict::Disallowed.gate_rank(),
        }
    }

    /// Resolve an optional threshold string, returning `None` for empty or `"none"`.
    ///
    /// # Errors
    /// Returns [`GateError::UnrecognizedThreshold`] for any unsupported value.
    pub fn parse_optional(threshold: &str) -> Result<Option<Self>, GateError> {
        let trimmed = threshold.trim();
        if trimmed.is_empty() || trimmed == "none" {
            return Ok(None);
        }
        Self::from_str(trimmed).map(Some)
    }
}

impl FromStr for Threshold {
    type Err = GateError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        let canonical = if trimmed == "needs-review" {
            "needs_review"
        } else {
            trimmed
        };
        match canonical {
            "disallowed" => Ok(Self::Disallowed),
            "deprecated" => Ok(Self::Deprecated),
            "needs_review" => Ok(Self::NeedsReview),
            other => Err(GateError::UnrecognizedThreshold(other.to_owned())),
        }
    }
}

/// Check a scan for a definite violation, filtering out suppressed assessments.
///
/// # Errors
/// Returns [`GateError::UnrecognizedThreshold`] for an invalid threshold.
pub fn exceeds_fail_threshold(
    doc: &Document,
    threshold: Option<&str>,
    mut suppressed: impl FnMut(&Assessment) -> bool,
) -> Result<bool, GateError> {
    let Some(parsed) = Threshold::parse_optional(threshold.unwrap_or("none"))? else {
        return Ok(false);
    };
    let verdicts = doc
        .judgments
        .assessments
        .iter()
        .filter(|a| !suppressed(a))
        .map(|a| a.verdict);
    Ok(evaluate(verdicts, parsed.rank(), false) == GateOutcome::Violation)
}

/// Three-valued gate evaluation result.
///
/// A policy violation takes precedence over missing evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateOutcome {
    /// Complete results satisfy the threshold.
    Pass,
    /// A known policy violation meets the threshold.
    Violation,
    /// No definite violation, but coverage is insufficient.
    Unknown,
}

impl GateOutcome {
    /// Lowercase wire and CLI display string (`"pass"`, `"violation"`, or `"unknown"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Violation => "violation",
            Self::Unknown => "unknown",
        }
    }

    /// Map to CLI gate status (`0` pass, `1` violation, `2` unknown).
    #[must_use]
    pub const fn exit_code(self, fail_on_unknown: bool) -> crate::Status {
        match self {
            Self::Pass => crate::Status::Success,
            Self::Unknown if !fail_on_unknown => crate::Status::Unknown,
            Self::Violation | Self::Unknown => crate::Status::Violation,
        }
    }
}

impl std::fmt::Display for GateOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// An empty assessment list means "no rules matched" only when the producer
// also recorded the number of unmatched usages for each evaluated pack.
fn accounted_for(doc: &Document) -> bool {
    let Some(unmatched) = &doc.stats.policy_unmatched else {
        return false;
    };
    let usages = doc.facts.usages.len() as u64;
    doc.header.tool.policies.iter().all(|pack| {
        let matched: BTreeSet<_> = doc
            .judgments
            .assessments
            .iter()
            .filter(|assessment| assessment.policy == *pack)
            .filter_map(|assessment| match &assessment.subject {
                AnyEntityId::Usage(id) => Some(*id),
                _ => None,
            })
            .collect();
        unmatched
            .get(&pack.id)
            .and_then(|count| count.checked_add(matched.len() as u64))
            == Some(usages)
    })
}

fn incomplete(doc: &Document) -> bool {
    qlens_analysis::incomplete(doc)
        || doc.header.tool.policies.is_empty()
        || !accounted_for(doc)
        || doc.stats.files_scanned.unwrap_or_default() == 0
        || doc
            .diagnostics
            .iter()
            .any(|d| d.level == DiagnosticLevel::Error)
        || doc
            .facts
            .usages
            .iter()
            .any(|usage| usage.algorithm.known().is_none())
        || doc
            .header
            .scope
            .as_ref()
            .and_then(|scope| scope.api_call_inventory.as_ref())
            .is_none_or(|coverage| !coverage.collected || coverage.configurations > 0)
}

/// Compute a diff, carrying the coverage decision of both input scans.
///
/// # Errors
/// Returns [`GateError::Diff`] if either document is not a valid scan.
pub fn compare(base: &Document, head: &Document) -> Result<Document, GateError> {
    let mut diff = qlens_qlg::diff(base, head)?;
    let evaluated = !incomplete(base)
        && !head
            .judgments
            .assessments
            .iter()
            .any(|entry| entry.verdict == Verdict::NeedsReview)
        && !incomplete(head)
        && base.header.tool.config_digest == head.header.tool.config_digest;
    diff.extensions.insert(COVERAGE.into(), evaluated.into());
    Ok(diff)
}

fn evaluate(
    verdicts: impl IntoIterator<Item = Verdict>,
    rank: u8,
    mut unknown: bool,
) -> GateOutcome {
    for verdict in verdicts {
        if verdict.gate_rank() >= rank {
            return GateOutcome::Violation;
        }
        unknown |= verdict == Verdict::NeedsReview;
    }
    if unknown {
        GateOutcome::Unknown
    } else {
        GateOutcome::Pass
    }
}

/// Evaluate policy results or changes against a selected threshold.
#[must_use]
pub fn gate(doc: &Document, threshold: Threshold) -> GateOutcome {
    match doc.header.kind {
        DocKind::Scan => evaluate(
            doc.judgments.assessments.iter().map(|a| a.verdict),
            threshold.rank(),
            incomplete(doc),
        ),
        DocKind::Diff => {
            let Ok(Some(diff)) = doc.diff() else {
                return GateOutcome::Unknown;
            };
            let unknown = !diff.comparable
                || doc.extensions.get(COVERAGE).and_then(|v| v.as_bool()) != Some(true);
            evaluate(
                diff.assessment_delta.iter().filter_map(|a| a.after),
                threshold.rank(),
                unknown,
            )
        }
        DocKind::Assessment => GateOutcome::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_thresholds_follow_the_cli_and_distinguish_disabled_from_invalid() {
        for (name, threshold) in [
            ("needs_review", Threshold::NeedsReview),
            (" needs-review ", Threshold::NeedsReview),
            ("deprecated", Threshold::Deprecated),
            ("disallowed", Threshold::Disallowed),
        ] {
            assert_eq!(Threshold::parse_optional(name).unwrap(), Some(threshold));
            assert_eq!(Threshold::from_str(name).unwrap(), threshold);
        }
        assert_eq!(Threshold::parse_optional("none").unwrap(), None);
        assert_eq!(Threshold::parse_optional("").unwrap(), None);
        assert!(Threshold::from_str("none").is_err());
        assert!(Threshold::parse_optional("unrecognized").is_err());
    }

    #[test]
    fn violation_wins_even_when_collection_is_partial() {
        assert_eq!(
            evaluate(
                [Verdict::NeedsReview, Verdict::Disallowed],
                Threshold::Disallowed.rank(),
                true
            ),
            GateOutcome::Violation
        );
    }

    #[test]
    fn unknown_is_distinct_from_success_and_can_fail_closed() {
        let unknown = evaluate([], Threshold::Disallowed.rank(), true);
        assert_eq!(unknown.exit_code(false), crate::Status::Unknown);
        assert_eq!(unknown.exit_code(false) as u8, 2);
        assert_eq!(unknown.exit_code(true), crate::Status::Violation);
        assert_eq!(unknown.exit_code(true) as u8, 1);
        let pass = evaluate([Verdict::Acceptable], Threshold::Disallowed.rank(), false);
        assert_eq!(pass.exit_code(false), crate::Status::Success);
        assert_eq!(pass.exit_code(false) as u8, 0);
    }

    #[test]
    fn stricter_thresholds_include_lower_severities() {
        assert_eq!(
            evaluate([Verdict::Deprecated], Threshold::Disallowed.rank(), false),
            GateOutcome::Pass
        );
        assert_eq!(
            evaluate([Verdict::Deprecated], Threshold::Deprecated.rank(), false),
            GateOutcome::Violation
        );
        assert_eq!(
            evaluate([Verdict::NeedsReview], Threshold::Deprecated.rank(), false),
            GateOutcome::Unknown
        );
        assert_eq!(
            evaluate([Verdict::NeedsReview], Threshold::NeedsReview.rank(), false),
            GateOutcome::Violation
        );
    }

    #[test]
    fn gate_outcome_display_and_as_str_are_lowercase() {
        for (outcome, expected) in [
            (GateOutcome::Pass, "pass"),
            (GateOutcome::Violation, "violation"),
            (GateOutcome::Unknown, "unknown"),
        ] {
            assert_eq!(outcome.as_str(), expected);
            assert_eq!(outcome.to_string(), expected);
        }
    }
}
