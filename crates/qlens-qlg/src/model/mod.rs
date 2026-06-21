// Breadcrumb: crates/qlens-qlg/src/model/mod.rs — QLG 1.0 wire-format data structures, diff payloads, and schema serializers.
//! Wire-format data structures and enum definitions for QLG 1.0 documents.
//!
//! Mirrors `schema/qlg-1.0.schema.json` and preserves unknown fields via
//! read-only per-entity passthrough maps.

macro_rules! define_string_enum_methods {
    ($name:ty, [$($variant:ident => $wire:literal),+ $(,)?]) => {
        impl $name {
            /// All valid variants in schema order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Canonical wire string representation.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

macro_rules! define_decimal_serde {
    ($mod_name:ident, $scale:expr) => {
        pub(super) mod $mod_name {
            use serde::{de, Deserialize, Deserializer, Serializer};

            pub fn serialize<S: Serializer>(val: &f64, serializer: S) -> Result<S::Ok, S::Error> {
                if !val.is_finite() {
                    return Err(serde::ser::Error::custom(format!(
                        "non-finite QLG metric float: {val}"
                    )));
                }
                let rounded = (val * $scale).round() / $scale;
                let normalized = if rounded == 0.0 { 0.0 } else { rounded };
                serializer.serialize_f64(normalized)
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<f64, D::Error> {
                let v = f64::deserialize(deserializer)?;
                if !v.is_finite() {
                    return Err(de::Error::custom(format!("non-finite QLG float: {v}")));
                }
                Ok(if v == 0.0 { 0.0 } else { v })
            }
        }
    };
}

define_decimal_serde!(decimal_1, 10.0);
define_decimal_serde!(decimal_3, 1000.0);

mod diff;
mod document;
mod facts;
mod header;
mod ids;
mod judgments;
mod metrics;

pub use diff::{
    AgilityContextDelta, AgilityDelta, AlgorithmSelectionDelta, AssessmentDelta,
    CertificateContextDelta, Change, ChangeEntity, ChangeKind, ChangedUsage, DiffPayload,
    KeysByStorageDelta, LocationProjection, MetricsDelta, NegotiationDelta, PostureDelta,
    PriorityDelta, StoredFormatDelta, UsageDiffSet,
};
pub use document::{record_decision_counts, Document, Judgments};
pub use facts::{
    AlgorithmAsset, Asset, CertificateAsset, Diagnostic, Evidence, Facts, Flow, Highlight,
    InHouseLibrary, KeyAsset, ProtocolAsset, Site, Usage,
};
pub use header::{
    Component, DocRef, Header, KbLayerProvenance, KbLayerReplacement, KbLocalProvenance,
    KbLocalProvenanceKind, KbProvenance, KbRef, PolicyRef, Scope, Stats, Subject, ToolInfo,
    VcsInfo,
};
pub use ids::{AnyEntityId, Date, DocKind, DocUrn, FormatVersion, Timestamp};
pub use judgments::{
    Assessment, BehaviorTestResult, CandidateVerdict, CommandResult, DecisionOutcome, FileDigest,
    Patch, PatchAuthor, PatchAuthorType, PatchBase, PatchSafety, PatchSeries, PatchVerification,
    Prerequisite, PrerequisiteUpgrade, Priority, PriorityAlternative, PriorityInputs,
    PriorityLevel, PriorityPackRef, Remediation, RemediationDecision, RemediationOrigin,
    RemediationSafety, RemediationSeries, RemediationSeriesStage, RescanSummary, SnippetHint,
    TextEdit, ThenTransition, Verdict, VerificationStatus,
};
pub use metrics::{
    AgilityContext, AgilityContributor, AgilityMetrics, AgilityScope, AgilitySubScores,
    AgilityWeights, AlgorithmSelectionCounts, Annotation, AnnotationAuthor, AnnotationAuthorType,
    AnnotationKind, AttestationRecord, CertificateContextCounts, KeysByStorageCounts, Metrics,
    NegotiationCounts, PostureCountKey, PostureCounts, RemediationDecisionMetrics, ScoreNullReason,
    ScoreRange, StoredFormatCounts, SubScore, SubScoreStatus, UnitRange, UsageGuidanceMetrics,
    AGILITY_CONTEXT_METHOD_V1,
};

use thiserror::Error;

/// Errors returned when parsing or constructing QLG 1.0 envelope scalars, diff snapshots, or identifiers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ModelError {
    /// QLG format version did not match `<major>.<minor>`.
    #[error("invalid QLG format version `{0}`: expected `<major>.<minor>`")]
    InvalidFormatVersion(String),

    /// Document URN did not match `^urn:qlg:(scan|assessment|diff):[0-9A-HJKMNP-TV-Z]{26}$`.
    #[error("invalid QLG document URN `{0}`")]
    InvalidDocUrn(String),

    /// RFC 3339 timestamp string was malformed.
    #[error("invalid RFC 3339 timestamp `{0}`")]
    InvalidTimestamp(String),

    /// Calendar date string did not match `YYYY-MM-DD`.
    #[error("invalid ISO calendar date `{0}`")]
    InvalidDate(String),

    /// Entity ID did not match any known [`AnyEntityId`] prefix (`calg:`, `key:`, `cert:`, `proto:`, `lib:`, `c:`, `u:`, `s:`, `cfg:`, `ps:`).
    #[error("invalid QLG entity ID `{0}`")]
    InvalidEntityId(String),

    /// A usage snapshot inside a `diff` document failed to parse into [`Usage`].
    #[error("invalid diff usage snapshot for change `{change_id}`: {message}")]
    InvalidDiffSnapshot {
        /// Identifier of the offending change record.
        change_id: String,
        /// Underlying deserialization error message.
        message: String,
    },
}

pub(super) mod opt_decimal_1 {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::decimal_1;

    pub fn serialize<S: Serializer>(val: &Option<f64>, serializer: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => decimal_1::serialize(v, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<f64>, D::Error> {
        Option::<f64>::deserialize(deserializer)
            .map(|opt| opt.map(|v| if v == 0.0 { 0.0 } else { v }))
    }
}

pub(super) mod opt_decimal_3 {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::decimal_3;

    pub fn serialize<S: Serializer>(val: &Option<f64>, serializer: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => decimal_3::serialize(v, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<f64>, D::Error> {
        Option::<f64>::deserialize(deserializer)
            .map(|opt| opt.map(|v| if v == 0.0 { 0.0 } else { v }))
    }
}

#[cfg(feature = "schema")]
pub(super) fn const_u32_1(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "const": 1 })
}

#[cfg(test)]
mod key_asset_algorithm_tests {
    use super::*;
    use qlens_core::{IdInput, KeyId, KeyStorage, KeyType, LocalKeyId};
    use std::collections::BTreeMap;

    #[test]
    fn key_asset_without_algorithm_serializes_null_and_round_trips() {
        let mut id_in = IdInput::new();
        id_in.with_field_str("shrouded-keystore-entry");
        let asset = Asset::Key(KeyAsset {
            id: KeyId::Local(LocalKeyId::derive(&id_in)),
            key_type: KeyType::Private,
            algorithm: None,
            size: None,
            curve: None,
            encrypted_at_rest: Some(true),
            storage: KeyStorage::Keystore,
            sites: Vec::new(),
            cyclonedx: None,
            extra: BTreeMap::new(),
        });

        let value = serde_json::to_value(&asset).expect("serialize key asset");
        assert_eq!(value.get("algorithm"), Some(&serde_json::Value::Null));
        assert_eq!(value["storage"], "keystore");

        let decoded: Asset = serde_json::from_value(value).expect("deserialize null algorithm");
        assert_eq!(decoded, asset);

        let mut omitted = serde_json::to_value(&asset).expect("serialize key asset");
        omitted.as_object_mut().expect("object").remove("algorithm");
        let decoded_omitted: Asset =
            serde_json::from_value(omitted).expect("deserialize omitted algorithm");
        assert_eq!(decoded_omitted, asset);
    }

    #[test]
    fn format_version_parses_and_checks_major_compatibility() {
        let v1_0 = FormatVersion::parse("1.0").expect("valid 1.0");
        assert_eq!(v1_0, FormatVersion::V1_0);
        assert_eq!(FormatVersion::default(), FormatVersion::V1_0);
        assert!(v1_0.is_compatible_with(1));
        assert!(!v1_0.is_compatible_with(2));
        assert_eq!(serde_json::to_string(&v1_0).unwrap(), "\"1.0\"");
        let v2_0 = FormatVersion::parse("2.0").expect("valid 2.0");
        assert_eq!(v2_0.major, 2);
        assert_eq!(v2_0.minor, 0);
        assert!(!v2_0.is_compatible_with(1));
        assert!(FormatVersion::parse("1").is_err());
        assert!(FormatVersion::parse("1.2.3").is_err());
        assert!(FormatVersion::parse("01.0").is_err());
    }
}
