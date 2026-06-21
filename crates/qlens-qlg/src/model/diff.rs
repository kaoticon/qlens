// Breadcrumb: crates/qlens-qlg/src/model/diff.rs — QLG diff payloads and entity deltas.
//! QLG diff payloads and entity deltas.

use std::collections::BTreeMap;
use std::fmt;

use super::{
    AgilityContext, DocRef, ModelError, PostureCountKey, PriorityLevel, Usage, Verdict,
    AGILITY_CONTEXT_METHOD_V1,
};
use qlens_core::{
    AlgorithmSelection, KeyStorage, NegotiationFloor, Range, RepoPath, SiteId, StoredFormat,
    UsageId,
};
use serde::ser::SerializeMap;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// Diff change kind enum (`#/$defs/change/properties/change`), defined for complete schema parity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Entity added in `head`.
    Added,
    /// Entity removed since `base`.
    Removed,
    /// Entity modified between `base` and `head`.
    Changed,
}

define_string_enum_methods!(ChangeKind, [
    Added => "added",
    Removed => "removed",
    Changed => "changed",
]);

/// Diff entity discriminant (`#/$defs/change/properties/entity`), defined for complete schema parity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ChangeEntity {
    /// Cryptographic usage.
    Usage,
    /// Cryptographic asset.
    Asset,
    /// Software component.
    Component,
}

define_string_enum_methods!(ChangeEntity, [
    Usage => "usage",
    Asset => "asset",
    Component => "component",
]);

/// Policy verdict transition for an entity between `base` and `head` (`#/$defs/change/properties/assessment_delta/items`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AssessmentDelta {
    /// Policy pack identifier (`<id>@<version>`).
    pub policy: String,
    /// Policy verdict in `base` (`None` if not assessed in `base`).
    pub before: Option<Verdict>,
    /// Policy verdict in `head` (`None` if not assessed in `head`).
    pub after: Option<Verdict>,
}

/// Priority level transition for a usage between `base` and `head` (`#/$defs/change/properties/priority_delta`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PriorityDelta {
    /// Priority level in `base` (`None` if not prioritized in `base`).
    pub before: Option<PriorityLevel>,
    /// Priority level in `head` (`None` if not prioritized in `head`).
    pub after: Option<PriorityLevel>,
}

/// Projected source location snapshot recorded when a changed usage's site location moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct LocationProjection {
    /// Site identifier corresponding to this location snapshot.
    pub site: SiteId,
    /// File path at this snapshot.
    pub file: RepoPath,
    /// Source range at this snapshot.
    pub range: Range,
}

/// Single entity change record inside a QLG `diff` document (`#/$defs/change`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Change {
    /// Change kind (`added`, `removed`, or `changed`).
    pub change: ChangeKind,
    /// Entity category (`usage`, `asset`, or `component`).
    pub entity: ChangeEntity,
    /// Canonical entity identifier.
    pub id: String,
    /// Optional related entity identifier (for example when a usage at the same site changed its semantic ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related: Option<String>,
    /// Sorted RFC 6901 JSON pointers of modified fields when `change == Changed`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// Serialized entity snapshot in `base` (`Removed` or `Changed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<serde_json::Value>,
    /// Serialized entity snapshot in `head` (`Added` or `Changed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<serde_json::Value>,
    /// Projected source location in `base` when a changed usage's site moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_location: Option<LocationProjection>,
    /// Projected source location in `head` when a changed usage's site moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_location: Option<LocationProjection>,
    /// Priority level transition for this usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_delta: Option<PriorityDelta>,
    /// Policy verdict transitions for this entity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assessment_delta: Vec<AssessmentDelta>,
}

/// Agility score delta between `base` and `head` scans (`#/$defs/metricsDelta/properties/agility`).
#[derive(Debug, Clone, PartialEq)]
pub struct AgilityDelta {
    /// Whether `base` and `head` agility metrics were computed with comparable method, weights, and scope.
    pub comparable: bool,
    /// Agility scoring method identifier (e.g. `"agility@1"`).
    pub method: String,
    /// Base agility score (`0..=100`), if computed.
    pub before: Option<f64>,
    /// Head agility score (`0..=100`), if computed.
    pub after: Option<f64>,
    /// Score delta (`after - before`), if both scores are non-null and comparable.
    pub delta: Option<f64>,
    /// Per-sub-score deltas (`after - before`), keyed by sub-score name.
    pub sub_scores: BTreeMap<String, Option<f64>>,
    /// Reasons why the two agility metrics are not comparable (empty when `comparable == true`).
    pub incomparability_reasons: Vec<String>,
}

impl Serialize for AgilityDelta {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.comparable {
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry("comparable", &false)?;
            return map.end();
        }
        let round_1 = |opt: Option<f64>| -> Option<f64> {
            opt.map(|v| {
                let r = (v * 10.0).round() / 10.0;
                if r == 0.0 {
                    0.0
                } else {
                    r
                }
            })
        };
        let round_3 = |opt: Option<f64>| -> Option<f64> {
            opt.map(|v| {
                let r = (v * 1000.0).round() / 1000.0;
                if r == 0.0 {
                    0.0
                } else {
                    r
                }
            })
        };
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("method", &self.method)?;
        map.serialize_entry("before", &round_1(self.before))?;
        map.serialize_entry("after", &round_1(self.after))?;
        map.serialize_entry("delta", &round_1(self.delta))?;
        if !self.sub_scores.is_empty() {
            let rounded_subs: BTreeMap<&String, Option<f64>> = self
                .sub_scores
                .iter()
                .map(|(k, v)| (k, round_3(*v)))
                .collect();
            map.serialize_entry("sub_scores", &rounded_subs)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for AgilityDelta {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawAgilityDelta {
            #[serde(default)]
            comparable: Option<bool>,
            #[serde(default)]
            method: Option<String>,
            #[serde(default)]
            before: Option<f64>,
            #[serde(default)]
            after: Option<f64>,
            #[serde(default)]
            delta: Option<f64>,
            #[serde(default)]
            sub_scores: BTreeMap<String, Option<f64>>,
            #[serde(default)]
            incomparability_reasons: Vec<String>,
        }
        let raw = RawAgilityDelta::deserialize(deserializer)?;
        if raw.comparable == Some(false) {
            return Ok(Self {
                comparable: false,
                method: raw.method.unwrap_or_else(|| "agility@1".to_owned()),
                before: raw.before,
                after: raw.after,
                delta: raw.delta,
                sub_scores: raw.sub_scores,
                incomparability_reasons: raw.incomparability_reasons,
            });
        }
        let method = raw
            .method
            .ok_or_else(|| de::Error::missing_field("method"))?;
        Ok(Self {
            comparable: true,
            method,
            before: raw.before,
            after: raw.after,
            delta: raw.delta,
            sub_scores: raw.sub_scores,
            incomparability_reasons: raw.incomparability_reasons,
        })
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for AgilityDelta {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("AgilityDelta")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "oneOf": [
                {
                    "type": "object",
                    "required": ["comparable"],
                    "properties": { "comparable": { "const": false } },
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "required": ["method", "before", "after", "delta"],
                    "properties": {
                        "method": { "type": "string", "pattern": "^agility@[0-9]+$" },
                        "before": { "type": ["number", "null"] },
                        "after": { "type": ["number", "null"] },
                        "delta": { "type": ["number", "null"] },
                        "sub_scores": { "type": "object", "additionalProperties": { "type": ["number", "null"] } }
                    }
                }
            ]
        })
    }
}

/// Signed integer deltas (`after - before`) of transition posture counts.
pub type PostureDelta = BTreeMap<PostureCountKey, i64>;

/// Signed integer deltas (`after - before`) of key storage counts.
pub type KeysByStorageDelta = BTreeMap<KeyStorage, i64>;

/// Signed integer deltas (`after - before`) of certificate context counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CertificateContextDelta {
    /// Change in `deprecated_signature` count.
    pub deprecated_signature: i64,
    /// Change in `disallowed_signature` count.
    pub disallowed_signature: i64,
    /// Change in `expiring_within_horizon` count.
    pub expiring_within_horizon: i64,
}

/// Signed integer deltas (`after - before`) of negotiation floor counts.
pub type NegotiationDelta = BTreeMap<NegotiationFloor, i64>;

/// Signed integer deltas (`after - before`) of stored format counts.
pub type StoredFormatDelta = BTreeMap<StoredFormat, i64>;

/// Signed integer deltas (`after - before`) of component algorithm selection counts.
pub type AlgorithmSelectionDelta = BTreeMap<AlgorithmSelection, i64>;

/// Agility context count deltas between `base` and `head` scans
/// (`#/$defs/metricsDelta/properties/agility_context`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgilityContextDelta {
    /// Whether `base` and `head` context metrics shared the same `method` and `horizon_days`.
    pub comparable: bool,
    /// Context method identifier (for example `"agility-context@1"`).
    pub method: String,
    /// Configured certificate expiration horizon in days.
    pub horizon_days: u32,
    /// Per-posture signed integer deltas.
    pub posture: PostureDelta,
    /// Per-key-storage signed integer deltas.
    pub keys_by_storage: KeysByStorageDelta,
    /// Certificate context signed integer deltas.
    pub certificates: CertificateContextDelta,
    /// Negotiation floor signed integer deltas.
    pub negotiation: NegotiationDelta,
    /// Stored format signed integer deltas.
    pub stored_format: StoredFormatDelta,
    /// Algorithm selection signed integer deltas.
    pub algorithm_selection: AlgorithmSelectionDelta,
    /// Reasons why the two context metrics are not comparable (empty when `comparable == true`).
    pub incomparability_reasons: Vec<String>,
}

pub(super) fn signed_count_delta(before: u64, after: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    i64::try_from(diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX))).unwrap_or(0)
}

/// Computes signed count deltas (`head - base`) for every key in `keys`.
fn count_map_delta<K: Ord + Copy>(
    keys: &[K],
    base: &BTreeMap<K, u64>,
    head: &BTreeMap<K, u64>,
) -> BTreeMap<K, i64> {
    keys.iter()
        .copied()
        .map(|k| {
            let b = base.get(&k).copied().unwrap_or(0);
            let h = head.get(&k).copied().unwrap_or(0);
            (k, signed_count_delta(b, h))
        })
        .collect()
}

impl AgilityContextDelta {
    /// Computes the signed integer delta (`head - base`) between two [`AgilityContext`] summaries,
    /// marking `comparable = false` when `method` or `certificates.horizon_days` differ.
    #[must_use]
    pub fn between(base: &AgilityContext, head: &AgilityContext) -> Self {
        let mut reasons = Vec::new();
        if base.method != head.method {
            reasons.push(format!(
                "agility_context method mismatch: {} vs {}",
                base.method, head.method
            ));
        }
        if base.certificates.horizon_days != head.certificates.horizon_days {
            reasons.push(format!(
                "agility_context horizon_days mismatch: {} vs {}",
                base.certificates.horizon_days, head.certificates.horizon_days
            ));
        }
        if !reasons.is_empty() {
            return Self {
                comparable: false,
                method: head.method.clone(),
                horizon_days: head.certificates.horizon_days,
                posture: PostureDelta::new(),
                keys_by_storage: KeysByStorageDelta::new(),
                certificates: CertificateContextDelta::default(),
                negotiation: NegotiationDelta::new(),
                stored_format: StoredFormatDelta::new(),
                algorithm_selection: AlgorithmSelectionDelta::new(),
                incomparability_reasons: reasons,
            };
        }
        Self {
            comparable: true,
            method: head.method.clone(),
            horizon_days: head.certificates.horizon_days,
            posture: count_map_delta(PostureCountKey::ALL, &base.posture, &head.posture),
            keys_by_storage: count_map_delta(
                KeyStorage::ALL,
                &base.keys_by_storage,
                &head.keys_by_storage,
            ),
            certificates: CertificateContextDelta {
                deprecated_signature: signed_count_delta(
                    base.certificates.deprecated_signature,
                    head.certificates.deprecated_signature,
                ),
                disallowed_signature: signed_count_delta(
                    base.certificates.disallowed_signature,
                    head.certificates.disallowed_signature,
                ),
                expiring_within_horizon: signed_count_delta(
                    base.certificates.expiring_within_horizon,
                    head.certificates.expiring_within_horizon,
                ),
            },
            negotiation: count_map_delta(
                NegotiationFloor::ALL,
                &base.negotiation,
                &head.negotiation,
            ),
            stored_format: count_map_delta(
                StoredFormat::ALL,
                &base.stored_format,
                &head.stored_format,
            ),
            algorithm_selection: count_map_delta(
                AlgorithmSelection::ALL,
                &base.algorithm_selection,
                &head.algorithm_selection,
            ),
            incomparability_reasons: Vec::new(),
        }
    }
}

impl Serialize for AgilityContextDelta {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.comparable {
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry("comparable", &false)?;
            return map.end();
        }
        let mut map = serializer.serialize_map(Some(8))?;
        map.serialize_entry("method", &self.method)?;
        map.serialize_entry("horizon_days", &self.horizon_days)?;
        map.serialize_entry("posture", &self.posture)?;
        map.serialize_entry("keys_by_storage", &self.keys_by_storage)?;
        map.serialize_entry("certificates", &self.certificates)?;
        map.serialize_entry("negotiation", &self.negotiation)?;
        map.serialize_entry("stored_format", &self.stored_format)?;
        map.serialize_entry("algorithm_selection", &self.algorithm_selection)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for AgilityContextDelta {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawAgilityContextDelta {
            #[serde(default)]
            comparable: Option<bool>,
            #[serde(default)]
            method: Option<String>,
            #[serde(default)]
            horizon_days: Option<u32>,
            #[serde(default)]
            posture: Option<PostureDelta>,
            #[serde(default)]
            keys_by_storage: Option<KeysByStorageDelta>,
            #[serde(default)]
            certificates: Option<CertificateContextDelta>,
            #[serde(default)]
            negotiation: Option<NegotiationDelta>,
            #[serde(default)]
            stored_format: Option<StoredFormatDelta>,
            #[serde(default)]
            algorithm_selection: Option<AlgorithmSelectionDelta>,
            #[serde(default)]
            incomparability_reasons: Vec<String>,
        }
        let raw = RawAgilityContextDelta::deserialize(deserializer)?;
        if raw.comparable == Some(false) {
            return Ok(Self {
                comparable: false,
                method: raw
                    .method
                    .unwrap_or_else(|| AGILITY_CONTEXT_METHOD_V1.to_owned()),
                horizon_days: raw.horizon_days.unwrap_or_default(),
                posture: raw.posture.unwrap_or_default(),
                keys_by_storage: raw.keys_by_storage.unwrap_or_default(),
                certificates: raw.certificates.unwrap_or_default(),
                negotiation: raw.negotiation.unwrap_or_default(),
                stored_format: raw.stored_format.unwrap_or_default(),
                algorithm_selection: raw.algorithm_selection.unwrap_or_default(),
                incomparability_reasons: raw.incomparability_reasons,
            });
        }
        Ok(Self {
            comparable: true,
            method: raw
                .method
                .ok_or_else(|| de::Error::missing_field("method"))?,
            horizon_days: raw
                .horizon_days
                .ok_or_else(|| de::Error::missing_field("horizon_days"))?,
            posture: raw
                .posture
                .ok_or_else(|| de::Error::missing_field("posture"))?,
            keys_by_storage: raw
                .keys_by_storage
                .ok_or_else(|| de::Error::missing_field("keys_by_storage"))?,
            certificates: raw
                .certificates
                .ok_or_else(|| de::Error::missing_field("certificates"))?,
            negotiation: raw
                .negotiation
                .ok_or_else(|| de::Error::missing_field("negotiation"))?,
            stored_format: raw
                .stored_format
                .ok_or_else(|| de::Error::missing_field("stored_format"))?,
            algorithm_selection: raw
                .algorithm_selection
                .ok_or_else(|| de::Error::missing_field("algorithm_selection"))?,
            incomparability_reasons: raw.incomparability_reasons,
        })
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for AgilityContextDelta {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("AgilityContextDelta")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "oneOf": [
                {
                    "type": "object",
                    "required": ["comparable"],
                    "properties": { "comparable": { "const": false } },
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "required": [
                        "method",
                        "horizon_days",
                        "posture",
                        "keys_by_storage",
                        "certificates",
                        "negotiation",
                        "stored_format",
                        "algorithm_selection"
                    ],
                    "properties": {
                        "method": { "type": "string", "pattern": "^agility-context@[0-9]+$" },
                        "horizon_days": { "type": "integer", "minimum": 0 },
                        "posture": generator.subschema_for::<PostureDelta>(),
                        "keys_by_storage": generator.subschema_for::<KeysByStorageDelta>(),
                        "certificates": generator.subschema_for::<CertificateContextDelta>(),
                        "negotiation": generator.subschema_for::<NegotiationDelta>(),
                        "stored_format": generator.subschema_for::<StoredFormatDelta>(),
                        "algorithm_selection": generator.subschema_for::<AlgorithmSelectionDelta>()
                    }
                }
            ]
        })
    }
}

/// Repository-level metric deltas in a QLG `diff` document (`#/$defs/metricsDelta`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MetricsDelta {
    /// Agility score delta (`metrics_delta.agility`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agility: Option<AgilityDelta>,
    /// Agility context count deltas (`metrics_delta.agility_context`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agility_context: Option<AgilityContextDelta>,
}

/// Detailed record of a single modified usage between `base` and `head`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ChangedUsage {
    /// Stable semantic usage ID (`u:<b32>`).
    pub id: UsageId,
    /// Usage record in `base`.
    pub before: Usage,
    /// Usage record in `head`.
    pub after: Usage,
    /// Projected source location in `base` when the usage's site moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_location: Option<LocationProjection>,
    /// Projected source location in `head` when the usage's site moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_location: Option<LocationProjection>,
    /// Sorted RFC 6901 JSON pointers of fields that changed on the usage.
    pub fields: Vec<String>,
    /// Policy verdict transitions for this usage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assessment_delta: Vec<AssessmentDelta>,
    /// Priority transition for this usage, if priority changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_delta: Option<PriorityDelta>,
}

/// Set of usage-level additions, removals, and modifications in a [`DiffPayload`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UsageDiffSet {
    /// Usages present in `head` but not in `base`.
    pub added: Vec<Usage>,
    /// Usages present in `base` but not in `head`.
    pub removed: Vec<Usage>,
    /// Usages present in both `base` and `head` that changed facts or judgments.
    pub changed: Vec<ChangedUsage>,
}

/// Complete diff payload computed between a `base` and `head` scan document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DiffPayload {
    /// Reference to the `base` scan document.
    pub base_run: DocRef,
    /// Reference to the `head` scan document.
    pub head_run: DocRef,
    /// Whether `base` and `head` were scanned with comparable KB, policies, and tool versions.
    pub comparable: bool,
    /// Reasons why `base` and `head` are not comparable (empty when `comparable == true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomparability_reasons: Vec<String>,
    /// Structured usage diff sets (`added`, `removed`, `changed`).
    pub usages: UsageDiffSet,
    /// All entity changes (`usage`, `asset`, `component`) in QLG schema wire format.
    pub changes: Vec<Change>,
    /// Aggregate policy assessment transitions across all entities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assessment_delta: Vec<AssessmentDelta>,
    /// Aggregate priority transitions across all usages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub priority_delta: Vec<PriorityDelta>,
    /// Repository-level metric deltas (including `agility`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_delta: Option<MetricsDelta>,
}

impl DiffPayload {
    /// Reconstructs a [`DiffPayload`] from typed `base`, `head`, `changes`, and `metrics_delta`
    /// fields stored on a `DocKind::Diff` [`Document`].
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidDiffSnapshot`] if any usage snapshot inside `changes` cannot
    /// be parsed into [`Usage`].
    pub(crate) fn from_wire_fields(
        base_run: DocRef,
        head_run: DocRef,
        comparable: Option<bool>,
        incomparability_reasons: Vec<String>,
        changes: Vec<Change>,
        metrics_delta: Option<MetricsDelta>,
    ) -> Result<Self, ModelError> {
        let parse_usage =
            |change_id: &str, snapshot: &serde_json::Value| -> Result<Usage, ModelError> {
                serde_json::from_value::<Usage>(snapshot.clone()).map_err(|err| {
                    ModelError::InvalidDiffSnapshot {
                        change_id: change_id.to_owned(),
                        message: err.to_string(),
                    }
                })
            };
        let mut usages = UsageDiffSet::default();
        let mut assessment_delta = Vec::new();
        let mut priority_delta = Vec::new();
        for ch in &changes {
            assessment_delta.extend(ch.assessment_delta.iter().cloned());
            if let Some(ref pd) = ch.priority_delta {
                priority_delta.push(pd.clone());
            }
            if ch.entity == ChangeEntity::Usage {
                match ch.change {
                    ChangeKind::Added => {
                        let after_val =
                            ch.after
                                .as_ref()
                                .ok_or_else(|| ModelError::InvalidDiffSnapshot {
                                    change_id: ch.id.clone(),
                                    message: "added usage change missing `after` snapshot"
                                        .to_owned(),
                                })?;
                        usages.added.push(parse_usage(&ch.id, after_val)?);
                    }
                    ChangeKind::Removed => {
                        let before_val =
                            ch.before
                                .as_ref()
                                .ok_or_else(|| ModelError::InvalidDiffSnapshot {
                                    change_id: ch.id.clone(),
                                    message: "removed usage change missing `before` snapshot"
                                        .to_owned(),
                                })?;
                        usages.removed.push(parse_usage(&ch.id, before_val)?);
                    }
                    ChangeKind::Changed => {
                        let before_val =
                            ch.before
                                .as_ref()
                                .ok_or_else(|| ModelError::InvalidDiffSnapshot {
                                    change_id: ch.id.clone(),
                                    message: "changed usage change missing `before` snapshot"
                                        .to_owned(),
                                })?;
                        let after_val =
                            ch.after
                                .as_ref()
                                .ok_or_else(|| ModelError::InvalidDiffSnapshot {
                                    change_id: ch.id.clone(),
                                    message: "changed usage change missing `after` snapshot"
                                        .to_owned(),
                                })?;
                        let before = parse_usage(&ch.id, before_val)?;
                        let after = parse_usage(&ch.id, after_val)?;
                        usages.changed.push(ChangedUsage {
                            id: after.id,
                            before,
                            after,
                            before_location: ch.before_location.clone(),
                            after_location: ch.after_location.clone(),
                            fields: ch.fields.clone(),
                            assessment_delta: ch.assessment_delta.clone(),
                            priority_delta: ch.priority_delta.clone(),
                        });
                    }
                }
            }
        }
        let comparable = comparable.unwrap_or_else(|| {
            metrics_delta
                .as_ref()
                .and_then(|m| m.agility.as_ref())
                .is_none_or(|a| a.comparable)
        });
        Ok(Self {
            base_run,
            head_run,
            comparable,
            incomparability_reasons,
            usages,
            changes,
            assessment_delta,
            priority_delta,
            metrics_delta,
        })
    }
}
