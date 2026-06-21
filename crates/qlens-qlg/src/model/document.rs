// Breadcrumb: crates/qlens-qlg/src/model/document.rs — QLG document envelope, judgments container, and decision-count updater.
//! QLG document envelope, judgments container, and decision-count updater.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Annotation, Assessment, Asset, Change, Component, Diagnostic, DiffPayload, DocKind, DocRef,
    DocUrn, Evidence, Facts, Flow, FormatVersion, Header, Metrics, MetricsDelta, ModelError, Patch,
    Priority, Remediation, RemediationDecisionMetrics, RemediationOrigin, Scope, Site, Stats,
    Subject, Timestamp, ToolInfo, Usage, UsageGuidanceMetrics,
};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Container holding layered policy judgments, priorities, remediations, patches, and metrics.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Judgments {
    /// Policy verdicts (`assessments[]`).
    #[serde(default)]
    pub assessments: Vec<Assessment>,
    /// Cross-policy finding priorities (`priorities[]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub priorities: Vec<Priority>,
    /// Bound remediation plans (`remediations[]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediations: Vec<Remediation>,
    /// Generated and verified patches (`patches[]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<Patch>,
    /// Derived repository metrics (`metrics`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Metrics>,
}

/// Complete QLG 1.0 document uniting envelope metadata, facts, judgments, diff payloads, overlays, and extensions.
#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    /// Document header metadata.
    pub header: Header,
    /// Reference to the `base` scan document for `DocKind::Diff`.
    pub base: Option<DocRef>,
    /// Reference to the `head` scan document for `DocKind::Diff`.
    pub head: Option<DocRef>,
    /// Core cryptographic facts.
    pub facts: Facts,
    /// Layered policy verdicts, priorities, remediations, patches, and metrics.
    pub judgments: Judgments,
    /// Whether `base` and `head` are comparable for `DocKind::Diff`.
    pub comparable: Option<bool>,
    /// Reasons why `base` and `head` are not comparable for `DocKind::Diff`.
    pub incomparability_reasons: Vec<String>,
    /// Metric deltas for `DocKind::Diff`.
    pub metrics_delta: Option<MetricsDelta>,
    /// Human or LLM annotations (excluded from canonical digest).
    pub annotations: Vec<Annotation>,
    /// Entity changes for `DocKind::Diff`.
    pub changes: Vec<Change>,
    /// Non-fatal parse, analyzer, and budget diagnostics.
    pub diagnostics: Vec<Diagnostic>,
    /// Scan counts and timings (excluded from canonical digest).
    pub stats: Stats,
    /// Reverse-DNS namespaced vendor extensions.
    pub extensions: BTreeMap<String, serde_json::Value>,
}

impl Document {
    /// Reconstructs the typed [`DiffPayload`] for a `DocKind::Diff` document.
    ///
    /// Returns `Ok(None)` when `self.header.kind != DocKind::Diff` or `base`/`head` are absent.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidDiffSnapshot`] if any usage snapshot inside `self.changes`
    /// fails to parse into [`Usage`].
    pub fn diff(&self) -> Result<Option<DiffPayload>, ModelError> {
        if self.header.kind != DocKind::Diff {
            return Ok(None);
        }
        let (Some(base), Some(head)) = (&self.base, &self.head) else {
            return Ok(None);
        };
        DiffPayload::from_wire_fields(
            base.clone(),
            head.clone(),
            self.comparable,
            self.incomparability_reasons.clone(),
            self.changes.clone(),
            self.metrics_delta.clone(),
        )
        .map(Some)
    }

    /// Stores a [`DiffPayload`] directly on this [`Document`]'s typed diff fields.
    pub fn set_diff(&mut self, payload: DiffPayload) {
        self.base = Some(payload.base_run);
        self.head = Some(payload.head_run);
        self.comparable = Some(payload.comparable);
        self.incomparability_reasons = payload.incomparability_reasons;
        self.metrics_delta = payload.metrics_delta;
        self.changes = payload.changes;
    }

    /// Returns the `base` [`DocRef`] for a `DocKind::Diff` document.
    #[must_use]
    pub const fn base_ref(&self) -> Option<&DocRef> {
        self.base.as_ref()
    }

    /// Returns the `head` [`DocRef`] for a `DocKind::Diff` document.
    #[must_use]
    pub const fn head_ref(&self) -> Option<&DocRef> {
        self.head.as_ref()
    }

    /// Returns the top-level `changes` slice for a `DocKind::Diff` document.
    #[must_use]
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// Returns the top-level `metrics_delta` object for a `DocKind::Diff` document.
    #[must_use]
    pub const fn metrics_delta(&self) -> Option<&MetricsDelta> {
        self.metrics_delta.as_ref()
    }

    /// Applies the excerpt setting at the common output boundary.
    ///
    /// When `include_excerpts` is false (`output.excerpts = false` / `--no-excerpts`), clears
    /// `excerpt` and `excerpt_highlight` on every site before digesting, exporting, or attesting.
    pub fn finalize_excerpts(&mut self, include_excerpts: bool) {
        if !include_excerpts {
            self.strip_excerpts();
        }
    }

    /// Clears `excerpt` and `excerpt_highlight` on every site.
    pub fn strip_excerpts(&mut self) {
        for site in &mut self.facts.sites {
            site.excerpt = None;
            site.excerpt_highlight = None;
        }
    }
}

impl Serialize for Document {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::analysis::check(self).map_err(serde::ser::Error::custom)?;
        let is_diff = self.header.kind == DocKind::Diff;
        let is_assessment = self.header.kind == DocKind::Assessment;

        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("qlg", &self.header.qlg)?;
        map.serialize_entry("type", &self.header.kind)?;
        map.serialize_entry("id", &self.header.id)?;
        map.serialize_entry("created", &self.header.created)?;
        map.serialize_entry("tool", &self.header.tool)?;
        map.serialize_entry("subject", &self.header.subject)?;
        if let Some(scope) = &self.header.scope {
            map.serialize_entry("scope", scope)?;
        }
        if let Some(facts_ref) = &self.header.facts_ref {
            map.serialize_entry("facts_ref", facts_ref)?;
        }
        if is_diff {
            if let Some(base) = &self.base {
                map.serialize_entry("base", base)?;
            }
            if let Some(head) = &self.head {
                map.serialize_entry("head", head)?;
            }
            if let Some(comparable) = self.comparable {
                map.serialize_entry("comparable", &comparable)?;
            }
            if !self.incomparability_reasons.is_empty() {
                map.serialize_entry("incomparability_reasons", &self.incomparability_reasons)?;
            }
        }

        // Assessment overlay and diff documents must omit fact collections when empty.
        if !self.facts.components.is_empty() && !is_assessment && !is_diff {
            map.serialize_entry("components", &self.facts.components)?;
        }
        if !self.facts.assets.is_empty() && !is_assessment && !is_diff {
            map.serialize_entry("assets", &self.facts.assets)?;
        }
        if !self.facts.sites.is_empty() && !is_assessment && !is_diff {
            map.serialize_entry("sites", &self.facts.sites)?;
        }
        if !self.facts.flows.is_empty() && !is_assessment && !is_diff {
            map.serialize_entry("flows", &self.facts.flows)?;
        }
        if !self.facts.evidence.is_empty() && !is_assessment && !is_diff {
            map.serialize_entry("evidence", &self.facts.evidence)?;
        }
        if !is_assessment
            && !is_diff
            && (self.header.kind == DocKind::Scan || !self.facts.usages.is_empty())
        {
            map.serialize_entry("usages", &self.facts.usages)?;
        }

        if is_assessment || !self.judgments.assessments.is_empty() {
            map.serialize_entry("assessments", &self.judgments.assessments)?;
        }
        if !self.judgments.priorities.is_empty() {
            map.serialize_entry("priorities", &self.judgments.priorities)?;
        }
        if !self.judgments.remediations.is_empty() {
            map.serialize_entry("remediations", &self.judgments.remediations)?;
        }
        if !self.judgments.patches.is_empty() {
            map.serialize_entry("patches", &self.judgments.patches)?;
        }
        if let Some(metrics) = &self.judgments.metrics {
            map.serialize_entry("metrics", metrics)?;
        }
        if is_diff {
            if let Some(md) = &self.metrics_delta {
                map.serialize_entry("metrics_delta", md)?;
            }
            map.serialize_entry("changes", &self.changes)?;
        }
        if !self.annotations.is_empty() {
            map.serialize_entry("annotations", &self.annotations)?;
        }
        if !self.diagnostics.is_empty() {
            map.serialize_entry("diagnostics", &self.diagnostics)?;
        }
        map.serialize_entry("stats", &self.stats)?;
        if !self.extensions.is_empty() {
            map.serialize_entry("extensions", &self.extensions)?;
        }
        map.end()
    }
}

#[derive(Deserialize)]
struct RawDocument {
    qlg: FormatVersion,
    #[serde(rename = "type")]
    kind: DocKind,
    id: DocUrn,
    created: Timestamp,
    tool: ToolInfo,
    subject: Subject,
    #[serde(default)]
    scope: Option<Scope>,
    #[serde(default)]
    facts_ref: Option<DocRef>,
    #[serde(default)]
    base: Option<DocRef>,
    #[serde(default)]
    head: Option<DocRef>,
    #[serde(default)]
    components: Vec<Component>,
    #[serde(default)]
    assets: Vec<Asset>,
    #[serde(default)]
    sites: Vec<Site>,
    #[serde(default)]
    flows: Vec<Flow>,
    #[serde(default)]
    evidence: Vec<Evidence>,
    #[serde(default)]
    usages: Vec<Usage>,
    #[serde(default)]
    assessments: Vec<Assessment>,
    #[serde(default)]
    priorities: Vec<Priority>,
    #[serde(default)]
    remediations: Vec<Remediation>,
    #[serde(default)]
    patches: Vec<Patch>,
    #[serde(default)]
    metrics: Option<Metrics>,
    #[serde(default)]
    comparable: Option<bool>,
    #[serde(default)]
    incomparability_reasons: Vec<String>,
    #[serde(default)]
    metrics_delta: Option<MetricsDelta>,
    #[serde(default)]
    annotations: Vec<Annotation>,
    #[serde(default)]
    changes: Vec<Change>,
    #[serde(default)]
    diagnostics: Vec<Diagnostic>,
    #[serde(default)]
    stats: Stats,
    #[serde(default)]
    extensions: BTreeMap<String, serde_json::Value>,
}

impl<'de> Deserialize<'de> for Document {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawDocument::deserialize(deserializer)?;
        let doc = Self {
            header: Header {
                qlg: raw.qlg,
                kind: raw.kind,
                id: raw.id,
                created: raw.created,
                tool: raw.tool,
                subject: raw.subject,
                scope: raw.scope,
                facts_ref: raw.facts_ref,
            },
            base: raw.base,
            head: raw.head,
            facts: Facts {
                components: raw.components,
                assets: raw.assets,
                sites: raw.sites,
                flows: raw.flows,
                evidence: raw.evidence,
                usages: raw.usages,
            },
            judgments: Judgments {
                assessments: raw.assessments,
                priorities: raw.priorities,
                remediations: raw.remediations,
                patches: raw.patches,
                metrics: raw.metrics,
            },
            comparable: raw.comparable,
            incomparability_reasons: raw.incomparability_reasons,
            metrics_delta: raw.metrics_delta,
            annotations: raw.annotations,
            changes: raw.changes,
            diagnostics: raw.diagnostics,
            stats: raw.stats,
            extensions: raw.extensions,
        };
        crate::analysis::check(&doc).map_err(serde::de::Error::custom)?;
        Ok(doc)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Document {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Document")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://qlens.kaoticon.com/schema/qlg/1.0.schema.json",
            "title": "QLG (qlens Graph) 1.0",
            "description": "Normative schema for QLG (QLens Graph) 1.0 documents.",
            "type": "object",
            "required": ["qlg", "type", "id", "created", "tool", "subject"],
            "properties": {
                "qlg": generator.subschema_for::<FormatVersion>(),
                "type": generator.subschema_for::<DocKind>(),
                "id": generator.subschema_for::<DocUrn>(),
                "created": generator.subschema_for::<Timestamp>(),
                "tool": generator.subschema_for::<ToolInfo>(),
                "subject": generator.subschema_for::<Subject>(),
                "scope": generator.subschema_for::<Scope>(),
                "facts_ref": generator.subschema_for::<DocRef>(),
                "base": generator.subschema_for::<DocRef>(),
                "head": generator.subschema_for::<DocRef>(),
                "comparable": { "type": "boolean" },
                "incomparability_reasons": { "type": "array", "items": { "type": "string" } },
                "components": { "type": "array", "items": generator.subschema_for::<Component>() },
                "assets": { "type": "array", "items": generator.subschema_for::<Asset>() },
                "sites": { "type": "array", "items": generator.subschema_for::<Site>() },
                "flows": { "type": "array", "items": generator.subschema_for::<Flow>() },
                "evidence": { "type": "array", "items": generator.subschema_for::<Evidence>() },
                "usages": { "type": "array", "items": generator.subschema_for::<Usage>() },
                "assessments": { "type": "array", "items": generator.subschema_for::<Assessment>() },
                "priorities": { "type": "array", "items": generator.subschema_for::<Priority>() },
                "remediations": { "type": "array", "items": generator.subschema_for::<Remediation>() },
                "patches": { "type": "array", "items": generator.subschema_for::<Patch>() },
                "metrics": generator.subschema_for::<Metrics>(),
                "metrics_delta": generator.subschema_for::<MetricsDelta>(),
                "annotations": { "type": "array", "items": generator.subschema_for::<Annotation>() },
                "changes": { "type": "array", "items": generator.subschema_for::<Change>() },
                "diagnostics": { "type": "array", "items": generator.subschema_for::<Diagnostic>() },
                "stats": generator.subschema_for::<Stats>(),
                "extensions": {
                    "type": "object",
                    "propertyNames": { "pattern": "^[a-z0-9-]+(\\.[a-z0-9-]+)+$" }
                }
            },
            "allOf": [
                {
                    "if": { "properties": { "type": { "const": "scan" } } },
                    "then": { "required": ["scope", "usages"] }
                },
                {
                    "if": { "properties": { "type": { "const": "assessment" } } },
                    "then": {
                        "required": ["facts_ref", "assessments"],
                        "not": {
                            "anyOf": [
                                { "required": ["usages"] },
                                { "required": ["assets"] },
                                { "required": ["sites"] }
                            ]
                        }
                    }
                },
                {
                    "if": { "properties": { "type": { "const": "diff" } } },
                    "then": { "required": ["base", "head", "changes"] }
                }
            ]
        })
    }
}

/// Publishes distinct finding counts by planning outcome. Policy-free usage guidance is excluded.
pub fn record_decision_counts(doc: &mut Document) {
    let Some(metrics) = &mut doc.judgments.metrics else {
        return;
    };
    let mut by_outcome = BTreeMap::new();
    let mut all = BTreeSet::new();
    let mut computed = 0;
    for a in &doc.judgments.assessments {
        if a.verdict.requires_decision() && all.insert(a.id) {
            if let Some(decision) = &a.decision {
                *by_outcome.entry(decision.outcome).or_insert(0u64) += 1;
                computed += 1;
            }
        }
    }
    let guidance: BTreeSet<_> = doc
        .judgments
        .remediations
        .iter()
        .filter(|r| r.origin == Some(RemediationOrigin::UsageGuidance))
        .flat_map(|r| &r.usages)
        .collect();
    metrics.usage_guidance = (!guidance.is_empty()).then_some(UsageGuidanceMetrics {
        usages_with_guidance: guidance.len(),
        inventory_usages: doc.facts.usages.len(),
    });
    metrics.remediation_decisions = (!all.is_empty() || !doc.header.tool.policies.is_empty())
        .then_some(RemediationDecisionMetrics {
            in_scope: all.len(),
            computed,
            by_outcome,
        });
}
