// Breadcrumb: crates/qlens-driver/src/explain.rs
//! Typed offline explanation model for saved QLG entities.

use std::collections::BTreeSet;

use qlens_core::{AssetId, ConfigurationRecord, EvidenceId, FlowId, SiteId};
use qlens_qlg::presentation::{EvidenceIndex, EvidenceLocation, SavedEntities, SavedEntity};
use qlens_qlg::{
    Annotation, Assessment, Asset, Component, Document, Evidence, Flow, Patch, Remediation, Site,
    Usage,
};
use serde::Serialize;
use thiserror::Error;

/// Error returned when an entity identifier cannot be found in a saved report.
#[derive(Debug, Error)]
pub enum ExplainError {
    /// No saved record matches the requested identifier.
    #[error("no saved entity {0:?}")]
    NotFound(String),
}

/// Primary entity payload serialized verbatim as the `details` field.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ExplanationDetails {
    /// Cryptographic operation usage record.
    Usage(Box<Usage>),
    /// Policy assessment record.
    Assessment(Box<Assessment>),
    /// Remediation guidance record.
    Remediation(Box<Remediation>),
    /// Software component record.
    Component(Box<Component>),
    /// Recorded patch record.
    Patch(Box<Patch>),
    /// Source or artifact site record.
    Site(Box<Site>),
    /// Configuration record anchored at a site.
    Configuration(Box<ConfigurationRecord>),
    /// Supporting evidence record.
    Evidence(Box<Evidence>),
    /// Dataflow record.
    Flow(Box<Flow>),
    /// Asset record (including tagged key assets).
    Asset(Box<Asset>),
    /// Report annotation record.
    Annotation(Box<Annotation>),
}

/// Operation record paired with its resolved source locations and supporting evidence.
#[derive(Debug, Clone, Serialize)]
pub struct ExplainedOperation {
    /// Operation usage record.
    pub usage: Usage,
    /// Ordered source or artifact locations referencing the usage.
    pub locations: Vec<EvidenceLocation>,
    /// Supporting evidence items resolved from the document.
    pub evidence: Vec<Evidence>,
}

/// Structured explanation of a saved entity and its related records.
#[derive(Debug, Clone, Serialize)]
pub struct Explanation {
    /// Requested entity identifier.
    pub id: String,
    /// Concise human-readable summary of the entity.
    pub explanation: String,
    /// Typed wire payload for the requested entity.
    pub details: ExplanationDetails,
    /// Related operations with resolved locations and evidence.
    pub operations: Vec<ExplainedOperation>,
    /// Policy assessments matching the entity or its related subjects.
    pub assessments: Vec<Assessment>,
    /// Remediation guidance targeting the entity or its related usages.
    pub guidance: Vec<Remediation>,
}

/// Return recorded evidence and judgments for a saved entity. No source files are opened.
///
/// # Errors
/// Returns [`ExplainError::NotFound`] when `id` matches no saved entity.
pub fn explain(doc: &Document, id: &str) -> Result<Explanation, ExplainError> {
    let entities = SavedEntities::new(doc);
    let index: &EvidenceIndex<'_> = &entities.index;
    let mut subjects = BTreeSet::from([id.to_owned()]);
    let mut related = BTreeSet::new();
    let record = |group: &str| format!("Saved {group} record {id}");
    let (summary, details) = match entities.lookup(id) {
        Ok(SavedEntity::Usage(usage)) => {
            related.insert(usage.id);
            (
                index.usage_label(usage.id),
                ExplanationDetails::Usage(Box::new(usage.clone())),
            )
        }
        Ok(SavedEntity::Assessment(item)) => {
            subjects.insert(item.subject.to_canonical_string());
            (
                format!("{} · {}", item.rule, item.verdict.as_str()),
                ExplanationDetails::Assessment(Box::new(item.clone())),
            )
        }
        Ok(SavedEntity::Remediation(item)) => {
            related.extend(item.usages.iter().copied());
            (
                format!("{} · {}", item.recipe, item.strategy),
                ExplanationDetails::Remediation(Box::new(item.clone())),
            )
        }
        Ok(SavedEntity::Component(c)) => (
            record("components"),
            ExplanationDetails::Component(Box::new(c.clone())),
        ),
        Ok(SavedEntity::Patch(p)) => (
            record("patches"),
            ExplanationDetails::Patch(Box::new(p.clone())),
        ),
        // Use the tagged asset wire shape for keys as for all other asset kinds.
        Ok(SavedEntity::Key(_)) | Err(_) => {
            if let Some(site) = SiteId::parse(id).ok().and_then(|sid| index.site(sid)) {
                related.extend(index.usages_at(site.id, false).map(|u| u.id));
                (
                    index.site_label(site.id),
                    ExplanationDetails::Site(Box::new(site.clone())),
                )
            } else if let Some((site, cfg)) = index.configuration(id) {
                subjects.insert(site.id.to_canonical_string());
                related.extend(index.usages_at(site.id, false).map(|u| u.id));
                (
                    index.site_label(site.id),
                    ExplanationDetails::Configuration(Box::new(cfg.clone())),
                )
            } else if let Some(item) = EvidenceId::parse(id)
                .ok()
                .and_then(|eid| index.evidence(eid))
            {
                (
                    record("evidence"),
                    ExplanationDetails::Evidence(Box::new(item.clone())),
                )
            } else if let Some(item) = FlowId::parse(id).ok().and_then(|fid| index.flow(fid)) {
                (
                    record("flows"),
                    ExplanationDetails::Flow(Box::new(item.clone())),
                )
            } else if let Some(item) = AssetId::parse(id)
                .ok()
                .and_then(|aid| doc.facts.assets.iter().find(|asset| asset.id() == aid))
            {
                (
                    record("assets"),
                    ExplanationDetails::Asset(Box::new(item.clone())),
                )
            } else if let Some(item) = doc
                .annotations
                .iter()
                .find(|item| item.id.to_canonical_string() == id)
            {
                (
                    record("annotations"),
                    ExplanationDetails::Annotation(Box::new(item.clone())),
                )
            } else {
                return Err(ExplainError::NotFound(id.to_owned()));
            }
        }
    };
    subjects.extend(related.iter().map(|uid| uid.to_canonical_string()));
    let operations = doc
        .facts
        .usages
        .iter()
        .filter(|usage| subjects.contains(&usage.id.to_canonical_string()))
        .map(|usage| {
            let evidence = usage
                .evidence
                .iter()
                .filter_map(|&e| index.evidence(e).cloned())
                .collect();
            ExplainedOperation {
                usage: usage.clone(),
                locations: index.locations(usage),
                evidence,
            }
        })
        .collect();
    let assessments = doc
        .judgments
        .assessments
        .iter()
        .filter(|a| subjects.contains(&a.subject.to_canonical_string()))
        .cloned()
        .collect();
    let guidance = doc
        .judgments
        .remediations
        .iter()
        .filter(|r| {
            r.usages
                .iter()
                .any(|u| subjects.contains(&u.to_canonical_string()))
        })
        .cloned()
        .collect();
    Ok(Explanation {
        id: id.to_owned(),
        explanation: summary,
        details,
        operations,
        assessments,
        guidance,
    })
}
