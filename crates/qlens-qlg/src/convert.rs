// Breadcrumb: crates/qlens-qlg/src/convert.rs — Conversions between FactGraph and QLG 1.0 Documents.
//! Conversions between [`FactGraph`] and QLG 1.0 [`Document`]s.
//!
//! Implements `Document::from_graph`, `Document::from_graph_with_options`,
//! `Document::into_graph`, and canonical ID sorting.

use std::fmt;

use qlens_core::Confidence;
use thiserror::Error;

use crate::check::DanglingRef;
use crate::graph::{FactGraph, GraphError};
use crate::model::{
    Assessment, Asset, Component, Document, Evidence, Facts, Flow, Header, Judgments, Scope, Site,
    Stats, Subject, Usage,
};

/// Errors returned when converting a QLG [`Document`] into a [`FactGraph`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConvertError {
    /// Conflicting duplicate entity ID encountered while inserting into [`FactGraph`].
    #[error(transparent)]
    Graph(#[from] GraphError),

    /// Resulting [`FactGraph`] failed referential integrity verification.
    #[error("QLG document contains dangling reference(s): {0}")]
    DanglingReferences(DanglingList),
}

/// Wrapper formatting a non-empty slice of [`DanglingRef`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DanglingList(pub Vec<DanglingRef>);

impl DanglingList {
    /// Returns the underlying dangling reference slice.
    #[must_use]
    pub fn as_slice(&self) -> &[DanglingRef] {
        &self.0
    }

    /// Returns the number of dangling references.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if no dangling references are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for DanglingList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, d) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(
                f,
                "{:?} `{}` field `{}` -> missing {:?} `{}`",
                d.from_kind, d.from_id, d.field, d.target_kind, d.target_id
            )?;
        }
        Ok(())
    }
}

impl Document {
    /// Builds a canonical QLG [`Document`] from a [`FactGraph`] and envelope [`Header`], retaining
    /// source excerpts (`output.excerpts = true`).
    ///
    /// # Errors
    ///
    /// Returns [`qlens_core::WitnessError`] if any caller-witness evidence detail is malformed.
    pub fn from_graph(graph: &FactGraph, header: Header) -> Result<Self, qlens_core::WitnessError> {
        Self::from_graph_with_options(graph, header, true)
    }

    /// Builds a canonical QLG [`Document`] from a [`FactGraph`] and envelope [`Header`],
    /// optionally stripping `site.excerpt` when `include_excerpts == false` (`output.excerpts`).
    ///
    /// # Errors
    ///
    /// Returns [`qlens_core::WitnessError`] if any caller-witness evidence detail is malformed.
    pub fn from_graph_with_options(
        graph: &FactGraph,
        header: Header,
        include_excerpts: bool,
    ) -> Result<Self, qlens_core::WitnessError> {
        let components: Vec<Component> = graph.components().cloned().collect();
        let assets: Vec<Asset> = graph.assets().cloned().collect();
        let sites: Vec<Site> = graph
            .sites()
            .cloned()
            .map(|mut s| {
                if !include_excerpts {
                    s.excerpt = None;
                    s.excerpt_highlight = None;
                }
                if let Some(ref mut ac) = s.api_call {
                    if let Some(c) = ac.confidence {
                        ac.confidence = Some(normalize_confidence(c));
                    }
                    for obs in &mut ac.observations {
                        obs.confidence = normalize_confidence(obs.confidence);
                    }
                }
                for cfg in &mut s.configurations {
                    if let Some(c) = cfg.confidence {
                        cfg.confidence = Some(normalize_confidence(c));
                    }
                    for obs in &mut cfg.observations {
                        obs.confidence = normalize_confidence(obs.confidence);
                    }
                }
                s
            })
            .collect();
        let flows: Vec<Flow> = graph
            .flows()
            .cloned()
            .map(|mut f| {
                f.confidence = normalize_confidence(f.confidence);
                f
            })
            .collect();
        let evidence: Vec<Evidence> = graph.evidence().cloned().collect();
        let usages: Vec<Usage> = graph
            .usages()
            .cloned()
            .map(|mut u| {
                u.confidence = normalize_confidence(u.confidence);
                u.purpose.confidence = normalize_confidence(u.purpose.confidence);
                for alt in &mut u.purpose.alternatives {
                    alt.confidence = normalize_confidence(alt.confidence);
                }
                for obs in &mut u.observations {
                    obs.confidence = normalize_confidence(obs.confidence);
                }
                u
            })
            .collect();

        let mut doc = Self {
            header,
            base: None,
            head: None,
            facts: Facts {
                components,
                assets,
                sites,
                flows,
                evidence,
                usages,
            },
            judgments: Judgments::default(),
            comparable: None,
            incomparability_reasons: Vec::new(),
            metrics_delta: None,
            annotations: Vec::new(),
            changes: Vec::new(),
            diagnostics: Vec::new(),
            stats: Stats::default(),
            extensions: std::collections::BTreeMap::new(),
        };
        doc.canonicalize()?;
        Ok(doc)
    }

    /// Extracts the immutable fact layer of this QLG [`Document`] into a validated [`FactGraph`].
    ///
    /// # Errors
    ///
    /// Returns [`ConvertError::Graph`] if duplicate conflicting entities exist, or
    /// [`ConvertError::DanglingReferences`] if any fact entity holds a broken reference.
    pub fn into_graph(self) -> Result<FactGraph, ConvertError> {
        let mut graph = FactGraph::new();
        for c in self.facts.components {
            graph.insert_component(c)?;
        }
        for a in self.facts.assets {
            graph.insert_asset(a)?;
        }
        for s in self.facts.sites {
            graph.insert_site(s)?;
        }
        for f in self.facts.flows {
            graph.insert_flow(f)?;
        }
        for e in self.facts.evidence {
            graph.insert_evidence(e)?;
        }
        for u in self.facts.usages {
            graph.insert_usage(u)?;
        }

        let dangling = graph.check_references();
        if !dangling.is_empty() {
            return Err(ConvertError::DanglingReferences(DanglingList(dangling)));
        }
        if let Some(err) = graph.validate_witness_evidence().into_iter().next() {
            return Err(ConvertError::Graph(err));
        }
        Ok(graph)
    }

    /// Sorts every top-level ID-keyed collection by canonical ASCII ID byte order
    /// and normalizes composite subject `parts` order and caller-witness evidence details.
    ///
    /// # Errors
    ///
    /// Returns [`qlens_core::WitnessError`] if any caller-witness evidence detail is malformed.
    pub fn canonicalize(&mut self) -> Result<(), qlens_core::WitnessError> {
        canonicalize_header(&mut self.header);
        self.facts.components.sort_by_key(|a| a.id);
        self.facts.assets.sort_by_key(Asset::id);
        for site in &mut self.facts.sites {
            canonicalize_site(site);
        }
        self.facts.sites.sort_by_key(|a| a.id);
        self.facts.flows.sort_by_key(|a| a.id);
        for ev in &mut self.facts.evidence {
            canonicalize_evidence(ev)?;
        }
        self.facts.evidence.sort_by_key(|a| a.id);
        for usage in &mut self.facts.usages {
            canonicalize_usage(usage);
        }
        self.facts.usages.sort_by_key(|a| a.id);
        self.judgments.assessments.sort_by_key(|a| a.id);
        for assessment in &mut self.judgments.assessments {
            canonicalize_assessment(assessment);
        }
        self.judgments.priorities.sort_by_key(|a| a.id);
        self.judgments.remediations.sort_by_key(|a| a.id);
        self.judgments.patches.sort_by_key(|a| a.id);
        self.annotations.sort_by_key(|a| a.id);
        Ok(())
    }
}

/// Canonicalizes nested fields inside a QLG [`Subject`] in place (`subject.parts` for
/// composite subjects).
pub(crate) fn canonicalize_subject(subject: &mut Subject) {
    if subject.kind == qlens_core::SubjectKind::Composite && !subject.parts.is_empty() {
        let parts = std::mem::take(&mut subject.parts);
        subject.set_parts(parts);
    }
}

/// Canonicalizes nested fields inside a QLG [`Scope`] in place (`scope.api_call_inventory`).
pub(crate) fn canonicalize_scope(scope: &mut Scope) {
    if let Some(ref mut inv) = scope.api_call_inventory {
        inv.entries.sort();
        inv.entries.dedup();
        inv.reasons.sort();
        inv.reasons.dedup();
    }
}

/// Canonicalizes nested fields inside a QLG [`Header`] in place (`subject.parts` and
/// `scope.api_call_inventory`).
pub(crate) fn canonicalize_header(header: &mut Header) {
    canonicalize_subject(&mut header.subject);
    if let Some(ref mut scope) = header.scope {
        canonicalize_scope(scope);
    }
}

/// Canonicalizes nested configuration fields inside a QLG [`Site`] in place.
pub(crate) fn canonicalize_site(site: &mut Site) {
    for cfg in &mut site.configurations {
        let mut seen = std::collections::BTreeSet::new();
        cfg.member_sites.retain(|id| seen.insert(*id));
    }
    site.configurations.sort_by_key(|cfg| cfg.id);
}

/// Canonicalizes caller-witness detail fields inside a QLG [`Evidence`] item in place.
///
/// # Errors
///
/// Returns [`qlens_core::WitnessError`] if the caller-witness detail fields are malformed.
pub(crate) fn canonicalize_evidence(ev: &mut Evidence) -> Result<(), qlens_core::WitnessError> {
    qlens_core::canonicalize_caller_witness_detail(&mut ev.detail)
}

/// Canonicalizes `call_sites` and `evidence` ordering/deduplication inside a QLG [`Usage`] in place.
pub(crate) fn canonicalize_usage(usage: &mut Usage) {
    let mut seen = std::collections::BTreeSet::new();
    usage.call_sites.retain(|id| seen.insert(*id));
    usage.evidence.sort();
    usage.evidence.dedup();
}

/// Canonicalizes `rule_recipes` and `decision` reference lists inside a QLG [`Assessment`] in place.
pub(crate) fn canonicalize_assessment(assessment: &mut Assessment) {
    if let Some(recipes) = &mut assessment.rule_recipes {
        recipes.sort();
        recipes.dedup();
    }
    if let Some(d) = &mut assessment.decision {
        d.source_sites.sort();
        d.source_sites.dedup();
        d.evidence.sort();
        d.evidence.dedup();
        d.patches.sort();
        d.patches.dedup();
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "Confidence values are bounded to [0.0, 1.0] and intentionally narrowed to f32 for canonical precision."
)]
fn normalize_confidence(c: Confidence) -> Confidence {
    Confidence::new(c.emitted() as f32).unwrap_or(c)
}
