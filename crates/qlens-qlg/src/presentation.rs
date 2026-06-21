// Breadcrumb: crates/qlens-qlg/src/presentation.rs — saved evidence for explain and report projections.
//! Resolve recorded graph relationships into human-readable evidence without consulting a checkout.

use std::collections::{BTreeMap, BTreeSet};

pub use crate::model::Highlight;
use crate::{
    AnyEntityId, Assessment, Asset, Component, Document, Evidence, Flow, KeyAsset, Patch, Priority,
    Remediation, Site, Usage,
};
use qlens_core::{
    AssessmentId, AssetId, ByteSpan, ComponentId, ConfigId, ConfigurationRecord, DetailValue,
    EvidenceId, EvidenceKind, FlowId, FlowRole, FlowStepKind, KeyId, LibId, LibraryRef, Origin,
    PatchId, PriorityId, Range, RemediationId, SiteId, UsageId,
};
use serde::Serialize;

fn display_text(text: &str) -> String {
    if qlens_core::redact::contains_secret(text) {
        qlens_core::redact::redact_excerpt(text, &[])
    } else {
        text.to_owned()
    }
}

/// Capture a matched first-line span only if the saved text can be aligned to the original line.
#[must_use]
pub fn align_excerpt(line: &str, excerpt: &str, range: Range) -> Option<Highlight> {
    let indent = if line == excerpt {
        0
    } else if line.trim() == excerpt {
        line.len() - line.trim_start().len()
    } else {
        return None;
    };
    let offset = |col: u32| {
        line.char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(line.len()))
            .nth(col.checked_sub(1)? as usize)
    };
    let start = offset(range.start.column)?.checked_sub(indent)?;
    let end = if range.end.line == range.start.line {
        offset(range.end.column)?.checked_sub(indent)?
    } else if range.end.line > range.start.line {
        excerpt.len()
    } else {
        return None;
    };
    (start < end && end <= excerpt.len()).then_some(Highlight { start, end })
}

/// A primary or supporting locator from the scanned subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceLocation {
    /// Stable site identifier.
    pub site: SiteId,
    /// Distinct roles this site plays in the requested usage.
    pub roles: Vec<String>,
    /// Supporting evidence items referencing this site for the requested usage.
    pub evidence: Vec<EvidenceId>,
    /// Subject-relative or artifact path as stored in the report.
    pub file: Option<String>,
    /// Genuine one-based scalar coordinates, if recorded.
    pub range: Option<Range>,
    /// Half-open binary offsets, if recorded.
    pub bytes: Option<ByteSpan>,
    /// Recorded enclosing symbol.
    pub symbol: Option<String>,
    /// Saved text after secret redaction.
    pub excerpt: Option<String>,
    /// Distinguishes source, artifact, summary and unavailable records.
    pub kind: &'static str,
    /// Matched expression in the displayed excerpt, when alignment is known.
    pub highlight: Option<Highlight>,
    /// Recorded import source or scanned image/archive digest, when applicable.
    pub provenance: Option<String>,
    /// Recorded VCS revision, when present.
    pub revision: Option<String>,
}

/// Lookups shared across all projections of one immutable document.
pub struct EvidenceIndex<'a> {
    doc: &'a Document,
    sites: BTreeMap<SiteId, &'a Site>,
    usages: BTreeMap<UsageId, &'a Usage>,
    evidence: BTreeMap<EvidenceId, &'a Evidence>,
    flows: BTreeMap<FlowId, &'a Flow>,
    migrations: BTreeMap<UsageId, BTreeSet<SiteId>>,
    summaries: BTreeSet<SiteId>,
}

impl<'a> EvidenceIndex<'a> {
    /// Build lookup tables once, independently of input order.
    #[must_use]
    pub fn new(doc: &'a Document) -> Self {
        let mut migrations = BTreeMap::<_, BTreeSet<_>>::new();
        for rem in &doc.judgments.remediations {
            if let Some(site) = rem.migration_point {
                for id in &rem.usages {
                    migrations.entry(*id).or_default().insert(site);
                }
            }
        }
        let summaries = doc
            .facts
            .evidence
            .iter()
            .filter(|ev| {
                matches!(
                    ev.kind,
                    EvidenceKind::PackageDb
                        | EvidenceKind::Summary
                        | EvidenceKind::BuildInfo
                        | EvidenceKind::BinarySymbol
                        | EvidenceKind::ArtifactParse
                        | EvidenceKind::VersionString
                )
            })
            .filter_map(|ev| ev.site)
            .collect();
        Self {
            doc,
            migrations,
            summaries,
            sites: doc.facts.sites.iter().map(|s| (s.id, s)).collect(),
            usages: doc.facts.usages.iter().map(|u| (u.id, u)).collect(),
            evidence: doc.facts.evidence.iter().map(|e| (e.id, e)).collect(),
            flows: doc.facts.flows.iter().map(|f| (f.id, f)).collect(),
        }
    }

    /// Document supplying the records in this index.
    #[must_use]
    pub fn document(&self) -> &'a Document {
        self.doc
    }

    /// Look up a recorded site.
    #[must_use]
    pub fn site(&self, id: SiteId) -> Option<&'a Site> {
        self.sites.get(&id).copied()
    }

    /// Resolve a configuration and its anchor site in document order.
    #[must_use]
    pub fn configuration(&self, id: &str) -> Option<(&'a Site, &'a ConfigurationRecord)> {
        let cfg_id = ConfigId::parse(id).ok()?;
        self.doc.facts.sites.iter().find_map(|site| {
            site.configurations
                .iter()
                .find(|cfg| cfg.id == cfg_id)
                .map(|cfg| (site, cfg))
        })
    }

    /// Return operations anchored at, calling through or optionally traversing this site.
    pub fn usages_at(
        &self,
        site: SiteId,
        include_via: bool,
    ) -> impl Iterator<Item = &'a Usage> + '_ {
        self.doc.facts.usages.iter().filter(move |u| {
            u.site == site || u.call_sites.contains(&site) || (include_via && u.via.contains(&site))
        })
    }

    /// Look up a usage by its stable identifier.
    #[must_use]
    pub fn usage(&self, id: UsageId) -> Option<&'a Usage> {
        self.usages.get(&id).copied()
    }

    /// Returns the saved qualification for findings specialized to observed caller inputs.
    #[must_use]
    pub fn analysis_scope(&self, usage: &Usage) -> Option<&'static str> {
        usage.evidence.iter().any(|id| self.evidence(*id).is_some_and(|evidence| {
            matches!(evidence.detail.get("analysis_scope"), Some(DetailValue::String(scope)) if scope == "observed_repository_callers")
        })).then_some("Applies to observed repository caller inputs; this finding does not cover all possible public API inputs.")
    }

    /// Look up an evidence item by its stable identifier.
    #[must_use]
    pub fn evidence(&self, id: EvidenceId) -> Option<&'a Evidence> {
        self.evidence.get(&id).copied()
    }

    /// Look up a recorded flow, preserving the order of its steps.
    #[must_use]
    pub fn flow(&self, id: FlowId) -> Option<&'a Flow> {
        self.flows.get(&id).copied()
    }

    fn locator(&self, site: &Site) -> (&'static str, Option<Range>) {
        let r = site.range;
        let placeholder = r.start == r.end && r.start.line == 1 && r.start.column == 1;
        let kind = if site.is_artifact() {
            "artifact"
        } else if self.doc.header.tool.name.starts_with("import:")
            || (placeholder && (self.summaries.contains(&site.id) || site.origin == Origin::Config))
        {
            "summary"
        } else {
            "source"
        };
        (kind, (!(placeholder && kind != "source")).then_some(r))
    }

    /// Resolve one saved site, retaining the ID when its record is unavailable.
    #[must_use]
    pub fn location(&self, id: SiteId) -> EvidenceLocation {
        let mut loc = EvidenceLocation {
            site: id,
            roles: Vec::new(),
            evidence: Vec::new(),
            file: None,
            range: None,
            bytes: None,
            symbol: None,
            excerpt: None,
            kind: "unavailable",
            highlight: None,
            provenance: if self.doc.header.tool.name.starts_with("import:") {
                Some(self.doc.header.tool.name.clone())
            } else if matches!(
                self.doc.header.subject.kind,
                qlens_core::SubjectKind::Image | qlens_core::SubjectKind::Archive
            ) {
                Some(self.doc.header.subject.root_digest.to_string())
            } else {
                None
            },
            revision: self
                .doc
                .header
                .subject
                .vcs
                .as_ref()
                .map(|v| v.revision.clone()),
        };
        if let Some(site) = self.sites.get(&id) {
            loc.file = Some(site.file.to_string());
            loc.bytes = site.bytes;
            loc.symbol = site.symbol.as_deref().map(display_text);
            (loc.kind, loc.range) = self.locator(site);
            loc.excerpt = site
                .excerpt
                .as_ref()
                .map(|s| qlens_core::redact::redact_excerpt(s, &[]));
            if let Some(text) = loc
                .excerpt
                .as_deref()
                .filter(|text| Some(*text) == site.excerpt.as_deref() && loc.kind == "source")
            {
                loc.highlight = site
                    .excerpt_highlight
                    .filter(|h| h.start < h.end && text.get(h.start..h.end).is_some());
            }
        }
        loc
    }

    /// Render the most precise saved locator for a short cross-reference.
    #[must_use]
    pub fn site_label(&self, id: SiteId) -> String {
        let Some(site) = self.sites.get(&id) else {
            return format!("Unavailable site {id}");
        };
        let mut label = site.file.to_string();
        if let Some(r) = self.locator(site).1 {
            label.push_str(&format!(":{}:{}", r.start.line, r.start.column));
        }
        if let Some(b) = site.bytes {
            label.push_str(&format!(" [bytes {}..{}]", b.start, b.end));
        }
        if let Some(s) = &site.symbol {
            label.push_str(&format!(" ({})", display_text(s)));
        }
        label
    }

    /// Label an operation by algorithm and location while callers retain its stable ID.
    #[must_use]
    pub fn usage_label(&self, id: UsageId) -> String {
        self.usages.get(&id).map_or_else(
            || format!("Unavailable usage {id}"),
            |u| {
                format!(
                    "{} · {} · {}",
                    u.operation.as_str(),
                    u.algorithm.known().map_or_else(
                        || "unresolved algorithm".to_owned(),
                        |alg| display_text(&alg.to_string())
                    ),
                    self.site_label(u.site)
                )
            },
        )
    }

    /// Ordered unique data-flow references for an operation and its algorithm, parameters and key.
    /// Explicit usage flows retain their wire order; additional parameter roles use their canonical order.
    #[must_use]
    pub fn flow_ids(usage: &Usage) -> Vec<FlowId> {
        let mut seen = BTreeSet::new();
        usage
            .flows
            .iter()
            .copied()
            .chain(usage.algorithm.flow_refs().iter().copied())
            .chain(
                usage
                    .params
                    .values()
                    .flat_map(|p| p.flow_refs().iter().copied()),
            )
            .chain(usage.key.as_ref().and_then(|key| key.flow))
            .filter(|id| seen.insert(*id))
            .collect()
    }

    /// Resolve and deduplicate a usage's evidence sites, with the operation first.
    #[must_use]
    pub fn locations(&self, usage: &Usage) -> Vec<EvidenceLocation> {
        let mut roles = BTreeMap::<SiteId, BTreeSet<&str>>::new();
        let mut evidence = BTreeMap::<SiteId, BTreeSet<EvidenceId>>::new();
        roles.entry(usage.site).or_default().insert("Operation");
        for id in &usage.via {
            roles.entry(*id).or_default().insert("Call path");
        }
        for id in usage
            .agility
            .migration_point
            .iter()
            .chain(self.migrations.get(&usage.id).into_iter().flatten())
        {
            roles.entry(*id).or_default().insert("Migration point");
        }
        for eid in usage
            .evidence
            .iter()
            .chain(usage.observations.iter().flat_map(|o| &o.evidence))
        {
            if let Some(ev) = self.evidence.get(eid) {
                if let Some(site) = ev.site {
                    let role = if ev.kind == EvidenceKind::ApiMatch
                        && ev.detail.get("algorithm_selection") == Some(&DetailValue::Bool(true))
                    {
                        "Algorithm selection"
                    } else {
                        "Supporting evidence"
                    };
                    roles.entry(site).or_default().insert(role);
                    evidence.entry(site).or_default().insert(*eid);
                }
            }
        }
        let params = usage
            .params
            .values()
            .flat_map(|v| v.flow_refs())
            .collect::<BTreeSet<_>>();
        let algorithms = usage.algorithm.flow_refs();
        let key = usage.key.as_ref().and_then(|k| k.flow);
        for fid in Self::flow_ids(usage) {
            if let Some(flow) = self.flows.get(&fid) {
                for step in &flow.steps {
                    let origin = matches!(
                        step.kind,
                        FlowStepKind::Literal
                            | FlowStepKind::Assign
                            | FlowStepKind::Config
                            | FlowStepKind::Env
                            | FlowStepKind::File
                            | FlowStepKind::Expansion
                    );
                    let set = roles.entry(step.site).or_default();
                    let algorithm_origin = origin && algorithms.contains(&fid);
                    let param_origin = origin && params.contains(&fid);
                    let key_origin = origin && Some(fid) == key;
                    if algorithm_origin {
                        set.insert("Algorithm selection");
                    }
                    if param_origin {
                        set.insert("Parameter source");
                    }
                    if key_origin {
                        set.insert("Key source");
                    }
                    if !(algorithm_origin || param_origin || key_origin) {
                        set.insert("Supporting evidence");
                    }
                }
            }
        }
        let mut records = roles
            .into_iter()
            .map(|(site, roles)| {
                let mut loc = self.location(site);
                loc.roles = roles.into_iter().map(str::to_owned).collect();
                loc.evidence = evidence
                    .remove(&site)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                loc
            })
            .collect::<Vec<_>>();
        records.sort_by(|a, b| {
            (a.site != usage.site, &a.file, a.range, a.bytes, a.site).cmp(&(
                b.site != usage.site,
                &b.file,
                b.range,
                b.bytes,
                b.site,
            ))
        });
        records
    }
}

/// Reusable lookup tables for explanations from one immutable QLG.
pub struct SavedEntities<'a> {
    /// Assessments grouped by subject and ordered by ID.
    pub assessments: BTreeMap<AnyEntityId, BTreeMap<AssessmentId, &'a Assessment>>,
    /// Priorities by assessed usage.
    pub priorities: BTreeMap<UsageId, BTreeMap<PriorityId, &'a Priority>>,
    /// Remediation plans by usage.
    pub usage_plans: BTreeMap<UsageId, BTreeSet<RemediationId>>,
    /// Usages consuming a key or component.
    pub consumers: BTreeMap<AnyEntityId, BTreeSet<UsageId>>,
    /// Recorded wrapper symbols by library.
    pub wrappers: BTreeMap<LibId, &'a str>,
    /// Recorded output destinations by sink site.
    pub destinations: BTreeMap<SiteId, BTreeSet<&'a str>>,
    /// Unique component matching a name or package URL, or None for an ambiguous match.
    pub requirements: BTreeMap<&'a str, Option<ComponentId>>,
    /// Sites, usages, evidence and flows from this document.
    pub index: EvidenceIndex<'a>,
    /// Saved components by ID.
    pub components: BTreeMap<ComponentId, &'a Component>,
    /// Key assets by ID.
    pub keys: BTreeMap<KeyId, &'a KeyAsset>,
    /// Remediation plans by ID.
    pub plans: BTreeMap<RemediationId, &'a Remediation>,
    /// Patch records by ID.
    pub patches: BTreeMap<PatchId, &'a Patch>,
    /// Whether paths were redacted when saving the document.
    pub paths_redacted: bool,
}

impl<'a> SavedEntities<'a> {
    /// Index document entities and their explicit reverse relationships once per report.
    #[must_use]
    pub fn new(doc: &'a Document) -> Self {
        let mut assessments = BTreeMap::<_, BTreeMap<_, _>>::new();
        for a in &doc.judgments.assessments {
            assessments
                .entry(a.subject.clone())
                .or_default()
                .insert(a.id, a);
        }
        let mut priorities = BTreeMap::<_, BTreeMap<_, _>>::new();
        for p in &doc.judgments.priorities {
            priorities.entry(p.subject).or_default().insert(p.id, p);
        }
        let mut usage_plans = BTreeMap::<_, BTreeSet<_>>::new();
        for r in &doc.judgments.remediations {
            for id in &r.usages {
                usage_plans.entry(*id).or_default().insert(r.id);
            }
        }
        let mut consumers = BTreeMap::<_, BTreeSet<_>>::new();
        for u in &doc.facts.usages {
            if let Some(key) = u.key.as_ref().and_then(|k| k.asset) {
                consumers
                    .entry(AnyEntityId::Asset(AssetId::Key(key)))
                    .or_default()
                    .insert(u.id);
            }
            if let Some(LibraryRef::Component(component)) = u.library {
                consumers
                    .entry(AnyEntityId::Component(component))
                    .or_default()
                    .insert(u.id);
            }
        }
        let mut destinations = BTreeMap::<_, BTreeSet<_>>::new();
        for flow in doc
            .facts
            .flows
            .iter()
            .filter(|f| f.role == FlowRole::DataOut)
        {
            for step in flow.steps.iter().filter(|s| s.kind == FlowStepKind::Sink) {
                if let Some(detail) = step.detail.as_deref() {
                    destinations.entry(step.site).or_default().insert(detail);
                }
            }
        }
        let mut requirements = BTreeMap::new();
        for c in &doc.facts.components {
            let purl = c.purl.as_ref().map(|v| v.as_str());
            for name in [
                Some(c.name.as_str()).filter(|s| !s.starts_with("pkg:")),
                purl,
            ]
            .into_iter()
            .flatten()
            {
                requirements
                    .entry(name)
                    .and_modify(|unique| {
                        if *unique != Some(c.id) {
                            *unique = None;
                        }
                    })
                    .or_insert(Some(c.id));
            }
        }
        Self {
            assessments,
            priorities,
            usage_plans,
            consumers,
            destinations,
            requirements,
            wrappers: doc
                .facts
                .assets
                .iter()
                .filter_map(|a| match a {
                    Asset::Library(l) => Some((l.id, l.symbol.as_str())),
                    _ => None,
                })
                .collect(),
            index: EvidenceIndex::new(doc),
            components: doc.facts.components.iter().map(|v| (v.id, v)).collect(),
            keys: doc
                .facts
                .assets
                .iter()
                .filter_map(|v| match v {
                    Asset::Key(k) => Some((k.id, k)),
                    _ => None,
                })
                .collect(),
            plans: doc
                .judgments
                .remediations
                .iter()
                .map(|v| (v.id, v))
                .collect(),
            patches: doc.judgments.patches.iter().map(|v| (v.id, v)).collect(),
            paths_redacted: doc.header.tool.paths_redacted.unwrap_or(false),
        }
    }

    /// Resolve a stable ID without applying a caller's formatting or redaction policy.
    ///
    /// # Errors
    /// Distinguishes malformed IDs from absent records of a recognized kind.
    pub fn lookup(&self, id: &str) -> Result<SavedEntity<'a>, LookupError> {
        use LookupError::{Invalid, Missing};
        match id.split_once(':').map(|(kind, _)| kind) {
            Some("u") => self
                .index
                .usage(UsageId::parse(id).map_err(|_| Invalid)?)
                .map(SavedEntity::Usage)
                .ok_or(Missing("usage")),
            Some("a") => {
                let aid = AssessmentId::parse(id).map_err(|_| Invalid)?;
                self.assessments
                    .values()
                    .find_map(|items| items.get(&aid).copied())
                    .map(SavedEntity::Assessment)
                    .ok_or(Missing("assessment"))
            }
            Some("key") => self
                .keys
                .get(&KeyId::parse(id).map_err(|_| Invalid)?)
                .copied()
                .map(SavedEntity::Key)
                .ok_or(Missing("key")),
            Some("c") => self
                .components
                .get(&ComponentId::parse(id).map_err(|_| Invalid)?)
                .copied()
                .map(SavedEntity::Component)
                .ok_or(Missing("component")),
            Some("r") => self
                .plans
                .get(&RemediationId::parse(id).map_err(|_| Invalid)?)
                .copied()
                .map(SavedEntity::Remediation)
                .ok_or(Missing("remediation")),
            Some("p") => self
                .patches
                .get(&PatchId::parse(id).map_err(|_| Invalid)?)
                .copied()
                .map(SavedEntity::Patch)
                .ok_or(Missing("patch")),
            _ => Err(Invalid),
        }
    }
}

/// A saved record with a dedicated explanation.
#[derive(Debug, Clone, Copy)]
pub enum SavedEntity<'a> {
    /// Recorded operation.
    Usage(&'a Usage),
    /// Policy judgment.
    Assessment(&'a Assessment),
    /// Key asset.
    Key(&'a KeyAsset),
    /// Software component.
    Component(&'a Component),
    /// Suggested change.
    Remediation(&'a Remediation),
    /// Recorded patch.
    Patch(&'a Patch),
}

/// Identifier errors independent of presentation and command exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    /// The identifier has an unsupported type or invalid syntax.
    Invalid,
    /// The named kind is supported but its record is absent.
    Missing(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;
    use qlens_core::Position;

    fn span(start: (u32, u32), end: (u32, u32)) -> Range {
        Range::new(
            Position::new(start.0, start.1).unwrap(),
            Position::new(end.0, end.1).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn align_unicode_tabs_and_repeated_expressions_at_their_recorded_columns() {
        let line = "	  π = h() + h();  ";
        let text = line.trim();
        for (start, end, offset) in [(8, 11, 5), (14, 17, 11)] {
            let h = align_excerpt(line, text, span((3, start), (3, end))).unwrap();
            assert_eq!(&text[h.start..h.end], "h()");
            assert_eq!(h.start, offset);
        }
        assert_eq!(
            align_excerpt(line, text, span((3, 14), (4, 2)))
                .unwrap()
                .end,
            text.len()
        );
        assert_eq!(
            align_excerpt(line, "π = «redacted:key» + h();", span((3, 14), (3, 17))),
            None
        );
        assert_eq!(align_excerpt(line, text, span((3, 35), (3, 39))), None);
    }

    fn test_header(subject_digest: qlens_core::Digest) -> crate::model::Header {
        use crate::model::{
            DocKind, DocUrn, FormatVersion, Header, KbRef, Subject, Timestamp, ToolInfo,
        };
        use qlens_core::{Digest, SubjectKind};

        Header {
            qlg: FormatVersion::v1_0(),
            kind: DocKind::Scan,
            id: DocUrn::new("urn:qlg:scan:01J9ABCDEFGHJKMNPQRSTVWXYZ").unwrap(),
            created: Timestamp::new("2026-06-19T00:00:00Z").unwrap(),
            tool: ToolInfo {
                name: "qlens".to_owned(),
                version: "0.1.0".to_owned(),
                kb: KbRef {
                    version: "1".to_owned(),
                    digest: Digest::blake3_of(b"kb"),
                    provenance: None,
                    extra: BTreeMap::new(),
                },
                policies: Vec::new(),
                config_digest: None,
                paths_redacted: None,
                extra: BTreeMap::new(),
            },
            subject: Subject {
                kind: SubjectKind::Repository,
                name: "app".to_owned(),
                vcs: None,
                image: None,
                parts: Vec::new(),
                root_digest: subject_digest,
                extra: BTreeMap::new(),
            },
            scope: None,
            facts_ref: None,
        }
    }

    #[test]
    fn expansion_flow_step_marks_origin_locations() {
        use std::num::NonZeroU32;

        use crate::model::{Component, Document, Facts};
        use qlens_core::{
            Agility, AgilityBinding, Calg, Classified, ComponentId, ComponentRole, Confidence,
            Digest, Exposure, FlowId, FlowRole, FlowStep, IdInput, Implementation, Operation,
            Origin, Purpose, QuantumStatus, QuantumStatusKind, Reachability, RepoPath, SiteId,
            Tier, UsageId, Value,
        };

        let comp_id = ComponentId::derive_from_identity("app");
        let site_id = SiteId::derive_from_parts(
            &comp_id,
            "config/tls.conf",
            Some("tls_ciphers"),
            &[1u8; 32],
            0,
        );
        let mut flow_in = IdInput::new();
        flow_in.with_field_str("flow").with_field_str("expansion");
        let flow_id = FlowId::derive(&flow_in);
        let usage_id =
            UsageId::derive_from_parts(&site_id, Operation::ProtocolConfig.as_str(), &[], None);
        let doc = Document {
            header: test_header(Digest::blake3_of(b"app")),
            base: None,
            head: None,
            facts: Facts {
                components: vec![Component {
                    id: comp_id,
                    purl: None,
                    name: "app".to_owned(),
                    version: None,
                    role: ComponentRole::Application,
                    scope: None,
                    direct: Some(true),
                    crypto_class: None,
                    pq_capability: None,
                    summary_source: None,
                    algorithm_selection: None,
                    extra: BTreeMap::new(),
                }],
                sites: vec![Site {
                    id: site_id,
                    component: comp_id,
                    file: RepoPath::new("config/tls.conf").unwrap(),
                    range: span((1, 1), (1, 10)),
                    bytes: None,
                    symbol: None,
                    origin: Origin::FirstParty,
                    excerpt: None,
                    excerpt_highlight: None,
                    snippet_hash: None,
                    api_call: None,
                    configurations: Vec::new(),
                    extra: BTreeMap::new(),
                }],
                usages: vec![Usage {
                    id: usage_id,
                    operation: Operation::ProtocolConfig,
                    algorithm: Value::Resolved {
                        value: Calg::from_id("tls").unwrap(),
                        flows: vec![flow_id],
                    },
                    params: BTreeMap::new(),
                    key: None,
                    purpose: Classified {
                        value: Purpose::ConfidentialityInTransit,
                        confidence: Confidence::new(0.9).unwrap(),
                        target: None,
                        alternatives: Vec::new(),
                    },
                    quantum: QuantumStatus {
                        status: QuantumStatusKind::Unknown,
                        effective_bits: None,
                        pq_assumptions: Vec::new(),
                    },
                    classical_bits: None,
                    exposure: Exposure::Unknown,
                    exposure_basis: Vec::new(),
                    contingent: None,
                    agility: Agility {
                        binding: AgilityBinding::Config,
                        blast_radius: NonZeroU32::new(1).unwrap(),
                        migration_point: None,
                    },
                    transition_posture: None,
                    negotiation_floor: None,
                    stored_format: None,
                    reachability: Reachability::Unknown,
                    origin: Origin::FirstParty,
                    implementation: Implementation::Platform,
                    library: None,
                    site: site_id,
                    call_sites: Vec::new(),
                    via: Vec::new(),
                    flows: vec![flow_id],
                    observations: Vec::new(),
                    env_profile: None,
                    condition: None,
                    baseline: None,
                    tier: Tier::Tier1,
                    confidence: Confidence::new(0.9).unwrap(),
                    derivation: Vec::new(),
                    evidence: Vec::new(),
                    extra: BTreeMap::new(),
                }],
                assets: Vec::new(),
                flows: vec![Flow {
                    id: flow_id,
                    role: FlowRole::ParamOrigin,
                    steps: vec![FlowStep {
                        site: site_id,
                        kind: FlowStepKind::Expansion,
                        detail: Some("expanded suite".to_owned()),
                    }],
                    confidence: Confidence::new(0.9).unwrap(),
                    extra: BTreeMap::new(),
                }],
                evidence: Vec::new(),
            },
            judgments: crate::model::Judgments::default(),
            comparable: None,
            incomparability_reasons: Vec::new(),
            metrics_delta: None,
            annotations: Vec::new(),
            changes: Vec::new(),
            diagnostics: Vec::new(),
            stats: crate::model::Stats::default(),
            extensions: BTreeMap::new(),
        };
        let index = EvidenceIndex::new(&doc);
        let locs = index.locations(&doc.facts.usages[0]);
        assert_eq!(locs.len(), 1);
        assert!(locs[0].roles.iter().any(|r| r == "Algorithm selection"));
    }
}
