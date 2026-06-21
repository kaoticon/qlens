// Breadcrumb: crates/qlens-export/src/sarif.rs — SARIF renderer and schema validation.
//! OASIS SARIF 2.1.0 for policy verdicts and manual guidance.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use jsonschema::Validator;
use qlens_core::{BaselineState, Digest, IdInput, RemediationId, SiteId, UsageId};
use qlens_qlg::presentation::{EvidenceIndex, EvidenceLocation};
use qlens_qlg::{
    Annotation, AnyEntityId, Assessment, CalendarDate, Document, Remediation, Site,
    SuppressionRule, Usage, Verdict,
};
use serde::Serialize;
use serde_json::{json, Map, Value as JsonValue};

use crate::ExportError;

/// Official OASIS SARIF 2.1.0 `$schema` URI.
pub const SARIF_SCHEMA_URI: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// SARIF result property key carrying a normalized algorithm identifier or `calg:` URI.
pub const SARIF_PROP_ALGORITHM: &str = "qlens:algorithm";

/// SARIF result property key carrying a normalized cryptographic operation name.
pub const SARIF_PROP_OPERATION: &str = "qlens:operation";

/// SARIF `partialFingerprints` key carrying the deterministic SHA-256 finding fingerprint.
pub const SARIF_PARTIAL_FINGERPRINT_KEY: &str = "qlensFindingFingerprint/v1";

/// Maximum length of a SARIF `partialFingerprints` value accepted by GitHub Code Scanning.
const MAX_PARTIAL_FINGERPRINT_LEN: usize = 1000;

/// Canonical taxonomy name used when emitted rules carry structured CWE references.
const CWE_TAXONOMY_NAME: &str = "CWE";

/// Official MITRE CWE home URI used on the optional CWE taxonomy component.
const CWE_INFORMATION_URI: &str = "https://cwe.mitre.org/";

const SARIF_SCHEMA_JSON: &str = include_str!("sarif_schema.json");

static SARIF_VALIDATOR: LazyLock<Validator> = LazyLock::new(|| {
    let schema: JsonValue =
        serde_json::from_str(SARIF_SCHEMA_JSON).expect("embedded sarif_schema.json parses cleanly");
    jsonschema::draft7::options()
        .should_validate_formats(true)
        .build(&schema)
        .expect("embedded sarif_schema.json compiles cleanly")
});

/// Policy run scoping mode for SARIF 2.1.0 output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SarifPolicyScope {
    /// Emit a single combined run covering all policies.
    #[default]
    Combined,
    /// Emit one run per policy declared in `tool.policies` or referenced by assessments.
    All,
    /// Emit a single run filtered to the named policy ID.
    Single(String),
}

/// Options governing SARIF 2.1.0 rendering.
#[derive(Debug, Clone, PartialEq)]
pub struct SarifOptions {
    /// Policy run scoping mode (combined single run, one run per policy, or a single named policy).
    pub policy: SarifPolicyScope,
    /// When `false` (default), `Verdict::Acceptable` assessments are omitted so SARIF only reports actionable or reviewable findings.
    pub include_acceptable: bool,
    /// Emit indented pretty JSON (`true`) or compact single-line JSON (`false`).
    pub pretty: bool,
}

impl Default for SarifOptions {
    fn default() -> Self {
        Self {
            policy: SarifPolicyScope::Combined,
            include_acceptable: false,
            pretty: true,
        }
    }
}

/// Additional data for a SARIF log. The renderer owns rule indexing, locations,
/// fingerprints, suppressions, encoding and schema validation.
pub trait SarifDetails {
    /// Return grouped results for a run, or use the standard verdict order with `None`.
    fn grouped_findings<'a>(
        &self,
        doc: &'a Document,
        policy_filter: Option<&str>,
        sites: &BTreeMap<SiteId, &Site>,
    ) -> Option<Vec<SarifFinding<'a>>>;

    /// Add result metadata when emitting one result per assessment.
    fn annotate_verdict(&self, finding: &mut SarifFinding<'_>);

    /// Rule documentation URI, if published.
    fn help_uri(&self, policy: &str, version: &str, rule: &str) -> Option<String>;

    /// Driver documentation URI.
    fn information_uri(&self) -> String;

    /// Additional run properties.
    fn run_properties(&self, doc: &Document) -> Map<String, JsonValue>;

    /// Structured external references (for example CWE IDs or standard citations) associated with a rule.
    fn rule_refs(&self, _policy: &str, _version: &str, _rule: &str) -> Vec<String> {
        Vec::new()
    }
}

/// Source data for one SARIF result before rule indexing.
pub struct SarifFinding<'a> {
    /// Assessment supplying the primary verdict, if any.
    pub assessment: Option<&'a Assessment>,
    /// Assessments grouped into this result for rule and suppression matching.
    pub related: Vec<&'a Assessment>,
    /// Entity used for evidence and location lookups.
    pub subject: AnyEntityId,
    /// Stable identity of the judgment.
    pub fingerprint: String,
    /// Policy verdict.
    pub verdict: Verdict,
    /// Policy identifier.
    pub policy: &'a str,
    /// Policy version.
    pub version: &'a str,
    /// Name of the rule.
    pub rule: &'a str,
    /// Plain text explanation.
    pub message: String,
    /// Optional severity rank in SARIF units.
    pub rank: Option<f64>,
    /// Optional override for the verdict's severity level.
    pub level: Option<&'static str>,
    /// Additional properties.
    pub properties: Map<String, JsonValue>,
    /// Applicable fixes.
    pub fixes: Vec<SarifFix>,
}

impl<'a> SarifFinding<'a> {
    /// Prepare a result from the selected assessment.
    #[must_use]
    pub fn assessed(assess: &'a Assessment) -> Self {
        let msg_text = match (assess.verdict, assess.rationale.as_deref()) {
            (Verdict::NeedsReview, Some(reason)) => {
                format!(
                    "Needs review (rule `{}` not confirmed): {reason}",
                    assess.rule
                )
            }
            (_, Some(reason)) => reason.to_owned(),
            (_, None) => format!(
                "Policy rule `{}` ({}) evaluated `{}` as `{}`",
                assess.rule,
                assess.policy.id,
                assess.subject,
                assess.verdict.as_str()
            ),
        };

        Self {
            assessment: Some(assess),
            related: Vec::new(),
            subject: assess.subject.clone(),
            fingerprint: assess.id.to_canonical_string(),
            verdict: assess.verdict,
            policy: &assess.policy.id,
            version: &assess.policy.version,
            rule: &assess.rule,
            message: msg_text,
            rank: None,
            level: None,
            properties: Map::new(),
            fixes: Vec::new(),
        }
    }
}

/// Metadata collected for a single SARIF `reportingDescriptor` rule entry.
#[derive(Clone)]
struct RuleDescriptorMeta {
    policy_id: String,
    policy_version: String,
    rule_name: String,
    worst_verdict: Verdict,
    exposure: String,
    policy_versions: BTreeSet<String>,
    policy_digests: BTreeSet<String>,
    cwe_ids: BTreeMap<u32, String>,
    refs: BTreeSet<String>,
}

/// Lookup table mapping declared taxonomy and taxon identifiers to their SARIF array indices.
struct TaxonomyIndex {
    taxonomies: Vec<SarifTaxonomy>,
    taxonomy_pos: BTreeMap<String, usize>,
    taxon_pos: BTreeMap<(String, String), usize>,
}

impl TaxonomyIndex {
    /// Builds a [`SarifReportingDescriptorReference`] if `(taxonomy_name, taxon_id)` was emitted.
    fn reference(
        &self,
        taxonomy_name: &str,
        taxon_id: &str,
    ) -> Option<SarifReportingDescriptorReference> {
        let &tax_idx = self.taxonomy_pos.get(taxonomy_name)?;
        let &taxon_idx = self
            .taxon_pos
            .get(&(taxonomy_name.to_owned(), taxon_id.to_owned()))?;
        Some(SarifReportingDescriptorReference {
            id: taxon_id.to_owned(),
            index: taxon_idx,
            tool_component: SarifToolComponentReference {
                name: taxonomy_name.to_owned(),
                index: tax_idx,
            },
        })
    }

    /// Collects deduplicated, index-ordered references for a rule's policy pack taxon and CWE taxa.
    fn references_for_rule(
        &self,
        meta: &RuleDescriptorMeta,
    ) -> Vec<SarifReportingDescriptorReference> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for cwe in meta.cwe_ids.values() {
            if let Some(r) = self.reference(CWE_TAXONOMY_NAME, cwe) {
                if seen.insert((r.tool_component.index, r.index)) {
                    out.push(r);
                }
            }
        }
        if !meta.policy_id.is_empty() && !meta.rule_name.is_empty() {
            if let Some(r) = self.reference(&meta.policy_id, &meta.rule_name) {
                if seen.insert((r.tool_component.index, r.index)) {
                    out.push(r);
                }
            }
        }
        out.sort_by_key(|r| (r.tool_component.index, r.index));
        out
    }
}

/// Intermediate accumulator for building one deterministic [`SarifTaxonomy`] component.
#[derive(Default)]
struct TaxonomyBuilder {
    versions: BTreeSet<String>,
    digests: BTreeSet<String>,
    refs: BTreeSet<String>,
    information_uri: Option<&'static str>,
    short_description: Option<String>,
    taxa_by_id: BTreeMap<String, SarifTaxonDescriptor>,
    cwe_order: BTreeMap<u32, String>,
}

/// Exports a QLG [`Document`] into an OASIS SARIF 2.1.0 JSON string.
///
/// # Errors
///
/// Returns [`ExportError`] if serialization fails or the generated SARIF violates the embedded
/// SARIF 2.1.0 schema.
pub fn to_sarif(doc: &Document, opts: &SarifOptions) -> Result<String, ExportError> {
    to_sarif_with_details(doc, opts, None)
}

/// Render SARIF with optional grouped findings and extra metadata.
///
/// # Errors
///
/// Returns [`ExportError`] if serialization or validation fails.
#[doc(hidden)]
pub fn to_sarif_with_details(
    doc: &Document,
    opts: &SarifOptions,
    details: Option<&dyn SarifDetails>,
) -> Result<String, ExportError> {
    let sites: BTreeMap<SiteId, &Site> = doc.facts.sites.iter().map(|s| (s.id, s)).collect();
    let usages: BTreeMap<UsageId, &Usage> = doc.facts.usages.iter().map(|u| (u.id, u)).collect();
    let mut remediations_by_usage: BTreeMap<UsageId, Vec<&Remediation>> = BTreeMap::new();
    let mut remediations_by_id: BTreeMap<RemediationId, &Remediation> = BTreeMap::new();
    for rem in &doc.judgments.remediations {
        remediations_by_id.insert(rem.id, rem);
        for uid in &rem.usages {
            remediations_by_usage.entry(*uid).or_default().push(rem);
        }
    }

    let run_scopes: Vec<Option<String>> = match &opts.policy {
        SarifPolicyScope::All => {
            let mut ordered_policies = Vec::new();
            let mut seen = BTreeSet::new();
            for pol in &doc.header.tool.policies {
                if seen.insert(pol.id.clone()) {
                    ordered_policies.push(pol.id.clone());
                }
            }
            for assess in &doc.judgments.assessments {
                if seen.insert(assess.policy.id.clone()) {
                    ordered_policies.push(assess.policy.id.clone());
                }
            }
            if ordered_policies.is_empty() {
                vec![None]
            } else {
                ordered_policies.into_iter().map(Some).collect()
            }
        }
        SarifPolicyScope::Single(pol_id) => vec![Some(pol_id.clone())],
        SarifPolicyScope::Combined => vec![None],
    };

    let assessed_assets: BTreeSet<_> = doc
        .judgments
        .assessments
        .iter()
        .filter_map(|a| {
            if let AnyEntityId::Asset(id) = &a.subject {
                Some(id.to_canonical_string())
            } else {
                None
            }
        })
        .collect();
    let mut asset_sites = BTreeMap::new();
    if !assessed_assets.is_empty() {
        let links = crate::occurrences::usages_by_asset(doc);
        for asset in &doc.facts.assets {
            let id = asset.id().to_canonical_string();
            if assessed_assets.contains(&id) {
                let sites = crate::occurrences::asset_sites(
                    asset,
                    links.get(&id).map_or(&[], Vec::as_slice),
                );
                asset_sites.insert(id, sites.into_keys().collect());
            }
        }
    }
    let doc_date = doc.header.created.to_utc_date()?;
    let ctx = SarifExportContext {
        evidence: EvidenceIndex::new(doc),
        asset_sites,
        doc,
        doc_date,
        opts,
        sites: &sites,
        usages: &usages,

        details,
        remediations_by_usage: &remediations_by_usage,
        remediations_by_id: &remediations_by_id,
    };

    let mut runs = Vec::with_capacity(run_scopes.len());
    for policy_filter in &run_scopes {
        runs.push(build_sarif_run(&ctx, policy_filter.as_deref()));
    }

    let sarif_doc = SarifLog {
        schema: SARIF_SCHEMA_URI,
        version: "2.1.0",
        runs,
    };

    let json_text = if opts.pretty {
        serde_json::to_string_pretty(&sarif_doc)?
    } else {
        serde_json::to_string(&sarif_doc)?
    };
    validate_sarif(&json_text)?;
    Ok(json_text)
}

/// Shared lookup tables for building one or more SARIF runs from a QLG [`Document`].
struct SarifExportContext<'a> {
    evidence: EvidenceIndex<'a>,
    asset_sites: BTreeMap<String, Vec<SiteId>>,
    doc: &'a Document,
    doc_date: CalendarDate,
    opts: &'a SarifOptions,
    sites: &'a BTreeMap<SiteId, &'a Site>,
    usages: &'a BTreeMap<UsageId, &'a Usage>,

    details: Option<&'a dyn SarifDetails>,
    remediations_by_usage: &'a BTreeMap<UsageId, Vec<&'a Remediation>>,
    remediations_by_id: &'a BTreeMap<RemediationId, &'a Remediation>,
}

/// Builds a single [`SarifRun`] optionally scoped to `policy_filter`.
fn build_sarif_run(ctx: &SarifExportContext<'_>, policy_filter: Option<&str>) -> SarifRun {
    let doc = ctx.doc;
    let opts = ctx.opts;
    let doc_date = ctx.doc_date;

    let mut rule_meta: BTreeMap<String, RuleDescriptorMeta> = BTreeMap::new();
    let mut results: Vec<SarifResult> = Vec::new();

    let findings = ctx
        .details
        .and_then(|d| d.grouped_findings(doc, policy_filter, ctx.sites))
        .unwrap_or_else(|| {
            let mut filtered_assessments: Vec<&Assessment> = doc
                .judgments
                .assessments
                .iter()
                .filter(|a| {
                    policy_filter.is_none_or(|pol| a.policy.id == pol)
                        && (opts.include_acceptable || !is_passing_verdict(a.verdict))
                })
                .collect();
            filtered_assessments.sort_by(|a, b| {
                let ka = sort_key_for_assessment(a, ctx.usages, ctx.sites);
                let kb = sort_key_for_assessment(b, ctx.usages, ctx.sites);
                ka.cmp(&kb)
            });

            filtered_assessments
                .into_iter()
                .map(|assess| {
                    let mut finding = SarifFinding::assessed(assess);
                    if let Some(details) = ctx.details {
                        details.annotate_verdict(&mut finding);
                    }
                    finding
                })
                .collect()
        });
    let policy_digests: BTreeMap<&str, String> = doc
        .header
        .tool
        .policies
        .iter()
        .map(|p| (p.id.as_str(), p.digest.to_string()))
        .collect();
    for finding in &findings {
        let exposure_str = match finding.subject {
            AnyEntityId::Usage(uid) => ctx.usages.get(&uid).map_or("none", |u| u.exposure.as_str()),
            _ => "none",
        };
        for assess in &finding.related {
            register_rule_meta(
                &mut rule_meta,
                &assess.policy.id,
                &assess.policy.version,
                &assess.rule,
                assess.verdict,
                exposure_str,
                Some(assess),
                &policy_digests,
                ctx.details,
            );
        }
        register_rule_meta(
            &mut rule_meta,
            finding.policy,
            finding.version,
            finding.rule,
            finding.verdict,
            exposure_str,
            finding.assessment,
            &policy_digests,
            ctx.details,
        );
    }
    let taxonomy_index = build_taxonomies(&rule_meta, ctx.details);
    let (driver_rules, rule_indices) =
        finalize_driver_rules(&rule_meta, &taxonomy_index, ctx.details);
    for finding in findings {
        let full_rule_id = format_policy_rule_id(finding.policy, finding.rule);
        let rule_index = rule_indices[&full_rule_id];
        let suppressions = build_sarif_suppressions_for_subject(
            doc,
            doc_date,
            &finding.subject,
            &finding.related,
            finding.assessment,
        );
        results.push(build_sarif_result(
            ctx,
            finding,
            &full_rule_id,
            rule_index,
            suppressions,
            &rule_meta,
            &taxonomy_index,
        ));
    }
    finish_sarif_run(
        doc,
        policy_filter,
        driver_rules,
        taxonomy_index.taxonomies,
        results,
        ctx.details,
    )
}

/// Returns `true` when `verdict` is a passing or non-applicable verdict (`Acceptable`, `BestPractice`, `NotApplicable`).
#[doc(hidden)]
#[must_use]
pub const fn is_passing_verdict(verdict: Verdict) -> bool {
    verdict.gate_rank() == 0
}

/// Formats a policy ID and rule name as `<policy>/<rule>`.
#[must_use]
pub fn format_policy_rule_id(policy_id: &str, rule: &str) -> String {
    let prefix = format!("{policy_id}/");
    if rule.starts_with(&prefix) {
        rule.to_owned()
    } else {
        format!("{policy_id}/{rule}")
    }
}

/// Parses a strict `CWE-<positive integer>` token (case-insensitive prefix) without free-text matching.
fn parse_cwe_id(raw: &str) -> Option<(u32, String)> {
    let trimmed = raw.trim();
    let rest = if trimmed.len() > 4 && trimmed[..4].eq_ignore_ascii_case("cwe-") {
        &trimmed[4..]
    } else {
        return None;
    };
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num: u32 = rest.parse().ok().filter(|&n| n > 0)?;
    Some((num, format!("CWE-{num}")))
}

/// Extracts structured `cwe` and `refs` strings from an [`Assessment`] and [`SarifDetails`].
fn collect_rule_references(
    policy: &str,
    version: &str,
    rule: &str,
    assessment: Option<&Assessment>,
    details: Option<&dyn SarifDetails>,
) -> (BTreeMap<u32, String>, BTreeSet<String>) {
    let mut cwe_ids = BTreeMap::new();
    let mut refs = BTreeSet::new();
    if let Some(assess) = assessment {
        for s in &assess.cwe {
            if let Some((num, canonical)) = parse_cwe_id(s) {
                cwe_ids.insert(num, canonical);
            }
        }
    }
    let mut ingest = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || qlens_core::redact::contains_secret(trimmed) {
            return;
        }
        if let Some((num, canonical)) = parse_cwe_id(trimmed) {
            cwe_ids.insert(num, canonical);
        } else {
            refs.insert(trimmed.to_owned());
        }
    };
    if let Some(assess) = assessment {
        for s in &assess.refs {
            ingest(s);
        }
    }
    if let Some(d) = details {
        for r in d.rule_refs(policy, version, rule) {
            ingest(&r);
        }
    }
    (cwe_ids, refs)
}

/// Inserts or updates a rule's highest severity and accumulates policy/CWE taxonomy metadata.
#[expect(
    clippy::too_many_arguments,
    reason = "Rule registration helper receives policy, version, verdict, exposure, assessment, digest map, and optional details directly."
)]
fn register_rule_meta(
    rule_meta: &mut BTreeMap<String, RuleDescriptorMeta>,
    policy: &str,
    version: &str,
    rule: &str,
    verdict: Verdict,
    exposure: &str,
    assessment: Option<&Assessment>,
    policy_digests: &BTreeMap<&str, String>,
    details: Option<&dyn SarifDetails>,
) {
    let full_rule_id = format_policy_rule_id(policy, rule);
    let (cwe_ids, refs) = collect_rule_references(policy, version, rule, assessment, details);
    let digest = assessment
        .map(|a| a.policy.digest.to_string())
        .or_else(|| policy_digests.get(policy).cloned());
    let meta = rule_meta
        .entry(full_rule_id)
        .and_modify(|existing| {
            if verdict.gate_rank() > existing.worst_verdict.gate_rank() {
                existing.worst_verdict = verdict;
                existing.exposure = exposure.to_owned();
            }
        })
        .or_insert_with(|| RuleDescriptorMeta {
            policy_id: policy.to_owned(),
            policy_version: version.to_owned(),
            rule_name: rule.to_owned(),
            worst_verdict: verdict,
            exposure: exposure.to_owned(),
            policy_versions: BTreeSet::new(),
            policy_digests: BTreeSet::new(),
            cwe_ids: BTreeMap::new(),
            refs: BTreeSet::new(),
        });
    if !version.is_empty() {
        meta.policy_versions.insert(version.to_owned());
    }
    if let Some(d) = digest {
        meta.policy_digests.insert(d);
    }
    meta.cwe_ids.extend(cwe_ids);
    meta.refs.extend(refs);
}

/// Builds deterministic OASIS SARIF 2.1.0 `taxonomies[]` strictly from emitted rule metadata.
fn build_taxonomies(
    rule_meta: &BTreeMap<String, RuleDescriptorMeta>,
    details: Option<&dyn SarifDetails>,
) -> TaxonomyIndex {
    let mut builders: BTreeMap<String, TaxonomyBuilder> = BTreeMap::new();
    for meta in rule_meta.values() {
        if !meta.policy_id.is_empty() && !meta.rule_name.is_empty() {
            let entry = builders
                .entry(meta.policy_id.clone())
                .or_insert_with(|| TaxonomyBuilder {
                    short_description: Some(format!("Policy pack `{}`", meta.policy_id)),
                    ..TaxonomyBuilder::default()
                });
            entry.versions.extend(meta.policy_versions.iter().cloned());
            entry.digests.extend(meta.policy_digests.iter().cloned());
            entry.refs.extend(meta.refs.iter().cloned());
            entry
                .taxa_by_id
                .entry(meta.rule_name.clone())
                .or_insert_with(|| SarifTaxonDescriptor {
                    id: meta.rule_name.clone(),
                    name: meta.rule_name.clone(),
                    short_description: SarifMultiformatMessage {
                        text: format!(
                            "Policy rule `{}` in pack `{}`",
                            meta.rule_name, meta.policy_id
                        ),
                    },
                    help_uri: details.and_then(|d| {
                        d.help_uri(&meta.policy_id, &meta.policy_version, &meta.rule_name)
                    }),
                });
        }
        if !meta.cwe_ids.is_empty() {
            let cwe_entry = builders
                .entry(CWE_TAXONOMY_NAME.to_owned())
                .or_insert_with(|| TaxonomyBuilder {
                    information_uri: Some(CWE_INFORMATION_URI),
                    short_description: Some(
                        "Common Weakness Enumeration references present on emitted rules"
                            .to_owned(),
                    ),
                    ..TaxonomyBuilder::default()
                });
            for (&num, canonical) in &meta.cwe_ids {
                cwe_entry.cwe_order.insert(num, canonical.clone());
                cwe_entry
                    .taxa_by_id
                    .entry(canonical.clone())
                    .or_insert_with(|| SarifTaxonDescriptor {
                        id: canonical.clone(),
                        name: canonical.clone(),
                        short_description: SarifMultiformatMessage {
                            text: format!("Common Weakness Enumeration {canonical}"),
                        },
                        help_uri: Some(format!(
                            "https://cwe.mitre.org/data/definitions/{num}.html"
                        )),
                    });
            }
        }
    }

    let mut taxonomies = Vec::with_capacity(builders.len());
    let mut taxonomy_pos = BTreeMap::new();
    let mut taxon_pos = BTreeMap::new();
    for (tax_idx, (name, mut builder)) in builders.into_iter().enumerate() {
        taxonomy_pos.insert(name.clone(), tax_idx);
        let mut taxa = Vec::with_capacity(builder.taxa_by_id.len());
        if !builder.cwe_order.is_empty() {
            for canonical in builder.cwe_order.into_values() {
                if let Some(desc) = builder.taxa_by_id.remove(&canonical) {
                    taxon_pos.insert((name.clone(), desc.id.clone()), taxa.len());
                    taxa.push(desc);
                }
            }
        }
        for (_, desc) in builder.taxa_by_id {
            taxon_pos.insert((name.clone(), desc.id.clone()), taxa.len());
            taxa.push(desc);
        }
        let version = (builder.versions.len() == 1)
            .then(|| builder.versions.iter().next().cloned())
            .flatten();
        let mut props = Map::new();
        if builder.versions.len() > 1 {
            props.insert("policyVersions".to_owned(), json!(builder.versions));
        }
        if builder.digests.len() == 1 {
            if let Some(d) = builder.digests.iter().next() {
                props.insert("policyDigest".to_owned(), json!(d));
            }
        } else if builder.digests.len() > 1 {
            props.insert("policyDigests".to_owned(), json!(builder.digests));
        }
        if !builder.refs.is_empty() {
            props.insert("refs".to_owned(), json!(builder.refs));
        }
        taxonomies.push(SarifTaxonomy {
            name,
            version,
            information_uri: builder.information_uri,
            short_description: builder
                .short_description
                .map(|text| SarifMultiformatMessage { text }),
            taxa,
            properties: (!props.is_empty()).then_some(JsonValue::Object(props)),
        });
    }
    TaxonomyIndex {
        taxonomies,
        taxonomy_pos,
        taxon_pos,
    }
}

/// Converts the sorted `rule_meta` map into the `tool.driver.rules` vector and an `id -> index` lookup map.
fn finalize_driver_rules(
    rule_meta: &BTreeMap<String, RuleDescriptorMeta>,
    taxonomy_index: &TaxonomyIndex,
    details: Option<&dyn SarifDetails>,
) -> (Vec<SarifReportingDescriptor>, BTreeMap<String, usize>) {
    let mut rule_indices = BTreeMap::new();
    let mut driver_rules = Vec::with_capacity(rule_meta.len());
    for (idx, (full_rule_id, meta)) in rule_meta.iter().enumerate() {
        rule_indices.insert(full_rule_id.clone(), idx);
        let relationships = taxonomy_index
            .references_for_rule(meta)
            .into_iter()
            .map(|target| SarifReportingDescriptorRelationship {
                target,
                kinds: vec!["relevant"],
            })
            .collect();
        driver_rules.push(SarifReportingDescriptor {
            id: full_rule_id.clone(),
            name: meta.rule_name.clone(),
            short_description: SarifMultiformatMessage {
                text: format!(
                    "qlens policy rule `{}` ({})",
                    meta.rule_name, meta.policy_id
                ),
            },
            help_uri: details
                .and_then(|d| d.help_uri(&meta.policy_id, &meta.policy_version, &meta.rule_name)),
            default_configuration: SarifReportingConfiguration {
                level: level_from_verdict(meta.worst_verdict),
            },
            relationships,
            properties: json!({
                "tags": ["cryptography", "pqc", meta.exposure],
            }),
        });
    }
    (driver_rules, rule_indices)
}

/// Wraps `driver_rules`, `taxonomies`, and `results` into a [`SarifRun`] with document metadata properties.
fn finish_sarif_run(
    doc: &Document,
    policy_filter: Option<&str>,
    driver_rules: Vec<SarifReportingDescriptor>,
    taxonomies: Vec<SarifTaxonomy>,
    results: Vec<SarifResult>,
    details: Option<&dyn SarifDetails>,
) -> SarifRun {
    let mut run_props = Map::new();
    run_props.insert("qlgDocumentId".to_owned(), json!(doc.header.id.as_str()));
    run_props.insert("subjectName".to_owned(), json!(doc.header.subject.name));
    run_props.insert(
        "subjectRootDigest".to_owned(),
        json!(doc.header.subject.root_digest),
    );
    if let Some(vcs) = &doc.header.subject.vcs {
        run_props.insert("subjectRevision".to_owned(), json!(vcs.revision));
    }
    run_props.insert(
        "subjectKind".to_owned(),
        json!(doc.header.subject.kind.as_str()),
    );
    if let Some(pol_id) = policy_filter {
        run_props.insert("policyId".to_owned(), json!(pol_id));
    }
    let subject_parts = doc.header.subject.parts();
    if !subject_parts.is_empty() {
        let parts_json: Vec<JsonValue> = subject_parts
            .iter()
            .map(|p| {
                json!({
                    "kind": p.kind.as_str(),
                    "name": p.name,
                    "rootDigest": p.root_digest.to_string(),
                })
            })
            .collect();
        run_props.insert("subjectParts".to_owned(), JsonValue::Array(parts_json));
    }
    run_props.insert(
        "kbDigest".to_owned(),
        json!(doc.header.tool.kb.digest.to_string()),
    );

    if let Some(d) = details {
        run_props.extend(d.run_properties(doc));
    }
    SarifRun {
        column_kind: "unicodeCodePoints",
        tool: SarifTool {
            driver: SarifToolComponent {
                name: doc.header.tool.name.clone(),
                version: doc.header.tool.version.clone(),
                semantic_version: doc.header.tool.version.clone(),

                information_uri: details.map(SarifDetails::information_uri),
                rules: driver_rules,
            },
        },
        taxonomies,
        results,
        properties: JsonValue::Object(run_props),
    }
}

/// Validates a SARIF 2.1.0 JSON string against the embedded OASIS SARIF 2.1.0 schema.
///
/// # Errors
///
/// Returns [`ExportError::Json`] if `sarif_json` cannot be parsed as JSON or
/// [`ExportError::SchemaValidation`] if any schema rule fails.
pub fn validate_sarif(sarif_json: &str) -> Result<(), ExportError> {
    let val: JsonValue = serde_json::from_str(sarif_json)?;
    let errors: Vec<String> = SARIF_VALIDATOR
        .iter_errors(&val)
        .map(|err| format!("{}: {err}", err.instance_path()))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ExportError::SchemaValidation(
            crate::SchemaValidationError::new(errors),
        ))
    }
}

/// Computes a deterministic sort tuple for an [`Assessment`] record.
fn sort_key_for_assessment<'a>(
    assess: &'a Assessment,
    usages: &'a BTreeMap<UsageId, &'a Usage>,
    sites: &'a BTreeMap<SiteId, &'a Site>,
) -> (String, &'a str, u32, u32, u64, String) {
    let site = resolve_primary_site(&assess.subject, usages, sites);
    let (file, line, col, byte_off) = site.map_or(("", 0, 0, 0), |s| {
        (
            s.file.as_str(),
            s.range.start.line,
            s.range.start.column,
            s.bytes.map_or(0, |b| b.start),
        )
    });
    (
        format_policy_rule_id(&assess.policy.id, &assess.rule),
        file,
        line,
        col,
        byte_off,
        assess.id.to_canonical_string(),
    )
}

/// Collect active subject suppressions for any rule in the finding.
fn build_sarif_suppressions_for_subject(
    doc: &Document,
    doc_date: CalendarDate,
    target: &AnyEntityId,
    non_passing: &[&Assessment],
    primary_assess: Option<&Assessment>,
) -> Vec<SarifSuppression> {
    let mut out = Vec::new();
    for supp in doc
        .annotations
        .iter()
        .filter_map(Annotation::as_suppression)
    {
        if !supp.is_active_for_subject(doc_date, target) {
            continue;
        }
        let matches_rule = if !non_passing.is_empty() {
            non_passing
                .iter()
                .any(|a| supp.is_active_for_assessment(doc_date, a))
        } else if let Some(assess) = primary_assess {
            supp.is_active_for_assessment(doc_date, assess)
        } else {
            supp.rule == SuppressionRule::Any
        };
        if matches_rule {
            out.push(SarifSuppression {
                kind: "external",
                justification: Some(supp.justification.to_owned()),
            });
        }
    }
    out
}

/// Resolves the [`Remediation`] records applicable to a usage and optional assessment.
fn resolve_remediations_for_result<'a>(
    ctx: &SarifExportContext<'a>,
    usage_id: Option<UsageId>,
    assess: Option<&Assessment>,
) -> Vec<&'a Remediation> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(a) = assess {
        for rid in &a.remediation {
            if seen.insert(*rid) {
                if let Some(rem) = ctx.remediations_by_id.get(rid) {
                    out.push(*rem);
                }
            }
        }
    }
    if let Some(uid) = usage_id.filter(|_| assess.is_none()) {
        if let Some(rems) = ctx.remediations_by_usage.get(&uid) {
            for rem in rems {
                if seen.insert(rem.id) {
                    out.push(*rem);
                }
            }
        }
    }
    out
}

/// Formats one or more [`Remediation`] records into `message.markdown` containing recipe `steps`, `safety`, and `prerequisites`.
fn format_remediation_markdown(rems: &[&Remediation], extended: bool) -> Option<String> {
    let suffix = if extended { ":" } else { "" };
    if rems.is_empty() {
        return None;
    }
    let mut blocks = Vec::with_capacity(rems.len());
    for rem in rems {
        let mut lines = Vec::new();
        lines.push(format!(
            "**Remediation `{}`** (`{}` / `{}`, safety: `{}`)",
            rem.id,
            rem.recipe,
            rem.strategy,
            rem.safety.as_str()
        ));
        if !rem.steps.is_empty() {
            lines.push(format!("**Steps{suffix}**"));
            for (idx, step) in rem.steps.iter().enumerate() {
                lines.push(format!("{}. {step}", idx + 1));
            }
        }
        if !rem.prerequisites.is_empty() {
            let prereqs: Vec<String> = rem
                .prerequisites
                .iter()
                .map(|p| match p.upgrade {
                    Some(up) => format!("`{} {}` ({})", p.component, p.required, up.as_str()),
                    None => format!("`{} {}`", p.component, p.required),
                })
                .collect();
            lines.push(format!("**Prerequisites{suffix}** {}", prereqs.join(", ")));
        } else {
            lines.push(format!("**Prerequisites{suffix}** none"));
        }
        blocks.push(lines.join("\n"));
    }
    Some(blocks.join("\n\n"))
}

/// Normalizes a repository-relative URI path for deterministic cross-platform fingerprinting.
fn normalize_sarif_uri(raw: &str) -> String {
    raw.replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Computes a shift-stable SHA-256 finding fingerprint over rule ID, normalized URI, site/entity
/// identity, and operation.
///
/// Omits line/column/byte coordinates and algorithm identifiers so line shifts and algorithm
/// updates preserve finding identity. When a finding lacks a physical region or targets a
/// binary/container artifact, `entity_identity` disambiguates distinct entries on the same file
/// (for example, keystore bags, keys, or certificates) without incorporating volatile scan URNs,
/// timestamps, assessment/priority IDs, or host-specific paths.
fn compute_finding_fingerprint(
    rule_id: &str,
    normalized_uri: &str,
    primary_identity: &str,
    finding_key: &str,
    entity_identity: Option<&FindingEntityIdentity<'_>>,
) -> String {
    let mut input = IdInput::new();
    input
        .with_field_str(SARIF_PARTIAL_FINGERPRINT_KEY)
        .with_field_str(rule_id)
        .with_field_str(normalized_uri)
        .with_field_str(primary_identity)
        .with_field_str(finding_key);
    if let Some(identity) = entity_identity {
        input
            .with_field_str(&identity.entity_id)
            .with_field_opt_str(identity.site_id.as_deref())
            .with_field_opt_str(identity.symbol);
    }
    let digest = Digest::sha256_of(input.as_bytes()).to_canonical_string();
    debug_assert!(digest.len() <= MAX_PARTIAL_FINGERPRINT_LEN);
    digest
}

/// Stable entity and logical-location identity appended when a finding lacks a source region or targets an artifact.
struct FindingEntityIdentity<'a> {
    entity_id: String,
    site_id: Option<String>,
    symbol: Option<&'a str>,
}

/// Formats a deterministic `<kind>:<id>` identifier for a QLG subject entity.
fn subject_entity_id(subject: &AnyEntityId) -> String {
    match subject {
        AnyEntityId::Usage(id) => format!("usage:{}", id.to_canonical_string()),
        AnyEntityId::Site(id) => format!("site:{}", id.to_canonical_string()),
        AnyEntityId::Config(id) => format!("config:{}", id.to_canonical_string()),
        AnyEntityId::Asset(id) => format!("asset:{}", id.to_canonical_string()),
        AnyEntityId::Component(id) => format!("component:{}", id.to_canonical_string()),
        AnyEntityId::Series(id) => format!("series:{}", id.to_canonical_string()),
    }
}

/// Derives the shift-stable operation or entity key included in `qlensFindingFingerprint/v1`.
fn finding_fingerprint_key(
    subject: &AnyEntityId,
    usage_opt: Option<&Usage>,
    primary_site: Option<&Site>,
) -> String {
    if let Some(u) = usage_opt {
        return format!("operation:{}", u.operation.as_str());
    }
    match subject {
        AnyEntityId::Site(_) => primary_site
            .and_then(|s| s.configurations.first())
            .map_or_else(
                || "site".to_owned(),
                |cfg| {
                    format!(
                        "configuration:{}:{}",
                        cfg.disposition.as_str(),
                        cfg.operation.map_or("", |op| op.as_str())
                    )
                },
            ),
        AnyEntityId::Config(id) => format!("config:{}", id.to_canonical_string()),
        AnyEntityId::Asset(id) => format!("asset:{}", id.to_canonical_string()),
        AnyEntityId::Component(id) => format!("component:{}", id.to_canonical_string()),
        AnyEntityId::Series(id) => format!("series:{}", id.to_canonical_string()),
        AnyEntityId::Usage(id) => format!("usage:{}", id.to_canonical_string()),
    }
}

/// Collects deduplicated, index-ordered `result.taxa[]` references for the primary and related rules.
fn collect_result_taxa(
    full_rule_id: &str,
    related: &[&Assessment],
    rule_meta: &BTreeMap<String, RuleDescriptorMeta>,
    taxonomy_index: &TaxonomyIndex,
) -> Vec<SarifReportingDescriptorReference> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut push_rule = |rid: &str| {
        if let Some(meta) = rule_meta.get(rid) {
            for r in taxonomy_index.references_for_rule(meta) {
                if seen.insert((r.tool_component.index, r.index)) {
                    out.push(r);
                }
            }
        }
    };
    push_rule(full_rule_id);
    for assess in related {
        push_rule(&format_policy_rule_id(&assess.policy.id, &assess.rule));
    }
    out.sort_by_key(|r| (r.tool_component.index, r.index));
    out
}

/// Build evidence, suppressions and metadata for one result.
fn build_sarif_result(
    ctx: &SarifExportContext<'_>,
    finding: SarifFinding<'_>,
    full_rule_id: &str,
    rule_index: usize,
    suppressions: Vec<SarifSuppression>,
    rule_meta: &BTreeMap<String, RuleDescriptorMeta>,
    taxonomy_index: &TaxonomyIndex,
) -> SarifResult {
    let usage_id_opt = match finding.subject {
        AnyEntityId::Usage(uid) => Some(uid),
        _ => None,
    };
    let usage_opt = usage_id_opt.and_then(|uid| ctx.usages.get(&uid).copied());

    let primary_site = resolve_primary_site(&finding.subject, ctx.usages, ctx.sites);
    let (locations, related_locations) = result_locations(ctx, usage_opt, &finding.subject);

    let code_flows = usage_opt
        .map(|u| build_code_flows(u, &ctx.evidence))
        .unwrap_or_default();

    let kind = sarif_kind_from_verdict(finding.verdict);
    // Per OASIS SARIF 2.1.0 §3.27.10, `level` applies only when `kind == "fail"`.
    let level = (kind == "fail").then(|| {
        finding
            .level
            .unwrap_or_else(|| level_from_verdict(finding.verdict))
    });
    let remediations = resolve_remediations_for_result(ctx, usage_id_opt, finding.assessment);
    let msg_markdown = format_remediation_markdown(&remediations, ctx.details.is_some());

    let mut fingerprints = BTreeMap::new();
    fingerprints.insert("qlens/v1".to_owned(), finding.fingerprint);

    let mut partial_fingerprints = BTreeMap::new();
    if let Some(ps) = primary_site {
        if let Some(ref sh) = ps.snippet_hash {
            partial_fingerprints.insert("primaryLocationLineHash".to_owned(), sh.to_string());
        }
    }
    if let Some(u) = usage_opt {
        partial_fingerprints.insert("qlens/usage/v1".to_owned(), u.id.to_canonical_string());
    }
    let normalized_uri = primary_site
        .map(|ps| normalize_sarif_uri(ps.file.as_str()))
        .or_else(|| {
            locations
                .first()
                .and_then(|l| l.physical_location.as_ref())
                .map(|pl| normalize_sarif_uri(&pl.artifact_location.uri))
        })
        .unwrap_or_default();
    let has_region = locations
        .first()
        .and_then(|l| l.physical_location.as_ref())
        .is_some_and(|pl| pl.region.is_some());
    let is_artifact = primary_site.is_some_and(Site::is_artifact);
    let primary_identity = primary_site.map_or_else(
        || subject_entity_id(&finding.subject),
        |ps| ps.id.to_canonical_string(),
    );
    let entity_identity = (!has_region || is_artifact).then(|| FindingEntityIdentity {
        entity_id: subject_entity_id(&finding.subject),
        site_id: primary_site.map(|ps| ps.id.to_canonical_string()),
        symbol: primary_site.and_then(|ps| ps.symbol.as_deref()),
    });
    let finding_key = finding_fingerprint_key(&finding.subject, usage_opt, primary_site);
    partial_fingerprints.insert(
        SARIF_PARTIAL_FINGERPRINT_KEY.to_owned(),
        compute_finding_fingerprint(
            full_rule_id,
            &normalized_uri,
            &primary_identity,
            &finding_key,
            entity_identity.as_ref(),
        ),
    );
    let taxa = collect_result_taxa(full_rule_id, &finding.related, rule_meta, taxonomy_index);

    let baseline_state = usage_opt.and_then(|u| u.baseline).map(sarif_baseline_state);

    let mut props = finding.properties;
    if let Some(assess) = finding.assessment {
        props.insert(
            "assessmentId".to_owned(),
            json!(assess.id.to_canonical_string()),
        );
        props.insert("policyId".to_owned(), json!(assess.policy.id));
        props.insert("policyVersion".to_owned(), json!(assess.policy.version));
        if let Some(ref dl) = assess.deadline {
            props.insert("deadline".to_owned(), json!(dl.as_str()));
        }
        if finding.verdict == Verdict::NeedsReview {
            if let Some(reason) = &assess.rationale {
                props.insert("reviewReason".to_owned(), json!(reason));
            }
        }
    }
    props.insert("subjectId".to_owned(), json!(finding.subject.to_string()));
    if usage_opt.is_some() {
        props.insert("subjectKind".to_owned(), json!("operation"));
    } else if matches!(finding.subject, AnyEntityId::Site(_)) {
        populate_configuration_props(&mut props, primary_site);
    }
    props.insert("verdict".to_owned(), json!(finding.verdict.as_str()));
    populate_usage_props(&mut props, usage_opt);

    if ctx.details.is_some() {
        props.remove(SARIF_PROP_OPERATION);
        props.remove(SARIF_PROP_ALGORITHM);
    }
    SarifResult {
        rule_id: full_rule_id.to_owned(),
        rule_index,
        kind,
        level,

        rank: finding.rank,
        fixes: finding.fixes,
        baseline_state,
        message: SarifMessage {
            text: finding.message,
            markdown: msg_markdown,
        },
        locations,
        related_locations,
        code_flows,
        suppressions,
        fingerprints,
        partial_fingerprints,
        taxa,
        properties: JsonValue::Object(props),
    }
}

/// Inserts incomplete configuration metadata into `props` when `site_opt` carries a configuration record.
fn populate_configuration_props(props: &mut Map<String, JsonValue>, site_opt: Option<&Site>) {
    props.insert("subjectKind".to_owned(), json!("configuration"));
    if let Some(cfg) = site_opt.and_then(|s| s.configurations.first()) {
        props.insert("configurationId".to_owned(), json!(cfg.id));
        props.insert("disposition".to_owned(), json!(cfg.disposition.as_str()));
        if let Some(op) = cfg.operation {
            props.insert(SARIF_PROP_OPERATION.to_owned(), json!(op.as_str()));
            props.insert("operation".to_owned(), json!(op.as_str()));
        }
        if let Some(calg) = cfg.algorithm.as_ref().and_then(|v| v.known()) {
            props.insert(SARIF_PROP_ALGORITHM.to_owned(), json!(calg.to_canonical()));
            props.insert("algorithm".to_owned(), json!(calg.to_canonical()));
        }
        let obs_ids: BTreeSet<&str> = cfg.observations.iter().map(|o| o.id.as_str()).collect();
        if !obs_ids.is_empty() {
            props.insert("observations".to_owned(), json!(obs_ids));
        }
    }
}

/// Inserts usage metadata into `props`.
fn populate_usage_props(props: &mut Map<String, JsonValue>, usage_opt: Option<&Usage>) {
    if let Some(u) = usage_opt {
        props.insert(SARIF_PROP_OPERATION.to_owned(), json!(u.operation.as_str()));
        props.insert("operation".to_owned(), json!(u.operation.as_str()));
        props.insert("exposure".to_owned(), json!(u.exposure.as_str()));
        props.insert("confidence".to_owned(), json!(u.confidence.get()));
        if let Some(calg) = u.algorithm.known() {
            props.insert(SARIF_PROP_ALGORITHM.to_owned(), json!(calg.to_canonical()));
            props.insert("algorithm".to_owned(), json!(calg.to_canonical()));
        }
        let obs_ids: BTreeSet<&str> = u.observations.iter().map(|o| o.id.as_str()).collect();
        if !obs_ids.is_empty() {
            props.insert("observations".to_owned(), json!(obs_ids));
        }
    }
}

/// Maps a QLG [`BaselineState`] to a SARIF 2.1.0 `baselineState` string.
const fn sarif_baseline_state(state: BaselineState) -> &'static str {
    match state {
        BaselineState::New => "new",
        BaselineState::Unchanged => "unchanged",
        BaselineState::Changed => "updated",
    }
}

/// Builds SARIF `codeFlows` entries from a [`Usage`]'s referenced data flows.
fn build_code_flows(usage: &Usage, evidence: &EvidenceIndex<'_>) -> Vec<SarifCodeFlow> {
    let mut out = Vec::new();
    for fid in EvidenceIndex::flow_ids(usage) {
        let Some(flow) = evidence.flow(fid) else {
            continue;
        };
        let mut thread_locs = Vec::new();
        for (idx, step) in flow.steps.iter().enumerate() {
            let loc = evidence.location(step.site);
            let detail = loc
                .excerpt
                .as_ref()
                .and(step.detail.as_ref())
                .map(|d| qlens_core::redact::redact_excerpt(d, &[]));
            let location = evidence_to_sarif_location(
                &loc,
                None,
                detail.as_deref().unwrap_or(step.kind.as_str()),
            );
            thread_locs.push(SarifThreadFlowLocation {
                location,
                execution_order: idx + 1,
                importance: if idx == 0 || idx + 1 == flow.steps.len() {
                    "essential"
                } else {
                    "important"
                },
            });
        }
        if !thread_locs.is_empty() {
            out.push(SarifCodeFlow {
                message: Some(SarifMessage {
                    text: format!("{} flow", flow.role.as_str()),
                    markdown: None,
                }),
                thread_flows: vec![SarifThreadFlow {
                    id: flow.id.to_canonical_string(),
                    locations: thread_locs,
                }],
            });
        }
    }
    out
}

/// Resolves the primary [`Site`] associated with a polymorphic [`AnyEntityId`].
fn resolve_primary_site<'a>(
    subject: &AnyEntityId,
    usages: &BTreeMap<UsageId, &'a Usage>,
    sites: &BTreeMap<SiteId, &'a Site>,
) -> Option<&'a Site> {
    match *subject {
        AnyEntityId::Usage(uid) => usages.get(&uid).and_then(|u| sites.get(&u.site).copied()),
        AnyEntityId::Site(sid) => sites.get(&sid).copied(),
        AnyEntityId::Asset(_)
        | AnyEntityId::Component(_)
        | AnyEntityId::Config(_)
        | AnyEntityId::Series(_) => None,
    }
}

/// Keep the operation primary and preserve the identity of a distinct migration location.
fn result_locations(
    ctx: &SarifExportContext<'_>,
    usage: Option<&Usage>,
    subject: &AnyEntityId,
) -> (Vec<SarifLocation>, Vec<SarifLocation>) {
    let locations = match (usage, subject) {
        (Some(usage), _) => {
            let mut locs = ctx.evidence.locations(usage);
            for &cs_id in &usage.call_sites {
                if cs_id == usage.site {
                    continue;
                }
                let call_role = ctx
                    .sites
                    .get(&cs_id)
                    .and_then(|s| s.api_call.as_ref())
                    .map_or_else(
                        || "Contributing API call".to_owned(),
                        |api| {
                            let callee = api.resolution.callee().unwrap_or("unresolved");
                            format!("API call ({}: {callee})", api.role.as_str())
                        },
                    );
                if let Some(existing) = locs.iter_mut().find(|l| l.site == cs_id) {
                    if !existing.roles.contains(&call_role) {
                        existing.roles.push(call_role);
                    }
                } else {
                    let mut loc = ctx.evidence.location(cs_id);
                    loc.roles.push(call_role);
                    locs.push(loc);
                }
            }
            locs
        }
        (None, AnyEntityId::Site(site)) => {
            let mut primary_loc = ctx.evidence.location(*site);
            if let Some(site_rec) = ctx.sites.get(site) {
                if let Some(cfg) = site_rec.configurations.first() {
                    primary_loc.roles.push(format!(
                        "Incomplete configuration ({})",
                        cfg.disposition.as_str()
                    ));
                } else if let Some(api) = &site_rec.api_call {
                    primary_loc
                        .roles
                        .push(format!("API call ({})", api.role.as_str()));
                }
            }
            let mut locs = vec![primary_loc];
            if let Some(site_rec) = ctx.sites.get(site) {
                for cfg in &site_rec.configurations {
                    for &member_id in &cfg.member_sites {
                        if locs.iter().any(|l| l.site == member_id) {
                            continue;
                        }
                        let mut loc = ctx.evidence.location(member_id);
                        let member_role = ctx
                            .sites
                            .get(&member_id)
                            .and_then(|s| s.api_call.as_ref())
                            .map_or_else(
                                || "Configuration member call".to_owned(),
                                |api| {
                                    let callee = api.resolution.callee().unwrap_or("unresolved");
                                    format!("Configuration call ({}: {callee})", api.role.as_str())
                                },
                            );
                        loc.roles.push(member_role);
                        locs.push(loc);
                    }
                }
            }
            locs
        }
        (None, AnyEntityId::Asset(asset)) => ctx
            .asset_sites
            .get(&asset.to_canonical_string())
            .into_iter()
            .flatten()
            .map(|site| {
                let mut loc = ctx.evidence.location(*site);
                loc.roles.push("Asset occurrence".to_owned());
                loc
            })
            .collect(),
        _ => return (Vec::new(), Vec::new()),
    };
    let mut primary = Vec::new();
    let mut related = Vec::new();
    let mut migration_id_available = true;
    let mut next_id = 1;
    for (position, loc) in locations.iter().enumerate() {
        let roles = loc.roles.join(", ");
        if position == 0 {
            primary.push(evidence_to_sarif_location(loc, None, &roles));
            continue;
        }
        let id = if migration_id_available && loc.roles.iter().any(|r| r == "Migration point") {
            migration_id_available = false;
            0
        } else {
            let id = next_id;
            next_id += 1;
            id
        };
        related.push(evidence_to_sarif_location(loc, Some(id), &roles));
    }
    (primary, related)
}

/// Preserve source and artifact coordinates independently. Whole-line text belongs in the
/// context region; the precise region carries a snippet only when its alignment is known.
fn evidence_to_sarif_location(
    loc: &EvidenceLocation,
    id: Option<i64>,
    role: &str,
) -> SarifLocation {
    let mut message = role.to_owned();
    if let Some(provenance) = &loc.provenance {
        message.push_str(&format!(" — Provenance: {provenance}"));
    }
    if loc.file.is_none() {
        message.push_str(&format!(" — Unavailable site {}", loc.site));
    }
    let mut region = SarifRegion::default();
    if let Some(range) = loc.range {
        region.start_line = Some(range.start.line);
        region.start_column = Some(range.start.column);
        region.end_line = Some(range.end.line);
        region.end_column = Some(range.end.column);
    }
    if let Some(span) = loc.bytes {
        region.byte_offset = Some(span.start);
        region.byte_length = Some(span.len());
    }
    let mut context_region = None;
    if let Some(text) = &loc.excerpt {
        match (loc.kind, loc.range) {
            ("source", Some(range)) if range.start.line == range.end.line => {
                if let Some((span, matched)) = loc
                    .highlight
                    .as_ref()
                    .and_then(|h| text.get(h.start..h.end).map(|matched| (h, matched)))
                {
                    region.snippet = Some(SarifArtifactContent {
                        text: matched.to_owned(),
                    });
                    let prefix = &text[..span.start];
                    let start_column = u32::try_from(prefix.chars().count())
                        .ok()
                        .and_then(|width| range.start.column.checked_sub(width))
                        .filter(|column| *column > 0);
                    if let Some(start) = start_column {
                        context_region = Some(SarifRegion {
                            start_line: Some(range.start.line),
                            end_line: Some(range.start.line),
                            start_column: Some(start),
                            end_column: u32::try_from(text.chars().count())
                                .ok()
                                .and_then(|width| start.checked_add(width)),
                            snippet: Some(SarifArtifactContent { text: text.clone() }),
                            ..SarifRegion::default()
                        });
                    }
                } else {
                    message.push_str(&format!(" — Captured excerpt: {text}"));
                }
            }
            ("source", _) => {
                message.push_str(&format!(" — Captured line: {text}"));
            }
            _ => {
                message.push_str(&format!(" — Evidence summary: {text}"));
            }
        }
    }
    SarifLocation {
        id,
        physical_location: loc.file.as_ref().map(|file| SarifPhysicalLocation {
            artifact_location: SarifArtifactLocation { uri: file.clone() },
            region: (loc.range.is_some() || loc.bytes.is_some()).then_some(region),
            context_region,
        }),
        logical_locations: loc
            .symbol
            .iter()
            .map(|symbol| SarifLogicalLocation {
                name: symbol.clone(),
                fully_qualified_name: symbol.clone(),
            })
            .collect(),
        message: (!message.is_empty()).then_some(SarifMessage {
            text: message,
            markdown: None,
        }),
    }
}

/// Maps a QLG [`Verdict`] directly to a SARIF severity level.
///
/// Non-failure verdicts (including [`Verdict::NeedsReview`]) map to `"none"` per OASIS SARIF
/// 2.1.0 §3.27.10.
const fn level_from_verdict(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Disallowed | Verdict::NonCompliant => "error",
        Verdict::Deprecated => "warning",
        Verdict::NeedsReview
        | Verdict::Acceptable
        | Verdict::BestPractice
        | Verdict::NotApplicable => "none",
    }
}

/// Maps a QLG [`Verdict`] to a SARIF result `kind` (`fail`, `review`, `pass`, `notApplicable`).
const fn sarif_kind_from_verdict(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Disallowed | Verdict::NonCompliant | Verdict::Deprecated => "fail",
        Verdict::NeedsReview => "review",
        Verdict::Acceptable | Verdict::BestPractice => "pass",
        Verdict::NotApplicable => "notApplicable",
    }
}

impl SarifFix {
    /// Group text edits by artifact, omitting empty changes.
    #[must_use]
    pub fn from_edits(description: String, edits: &[qlens_qlg::TextEdit]) -> Option<Self> {
        let mut edits_by_file: BTreeMap<String, Vec<SarifReplacement>> = BTreeMap::new();
        for edit in edits {
            edits_by_file
                .entry(edit.file.as_str().to_owned())
                .or_default()
                .push(SarifReplacement {
                    deleted_region: SarifRegion {
                        start_line: Some(edit.range.start.line),
                        start_column: Some(edit.range.start.column),
                        end_line: Some(edit.range.end.line),
                        end_column: Some(edit.range.end.column),
                        byte_offset: None,
                        byte_length: None,
                        snippet: None,
                    },
                    inserted_content: Some(SarifArtifactContent {
                        text: edit.replacement.clone(),
                    }),
                });
        }
        if edits_by_file.is_empty() {
            return None;
        }
        let artifact_changes = edits_by_file
            .into_iter()
            .map(|(uri, replacements)| SarifArtifactChange {
                artifact_location: SarifArtifactLocation { uri },
                replacements,
            })
            .collect();

        Some(Self {
            description: Some(SarifMessage {
                text: description,
                markdown: None,
            }),
            artifact_changes,
        })
    }
}

/// Top-level SARIF 2.1.0 log envelope.
#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

/// Single SARIF analysis run.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun {
    column_kind: &'static str,
    tool: SarifTool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    taxonomies: Vec<SarifTaxonomy>,
    results: Vec<SarifResult>,
    properties: JsonValue,
}

/// SARIF taxonomy `toolComponent` declared in `runs[].taxonomies`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifTaxonomy {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    information_uri: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    short_description: Option<SarifMultiformatMessage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    taxa: Vec<SarifTaxonDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<JsonValue>,
}

/// SARIF taxon descriptor inside `taxonomy.taxa[]`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifTaxonDescriptor {
    id: String,
    name: String,
    short_description: SarifMultiformatMessage,
    #[serde(skip_serializing_if = "Option::is_none")]
    help_uri: Option<String>,
}

/// SARIF `reportingDescriptorRelationship` linking a rule to a taxonomy entry.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifReportingDescriptorRelationship {
    target: SarifReportingDescriptorReference,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    kinds: Vec<&'static str>,
}

/// SARIF `reportingDescriptorReference` pointing into a declared taxonomy.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifReportingDescriptorReference {
    id: String,
    index: usize,
    tool_component: SarifToolComponentReference,
}

/// SARIF `toolComponentReference` identifying a declared taxonomy by name and index.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifToolComponentReference {
    name: String,
    index: usize,
}

/// SARIF tool wrapper.
#[derive(Serialize)]
struct SarifTool {
    driver: SarifToolComponent,
}

/// SARIF tool driver component.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifToolComponent {
    name: String,
    version: String,
    semantic_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    information_uri: Option<String>,
    rules: Vec<SarifReportingDescriptor>,
}

/// SARIF rule descriptor (`reportingDescriptor`).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifReportingDescriptor {
    id: String,
    name: String,
    short_description: SarifMultiformatMessage,
    #[serde(skip_serializing_if = "Option::is_none")]
    help_uri: Option<String>,
    default_configuration: SarifReportingConfiguration,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    relationships: Vec<SarifReportingDescriptorRelationship>,
    properties: JsonValue,
}

/// SARIF multiformat message string.
#[derive(Serialize)]
struct SarifMultiformatMessage {
    text: String,
}

/// SARIF default reporting configuration.
#[derive(Serialize)]
struct SarifReportingConfiguration {
    level: &'static str,
}

/// SARIF finding result.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    rule_index: usize,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rank: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_state: Option<&'static str>,
    message: SarifMessage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<SarifLocation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related_locations: Vec<SarifLocation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    code_flows: Vec<SarifCodeFlow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fixes: Vec<SarifFix>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    suppressions: Vec<SarifSuppression>,
    fingerprints: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    partial_fingerprints: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    taxa: Vec<SarifReportingDescriptorReference>,
    properties: JsonValue,
}

/// SARIF 2.1.0 native suppression record (`result.suppressions[]`).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifSuppression {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    justification: Option<String>,
}

/// SARIF fix entry constructed from a set of text edits.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifFix {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<SarifMessage>,
    artifact_changes: Vec<SarifArtifactChange>,
}

/// SARIF per-file edit set inside a [`SarifFix`].
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactChange {
    artifact_location: SarifArtifactLocation,
    replacements: Vec<SarifReplacement>,
}

/// SARIF region replacement inside a [`SarifArtifactChange`].
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifReplacement {
    deleted_region: SarifRegion,
    #[serde(skip_serializing_if = "Option::is_none")]
    inserted_content: Option<SarifArtifactContent>,
}

/// SARIF plain text and optional Markdown message.
#[derive(Serialize)]
struct SarifMessage {
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    markdown: Option<String>,
}

/// SARIF location record.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    physical_location: Option<SarifPhysicalLocation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    logical_locations: Vec<SarifLogicalLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<SarifMessage>,
}

/// SARIF physical file and region location.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    context_region: Option<SarifRegion>,
}

/// SARIF artifact URI wrapper.
#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

/// SARIF 1-based source region (with optional 0-based byte offset/length for binary sites).
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    #[serde(skip_serializing_if = "Option::is_none")]
    start_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    byte_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<SarifArtifactContent>,
}

/// SARIF snippet text container.
#[derive(Serialize)]
struct SarifArtifactContent {
    text: String,
}

/// SARIF logical symbol location.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLogicalLocation {
    name: String,
    fully_qualified_name: String,
}

/// SARIF code flow container.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifCodeFlow {
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<SarifMessage>,
    thread_flows: Vec<SarifThreadFlow>,
}

/// SARIF single thread flow path.
#[derive(Serialize)]
struct SarifThreadFlow {
    id: String,
    locations: Vec<SarifThreadFlowLocation>,
}

/// SARIF single step along a thread flow path.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifThreadFlowLocation {
    location: SarifLocation,
    execution_order: usize,
    importance: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{test_document, test_suppression};

    #[test]
    fn sarif_emits_only_active_suppressions_using_utc_calendar_date() {
        let active = test_suppression(
            "active",
            Some("baseline/legacy-mode"),
            Some("2026-06-16"),
            "Active suppression covering rule until cutoff",
        );
        let expired_by_utc = test_suppression(
            "expired-utc",
            Some("*"),
            Some("2026-06-15"),
            "Expired once timestamp converts to UTC date",
        );
        let doc = test_document(
            "2026-06-15T23:30:00-05:00",
            None,
            vec![active, expired_by_utc],
        );
        let out = to_sarif(&doc, &SarifOptions::default()).unwrap();
        let val: JsonValue = serde_json::from_str(&out).unwrap();
        let supps = val["runs"][0]["results"][0]["suppressions"]
            .as_array()
            .unwrap();
        assert_eq!(supps.len(), 1);
        assert_eq!(
            supps[0]["justification"],
            "Active suppression covering rule until cutoff"
        );
    }

    #[test]
    fn sarif_schema_validates_suppressions_and_labels_needs_review_results() {
        let mut doc = test_document("2026-06-15T12:00:00Z", None, Vec::new());
        doc.judgments.assessments[0].verdict = Verdict::NeedsReview;
        doc.judgments.assessments[0].rationale =
            Some("Unresolved evidence for u.algorithm".to_owned());
        let out = to_sarif(&doc, &SarifOptions::default()).unwrap();
        let val: JsonValue = serde_json::from_str(&out).unwrap();
        let result = &val["runs"][0]["results"][0];
        assert_eq!(result["kind"], "review");
        assert!(result.get("level").is_none());
        assert_eq!(
            result["message"]["text"],
            "Needs review (rule `legacy-mode` not confirmed): Unresolved evidence for u.algorithm"
        );
        assert_eq!(result["properties"]["verdict"], "needs_review");
        assert_eq!(
            result["properties"]["reviewReason"],
            "Unresolved evidence for u.algorithm"
        );

        let valid_supp = json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "scanner" } },
                "results": [{
                    "message": { "text": "review" },
                    "suppressions": [{
                        "kind": "external",
                        "status": "accepted",
                        "guid": "123e4567-e89b-12d3-a456-426614174000",
                        "justification": "Reviewed exception"
                    }]
                }]
            }]
        });
        assert!(validate_sarif(&valid_supp.to_string()).is_ok());

        let invalid_guid = json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "scanner" } },
                "results": [{
                    "message": { "text": "review" },
                    "suppressions": [{
                        "kind": "external",
                        "guid": "not-a-guid"
                    }]
                }]
            }]
        });
        assert!(validate_sarif(&invalid_guid.to_string()).is_err());
    }

    #[test]
    fn partial_fingerprints_are_stable_across_scan_ids_timestamps_and_assessment_ids() {
        let mut doc_a = test_document("2026-06-15T12:00:00Z", None, Vec::new());
        let mut doc_b = test_document("2027-01-20T23:59:59Z", None, Vec::new());
        doc_b.header.id =
            qlens_qlg::DocUrn::new("urn:qlg:scan:01HTEST9999999999999999999").unwrap();
        let mut other_assess = qlens_core::IdInput::new();
        other_assess.with_field_str("different-assessment-id");
        doc_b.judgments.assessments[0].id = qlens_core::AssessmentId::derive(&other_assess);

        let val_a: JsonValue =
            serde_json::from_str(&to_sarif(&doc_a, &SarifOptions::default()).unwrap()).unwrap();
        let val_b: JsonValue =
            serde_json::from_str(&to_sarif(&doc_b, &SarifOptions::default()).unwrap()).unwrap();

        let fp_a = val_a["runs"][0]["results"][0]["partialFingerprints"]
            [SARIF_PARTIAL_FINGERPRINT_KEY]
            .as_str()
            .expect("deterministic partialFingerprint present");
        let fp_b = val_b["runs"][0]["results"][0]["partialFingerprints"]
            [SARIF_PARTIAL_FINGERPRINT_KEY]
            .as_str()
            .expect("deterministic partialFingerprint present");
        assert_eq!(fp_a, fp_b);
        assert!(fp_a.starts_with("sha256:"));
        assert_eq!(fp_a.len(), "sha256:".len() + 64);
        assert!(fp_a.len() <= MAX_PARTIAL_FINGERPRINT_LEN);

        // Inserting lines above a finding shifts its range without changing its fingerprint.
        doc_a.facts.sites[0].range = qlens_core::Range::new(
            qlens_core::Position::new(42, 7).unwrap(),
            qlens_core::Position::new(42, 16).unwrap(),
        )
        .unwrap();
        let val_moved: JsonValue =
            serde_json::from_str(&to_sarif(&doc_a, &SarifOptions::default()).unwrap()).unwrap();
        let fp_moved = val_moved["runs"][0]["results"][0]["partialFingerprints"]
            [SARIF_PARTIAL_FINGERPRINT_KEY]
            .as_str()
            .unwrap();
        assert_eq!(fp_a, fp_moved);
        assert!(fp_moved.len() <= MAX_PARTIAL_FINGERPRINT_LEN);

        // Every partialFingerprints entry stays a string within GitHub Code Scanning's 1000-char limit.
        for (k, v) in val_moved["runs"][0]["results"][0]["partialFingerprints"]
            .as_object()
            .unwrap()
        {
            let s = v.as_str().unwrap_or_else(|| panic!("{k} must be string"));
            assert!(s.len() <= MAX_PARTIAL_FINGERPRINT_LEN);
        }
    }

    #[test]
    fn taxonomies_and_taxa_reflect_only_emitted_policy_and_cwe_metadata() {
        // Without CWE metadata, only the emitted policy pack taxonomy is present (no fabricated CWEs).
        let doc_no_cwe = test_document("2026-06-15T12:00:00Z", None, Vec::new());
        let out_no_cwe = to_sarif(&doc_no_cwe, &SarifOptions::default()).unwrap();
        validate_sarif(&out_no_cwe).unwrap();
        let val_no_cwe: JsonValue = serde_json::from_str(&out_no_cwe).unwrap();
        let taxes_no_cwe = val_no_cwe["runs"][0]["taxonomies"].as_array().unwrap();
        assert_eq!(taxes_no_cwe.len(), 1);
        assert_eq!(taxes_no_cwe[0]["name"], "baseline");
        assert_eq!(taxes_no_cwe[0]["version"], "1.0.0");
        assert_eq!(taxes_no_cwe[0]["taxa"][0]["id"], "legacy-mode");

        // When all assessments are passing and omitted, taxonomies are omitted completely.
        let mut doc_empty = test_document("2026-06-15T12:00:00Z", None, Vec::new());
        doc_empty.judgments.assessments[0].verdict = Verdict::Acceptable;
        let out_empty = to_sarif(&doc_empty, &SarifOptions::default()).unwrap();
        validate_sarif(&out_empty).unwrap();
        let val_empty: JsonValue = serde_json::from_str(&out_empty).unwrap();
        assert!(val_empty["runs"][0].get("taxonomies").is_none());

        // Structured CWE and non-CWE refs on Assessment produce deterministic CWE + pack taxonomies.
        let mut doc_cwe = test_document("2026-06-15T12:00:00Z", None, Vec::new());
        doc_cwe.judgments.assessments[0].cwe = vec![
            "cwe-0327".to_owned(),
            "CWE-0".to_owned(),
            "not-a-cwe".to_owned(),
        ];
        doc_cwe.judgments.assessments[0].refs = vec![
            "RFC 7465".to_owned(),
            "CWE-328".to_owned(),
            "CWE-327".to_owned(),
            String::new(),
        ];
        let out_cwe = to_sarif(&doc_cwe, &SarifOptions::default()).unwrap();
        validate_sarif(&out_cwe).unwrap();
        let val_cwe: JsonValue = serde_json::from_str(&out_cwe).unwrap();
        let run = &val_cwe["runs"][0];
        let taxonomies = run["taxonomies"].as_array().unwrap();
        assert_eq!(taxonomies.len(), 2);
        assert_eq!(taxonomies[0]["name"], "CWE");
        assert_eq!(taxonomies[0]["taxa"].as_array().unwrap().len(), 2);
        assert_eq!(taxonomies[0]["taxa"][0]["id"], "CWE-327");
        assert_eq!(taxonomies[0]["taxa"][1]["id"], "CWE-328");
        assert_eq!(taxonomies[1]["name"], "baseline");
        assert_eq!(taxonomies[1]["properties"]["refs"], json!(["RFC 7465"]));

        // Both reportingDescriptor.relationships and result.taxa reference declared taxonomies accurately.
        let rels = run["tool"]["driver"]["rules"][0]["relationships"]
            .as_array()
            .unwrap();
        let result_taxa = run["results"][0]["taxa"].as_array().unwrap();
        assert_eq!(rels.len(), 3);
        assert_eq!(result_taxa.len(), 3);
        for (rel, taxon_ref) in rels.iter().zip(result_taxa.iter()) {
            assert_eq!(&rel["target"], taxon_ref);
            let tax_idx = taxon_ref["toolComponent"]["index"].as_u64().unwrap() as usize;
            let taxon_idx = taxon_ref["index"].as_u64().unwrap() as usize;
            assert_eq!(
                taxonomies[tax_idx]["name"],
                taxon_ref["toolComponent"]["name"]
            );
            assert_eq!(
                taxonomies[tax_idx]["taxa"][taxon_idx]["id"],
                taxon_ref["id"]
            );
        }

        // Schema rejects malformed reportingDescriptorReference missing id/index/guid.
        let invalid_taxa = json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "scanner" } },
                "results": [{
                    "message": { "text": "bad" },
                    "taxa": [{ "toolComponent": { "name": "CWE", "index": 0 } }]
                }]
            }]
        });
        assert!(validate_sarif(&invalid_taxa.to_string()).is_err());
    }

    type BinaryEntry = (
        &'static str,
        &'static str,
        &'static str,
        Option<(u64, u64)>,
        &'static str,
        JsonValue,
    );

    fn binary_fingerprint_documents(entries: &[BinaryEntry]) -> (Document, Document) {
        use qlens_core::{AssessmentId, ComponentId, EvidenceId, SiteId, UsageId};

        let digest = Digest::sha256_of(b"keystore-fp-test");
        let comp_id = ComponentId::derive(&{
            let mut input = IdInput::new();
            input.with_field_str("comp");
            input
        });
        let mut sites = Vec::new();
        let mut evidence = Vec::new();
        let mut usages = Vec::new();
        let mut assessments = Vec::new();
        let mut site_ids = Vec::new();
        for (idx, (tag, file, symbol, bytes, op, alg)) in entries.iter().enumerate() {
            let mut si = IdInput::new();
            si.with_field_str(tag);
            let sid = SiteId::derive(&si);
            site_ids.push(sid.to_string());
            let mut ei = IdInput::new();
            ei.with_field_str(&format!("ev-{tag}"));
            let eid = EvidenceId::derive(&ei);
            let mut ui = IdInput::new();
            ui.with_field_str(&format!("usage-{tag}"));
            let uid = UsageId::derive(&ui);
            let mut ai = IdInput::new();
            ai.with_field_str(&format!("assess-{idx}"));
            let aid = AssessmentId::derive(&ai);

            let mut site_obj = json!({
                "id": sid.to_string(),
                "component": comp_id.to_string(),
                "file": file,
                "range": { "start": { "line": 1, "column": 1 }, "end": { "line": 1, "column": 1 } },
                "symbol": symbol,
                "origin": "artifact",
                "excerpt": format!("{symbol} summary")
            });
            if let Some((start, end)) = bytes {
                site_obj["bytes"] = json!({ "start": start, "end": end });
            }
            sites.push(site_obj);
            evidence.push(json!({
                "id": eid.to_string(),
                "kind": "api_match",
                "site": sid.to_string(),
                "confidence": 1.0,
                "tier": 1
            }));
            usages.push(json!({
                "id": uid.to_string(),
                "operation": op,
                "algorithm": alg,
                "purpose": { "value": "unknown", "confidence": 0.5 },
                "quantum": { "status": "unknown" },
                "exposure": "unknown",
                "agility": { "binding": "literal", "blast_radius": 1 },
                "reachability": "unknown",
                "origin": "artifact",
                "implementation": "library",
                "site": sid.to_string(),
                "tier": 1,
                "confidence": 1.0,
                "derivation": [{ "kind": "rule", "ref": "test" }],
                "evidence": [eid.to_string()]
            }));
            assessments.push(json!({
                "id": aid.to_string(),
                "subject": uid.to_string(),
                "policy": { "id": "baseline", "version": "1.0.0", "digest": digest.to_string() },
                "rule": "weak-entry",
                "verdict": "needs_review"
            }));
        }

        let mut asset_assess_in = IdInput::new();
        asset_assess_in.with_field_str("assess-asset");
        let asset_assess_id = AssessmentId::derive(&asset_assess_in);
        assessments.push(json!({
            "id": asset_assess_id.to_string(),
            "subject": "calg:aes",
            "policy": { "id": "baseline", "version": "1.0.0", "digest": digest.to_string() },
            "rule": "weak-entry",
            "verdict": "needs_review"
        }));

        let build_doc = |scan_urn: &str, created: &str, assess_salt: &str| -> Document {
            let mut mutated = assessments.clone();
            for (idx, a) in mutated.iter_mut().enumerate() {
                let mut ai = IdInput::new();
                ai.with_field_str(&format!("{assess_salt}-{idx}"));
                a["id"] = json!(AssessmentId::derive(&ai).to_string());
            }
            serde_json::from_value(json!({
                "qlg": "1.0",
                "type": "scan",
                "id": scan_urn,
                "created": created,
                "tool": {
                    "name": "qlens",
                    "version": "0.1.0",
                    "kb": { "version": "0.1.0", "digest": digest.to_string() },
                    "policies": [{ "id": "baseline", "version": "1.0.0", "digest": digest.to_string() }]
                },
                "subject": {
                    "kind": "directory",
                    "name": "sample",
                    "root_digest": digest.to_string()
                },
                "scope": { "languages": [], "tiers_used": [1] },
                "components": [{
                    "id": comp_id.to_string(),
                    "role": "application",
                    "name": "sample"
                }],
                "assets": [{
                    "kind": "algorithm",
                    "id": "calg:aes",
                    "params": { "mode": "cbc" },
                    "family": "AES",
                    "primitive": "block_cipher",
                    "quantum": { "status": "grover_reduced" },
                    "sites": site_ids
                }],
                "sites": sites,
                "evidence": evidence,
                "usages": usages,
                "assessments": mutated
            }))
            .expect("valid binary test QLG document")
        };

        let doc_a = build_doc(
            "urn:qlg:scan:01HTEST0000000000000000001",
            "2026-06-15T12:00:00Z",
            "scan-a",
        );
        let doc_b = build_doc(
            "urn:qlg:scan:01HTEST9999999999999999999",
            "2027-02-01T00:00:00Z",
            "scan-b",
        );
        (doc_a, doc_b)
    }

    #[test]
    fn binary_and_regionless_findings_have_distinct_deterministic_fingerprints() {
        let entries = [
            (
                "bag1",
                "store.p12",
                "PKCS12:pkcs8ShroudedKeyBag",
                None,
                "encrypt",
                json!({ "state": "resolved", "value": "calg:aes" }),
            ),
            (
                "bag2",
                "store.p12",
                "PKCS12:encryptedData",
                None,
                "encrypt",
                json!({ "state": "resolved", "value": "calg:aes" }),
            ),
            (
                "root",
                "store.p12",
                "PKCS12",
                None,
                "key_load",
                json!({ "state": "unresolved", "reason": "encrypted_container", "candidates": [] }),
            ),
            (
                "contents",
                "store.p12",
                "PKCS12:encryptedData:contents",
                None,
                "key_load",
                json!({ "state": "unresolved", "reason": "encrypted_container", "candidates": [] }),
            ),
            (
                "key",
                "store.p12",
                "PKCS12:pkcs8ShroudedKeyBag:key",
                None,
                "key_load",
                json!({ "state": "unresolved", "reason": "encrypted_container", "candidates": [] }),
            ),
            (
                "off1",
                "bundle.bin",
                "entry:alpha",
                Some((0u64, 64u64)),
                "encrypt",
                json!({ "state": "resolved", "value": "calg:aes" }),
            ),
            (
                "off2",
                "bundle.bin",
                "entry:beta",
                Some((0u64, 64u64)),
                "encrypt",
                json!({ "state": "resolved", "value": "calg:aes" }),
            ),
        ];

        let (doc_a, doc_b) = binary_fingerprint_documents(&entries);
        let sarif_a = to_sarif(&doc_a, &SarifOptions::default()).unwrap();
        let sarif_b = to_sarif(&doc_b, &SarifOptions::default()).unwrap();
        validate_sarif(&sarif_a).unwrap();
        validate_sarif(&sarif_b).unwrap();

        let val_a: JsonValue = serde_json::from_str(&sarif_a).unwrap();
        let val_b: JsonValue = serde_json::from_str(&sarif_b).unwrap();
        let results_a = val_a["runs"][0]["results"].as_array().unwrap();
        let results_b = val_b["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results_a.len(), 8);
        assert_eq!(results_b.len(), 8);

        let mut map_a = BTreeMap::new();
        let mut map_b = BTreeMap::new();
        let mut regionless_count = 0usize;
        for (ra, rb) in results_a.iter().zip(results_b.iter()) {
            let subj_a = ra["properties"]["subjectId"].as_str().unwrap().to_owned();
            let subj_b = rb["properties"]["subjectId"].as_str().unwrap().to_owned();
            let fp_a = ra["partialFingerprints"][SARIF_PARTIAL_FINGERPRINT_KEY]
                .as_str()
                .unwrap()
                .to_owned();
            let fp_b = rb["partialFingerprints"][SARIF_PARTIAL_FINGERPRINT_KEY]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(fp_a.starts_with("sha256:"));
            assert!(fp_a.len() <= MAX_PARTIAL_FINGERPRINT_LEN);
            if ra["locations"]
                .get(0)
                .and_then(|l| l.get("physicalLocation"))
                .is_none_or(|pl| pl.get("region").is_none())
            {
                regionless_count += 1;
            }
            map_a.insert(subj_a, fp_a);
            map_b.insert(subj_b, fp_b);
        }
        assert_eq!(regionless_count, 6);
        assert_eq!(map_a, map_b);
        let unique_fps: BTreeSet<&String> = map_a.values().collect();
        assert_eq!(unique_fps.len(), 8);
    }
}
