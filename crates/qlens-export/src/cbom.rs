// Breadcrumb: crates/qlens-export/src/cbom.rs — CycloneDX CBOM 1.6 and 1.7 exporter, loss reporter, and schema validator.
//! Exporters from QLG to CycloneDX CBOM 1.6 / 1.7.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use jsonschema::{Registry, Validator};
use qlens_core::{
    ComponentRole, DetailValue, KeyStorage, KeyType, LibraryRef, Operation, ParamRole,
    ProtocolKind, QuantumStatusKind, Scope as DepScope, SiteId, Tier, UsageId, Value,
};
use qlens_qlg::{
    AlgorithmAsset, Annotation, AnyEntityId, Assessment, Asset, CertificateAsset, Component,
    Document, InHouseLibrary, KeyAsset, ProtocolAsset, Remediation, Site, Suppression, Usage,
};
use serde_json::{json, Map, Value as JsonValue};

use crate::ExportError;

/// CycloneDX CBOM property name for a protocol kind when `protocolProperties.type` is `"other"`.
pub const CBOM_PROP_PROTOCOL: &str = "qlens:protocol";

/// CycloneDX CBOM property name for protocol endpoint role metadata (`client`, `server`, `both`).
pub const CBOM_PROP_ROLE: &str = "qlens:role";

const CBOM_SCHEMA_1_6: &str = include_str!("cyclonedx-1.6.schema.json");
const CBOM_SCHEMA_1_7: &str = include_str!("cyclonedx-1.7.schema.json");
const SPDX_SCHEMA: &str = include_str!("spdx.schema.json");
const JSF_SCHEMA: &str = include_str!("jsf-0.82.schema.json");
const CRYPTO_DEFS_SCHEMA: &str = include_str!("cryptography-defs.schema.json");

/// Compiles a CycloneDX JSON Schema document offline using an embedded [`Registry`] containing
/// `spdx.schema.json`, `jsf-0.82.schema.json`, and `cryptography-defs.schema.json`.
fn build_cyclonedx_validator(schema_json: &str) -> Validator {
    let schema: JsonValue =
        serde_json::from_str(schema_json).expect("embedded CycloneDX schema parses cleanly");
    let spdx: JsonValue =
        serde_json::from_str(SPDX_SCHEMA).expect("embedded spdx.schema.json parses cleanly");
    let jsf: JsonValue =
        serde_json::from_str(JSF_SCHEMA).expect("embedded jsf-0.82.schema.json parses cleanly");
    let crypto_defs: JsonValue = serde_json::from_str(CRYPTO_DEFS_SCHEMA)
        .expect("embedded cryptography-defs.schema.json parses cleanly");

    let registry = Registry::new()
        .add("http://cyclonedx.org/schema/spdx.schema.json", &spdx)
        .expect("register spdx.schema.json")
        .add("http://cyclonedx.org/schema/jsf-0.82.schema.json", &jsf)
        .expect("register jsf-0.82.schema.json")
        .add(
            "http://cyclonedx.org/schema/cryptography-defs.schema.json",
            &crypto_defs,
        )
        .expect("register cryptography-defs.schema.json")
        .prepare()
        .expect("prepare CycloneDX offline schema registry");

    jsonschema::options()
        .with_registry(&registry)
        .build(&schema)
        .expect("compile CycloneDX schema with offline registry")
}

static CBOM_VALIDATOR_1_6: LazyLock<Validator> =
    LazyLock::new(|| build_cyclonedx_validator(CBOM_SCHEMA_1_6));

static CBOM_VALIDATOR_1_7: LazyLock<Validator> =
    LazyLock::new(|| build_cyclonedx_validator(CBOM_SCHEMA_1_7));

/// Closed CycloneDX `algorithmProperties` enum sets extracted from embedded JSON schemas.
struct CbomEnumSets {
    algorithm_families_1_7: BTreeSet<String>,
    elliptic_curves_1_7: BTreeSet<String>,
    primitives: BTreeSet<String>,
    modes: BTreeSet<String>,
    paddings: BTreeSet<String>,
    crypto_functions: BTreeSet<String>,
}

/// Extracts string enum values at JSON Pointer `pointer` from a parsed schema document.
fn extract_schema_enum(schema: &JsonValue, pointer: &str) -> BTreeSet<String> {
    schema
        .pointer(pointer)
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
        .filter_map(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

/// Builds a [`CbomEnumSets`] table directly from the embedded CycloneDX schema documents.
fn build_cbom_enums(schema_json: &str, crypto_defs_json: Option<&str>) -> CbomEnumSets {
    let schema: JsonValue =
        serde_json::from_str(schema_json).expect("embedded CycloneDX schema parses cleanly");
    let alg_props_ptr = "/definitions/cryptoProperties/properties/algorithmProperties/properties";
    let (algorithm_families_1_7, elliptic_curves_1_7) = crypto_defs_json
        .map(|raw| {
            let defs: JsonValue = serde_json::from_str(raw)
                .expect("embedded cryptography-defs.schema.json parses cleanly");
            (
                extract_schema_enum(&defs, "/definitions/algorithmFamiliesEnum/enum"),
                extract_schema_enum(&defs, "/definitions/ellipticCurvesEnum/enum"),
            )
        })
        .unwrap_or_default();
    CbomEnumSets {
        algorithm_families_1_7,
        elliptic_curves_1_7,
        primitives: extract_schema_enum(&schema, &format!("{alg_props_ptr}/primitive/enum")),
        modes: extract_schema_enum(&schema, &format!("{alg_props_ptr}/mode/enum")),
        paddings: extract_schema_enum(&schema, &format!("{alg_props_ptr}/padding/enum")),
        crypto_functions: extract_schema_enum(
            &schema,
            &format!("{alg_props_ptr}/cryptoFunctions/items/enum"),
        ),
    }
}

static CBOM_ENUMS_1_6: LazyLock<CbomEnumSets> =
    LazyLock::new(|| build_cbom_enums(CBOM_SCHEMA_1_6, None));

static CBOM_ENUMS_1_7: LazyLock<CbomEnumSets> =
    LazyLock::new(|| build_cbom_enums(CBOM_SCHEMA_1_7, Some(CRYPTO_DEFS_SCHEMA)));

/// CycloneDX specification version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CbomSpec {
    /// CycloneDX 1.6
    V1_6,
    /// CycloneDX 1.7
    V1_7,
}

impl CbomSpec {
    /// Returns the compiled JSON Schema validator for this CycloneDX specification version.
    fn validator(self) -> &'static Validator {
        match self {
            Self::V1_6 => &CBOM_VALIDATOR_1_6,
            Self::V1_7 => &CBOM_VALIDATOR_1_7,
        }
    }

    /// Returns the closed `algorithmProperties` enum sets for this specification version.
    fn enums(self) -> &'static CbomEnumSets {
        match self {
            Self::V1_6 => &CBOM_ENUMS_1_6,
            Self::V1_7 => &CBOM_ENUMS_1_7,
        }
    }

    /// Returns the wire version string (`"1.6"` or `"1.7"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1_6 => "1.6",
            Self::V1_7 => "1.7",
        }
    }
}

/// Options for CBOM export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbomOptions {
    /// CycloneDX spec version.
    pub spec: CbomSpec,
    /// Enable rich mapping (`qlens:*` properties for purpose, exposure, flows, derivation).
    pub rich: bool,
    /// Include policy assessments as `qlens:verdict:*` properties.
    pub with_assessments: bool,
}

impl Default for CbomOptions {
    fn default() -> Self {
        Self {
            spec: CbomSpec::V1_6,
            rich: false,
            with_assessments: true,
        }
    }
}

pub use crate::loss::{LossEntry, LossReport};

/// Exports a QLG [`Document`] to CycloneDX 1.6 or 1.7 CBOM JSON along with a [`LossReport`].
///
/// # Errors
///
/// Returns [`ExportError`] if JSON serialization fails or the generated CBOM fails schema
/// validation against the target specification version.
pub fn to_cbom(doc: &Document, opts: &CbomOptions) -> Result<(String, LossReport), ExportError> {
    to_cbom_with_details(doc, opts, None)
}

/// Optional projections for inventory producers with additional evidence.
/// The common writer owns the document, occurrence joins and schema checks.
pub trait CbomDetails {
    /// Additional ordered CycloneDX metadata property pairs.
    fn metadata(&self, doc: &Document) -> Vec<(String, String)>;

    /// Extra fields for a rich usage occurrence.
    fn usage_context(&self, usage: &Usage) -> Map<String, JsonValue>;

    /// Mode hint for an algorithm with no explicit mode.
    fn mode(&self, asset: &AlgorithmAsset) -> Option<String>;

    /// Padding hint for an algorithm with no explicit padding.
    fn padding(&self, asset: &AlgorithmAsset) -> Option<String>;
}

/// Active suppressions indexed by CycloneDX `bom-ref`, usage ID, and top-level scope.
struct GroupedSuppressions<'a> {
    by_ref: BTreeMap<String, Vec<Suppression<'a>>>,
    by_usage: BTreeMap<UsageId, Vec<Suppression<'a>>>,
    top_level: Vec<Suppression<'a>>,
}

/// Groups active suppressions by subject `bom-ref` and propagates usage suppressions to their owning algorithm.
fn collect_active_suppressions<'a>(
    doc: &'a Document,
    usages_by_id: &BTreeMap<UsageId, &Usage>,
) -> Result<GroupedSuppressions<'a>, ExportError> {
    let doc_date = doc.header.created.to_utc_date()?;
    let mut by_ref: BTreeMap<String, Vec<Suppression<'a>>> = BTreeMap::new();
    let mut by_usage: BTreeMap<UsageId, Vec<Suppression<'a>>> = BTreeMap::new();
    let mut top_level: Vec<Suppression<'a>> = Vec::new();
    for supp in doc
        .annotations
        .iter()
        .filter_map(Annotation::as_suppression)
    {
        if !supp.is_active(doc_date) {
            continue;
        }
        match supp.subject {
            AnyEntityId::Asset(aid) => {
                by_ref
                    .entry(aid.to_canonical_string())
                    .or_default()
                    .push(supp);
            }
            AnyEntityId::Component(cid) => {
                by_ref
                    .entry(cid.to_canonical_string())
                    .or_default()
                    .push(supp);
            }
            AnyEntityId::Usage(uid) => {
                by_usage.entry(*uid).or_default().push(supp);
                by_ref
                    .entry(uid.to_canonical_string())
                    .or_default()
                    .push(supp);
                if let Some(u) = usages_by_id.get(uid) {
                    if let Some(calg) = u.algorithm.known() {
                        by_ref.entry(calg.to_canonical()).or_default().push(supp);
                    }
                }
            }
            AnyEntityId::Site(_) | AnyEntityId::Config(_) | AnyEntityId::Series(_) => {
                top_level.push(supp);
            }
        }
    }
    Ok(GroupedSuppressions {
        by_ref,
        by_usage,
        top_level,
    })
}

/// Groups assessments by subject `bom-ref` (propagating usage assessments to their algorithm) or records omissions.
fn collect_assessments_and_losses<'a>(
    doc: &'a Document,
    opts: &CbomOptions,
    details: Option<&dyn CbomDetails>,
    usages_by_id: &BTreeMap<UsageId, &Usage>,
    report: &mut LossReport,
) -> (BTreeMap<String, Vec<&'a Assessment>>, Vec<&'a Assessment>) {
    let mut by_ref: BTreeMap<String, Vec<&'a Assessment>> = BTreeMap::new();
    let mut top_level: Vec<&'a Assessment> = Vec::new();
    if opts.with_assessments {
        for assess in &doc.judgments.assessments {
            match &assess.subject {
                AnyEntityId::Asset(aid) => {
                    by_ref
                        .entry(aid.to_canonical_string())
                        .or_default()
                        .push(assess);
                }
                AnyEntityId::Component(cid) => {
                    by_ref
                        .entry(cid.to_canonical_string())
                        .or_default()
                        .push(assess);
                }
                AnyEntityId::Usage(uid) => {
                    by_ref
                        .entry(uid.to_canonical_string())
                        .or_default()
                        .push(assess);
                    if let Some(u) = usages_by_id.get(uid) {
                        if let Some(calg) = u.algorithm.known() {
                            by_ref.entry(calg.to_canonical()).or_default().push(assess);
                        }
                    }
                }
                AnyEntityId::Site(_) | AnyEntityId::Config(_) | AnyEntityId::Series(_) => {
                    top_level.push(assess);
                }
            }
        }
    } else {
        for assess in &doc.judgments.assessments {
            report.entries.push(LossEntry {
                id: assess.id.to_string(),
                reason: (if details.is_some() {
                    "Assessment omitted because --with-assessments was not enabled"
                } else {
                    "Assessment omitted by CBOM export options"
                })
                .to_string(),
            });
        }
    }
    (by_ref, top_level)
}

/// Indexes remediations by usage ID when `--rich` is enabled and logs judgments/flows omitted from CBOM.
fn collect_remediations_and_losses<'a>(
    doc: &'a Document,
    opts: &CbomOptions,
    details: Option<&dyn CbomDetails>,
    report: &mut LossReport,
) -> BTreeMap<UsageId, Vec<&'a Remediation>> {
    if !opts.rich || details.is_none() {
        for priority in &doc.judgments.priorities {
            report.entries.push(LossEntry {
                id: priority.id.to_string(),
                reason: (if details.is_some() {
                    "Priority judgment omitted without --rich"
                } else {
                    "Ranking data is outside the inventory format"
                })
                .to_owned(),
            });
        }
    }
    if doc.judgments.metrics.is_some() && details.is_none() {
        report.entries.push(LossEntry {
            id: "judgments.metrics".to_owned(),
            reason: "Repository metrics are outside the inventory format".to_owned(),
        });
    }
    let mut remediations_by_usage: BTreeMap<UsageId, Vec<&'a Remediation>> = BTreeMap::new();
    for rem in &doc.judgments.remediations {
        if opts.rich {
            for uid in &rem.usages {
                remediations_by_usage.entry(*uid).or_default().push(rem);
            }
        } else {
            report.entries.push(LossEntry {
                id: rem.id.to_string(),
                reason: (if details.is_some() {
                    "Remediation judgment omitted without --rich"
                } else {
                    "Remediation judgment omitted from compact CBOM"
                })
                .to_string(),
            });
        }
    }
    if !opts.rich {
        for flow in &doc.facts.flows {
            report.entries.push(LossEntry {
                id: flow.id.to_string(),
                reason: (if details.is_some() {
                    "Data-flow path omitted without --rich"
                } else {
                    "Data-flow path omitted from compact CBOM"
                })
                .to_string(),
            });
        }
    }
    for patch in &doc.judgments.patches {
        report.entries.push(LossEntry {
            id: patch.id.to_string(),
            reason: "Patch judgment cannot be represented in CycloneDX CBOM".to_string(),
        });
    }
    remediations_by_usage
}

/// Shared lookup tables passed while building CycloneDX asset components.
struct AssetComponentInputs<'a> {
    sites: &'a BTreeMap<SiteId, &'a Site>,
    usages_by_asset: &'a BTreeMap<String, Vec<&'a Usage>>,
    assessments_by_ref: &'a BTreeMap<String, Vec<&'a Assessment>>,
    suppressions: &'a GroupedSuppressions<'a>,
    remediations_by_usage: &'a BTreeMap<UsageId, Vec<&'a Remediation>>,
    opts: &'a CbomOptions,
    details: Option<&'a dyn CbomDetails>,
}

/// Inserts CycloneDX component entries for all cryptographic assets and populates `depends_on_map`.
fn populate_asset_components(
    doc: &Document,
    inputs: &AssetComponentInputs<'_>,
    components_by_ref: &mut BTreeMap<String, JsonValue>,
    depends_on_map: &mut BTreeMap<String, BTreeSet<String>>,
    report: &mut LossReport,
) {
    for asset in &doc.facts.assets {
        let bom_ref = asset.id().to_string();
        let asset_assessments = inputs
            .assessments_by_ref
            .get(&bom_ref)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let asset_suppressions = inputs
            .suppressions
            .by_ref
            .get(&bom_ref)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let render_ctx = CbomRenderCtx {
            sites: inputs.sites,
            assessments: asset_assessments,
            suppressions: asset_suppressions,
            suppressions_by_usage: &inputs.suppressions.by_usage,
            remediations_by_usage: inputs.remediations_by_usage,
            opts: inputs.opts,
            details: inputs.details,
        };
        match asset {
            Asset::Algorithm(a) => {
                let alg_usages = inputs
                    .usages_by_asset
                    .get(&bom_ref)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let comp_val = build_algorithm_component(a, alg_usages, &render_ctx, report);
                components_by_ref.insert(bom_ref.clone(), comp_val);
                depends_on_map.entry(bom_ref).or_default();
            }
            Asset::Key(k) => {
                let comp_val = build_key_component(
                    k,
                    inputs
                        .usages_by_asset
                        .get(&bom_ref)
                        .map_or(&[], Vec::as_slice),
                    inputs.sites,
                    asset_assessments,
                    asset_suppressions,
                    inputs.opts,
                );
                components_by_ref.insert(bom_ref.clone(), comp_val);
                if let Some(alg) = &k.algorithm {
                    depends_on_map
                        .entry(bom_ref)
                        .or_default()
                        .insert(alg.to_canonical());
                }
            }
            Asset::Certificate(c) => {
                let comp_val = build_certificate_component(
                    c,
                    inputs.sites,
                    asset_assessments,
                    asset_suppressions,
                    inputs.opts,
                );
                components_by_ref.insert(bom_ref.clone(), comp_val);
                let deps = depends_on_map.entry(bom_ref).or_default();
                deps.insert(c.public_key.to_string());
                deps.insert(c.signature_algorithm.to_canonical());
                if let Some(issuer_id) = c.issuer_certificate {
                    deps.insert(issuer_id.to_string());
                }
            }
            Asset::Protocol(p) => {
                let comp_val = build_protocol_component(
                    p,
                    inputs.sites,
                    asset_assessments,
                    asset_suppressions,
                    inputs.opts,
                    report,
                );
                components_by_ref.insert(bom_ref.clone(), comp_val);
                depends_on_map.entry(bom_ref).or_default();
            }
            Asset::Library(l) => {
                let comp_val = build_library_asset_component(
                    l,
                    inputs
                        .usages_by_asset
                        .get(&bom_ref)
                        .map_or(&[], Vec::as_slice),
                    &render_ctx,
                    report,
                );
                components_by_ref.insert(bom_ref.clone(), comp_val);
                depends_on_map.entry(bom_ref).or_default();
            }
        }
    }
}

/// Populates `provides_map` from usages and records unresolved or compact-mode usage losses.
fn record_usage_providers_and_losses(
    doc: &Document,
    sites: &BTreeMap<SiteId, &Site>,
    opts: &CbomOptions,
    provides_map: &mut BTreeMap<String, BTreeSet<String>>,
    report: &mut LossReport,
) {
    for usage in &doc.facts.usages {
        if let Some(calg) = usage.algorithm.known() {
            let alg_ref = calg.to_canonical();

            if let Some(site) = sites.get(&usage.site) {
                provides_map
                    .entry(site.component.to_string())
                    .or_default()
                    .insert(alg_ref.clone());
            }
            if let Some(lib_ref) = &usage.library {
                let provider_ref = match lib_ref {
                    LibraryRef::Component(cid) => cid.to_string(),
                    LibraryRef::Library(lid) => lid.to_string(),
                };
                provides_map
                    .entry(provider_ref)
                    .or_default()
                    .insert(alg_ref);
            }

            if !opts.rich {
                let reason = if usage.contingent.is_some() {
                    "Purpose, exposure, and contingent exposure mapping omitted because --rich was not enabled"
                        .to_string()
                } else {
                    "Purpose and exposure mapping omitted because --rich was not enabled"
                        .to_string()
                };
                report.entries.push(LossEntry {
                    id: usage.id.to_string(),
                    reason,
                });
            }
        } else if let Value::Unresolved { reason, .. } = &usage.algorithm {
            report.entries.push(LossEntry {
                id: usage.id.to_string(),
                reason: format!(
                    "Usage with unresolved algorithm ({}) cannot be mapped to a CycloneDX algorithm component",
                    reason.as_str()
                ),
            });
        }
    }
}

/// Qualifies duplicate occurrence `bom-ref`s with their owning asset so document-wide refs stay unique.
fn deduplicate_occurrence_refs(components_by_ref: &mut BTreeMap<String, JsonValue>) {
    // CycloneDX bom-refs are document-wide. A key use and its algorithm (or two
    // algorithms) can share a QLG site. Keep the site ID on its first, deterministically
    // ordered occurrence and qualify additional occurrences with their owning asset.
    let mut emitted_sites = BTreeSet::new();
    for (asset, component) in components_by_ref {
        if let Some(occurrences) = component
            .pointer_mut("/evidence/occurrences")
            .and_then(JsonValue::as_array_mut)
        {
            for occurrence in occurrences {
                if let Some(site) = occurrence.get("bom-ref").and_then(JsonValue::as_str) {
                    if !emitted_sites.insert(site.to_owned()) {
                        occurrence["bom-ref"] = json!(format!("{asset}#{site}"));
                    }
                }
            }
        }
    }
}

/// Builds the CycloneDX `dependencies` array from component dependency and provider graphs.
fn build_cbom_dependencies(
    depends_on_map: &BTreeMap<String, BTreeSet<String>>,
    provides_map: &BTreeMap<String, BTreeSet<String>>,
) -> Option<Vec<JsonValue>> {
    let all_dep_refs: BTreeSet<String> = depends_on_map
        .keys()
        .chain(provides_map.keys())
        .cloned()
        .collect();
    if all_dep_refs.is_empty() {
        return None;
    }
    let mut dependencies = Vec::with_capacity(all_dep_refs.len());
    for dep_ref in all_dep_refs {
        let mut dep_obj = Map::new();
        dep_obj.insert("ref".to_string(), json!(dep_ref));
        if let Some(deps) = depends_on_map.get(&dep_ref) {
            if !deps.is_empty() {
                let list: Vec<JsonValue> = deps.iter().map(|s| json!(s)).collect();
                dep_obj.insert("dependsOn".to_string(), JsonValue::Array(list));
            }
        }
        if let Some(provides) = provides_map.get(&dep_ref) {
            if !provides.is_empty() {
                let list: Vec<JsonValue> = provides.iter().map(|s| json!(s)).collect();
                dep_obj.insert("provides".to_string(), JsonValue::Array(list));
            }
        }
        dependencies.push(JsonValue::Object(dep_obj));
    }
    Some(dependencies)
}

/// Export a QLG document with optional occurrence and metadata details.
///
/// # Errors
///
/// Returns [`ExportError`] if serialization or schema validation fails.
#[doc(hidden)]
pub fn to_cbom_with_details(
    doc: &Document,
    opts: &CbomOptions,
    details: Option<&dyn CbomDetails>,
) -> Result<(String, LossReport), ExportError> {
    let mut report = LossReport {
        entries: Vec::new(),
    };

    let sites: BTreeMap<SiteId, &Site> = doc.facts.sites.iter().map(|s| (s.id, s)).collect();
    let usages_by_id: BTreeMap<UsageId, &Usage> =
        doc.facts.usages.iter().map(|u| (u.id, u)).collect();
    let usages_by_asset = crate::occurrences::usages_by_asset(doc);

    let suppressions = collect_active_suppressions(doc, &usages_by_id)?;
    let (assessments_by_ref, top_level_assessments) =
        collect_assessments_and_losses(doc, opts, details, &usages_by_id, &mut report);
    let remediations_by_usage = collect_remediations_and_losses(doc, opts, details, &mut report);

    let mut cbom = Map::new();
    cbom.insert("bomFormat".to_string(), json!("CycloneDX"));
    cbom.insert("specVersion".to_string(), json!(opts.spec.as_str()));
    cbom.insert(
        "serialNumber".to_string(),
        json!(derive_serial_number_uuid(doc.header.id.as_str())),
    );
    cbom.insert("version".to_string(), json!(1));
    cbom.insert(
        "metadata".to_string(),
        build_metadata(
            doc,
            &top_level_assessments,
            &suppressions.top_level,
            details,
        ),
    );

    // Map software components and cryptographic assets.
    // Keyed by `bom-ref` in a BTreeMap so component emission order is strictly deterministic.
    let mut components_by_ref: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut depends_on_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut provides_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for sw_comp in &doc.facts.components {
        let bom_ref = sw_comp.id.to_string();
        let comp_assessments = assessments_by_ref
            .get(&bom_ref)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let comp_suppressions = suppressions
            .by_ref
            .get(&bom_ref)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let comp_val = build_software_component(sw_comp, comp_assessments, comp_suppressions);
        components_by_ref.insert(bom_ref.clone(), comp_val);
        depends_on_map.entry(bom_ref).or_default();
    }

    let asset_inputs = AssetComponentInputs {
        sites: &sites,
        usages_by_asset: &usages_by_asset,
        assessments_by_ref: &assessments_by_ref,
        suppressions: &suppressions,
        remediations_by_usage: &remediations_by_usage,
        opts,
        details,
    };
    populate_asset_components(
        doc,
        &asset_inputs,
        &mut components_by_ref,
        &mut depends_on_map,
        &mut report,
    );
    record_usage_providers_and_losses(doc, &sites, opts, &mut provides_map, &mut report);
    deduplicate_occurrence_refs(&mut components_by_ref);

    let components: Vec<JsonValue> = components_by_ref.into_values().collect();
    cbom.insert("components".to_string(), JsonValue::Array(components));

    if let Some(dependencies) = build_cbom_dependencies(&depends_on_map, &provides_map) {
        cbom.insert("dependencies".to_string(), JsonValue::Array(dependencies));
    }

    let json = serde_json::to_string_pretty(&JsonValue::Object(cbom))?;
    validate_cbom(&json, opts.spec)?;
    Ok((json, report))
}

/// Validates a CBOM JSON string against the embedded CycloneDX 1.6 or 1.7 schema.
///
/// # Errors
///
/// Returns [`ExportError::Json`] if `json` is not valid JSON or
/// [`ExportError::SchemaValidation`] if any CycloneDX schema rule is violated.
pub fn validate_cbom(json: &str, spec: CbomSpec) -> Result<(), ExportError> {
    let instance: JsonValue = serde_json::from_str(json).map_err(ExportError::Json)?;
    let validator = spec.validator();

    let mut errors: Vec<String> = validator
        .iter_errors(&instance)
        .map(|err| format!("{}: {err}", err.instance_path()))
        .collect();

    let actual_spec = instance.get("specVersion").and_then(JsonValue::as_str);
    if actual_spec != Some(spec.as_str()) {
        errors.push(format!(
            "/specVersion: expected \"{}\", got {:?}",
            spec.as_str(),
            actual_spec
        ));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ExportError::SchemaValidation(
            crate::SchemaValidationError::new(errors),
        ))
    }
}

/// Stable RFC 9562 UUID v5 namespace for deriving deterministic CycloneDX `serialNumber` URNs
/// from QLG document URNs.
///
/// Generated as `Uuid::new_v5(&Uuid::NAMESPACE_URL, b"https://github.com/kaoticon/qlens/cbom")`.
pub const QLENS_CBOM_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x4275532811b6525db1e6e16ca5e48488);

/// Derives a deterministic RFC 9562 UUID v5 URN (`urn:uuid:...`) from a QLG document URN.
fn derive_serial_number_uuid(urn: &str) -> String {
    let id = uuid::Uuid::new_v5(&QLENS_CBOM_NAMESPACE, urn.as_bytes());
    format!("urn:uuid:{id}")
}

/// Builds the top-level CycloneDX `metadata` object from the QLG document header and metrics.
fn build_metadata(
    doc: &Document,
    top_level_assessments: &[&Assessment],
    top_level_suppressions: &[Suppression<'_>],
    details: Option<&dyn CbomDetails>,
) -> JsonValue {
    let mut metadata = Map::new();
    metadata.insert("timestamp".to_string(), json!(doc.header.created.as_str()));

    // Tool metadata (`metadata.tools.components[]`).
    let mut tool_props = vec![
        make_prop("qlens:kb:version", &doc.header.tool.kb.version),
        make_prop("qlens:kb:digest", &doc.header.tool.kb.digest.to_string()),
    ];
    for policy in &doc.header.tool.policies {
        tool_props.push(make_prop(
            &format!("qlens:policy:{}", policy.id),
            &policy.version,
        ));
    }
    if let Some(cfg_digest) = &doc.header.tool.config_digest {
        tool_props.push(make_prop("qlens:config:digest", &cfg_digest.to_string()));
    }
    let mut tool_comp = Map::new();
    tool_comp.insert("type".to_string(), json!("application"));
    tool_comp.insert("name".to_string(), json!(doc.header.tool.name));
    tool_comp.insert("version".to_string(), json!(doc.header.tool.version));
    tool_comp.insert("properties".to_string(), JsonValue::Array(tool_props));

    let mut tools = Map::new();
    tools.insert(
        "components".to_string(),
        JsonValue::Array(vec![JsonValue::Object(tool_comp)]),
    );
    metadata.insert("tools".to_string(), JsonValue::Object(tools));

    // Subject component (`metadata.component`).
    let mut subject_comp = Map::new();
    let subject_type = match doc.header.subject.kind {
        qlens_core::SubjectKind::Image => "container",
        _ => "application",
    };
    subject_comp.insert("type".to_string(), json!(subject_type));
    subject_comp.insert(
        "bom-ref".to_string(),
        json!(format!("subject:{}", doc.header.subject.name)),
    );
    subject_comp.insert("name".to_string(), json!(doc.header.subject.name));
    let subject_version = if let Some(img) = doc.header.subject.image() {
        img.digest.to_string()
    } else {
        doc.header
            .subject
            .vcs
            .as_ref()
            .map_or_else(|| doc.header.tool.version.clone(), |v| v.revision.clone())
    };
    subject_comp.insert("version".to_string(), json!(subject_version));

    if let Some(vcs) = &doc.header.subject.vcs {
        if let Some(url) = &vcs.url {
            subject_comp.insert(
                "externalReferences".to_string(),
                json!([{ "type": "vcs", "url": url }]),
            );
        }
    }
    let parts = doc.header.subject.parts();
    if !parts.is_empty() {
        let sub_comps: Vec<JsonValue> = parts
            .iter()
            .map(|p| {
                let pt = match p.kind {
                    qlens_core::SubjectKind::Image => "container",
                    _ => "application",
                };
                json!({
                    "type": pt,
                    "bom-ref": format!("subject:part:{}:{}", p.name, p.root_digest),
                    "name": p.name,
                    "version": p.root_digest.to_string(),
                })
            })
            .collect();
        subject_comp.insert("components".to_string(), JsonValue::Array(sub_comps));
    }
    metadata.insert("component".to_string(), JsonValue::Object(subject_comp));

    // Site-scoped assessments in `metadata.properties`.
    let mut meta_props = Vec::new();
    if let Some(extra) = details {
        meta_props.extend(
            extra
                .metadata(doc)
                .into_iter()
                .map(|(key, value)| make_prop(&key, &value)),
        );
    }
    append_assessment_properties(&mut meta_props, top_level_assessments);
    append_suppression_properties(&mut meta_props, top_level_suppressions);
    if !meta_props.is_empty() {
        metadata.insert("properties".to_string(), JsonValue::Array(meta_props));
    }

    JsonValue::Object(metadata)
}

/// Builds a CycloneDX component object for a QLG software dependency [`Component`].
fn build_software_component(
    comp: &Component,
    assessments: &[&Assessment],
    suppressions: &[Suppression<'_>],
) -> JsonValue {
    let mut obj = Map::new();
    let cdx_type = match comp.role {
        ComponentRole::Application => "application",
        ComponentRole::Library => "library",
        ComponentRole::Runtime => "framework",
        ComponentRole::System => "operating-system",
    };
    obj.insert("type".to_string(), json!(cdx_type));
    obj.insert("bom-ref".to_string(), json!(comp.id.to_string()));
    obj.insert("name".to_string(), json!(comp.name));
    if let Some(ver) = &comp.version {
        obj.insert("version".to_string(), json!(ver));
    }
    if let Some(purl) = &comp.purl {
        obj.insert("purl".to_string(), json!(purl.as_str()));
    }
    if let Some(scope) = comp.scope {
        let cdx_scope = match scope {
            DepScope::Runtime => "required",
            DepScope::Optional | DepScope::Dev | DepScope::Test | DepScope::Build => "optional",
        };
        obj.insert("scope".to_string(), json!(cdx_scope));
    }

    let mut props = Vec::new();
    if let Some(cc) = comp.crypto_class {
        props.push(make_prop("qlens:crypto_class", cc.as_str()));
    }
    if let Some(pq) = &comp.pq_capability {
        props.push(make_prop("qlens:pq_capability", pq.status.as_str()));
        if let Some(min_ver) = &pq.min_version {
            props.push(make_prop("qlens:pq_capability:min_version", min_ver));
        }
        if let Some(dist) = pq.upgrade {
            props.push(make_prop("qlens:pq_capability:upgrade", dist.as_str()));
        }
    }
    append_assessment_properties(&mut props, assessments);
    append_suppression_properties(&mut props, suppressions);
    if !props.is_empty() {
        obj.insert("properties".to_string(), JsonValue::Array(props));
    }

    JsonValue::Object(obj)
}

/// Shared rendering lookups and options for asset component builders.
struct CbomRenderCtx<'a> {
    sites: &'a BTreeMap<SiteId, &'a Site>,
    assessments: &'a [&'a Assessment],
    suppressions: &'a [Suppression<'a>],
    suppressions_by_usage: &'a BTreeMap<UsageId, Vec<Suppression<'a>>>,
    remediations_by_usage: &'a BTreeMap<UsageId, Vec<&'a Remediation>>,
    opts: &'a CbomOptions,
    details: Option<&'a dyn CbomDetails>,
}

/// Maps a QLG [`ProtocolKind`] to a CycloneDX `protocolProperties.type` value and whether
/// a `qlens:protocol` fallback property is required.
fn cyclonedx_protocol_type(spec: CbomSpec, kind: ProtocolKind) -> (&'static str, bool) {
    match (spec, kind) {
        (_, ProtocolKind::Tls | ProtocolKind::Ssh | ProtocolKind::Ipsec)
        | (CbomSpec::V1_7, ProtocolKind::Dtls) => (kind.as_str(), false),
        (CbomSpec::V1_6, ProtocolKind::Dtls)
        | (_, ProtocolKind::Jose | ProtocolKind::Cose | ProtocolKind::Saml) => ("other", true),
    }
}

/// Builds the CycloneDX `name` and `cryptoProperties` for a non-protocol [`AlgorithmAsset`].
fn build_algorithm_crypto_properties(
    a: &AlgorithmAsset,
    usages: &[&Usage],
    opts: &CbomOptions,
    details: Option<&dyn CbomDetails>,
    report: &mut LossReport,
) -> (String, JsonValue) {
    let mut alg_props = Map::new();
    let asset_id = a.id.to_string();
    let enums = opts.spec.enums();
    let precomputed_alg_props = a
        .cyclonedx
        .as_ref()
        .and_then(|cdx| cdx.get("algorithmProperties"))
        .and_then(|v| match v {
            DetailValue::Object(m) => Some(m),
            _ => None,
        });

    if opts.spec == CbomSpec::V1_7 {
        emit_cyclonedx_enum_prop(
            &mut alg_props,
            report,
            &asset_id,
            "algorithmFamily",
            precomputed_alg_props.and_then(|m| detail_as_str(m.get("algorithmFamily"))),
            &enums.algorithm_families_1_7,
            true,
        );
    }

    emit_cyclonedx_enum_prop(
        &mut alg_props,
        report,
        &asset_id,
        "primitive",
        precomputed_alg_props.and_then(|m| detail_as_str(m.get("primitive"))),
        &enums.primitives,
        true,
    );

    if let Some(ps) = resolve_parameter_set(a, precomputed_alg_props) {
        alg_props.insert("parameterSetIdentifier".to_string(), json!(ps));
    }
    let mode =
        resolve_mode(a, precomputed_alg_props).or_else(|| details.and_then(|extra| extra.mode(a)));
    let name = resolve_algorithm_name(a, precomputed_alg_props, mode.as_deref());
    emit_cyclonedx_enum_prop(
        &mut alg_props,
        report,
        &asset_id,
        "mode",
        mode.as_deref(),
        &enums.modes,
        false,
    );
    let padding = resolve_padding(a, precomputed_alg_props)
        .or_else(|| details.and_then(|extra| extra.padding(a)));
    emit_cyclonedx_enum_prop(
        &mut alg_props,
        report,
        &asset_id,
        "padding",
        padding.as_deref(),
        &enums.paddings,
        false,
    );
    match opts.spec {
        CbomSpec::V1_6 => {
            if let Some((curve, _)) = resolve_curve_source(a, precomputed_alg_props) {
                alg_props.insert(ParamRole::CURVE.to_string(), json!(curve));
            }
        }
        CbomSpec::V1_7 => {
            let curve = resolve_curve_source(a, precomputed_alg_props).map(|(c, from_kb)| {
                if from_kb {
                    c
                } else {
                    match_elliptic_curve_enum(&c, &enums.elliptic_curves_1_7).unwrap_or(c)
                }
            });
            emit_cyclonedx_enum_prop(
                &mut alg_props,
                report,
                &asset_id,
                "ellipticCurve",
                curve.as_deref(),
                &enums.elliptic_curves_1_7,
                false,
            );
        }
    }
    let crypto_functions = collect_crypto_functions(usages, &enums.crypto_functions);
    if !crypto_functions.is_empty() {
        alg_props.insert("cryptoFunctions".to_string(), json!(crypto_functions));
    }
    if let Some(bits) = a.classical_bits {
        alg_props.insert("classicalSecurityLevel".to_string(), json!(bits));
    }
    // Emit an explicit KB NIST PQC category, or 0 for Shor-broken algorithms (CycloneDX 1.6:
    // 0 indicates none of the NIST PQC categories are met). Leave Grover-reduced or unknown
    // entries unset unless the KB specifies `nist_level` rather than guessing categories 1..=5.
    if let Some(level) = a.nist_level {
        alg_props.insert("nistQuantumSecurityLevel".to_string(), json!(level.as_u8()));
    } else if a.quantum.status == QuantumStatusKind::ShorBroken {
        alg_props.insert("nistQuantumSecurityLevel".to_string(), json!(0));
    }

    let mut crypto = Map::new();
    crypto.insert("assetType".to_string(), json!("algorithm"));
    crypto.insert(
        "algorithmProperties".to_string(),
        JsonValue::Object(alg_props),
    );
    if let Some(oid) = &a.oid {
        crypto.insert("oid".to_string(), json!(oid.as_str()));
    }
    (name, JsonValue::Object(crypto))
}

/// Builds the CycloneDX `evidence` object for an [`AlgorithmAsset`] deduplicated by site ID.
fn build_algorithm_evidence(
    a: &AlgorithmAsset,
    usages: &[&Usage],
    ctx: &CbomRenderCtx<'_>,
) -> Option<JsonValue> {
    // Build evidence occurrences from usages referencing this algorithm and direct asset sites,
    // deduplicating by site ID so the number of occurrences per algorithm equals the number of
    // distinct usage sites of that `calg`.
    let mut occurrences = Vec::new();
    let mut seen_sites = BTreeSet::new();
    for u in usages {
        if seen_sites.insert(u.site) {
            if let Some(site) = ctx.sites.get(&u.site) {
                let usage_rems = ctx
                    .remediations_by_usage
                    .get(&u.id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let usage_supps = ctx
                    .suppressions_by_usage
                    .get(&u.id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                occurrences.push(build_site_occurrence(
                    site,
                    Some(u),
                    usage_supps,
                    usage_rems,
                    ctx.opts,
                    ctx.details,
                ));
            }
        }
    }
    for sid in &a.sites {
        if seen_sites.insert(*sid) {
            if let Some(site) = ctx.sites.get(sid) {
                occurrences.push(build_site_occurrence(site, None, &[], &[], ctx.opts, None));
            }
        }
    }

    let mut evidence = Map::new();
    if !occurrences.is_empty() {
        evidence.insert("occurrences".to_string(), JsonValue::Array(occurrences));
    }
    if let Some(first_usage) = usages.first() {
        evidence.insert(
            "identity".to_string(),
            json!([build_identity(
                first_usage.confidence.get(),
                first_usage.tier
            )]),
        );
    }
    (!evidence.is_empty()).then_some(JsonValue::Object(evidence))
}

/// Builds QLens-namespaced CycloneDX `properties` for an [`AlgorithmAsset`].
fn build_algorithm_properties(
    a: &AlgorithmAsset,
    usages: &[&Usage],
    ctx: &CbomRenderCtx<'_>,
    protocol_fallback_prop: Option<&str>,
) -> Vec<JsonValue> {
    let mut props = Vec::new();
    if let Some(proto) = protocol_fallback_prop {
        props.push(make_prop(CBOM_PROP_PROTOCOL, proto));
    }
    if !a.quantum.pq_assumptions.is_empty() {
        let legs: Vec<String> = a
            .quantum
            .pq_assumptions
            .iter()
            .map(|leg| {
                leg.iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect();
        props.push(make_prop("qlens:pq_assumptions", &legs.join("|")));
    }
    if ctx.opts.rich {
        props.push(make_prop("qlens:quantum:status", a.quantum.status.as_str()));
        if let Some(eb) = a.quantum.effective_bits {
            props.push(make_prop("qlens:quantum:effective_bits", &eb.to_string()));
        }
    }

    // Collect distinct `qlens:unresolved:<param>` entries across usages of this algorithm.
    let mut unresolved_params: BTreeSet<(String, String)> = BTreeSet::new();
    for u in usages {
        for (role, val) in &u.params {
            if let Value::Unresolved { reason, .. } = val {
                unresolved_params.insert((
                    format!("qlens:unresolved:{}", role.as_str()),
                    reason.as_str().to_string(),
                ));
            }
        }
    }
    for (name, val) in unresolved_params {
        props.push(make_prop(&name, &val));
    }

    append_assessment_properties(&mut props, ctx.assessments);
    append_suppression_properties(&mut props, ctx.suppressions);
    props
}

/// Builds a CycloneDX `cryptographic-asset` component for an [`AlgorithmAsset`].
fn build_algorithm_component(
    a: &AlgorithmAsset,
    usages: &[&Usage],
    ctx: &CbomRenderCtx<'_>,
    report: &mut LossReport,
) -> JsonValue {
    let mut comp = Map::new();
    comp.insert("type".to_string(), json!("cryptographic-asset"));
    comp.insert("bom-ref".to_string(), json!(a.id.to_string()));

    let mut protocol_fallback_prop: Option<&str> = None;
    if a.primitive == "protocol" {
        let mut proto_props = Map::new();
        let kind: Option<ProtocolKind> =
            serde_json::from_value(JsonValue::String(a.id.registry_id().to_owned())).ok();
        let (cdx_proto_type, needs_qlens_protocol_prop) = match kind {
            Some(k) => cyclonedx_protocol_type(ctx.opts.spec, k),
            None => ("other", true),
        };
        if needs_qlens_protocol_prop {
            protocol_fallback_prop = Some(a.id.registry_id());
        }
        proto_props.insert("type".to_string(), json!(cdx_proto_type));
        comp.insert("name".to_string(), json!(a.family));
        let mut crypto = Map::new();
        crypto.insert("assetType".to_string(), json!("protocol"));
        crypto.insert(
            "protocolProperties".to_string(),
            JsonValue::Object(proto_props),
        );
        if let Some(oid) = &a.oid {
            crypto.insert("oid".to_string(), json!(oid.as_str()));
        }
        comp.insert("cryptoProperties".to_string(), JsonValue::Object(crypto));
    } else {
        let (name, crypto) =
            build_algorithm_crypto_properties(a, usages, ctx.opts, ctx.details, report);
        comp.insert("name".to_string(), json!(name));
        comp.insert("cryptoProperties".to_string(), crypto);
    }

    if let Some(evidence) = build_algorithm_evidence(a, usages, ctx) {
        comp.insert("evidence".to_string(), evidence);
    }

    let props = build_algorithm_properties(a, usages, ctx, protocol_fallback_prop);
    if !props.is_empty() {
        comp.insert("properties".to_string(), JsonValue::Array(props));
    }

    JsonValue::Object(comp)
}

/// Builds a CycloneDX `cryptographic-asset` component for a [`KeyAsset`].
fn build_key_component(
    k: &KeyAsset,
    usages: &[&Usage],
    sites: &BTreeMap<SiteId, &Site>,
    assessments: &[&Assessment],
    suppressions: &[Suppression<'_>],
    opts: &CbomOptions,
) -> JsonValue {
    let mut comp = Map::new();
    comp.insert("type".to_string(), json!("cryptographic-asset"));
    comp.insert("bom-ref".to_string(), json!(k.id.to_string()));
    let cdx_key_type = match k.key_type {
        KeyType::Private => "private-key",
        KeyType::Public => "public-key",
        KeyType::Secret => "secret-key",
    };
    comp.insert("name".to_string(), json!(cdx_key_type));

    let mut mat_props = Map::new();
    mat_props.insert("type".to_string(), json!(cdx_key_type));
    mat_props.insert("state".to_string(), json!("active"));
    if let Some(sz) = k.size {
        mat_props.insert("size".to_string(), json!(sz.get()));
    }
    if let Some(alg) = &k.algorithm {
        mat_props.insert("algorithmRef".to_string(), json!(alg.to_canonical()));
    }
    let mechanism = match k.storage {
        KeyStorage::Hsm => Some("HSM"),
        KeyStorage::Kms => Some("KMS"),
        KeyStorage::File | KeyStorage::Keystore | KeyStorage::Literal | KeyStorage::Config => {
            if k.encrypted_at_rest == Some(true) {
                Some("Software")
            } else {
                None
            }
        }
        KeyStorage::Unknown => None,
    };
    if let Some(mech) = mechanism {
        mat_props.insert("securedBy".to_string(), json!({ "mechanism": mech }));
    }
    if opts.spec == CbomSpec::V1_7 {
        if let Some(alg) = &k.algorithm {
            mat_props.insert(
                "relatedCryptographicAssets".to_string(),
                json!([{ "type": "algorithm", "ref": alg.to_canonical() }]),
            );
        }
    }

    let mut crypto = Map::new();
    crypto.insert("assetType".to_string(), json!("related-crypto-material"));
    crypto.insert(
        "relatedCryptoMaterialProperties".to_string(),
        JsonValue::Object(mat_props),
    );
    comp.insert("cryptoProperties".to_string(), JsonValue::Object(crypto));

    let occurrences = build_occurrences_for_sites(
        k.sites
            .iter()
            .copied()
            .chain(usages.iter().map(|usage| usage.site)),
        sites,
        opts,
    );
    if !occurrences.is_empty() {
        comp.insert(
            "evidence".to_string(),
            json!({ "occurrences": occurrences }),
        );
    }

    let mut props = Vec::new();
    if opts.rich {
        props.push(make_prop("qlens:storage", k.storage.as_str()));
        if let Some(curve) = &k.curve {
            props.push(make_prop("qlens:curve", curve));
        }
        if let Some(enc) = k.encrypted_at_rest {
            props.push(make_prop("qlens:encrypted_at_rest", &enc.to_string()));
        }
    }
    append_assessment_properties(&mut props, assessments);
    append_suppression_properties(&mut props, suppressions);
    if !props.is_empty() {
        comp.insert("properties".to_string(), JsonValue::Array(props));
    }

    JsonValue::Object(comp)
}

/// Builds a CycloneDX `cryptographic-asset` component for a [`CertificateAsset`].
fn build_certificate_component(
    c: &CertificateAsset,
    sites: &BTreeMap<SiteId, &Site>,
    assessments: &[&Assessment],
    suppressions: &[Suppression<'_>],
    opts: &CbomOptions,
) -> JsonValue {
    let mut comp = Map::new();
    comp.insert("type".to_string(), json!("cryptographic-asset"));
    comp.insert("bom-ref".to_string(), json!(c.id.to_string()));
    comp.insert("name".to_string(), json!(c.subject));

    let mut cert_props = Map::new();
    cert_props.insert("subjectName".to_string(), json!(c.subject));
    cert_props.insert("issuerName".to_string(), json!(c.issuer));
    cert_props.insert("notValidBefore".to_string(), json!(c.not_before.as_str()));
    cert_props.insert("notValidAfter".to_string(), json!(c.not_after.as_str()));
    cert_props.insert(
        "signatureAlgorithmRef".to_string(),
        json!(c.signature_algorithm.to_canonical()),
    );
    cert_props.insert(
        "subjectPublicKeyRef".to_string(),
        json!(c.public_key.to_string()),
    );
    cert_props.insert("certificateFormat".to_string(), json!("X.509"));
    cert_props.insert("certificateExtension".to_string(), json!("crt"));
    if opts.spec == CbomSpec::V1_7 {
        let mut related = vec![
            json!({ "type": "public-key", "ref": c.public_key.to_string() }),
            json!({ "type": "algorithm", "ref": c.signature_algorithm.to_canonical() }),
        ];
        if let Some(issuer_cert) = c.issuer_certificate {
            related.push(json!({ "type": "certificate", "ref": issuer_cert.to_string() }));
        }
        cert_props.insert(
            "relatedCryptographicAssets".to_string(),
            JsonValue::Array(related),
        );
    }

    let mut crypto = Map::new();
    crypto.insert("assetType".to_string(), json!("certificate"));
    crypto.insert(
        "certificateProperties".to_string(),
        JsonValue::Object(cert_props),
    );
    comp.insert("cryptoProperties".to_string(), JsonValue::Object(crypto));

    let occurrences = build_occurrences_for_sites(c.sites.iter().copied(), sites, opts);
    if !occurrences.is_empty() {
        comp.insert(
            "evidence".to_string(),
            json!({ "occurrences": occurrences }),
        );
    }

    let mut props = Vec::new();
    if opts.rich {
        if let Some(serial) = &c.serial {
            props.push(make_prop("qlens:serial", serial));
        }
        if let Some(ss) = c.self_signed {
            props.push(make_prop("qlens:self_signed", &ss.to_string()));
        }
    }
    append_assessment_properties(&mut props, assessments);
    append_suppression_properties(&mut props, suppressions);
    if !props.is_empty() {
        comp.insert("properties".to_string(), JsonValue::Array(props));
    }

    JsonValue::Object(comp)
}

/// Builds a CycloneDX `cryptographic-asset` component for a [`ProtocolAsset`].
fn build_protocol_component(
    p: &ProtocolAsset,
    sites: &BTreeMap<SiteId, &Site>,
    assessments: &[&Assessment],
    suppressions: &[Suppression<'_>],
    opts: &CbomOptions,
    report: &mut LossReport,
) -> JsonValue {
    let mut comp = Map::new();
    comp.insert("type".to_string(), json!("cryptographic-asset"));
    comp.insert("bom-ref".to_string(), json!(p.id.to_string()));
    comp.insert(
        "name".to_string(),
        json!(p.protocol.as_str().to_ascii_uppercase()),
    );

    let mut proto_props = Map::new();
    let mut props = Vec::new();
    let (cdx_proto_type, needs_qlens_protocol_prop) =
        cyclonedx_protocol_type(opts.spec, p.protocol);
    proto_props.insert("type".to_string(), json!(cdx_proto_type));
    if needs_qlens_protocol_prop {
        props.push(make_prop(CBOM_PROP_PROTOCOL, p.protocol.as_str()));
    }

    if let Some(versions) = &p.versions {
        match versions.known() {
            Some(v_list) if !v_list.is_empty() => {
                keep_protocol_versions(v_list, &mut proto_props, &mut props);
            }
            _ => {
                if let Value::Unresolved { reason, .. } = versions {
                    props.push(make_prop("qlens:unresolved:versions", reason.as_str()));
                }
            }
        }
    }

    if let Some(suites) = &p.cipher_suites {
        match suites.known() {
            Some(s_list) if !s_list.is_empty() => {
                let cs_objs: Vec<JsonValue> = s_list.iter().map(|s| json!({ "name": s })).collect();
                proto_props.insert("cipherSuites".to_string(), JsonValue::Array(cs_objs));
            }
            _ => {
                if let Value::Unresolved { reason, .. } = suites {
                    props.push(make_prop("qlens:unresolved:cipher_suites", reason.as_str()));
                }
            }
        }
    }

    // Group ids and signature algorithms are separate labeled properties.
    // One unlabeled `cryptoRefArray` would mix the two lists.
    append_protocol_list_properties(
        &mut props,
        "qlens:groups",
        "qlens:unresolved:groups",
        p.groups.as_ref(),
    );
    append_protocol_list_properties(
        &mut props,
        "qlens:signature_algorithms",
        "qlens:unresolved:signature_algorithms",
        p.signature_algorithms.as_ref(),
    );

    let mut crypto = Map::new();
    crypto.insert("assetType".to_string(), json!("protocol"));
    crypto.insert(
        "protocolProperties".to_string(),
        JsonValue::Object(proto_props),
    );
    comp.insert("cryptoProperties".to_string(), JsonValue::Object(crypto));

    let occurrences = build_occurrences_for_sites(p.sites.iter().copied(), sites, opts);
    if !occurrences.is_empty() {
        comp.insert(
            "evidence".to_string(),
            json!({ "occurrences": occurrences }),
        );
    }

    let asset_id = p.id.to_string();
    emit_or_record_protocol_field(&mut props, report, &asset_id, "role", Some(p.role.as_str()));
    let verify_peer = match p.verify_peer {
        Some(true) => Some("true"),
        Some(false) => Some("false"),
        None => None,
    };
    emit_or_record_protocol_field(&mut props, report, &asset_id, "verify_peer", verify_peer);
    append_assessment_properties(&mut props, assessments);
    append_suppression_properties(&mut props, suppressions);
    if !props.is_empty() {
        comp.insert("properties".to_string(), JsonValue::Array(props));
    }

    JsonValue::Object(comp)
}

/// Builds a CycloneDX `library` component for an [`InHouseLibrary`] wrapper asset.
fn build_library_asset_component(
    l: &InHouseLibrary,
    usages: &[&Usage],
    ctx: &CbomRenderCtx<'_>,
    report: &mut LossReport,
) -> JsonValue {
    let sites = ctx.sites;
    let assessments = ctx.assessments;
    let suppressions = ctx.suppressions;
    let opts = ctx.opts;
    let include_details = ctx.details.is_some();
    let mut comp = Map::new();
    comp.insert("type".to_string(), json!("library"));
    comp.insert("bom-ref".to_string(), json!(l.id.to_string()));
    comp.insert("name".to_string(), json!(l.symbol));

    let occurrences = build_occurrences_for_sites(
        l.sites
            .iter()
            .copied()
            .chain(usages.iter().map(|usage| usage.site)),
        sites,
        opts,
    );
    if !occurrences.is_empty() {
        comp.insert(
            "evidence".to_string(),
            json!({ "occurrences": occurrences }),
        );
    }

    let mut props = Vec::new();
    if opts.rich {
        props.push(make_prop("qlens:subkind", "in_house_wrapper"));
        props.push(make_prop(
            "qlens:blast_radius",
            &l.blast_radius.get().to_string(),
        ));
    } else {
        report.entries.push(LossEntry {
            id: l.id.to_string(),
            reason: (if include_details {
                "In-house library wrapper blast_radius omitted without --rich"
            } else {
                "In-house library wrapper blast_radius omitted from compact CBOM"
            })
            .to_string(),
        });
    }
    append_assessment_properties(&mut props, assessments);
    append_suppression_properties(&mut props, suppressions);
    if !props.is_empty() {
        comp.insert("properties".to_string(), JsonValue::Array(props));
    }

    JsonValue::Object(comp)
}

/// Builds a list of CycloneDX occurrence objects for a slice of [`SiteId`]s.
fn build_occurrences_for_sites(
    site_ids: impl IntoIterator<Item = SiteId>,
    sites: &BTreeMap<SiteId, &Site>,
    opts: &CbomOptions,
) -> Vec<JsonValue> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for sid in site_ids {
        if seen.insert(sid) {
            if let Some(site) = sites.get(&sid) {
                out.push(build_site_occurrence(site, None, &[], &[], opts, None));
            }
        }
    }
    out
}

/// Builds a single CycloneDX `evidence.occurrences[]` entry from a [`Site`] and optional [`Usage`].
///
/// Source offsets are columns. Artifact offsets use byte positions when available.
fn build_site_occurrence(
    site: &Site,
    usage: Option<&Usage>,
    suppressions: &[Suppression<'_>],
    remediations: &[&Remediation],
    opts: &CbomOptions,
    details: Option<&dyn CbomDetails>,
) -> JsonValue {
    let mut occ = Map::new();
    occ.insert("bom-ref".to_string(), json!(site.id.to_string()));
    occ.insert("location".to_string(), json!(site.file.as_str()));
    let start = site.range.start;
    let artifact = site.is_artifact();
    let placeholder = artifact && start == site.range.end && start.line == 1 && start.column == 1;
    if !placeholder {
        occ.insert("line".to_owned(), json!(start.line));
    }
    if let Some(span) = site.bytes.filter(|_| artifact) {
        occ.insert("offset".to_owned(), json!(span.start));
    } else if !placeholder {
        occ.insert("offset".to_owned(), json!(start.column));
    }
    if let Some(sym) = &site.symbol {
        occ.insert("symbol".to_string(), json!(sym));
    }
    if let Some(u) = usage {
        let mut ctx = Map::new();
        ctx.insert("usage".to_string(), json!(u.id.to_string()));
        ctx.insert("operation".to_string(), json!(u.operation.as_str()));
        ctx.insert("purpose".to_string(), json!(u.purpose.value.as_str()));
        if !suppressions.is_empty() {
            let supps: Vec<JsonValue> = suppressions
                .iter()
                .map(|s| {
                    json!({
                        "rule": s.rule.as_str(),
                        "justification": s.justification,
                    })
                })
                .collect();
            ctx.insert("suppressed".to_string(), json!(true));
            ctx.insert("suppressions".to_string(), JsonValue::Array(supps));
        }
        if opts.rich {
            ctx.insert("exposure".to_string(), json!(u.exposure.as_str()));
            if let Some(extra) = details {
                for (name, value) in extra.usage_context(u) {
                    ctx.entry(name).or_insert(value);
                }
            }
            if !u.flows.is_empty() {
                let flow_ids: Vec<String> = u.flows.iter().map(ToString::to_string).collect();
                ctx.insert("flows".to_string(), json!(flow_ids));
            }
            if !u.derivation.is_empty() {
                let steps: Vec<String> = u
                    .derivation
                    .iter()
                    .map(|d| format!("{}:{}", d.kind.as_str(), d.reference))
                    .collect();
                ctx.insert("derivation".to_string(), json!(steps));
            }
            if !remediations.is_empty() {
                let rems: Vec<JsonValue> = remediations
                    .iter()
                    .map(|rem| {
                        json!({
                            "id": rem.id.to_string(),
                            "recipe": rem.recipe.as_str(),
                        })
                    })
                    .collect();
                ctx.insert("remediations".to_string(), JsonValue::Array(rems));
            }
        }
        occ.insert(
            "additionalContext".to_string(),
            json!(JsonValue::Object(ctx).to_string()),
        );
    }
    JsonValue::Object(occ)
}

/// Validates an optional CycloneDX `algorithmProperties` enum property against `allowed`.
///
/// Missing required mappings (when `record_missing` is `true`) and values outside `allowed` are
/// omitted and recorded in `report`.
fn emit_cyclonedx_enum_prop(
    alg_props: &mut Map<String, JsonValue>,
    report: &mut LossReport,
    asset_id: &str,
    prop_name: &str,
    value: Option<&str>,
    allowed: &BTreeSet<String>,
    record_missing: bool,
) {
    match value {
        Some(v) if allowed.contains(v) => {
            alg_props.insert(prop_name.to_owned(), json!(v));
        }
        Some(v) => {
            report.entries.push(LossEntry {
                id: asset_id.to_owned(),
                reason: format!(
                    "CycloneDX algorithmProperties.{prop_name} value `{v}` is not in the target schema enum; omitted"
                ),
            });
        }
        None if record_missing => {
            report.entries.push(LossEntry {
                id: asset_id.to_owned(),
                reason: format!(
                    "Missing CycloneDX algorithmProperties.{prop_name} mapping; omitted"
                ),
            });
        }
        None => {}
    }
}

/// Appends `qlens:suppression:<rule>` properties for each active suppression.
fn append_suppression_properties(props: &mut Vec<JsonValue>, suppressions: &[Suppression<'_>]) {
    let mut entries: Vec<(String, String)> = suppressions
        .iter()
        .map(|s| {
            (
                format!("qlens:suppression:{}", s.rule.as_str()),
                s.justification.to_owned(),
            )
        })
        .collect();
    entries.sort();
    entries.dedup();
    for (name, val) in entries {
        props.push(make_prop(&name, &val));
    }
}

/// Builds a CycloneDX `evidence.identity[]` object from a confidence score and resolution [`Tier`].
fn build_identity(confidence: f32, tier: Tier) -> JsonValue {
    let technique = match tier {
        Tier::Tier0 => "ast-fingerprint",
        Tier::Tier1 | Tier::Tier2 => "source-code-analysis",
    };
    json!({
        "field": "name",
        "confidence": confidence,
        "methods": [
            {
                "technique": technique,
                "confidence": confidence,
                "value": format!("tier-{}", tier.as_u8())
            }
        ]
    })
}

/// Appends `qlens:verdict:<policy>@<version>` properties for each assessment.
fn append_assessment_properties(props: &mut Vec<JsonValue>, assessments: &[&Assessment]) {
    let mut entries: Vec<(String, String)> = assessments
        .iter()
        .map(|a| {
            (
                format!("qlens:verdict:{}@{}", a.policy.id, a.policy.version),
                a.verdict.as_str().to_string(),
            )
        })
        .collect();
    entries.sort();
    entries.dedup();
    for (name, val) in entries {
        props.push(make_prop(&name, &val));
    }
}

/// Keeps every resolved protocol version in schema-valid CBOM output.
///
/// `protocolProperties.version` is a single string, so the first version stays there.
/// Each later version is a `qlens:protocol:version` property. CycloneDX allows duplicate
/// property names, so no version is dropped and none is reported as loss.
fn keep_protocol_versions(
    v_list: &[String],
    proto_props: &mut Map<String, JsonValue>,
    props: &mut Vec<JsonValue>,
) {
    if let Some(first) = v_list.first() {
        proto_props.insert("version".to_string(), json!(first));
    }
    for extra in v_list.iter().skip(1) {
        props.push(make_prop("qlens:protocol:version", extra));
    }
}

/// Writes each known list entry as its own named property.
///
/// Unresolved lists keep the existing `qlens:unresolved:*` property. An empty
/// known list has no entries to emit.
fn append_protocol_list_properties(
    props: &mut Vec<JsonValue>,
    property_name: &str,
    unresolved_name: &str,
    value: Option<&Value<Vec<String>>>,
) {
    let Some(value) = value else {
        return;
    };
    if let Some(items) = value.known() {
        for item in items {
            props.push(make_prop(property_name, item));
        }
        return;
    }
    if let Value::Unresolved { reason, .. } = value {
        props.push(make_prop(unresolved_name, reason.as_str()));
    }
}

/// Emits `qlens:<field>` or names that field in the loss report.
///
/// `role` and `verify_peer` are not optional silence.
fn emit_or_record_protocol_field(
    props: &mut Vec<JsonValue>,
    report: &mut LossReport,
    asset_id: &str,
    field: &str,
    value: Option<&str>,
) {
    if let Some(value) = value {
        props.push(make_prop(&format!("qlens:{field}"), value));
    } else {
        report.entries.push(LossEntry {
            id: asset_id.to_owned(),
            reason: format!("omitted protocol field `{field}`"),
        });
    }
}

/// Constructs a CycloneDX `{ "name": ..., "value": ... }` property object.
fn make_prop(name: &str, value: &str) -> JsonValue {
    json!({
        "name": name,
        "value": value
    })
}

/// Extracts a string slice from an optional [`DetailValue`].
fn detail_as_str(val: Option<&DetailValue>) -> Option<&str> {
    match val {
        Some(DetailValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

/// Resolves the CycloneDX `component.name` for an [`AlgorithmAsset`], preferring an explicit
/// named parameter set, then the canonical `registry_id` (preserving exact KB family or curve
/// suffix casing when available), and appending `key_size`/`mode` when `registry_id` matches the
/// family name.
fn resolve_algorithm_name(
    a: &AlgorithmAsset,
    precomputed: Option<&BTreeMap<String, DetailValue>>,
    mode: Option<&str>,
) -> String {
    if let Some(ps) = a
        .parameter_set
        .as_deref()
        .or(a.id.parameter_set())
        .filter(|s| !s.is_empty())
    {
        return ps.to_owned();
    }
    let reg = a.id.registry_id();
    let matches_family = reg.is_empty() || reg.eq_ignore_ascii_case(&a.family);
    let mut name = if matches_family {
        a.family.clone()
    } else if let Some(suffix) = precomputed
        .and_then(|m| detail_as_str(m.get(ParamRole::CURVE)))
        .and_then(|c| c.rsplit_once('/').map(|(_, s)| s))
        .filter(|suffix| suffix.eq_ignore_ascii_case(reg))
    {
        suffix.to_owned()
    } else if reg
        .get(..a.family.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&a.family))
    {
        format!("{}{}", a.family, reg[a.family.len()..].to_ascii_uppercase())
    } else {
        reg.to_ascii_uppercase()
    };

    if matches_family {
        if let Some(size) = resolve_key_size(a).filter(|s| !s.is_empty() && !name.contains(s)) {
            name.push('-');
            name.push_str(&size);
        }
        if let Some(m) = mode.filter(|m| !matches!(*m, "other" | "unknown")) {
            let suffix = m.to_ascii_uppercase();
            if !name
                .to_ascii_lowercase()
                .contains(&format!("-{}", m.to_ascii_lowercase()))
            {
                name.push('-');
                name.push_str(&suffix);
            }
        }
    }
    name
}

/// Extracts an explicit `key_size` parameter as a string for display or parameter-set emission.
fn resolve_key_size(a: &AlgorithmAsset) -> Option<String> {
    if let Some(ks) = a.params.get("key_size") {
        match ks {
            DetailValue::Int(n) => return Some(n.to_string()),
            DetailValue::Uint(n) => return Some(n.to_string()),
            DetailValue::String(s) => return Some(s.clone()),
            _ => {}
        }
    }
    None
}

/// Maps a QLG [`Operation`] to a CycloneDX `algorithmProperties.cryptoFunctions` schema token.
const fn operation_to_crypto_function(op: Operation) -> Option<&'static str> {
    match op {
        Operation::Encrypt | Operation::KeyWrap => Some(Operation::Encrypt.as_str()),
        Operation::Decrypt | Operation::KeyUnwrap => Some(Operation::Decrypt.as_str()),
        Operation::Sign => Some(Operation::Sign.as_str()),
        Operation::Verify | Operation::MacVerify | Operation::CertificateValidation => {
            Some(Operation::Verify.as_str())
        }
        Operation::Encapsulate => Some(Operation::Encapsulate.as_str()),
        Operation::Decapsulate => Some(Operation::Decapsulate.as_str()),
        Operation::KeyGeneration => Some("keygen"),
        Operation::KeyDerivation | Operation::PasswordHash => Some("keyderive"),
        Operation::Hash => Some("digest"),
        Operation::Mac => Some("tag"),
        Operation::Random => Some("generate"),
        Operation::KeyAgreement | Operation::KeyTransport => Some("other"),
        Operation::ProtocolConfig | Operation::KeyLoad => None,
        Operation::Unknown => Some(Operation::Unknown.as_str()),
    }
}

/// Collects sorted, deduplicated CycloneDX `cryptoFunctions` tokens observed on `usages`,
/// keeping only values accepted by `allowed` and dropping `"unknown"` when a concrete function is
/// present.
fn collect_crypto_functions(usages: &[&Usage], allowed: &BTreeSet<String>) -> Vec<&'static str> {
    let mut out = BTreeSet::new();
    for usage in usages {
        if let Some(token) = operation_to_crypto_function(usage.operation) {
            if allowed.contains(token) {
                out.insert(token);
            }
        }
    }
    if out.len() > 1 {
        out.remove("unknown");
    }
    out.into_iter().collect()
}

/// Resolves the CycloneDX `parameterSetIdentifier` for an [`AlgorithmAsset`].
///
/// Only explicit parameter-set identifiers, KB-provided `parameterSetIdentifier` values, and
/// explicit `key_size` parameters are emitted; bare `classicalSecurityLevel` bit counts are never
/// substituted as parameter-set identifiers.
fn resolve_parameter_set(
    a: &AlgorithmAsset,
    precomputed: Option<&BTreeMap<String, DetailValue>>,
) -> Option<String> {
    if let Some(ps) = &a.parameter_set {
        return Some(ps.clone());
    }
    if let Some(ps) = a.id.parameter_set() {
        return Some(ps.to_owned());
    }
    if let Some(ps) = precomputed.and_then(|m| detail_as_str(m.get("parameterSetIdentifier"))) {
        return Some(ps.to_string());
    }
    resolve_key_size(a)
}

/// Resolves the block cipher mode string for an [`AlgorithmAsset`], if applicable.
fn resolve_mode(
    a: &AlgorithmAsset,
    precomputed: Option<&BTreeMap<String, DetailValue>>,
) -> Option<String> {
    if let Some(DetailValue::String(m)) = a.params.get("mode") {
        return Some(m.clone());
    }
    if let Some(m) = precomputed.and_then(|m| detail_as_str(m.get("mode"))) {
        return Some(m.to_string());
    }
    None
}

/// Resolves the padding scheme string for an [`AlgorithmAsset`] verbatim without rewriting.
fn resolve_padding(
    a: &AlgorithmAsset,
    precomputed: Option<&BTreeMap<String, DetailValue>>,
) -> Option<String> {
    if let Some(DetailValue::String(p)) = a.params.get("padding") {
        return Some(p.clone());
    }
    if let Some(p) = precomputed.and_then(|m| detail_as_str(m.get("padding"))) {
        return Some(p.to_owned());
    }
    None
}

/// Resolves the elliptic curve identifier as `(value, from_precomputed_kb)`, preferring
/// precomputed KB metadata so CycloneDX 1.7 can validate KB mappings verbatim while matching bare
/// curve parameters against the embedded schema enum.
fn resolve_curve_source(
    a: &AlgorithmAsset,
    precomputed: Option<&BTreeMap<String, DetailValue>>,
) -> Option<(String, bool)> {
    if let Some(c) = precomputed.and_then(|m| detail_as_str(m.get(ParamRole::CURVE))) {
        return Some((c.to_owned(), true));
    }
    if let Some(DetailValue::String(c)) = a.params.get(ParamRole::CURVE) {
        return Some((c.clone(), false));
    }
    None
}

/// Resolves a bare curve ID against `allowed` using an exact match or a unique case-insensitive
/// suffix match after `/`.
fn match_elliptic_curve_enum(raw: &str, allowed: &BTreeSet<String>) -> Option<String> {
    if allowed.contains(raw) {
        return Some(raw.to_owned());
    }
    let mut matches = allowed.iter().filter(|entry| {
        entry
            .rsplit_once('/')
            .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case(raw))
    });
    if let (Some(first), None) = (matches.next(), matches.next()) {
        return Some(first.clone());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{test_document, test_suppression};

    /// Finds the algorithm component inside a serialized CycloneDX CBOM document.
    fn algorithm_component(cbom: &JsonValue) -> &JsonValue {
        cbom["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["cryptoProperties"]["assetType"] == "algorithm")
            .expect("algorithm component present")
    }

    #[test]
    fn valid_cyclonedx_mapping_emits_verbatim_for_1_6_and_1_7() {
        let doc = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({
                "algorithmProperties": {
                    "algorithmFamily": "AES",
                    "primitive": "ae",
                    "mode": "gcm"
                }
            })),
            Vec::new(),
        );
        for spec in [CbomSpec::V1_6, CbomSpec::V1_7] {
            let (out, report) = to_cbom(
                &doc,
                &CbomOptions {
                    spec,
                    ..CbomOptions::default()
                },
            )
            .unwrap();
            let val: JsonValue = serde_json::from_str(&out).unwrap();
            let props = &algorithm_component(&val)["cryptoProperties"]["algorithmProperties"];
            assert_eq!(props["primitive"], "ae");
            assert_eq!(props["mode"], "gcm");
            if spec == CbomSpec::V1_7 {
                assert_eq!(props["algorithmFamily"], "AES");
            } else {
                assert!(props.get("algorithmFamily").is_none());
            }
            assert!(
                !report
                    .entries
                    .iter()
                    .any(|e| e.reason.contains("algorithmProperties")),
                "unexpected mapping loss: {:?}",
                report.entries
            );
        }
    }

    #[test]
    fn missing_or_invalid_cyclonedx_values_omit_properties_and_record_loss() {
        let missing = test_document("2026-06-15T12:00:00Z", None, Vec::new());
        let (out_missing, report_missing) = to_cbom(
            &missing,
            &CbomOptions {
                spec: CbomSpec::V1_7,
                ..CbomOptions::default()
            },
        )
        .unwrap();
        let val_missing: JsonValue = serde_json::from_str(&out_missing).unwrap();
        let props_missing =
            &algorithm_component(&val_missing)["cryptoProperties"]["algorithmProperties"];
        assert!(props_missing.get("algorithmFamily").is_none());
        assert!(props_missing.get("primitive").is_none());
        assert!(report_missing
            .entries
            .iter()
            .any(|e| e.reason.contains("algorithmFamily")));
        assert!(report_missing
            .entries
            .iter()
            .any(|e| e.reason.contains("primitive")));

        let mut invalid = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({
                "algorithmProperties": {
                    "algorithmFamily": "SHA2",
                    "primitive": "digest",
                    "mode": "siv",
                    "padding": "pss"
                }
            })),
            Vec::new(),
        );
        if let Asset::Algorithm(alg) = &mut invalid.facts.assets[0] {
            alg.params.remove("mode");
        }
        let (out_invalid, report_invalid) = to_cbom(
            &invalid,
            &CbomOptions {
                spec: CbomSpec::V1_7,
                ..CbomOptions::default()
            },
        )
        .unwrap();
        let val_invalid: JsonValue = serde_json::from_str(&out_invalid).unwrap();
        let props_invalid =
            &algorithm_component(&val_invalid)["cryptoProperties"]["algorithmProperties"];
        assert!(props_invalid.get("algorithmFamily").is_none());
        assert!(props_invalid.get("primitive").is_none());
        assert!(props_invalid.get("mode").is_none());
        assert!(props_invalid.get("padding").is_none());
        for field in ["algorithmFamily", "primitive", "mode", "padding"] {
            assert!(
                report_invalid
                    .entries
                    .iter()
                    .any(|e| e.reason.contains(field)),
                "missing loss entry for {field}: {:?}",
                report_invalid.entries
            );
        }
    }

    #[test]
    fn cbom_emits_only_active_suppressions_on_components_and_occurrences() {
        let active = test_suppression(
            "active",
            Some("legacy-mode"),
            Some("2026-06-15"),
            "Approved temporary exception for release",
        );
        let expired = test_suppression(
            "expired",
            Some("other-rule"),
            Some("2026-06-14"),
            "Expired exception that must be excluded",
        );
        let doc = test_document("2026-06-15T20:00:00Z", None, vec![active, expired]);
        let (out, _) = to_cbom(
            &doc,
            &CbomOptions {
                spec: CbomSpec::V1_7,
                ..CbomOptions::default()
            },
        )
        .unwrap();
        let val: JsonValue = serde_json::from_str(&out).unwrap();
        let alg = algorithm_component(&val);
        let props = alg["properties"].as_array().unwrap();
        assert!(props.iter().any(|p| {
            p["name"] == "qlens:suppression:legacy-mode"
                && p["value"] == "Approved temporary exception for release"
        }));
        assert!(!props
            .iter()
            .any(|p| p["name"] == "qlens:suppression:other-rule"));

        let occ_ctx: JsonValue = serde_json::from_str(
            alg["evidence"]["occurrences"][0]["additionalContext"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(occ_ctx["suppressed"], true);
        let supps = occ_ctx["suppressions"].as_array().unwrap();
        assert_eq!(supps.len(), 1);
        assert_eq!(supps[0]["rule"], "legacy-mode");
    }

    #[test]
    fn cbom_emits_curve_for_1_6_and_elliptic_curve_for_1_7() {
        let mut doc = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({
                "algorithmProperties": {
                    "algorithmFamily": "ECDH",
                    "primitive": "key-agree",
                    "curve": "other/Curve25519"
                }
            })),
            Vec::new(),
        );
        if let Asset::Algorithm(alg) = &mut doc.facts.assets[0] {
            alg.id = qlens_core::Calg::parse("calg:x25519").unwrap();
            alg.family = "ECDH".to_owned();
            alg.primitive = "key-agree".to_owned();
            alg.params
                .insert("curve".to_owned(), DetailValue::String("x25519".to_owned()));
        }

        let (out_1_6, loss_1_6) = to_cbom(
            &doc,
            &CbomOptions {
                spec: CbomSpec::V1_6,
                ..CbomOptions::default()
            },
        )
        .unwrap();
        let val_1_6: JsonValue = serde_json::from_str(&out_1_6).unwrap();
        let props_1_6 = &algorithm_component(&val_1_6)["cryptoProperties"]["algorithmProperties"];
        assert_eq!(props_1_6["curve"], "other/Curve25519");
        assert!(props_1_6.get("ellipticCurve").is_none());
        assert!(!loss_1_6
            .entries
            .iter()
            .any(|e| e.reason.contains("ellipticCurve")));

        let (out_1_7, loss_1_7) = to_cbom(
            &doc,
            &CbomOptions {
                spec: CbomSpec::V1_7,
                ..CbomOptions::default()
            },
        )
        .unwrap();
        let val_1_7: JsonValue = serde_json::from_str(&out_1_7).unwrap();
        let props_1_7 = &algorithm_component(&val_1_7)["cryptoProperties"]["algorithmProperties"];
        assert_eq!(props_1_7["ellipticCurve"], "other/Curve25519");
        assert!(props_1_7.get("curve").is_none());
        assert!(!loss_1_7
            .entries
            .iter()
            .any(|e| e.reason.contains("ellipticCurve")));
    }

    fn signature_with_curve(id: &str, family: &str, curve: &str) -> Document {
        let mut doc = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({
                "algorithmProperties": {
                    "algorithmFamily": family,
                    "primitive": "signature"
                }
            })),
            Vec::new(),
        );
        if let Asset::Algorithm(alg) = &mut doc.facts.assets[0] {
            alg.id = qlens_core::Calg::parse(id).unwrap();
            alg.family = family.to_owned();
            alg.primitive = "signature".to_owned();
            alg.params
                .insert("curve".to_owned(), DetailValue::String(curve.to_owned()));
        }
        doc
    }

    fn assert_cbom_1_7_curve_loss(doc: &Document, expected_reason: &str) {
        let (out, loss) = to_cbom(
            doc,
            &CbomOptions {
                spec: CbomSpec::V1_7,
                ..CbomOptions::default()
            },
        )
        .unwrap();
        let val: JsonValue = serde_json::from_str(&out).unwrap();
        let props = &algorithm_component(&val)["cryptoProperties"]["algorithmProperties"];
        assert!(props.get("ellipticCurve").is_none());
        assert!(props.get("curve").is_none());
        assert!(loss
            .entries
            .iter()
            .any(|e| e.reason.contains("ellipticCurve") && e.reason.contains(expected_reason)));
    }

    #[test]
    fn cbom_1_7_resolves_bare_curve_ids_and_records_unmapped_or_invalid_curves() {
        for (raw, expected) in [
            ("secp256r1", "secg/secp256r1"),
            ("brainpoolp256r1", "brainpool/brainpoolP256r1"),
        ] {
            let doc = signature_with_curve("calg:ecdsa", "ECDSA", raw);
            let (out_1_6, loss_1_6) = to_cbom(
                &doc,
                &CbomOptions {
                    spec: CbomSpec::V1_6,
                    ..CbomOptions::default()
                },
            )
            .unwrap();
            let val_1_6: JsonValue = serde_json::from_str(&out_1_6).unwrap();
            let props_1_6 =
                &algorithm_component(&val_1_6)["cryptoProperties"]["algorithmProperties"];
            assert_eq!(props_1_6["curve"], raw);
            assert!(props_1_6.get("ellipticCurve").is_none());
            assert!(
                !loss_1_6
                    .entries
                    .iter()
                    .any(|e| e.reason.contains("ellipticCurve")),
                "unexpected curve loss for 1.6 {raw}: {:?}",
                loss_1_6.entries
            );

            let (out, loss) = to_cbom(
                &doc,
                &CbomOptions {
                    spec: CbomSpec::V1_7,
                    ..CbomOptions::default()
                },
            )
            .unwrap();
            let val: JsonValue = serde_json::from_str(&out).unwrap();
            let props = &algorithm_component(&val)["cryptoProperties"]["algorithmProperties"];
            assert_eq!(props["ellipticCurve"], expected);
            assert!(props.get("curve").is_none());
            assert!(
                !loss
                    .entries
                    .iter()
                    .any(|e| e.reason.contains("ellipticCurve")),
                "unexpected curve loss for {raw}: {:?}",
                loss.entries
            );
        }

        let unmapped = signature_with_curve("calg:sm2", "SM2", "sm2p256v1");
        assert_cbom_1_7_curve_loss(&unmapped, "sm2p256v1");

        let invalid_precomputed = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({
                "algorithmProperties": {
                    "algorithmFamily": "EdDSA",
                    "primitive": "signature",
                    "curve": "Edwards25519"
                }
            })),
            Vec::new(),
        );
        assert_cbom_1_7_curve_loss(&invalid_precomputed, "Edwards25519");

        // Ambiguous suffix across multiple namespaces (`mnt/mnt{2,3,5}/1`) must be omitted.
        let ambiguous = signature_with_curve("calg:ecdsa", "ECDSA", "1");
        assert_cbom_1_7_curve_loss(&ambiguous, "`1`");
    }

    #[test]
    fn cbom_emits_zero_nist_level_only_for_shor_broken_and_omits_classical_bits_as_param_set() {
        let mut shor_doc = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({
                "algorithmProperties": {
                    "primitive": "key-agree"
                }
            })),
            Vec::new(),
        );
        if let Asset::Algorithm(alg) = &mut shor_doc.facts.assets[0] {
            alg.id = qlens_core::Calg::parse("calg:ecdh").unwrap();
            alg.family = "ECDH".to_owned();
            alg.primitive = "key-agree".to_owned();
            alg.classical_bits = Some(128);
            alg.nist_level = None;
            alg.quantum.status = QuantumStatusKind::ShorBroken;
        }
        let (shor_out, _) = to_cbom(&shor_doc, &CbomOptions::default()).unwrap();
        let shor_val: JsonValue = serde_json::from_str(&shor_out).unwrap();
        let shor_props = &algorithm_component(&shor_val)["cryptoProperties"]["algorithmProperties"];
        assert_eq!(shor_props["nistQuantumSecurityLevel"], 0);
        assert_eq!(shor_props["classicalSecurityLevel"], 128);
        assert!(shor_props.get("parameterSetIdentifier").is_none());

        let mut grover_doc = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({
                "algorithmProperties": {
                    "primitive": "mac"
                }
            })),
            Vec::new(),
        );
        if let Asset::Algorithm(alg) = &mut grover_doc.facts.assets[0] {
            alg.id = qlens_core::Calg::parse("calg:hmac").unwrap();
            alg.family = "HMAC".to_owned();
            alg.primitive = "mac".to_owned();
            alg.classical_bits = Some(128);
            alg.nist_level = None;
            alg.quantum.status = QuantumStatusKind::GroverReduced;
        }
        let (grover_out, _) = to_cbom(&grover_doc, &CbomOptions::default()).unwrap();
        let grover_val: JsonValue = serde_json::from_str(&grover_out).unwrap();
        let grover_props =
            &algorithm_component(&grover_val)["cryptoProperties"]["algorithmProperties"];
        assert!(grover_props.get("nistQuantumSecurityLevel").is_none());
        assert_eq!(grover_props["classicalSecurityLevel"], 128);
        assert!(grover_props.get("parameterSetIdentifier").is_none());

        // Explicit key_size continues to populate parameterSetIdentifier.
        if let Asset::Algorithm(alg) = &mut grover_doc.facts.assets[0] {
            alg.params
                .insert("key_size".to_owned(), DetailValue::Int(256));
        }
        let (sized_out, _) = to_cbom(&grover_doc, &CbomOptions::default()).unwrap();
        let sized_val: JsonValue = serde_json::from_str(&sized_out).unwrap();
        let sized_props =
            &algorithm_component(&sized_val)["cryptoProperties"]["algorithmProperties"];
        assert_eq!(sized_props["parameterSetIdentifier"], "256");
    }

    #[test]
    fn cbom_preserves_kb_curve_mapping_for_parameterized_kems_and_pke() {
        for (calg_str, family, primitive) in [
            ("calg:dhkem", "DHKEM", "kem"),
            ("calg:ecies", "ECIES", "pke"),
        ] {
            let mut doc = test_document(
                "2026-06-15T12:00:00Z",
                Some(json!({
                    "algorithmProperties": {
                        "primitive": primitive,
                        "curve": "other/Curve25519"
                    }
                })),
                Vec::new(),
            );
            if let Asset::Algorithm(alg) = &mut doc.facts.assets[0] {
                alg.id = qlens_core::Calg::parse(calg_str).unwrap();
                alg.family = family.to_owned();
                alg.primitive = primitive.to_owned();
                alg.params
                    .insert("curve".to_owned(), DetailValue::String("x25519".to_owned()));
            }
            for spec in [CbomSpec::V1_6, CbomSpec::V1_7] {
                let (out, loss) = to_cbom(
                    &doc,
                    &CbomOptions {
                        spec,
                        ..CbomOptions::default()
                    },
                )
                .unwrap();
                let val: JsonValue = serde_json::from_str(&out).unwrap();
                let props = &algorithm_component(&val)["cryptoProperties"]["algorithmProperties"];
                let expected_field = if spec == CbomSpec::V1_6 {
                    "curve"
                } else {
                    "ellipticCurve"
                };
                assert_eq!(props[expected_field], "other/Curve25519", "{calg_str}");
                assert!(
                    !loss
                        .entries
                        .iter()
                        .any(|e| e.reason.contains("ellipticCurve")),
                    "unexpected curve loss for {calg_str}: {:?}",
                    loss.entries
                );
            }
        }
    }

    #[test]
    fn cbom_emits_specific_algorithm_names_and_sorted_crypto_functions() {
        for (calg_str, params, family, primitive, cdx_curve, expected_name) in [
            (
                "calg:ed25519",
                vec![],
                "EdDSA",
                "signature",
                Some("other/Ed25519"),
                "Ed25519",
            ),
            (
                "calg:x25519",
                vec![],
                "ECDH",
                "key-agree",
                Some("other/Curve25519"),
                "X25519",
            ),
            ("calg:sha-256", vec![], "SHA-2", "hash", None, "SHA-256"),
            (
                "calg:rsassa-pss",
                vec![],
                "RSA",
                "signature",
                None,
                "RSASSA-PSS",
            ),
            ("calg:csprng", vec![], "CRNG", "crng", None, "CSPRNG"),
            (
                "calg:aes",
                vec![("mode", DetailValue::String("gcm".to_owned()))],
                "AES",
                "ae",
                None,
                "AES-GCM",
            ),
            (
                "calg:aes",
                vec![
                    ("key_size", DetailValue::Int(256)),
                    ("mode", DetailValue::String("gcm".to_owned())),
                ],
                "AES",
                "ae",
                None,
                "AES-256-GCM",
            ),
            (
                "calg:ml-kem@ML-KEM-768",
                vec![],
                "ML-KEM",
                "kem",
                None,
                "ML-KEM-768",
            ),
        ] {
            let mut alg_props = Map::new();
            alg_props.insert("primitive".to_owned(), json!(primitive));
            if let Some(curve) = cdx_curve {
                alg_props.insert("curve".to_owned(), json!(curve));
            }
            let mut doc = test_document(
                "2026-06-15T12:00:00Z",
                Some(json!({ "algorithmProperties": alg_props })),
                Vec::new(),
            );
            let calg = qlens_core::Calg::parse(calg_str).unwrap();
            if let Asset::Algorithm(alg) = &mut doc.facts.assets[0] {
                alg.id = calg.clone();
                alg.family = family.to_owned();
                alg.primitive = primitive.to_owned();
                alg.parameter_set = calg.parameter_set().map(str::to_owned);
                alg.params.clear();
                for (k, v) in params {
                    alg.params.insert(k.to_owned(), v);
                }
            }
            doc.facts.usages[0].algorithm = Value::Resolved {
                value: calg,
                flows: Vec::new(),
            };
            let (out, _) = to_cbom(
                &doc,
                &CbomOptions {
                    spec: CbomSpec::V1_7,
                    ..CbomOptions::default()
                },
            )
            .unwrap();
            let val: JsonValue = serde_json::from_str(&out).unwrap();
            assert_eq!(
                algorithm_component(&val)["name"],
                expected_name,
                "{calg_str}"
            );
        }

        let mut doc = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({ "algorithmProperties": { "primitive": "signature" } })),
            Vec::new(),
        );
        let base_usage = doc.facts.usages[0].clone();
        doc.facts.usages[0].operation = Operation::Verify;
        let mut sign_usage = base_usage.clone();
        sign_usage.id = UsageId::from_bytes([2; 16]);
        sign_usage.operation = Operation::Sign;
        let mut dup_sign = base_usage.clone();
        dup_sign.id = UsageId::from_bytes([3; 16]);
        dup_sign.operation = Operation::Sign;
        let mut unknown_usage = base_usage;
        unknown_usage.id = UsageId::from_bytes([4; 16]);
        unknown_usage.operation = Operation::Unknown;
        doc.facts
            .usages
            .extend([sign_usage, dup_sign, unknown_usage]);

        for spec in [CbomSpec::V1_6, CbomSpec::V1_7] {
            let (out, _) = to_cbom(
                &doc,
                &CbomOptions {
                    spec,
                    ..CbomOptions::default()
                },
            )
            .unwrap();
            let val: JsonValue = serde_json::from_str(&out).unwrap();
            let cf = &algorithm_component(&val)["cryptoProperties"]["algorithmProperties"]
                ["cryptoFunctions"];
            assert_eq!(*cf, json!(["sign", "verify"]));
        }

        // KeyLoad alone does not invent a cryptoFunctions entry.
        doc.facts.usages.truncate(1);
        doc.facts.usages[0].operation = Operation::KeyLoad;
        let (out_load, _) = to_cbom(&doc, &CbomOptions::default()).unwrap();
        let val_load: JsonValue = serde_json::from_str(&out_load).unwrap();
        assert!(
            algorithm_component(&val_load)["cryptoProperties"]["algorithmProperties"]
                .get("cryptoFunctions")
                .is_none()
        );

        // Unknown-only retains `["unknown"]`.
        doc.facts.usages[0].operation = Operation::Unknown;
        let (out_unk, _) = to_cbom(&doc, &CbomOptions::default()).unwrap();
        let val_unk: JsonValue = serde_json::from_str(&out_unk).unwrap();
        assert_eq!(
            algorithm_component(&val_unk)["cryptoProperties"]["algorithmProperties"]
                ["cryptoFunctions"],
            json!(["unknown"])
        );
    }

    #[test]
    fn cbom_passes_through_canonical_padding_without_rewriting() {
        for (param_val, precomputed_pad) in [(Some("pkcs1v15"), None), (None, Some("pkcs1v15"))] {
            let mut alg_props = Map::new();
            alg_props.insert("primitive".to_owned(), json!("pke"));
            if let Some(pad) = precomputed_pad {
                alg_props.insert("padding".to_owned(), json!(pad));
            }
            let mut doc = test_document(
                "2026-06-15T12:00:00Z",
                Some(json!({ "algorithmProperties": alg_props })),
                Vec::new(),
            );
            let calg = qlens_core::Calg::parse("calg:rsa").unwrap();
            if let Asset::Algorithm(alg) = &mut doc.facts.assets[0] {
                alg.id = calg;
                alg.family = "RSA".to_owned();
                alg.primitive = "pke".to_owned();
                alg.params.clear();
                if let Some(val) = param_val {
                    alg.params
                        .insert("padding".to_owned(), DetailValue::String(val.to_owned()));
                }
            }
            for spec in [CbomSpec::V1_6, CbomSpec::V1_7] {
                let (out, loss) = to_cbom(
                    &doc,
                    &CbomOptions {
                        spec,
                        ..CbomOptions::default()
                    },
                )
                .unwrap();
                let val: JsonValue = serde_json::from_str(&out).unwrap();
                let props = &algorithm_component(&val)["cryptoProperties"]["algorithmProperties"];
                assert_eq!(
                    props["padding"], "pkcs1v15",
                    "{param_val:?} / {precomputed_pad:?}"
                );
                assert!(
                    !loss.entries.iter().any(|e| e.reason.contains("padding")),
                    "unexpected padding loss: {:?}",
                    loss.entries
                );
            }
        }

        // Non-canonical `"pkcs1"` is no longer silently rewritten to `"pkcs1v15"`.
        let mut doc = test_document(
            "2026-06-15T12:00:00Z",
            Some(json!({ "algorithmProperties": { "primitive": "pke" } })),
            Vec::new(),
        );
        if let Asset::Algorithm(alg) = &mut doc.facts.assets[0] {
            alg.id = qlens_core::Calg::parse("calg:rsa").unwrap();
            alg.family = "RSA".to_owned();
            alg.primitive = "pke".to_owned();
            alg.params.clear();
            alg.params.insert(
                "padding".to_owned(),
                DetailValue::String("pkcs1".to_owned()),
            );
        }
        let (out, loss) = to_cbom(&doc, &CbomOptions::default()).unwrap();
        let val: JsonValue = serde_json::from_str(&out).unwrap();
        let props = &algorithm_component(&val)["cryptoProperties"]["algorithmProperties"];
        assert!(props.get("padding").is_none());
        assert!(loss.entries.iter().any(|e| e.reason.contains("padding")));
    }

    #[test]
    fn protocol_primitive_algorithm_asset_emits_protocol_component() {
        for (calg_str, spec, expected_type, expected_fallback) in [
            ("calg:tls", CbomSpec::V1_7, "tls", None),
            ("calg:dtls", CbomSpec::V1_6, "other", Some("dtls")),
            ("calg:dtls", CbomSpec::V1_7, "dtls", None),
            ("calg:jose", CbomSpec::V1_7, "other", Some("jose")),
        ] {
            let mut doc = test_document("2026-06-15T12:00:00Z", None, Vec::new());
            if let Asset::Algorithm(alg) = &mut doc.facts.assets[0] {
                alg.id = qlens_core::Calg::parse(calg_str).unwrap();
                alg.family = calg_str.strip_prefix("calg:").unwrap().to_ascii_uppercase();
                alg.primitive = "protocol".to_owned();
                alg.params.clear();
            }
            let (out, loss) = to_cbom(
                &doc,
                &CbomOptions {
                    spec,
                    ..CbomOptions::default()
                },
            )
            .unwrap();
            let val: JsonValue = serde_json::from_str(&out).unwrap();
            let comp = val["components"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["type"] == "cryptographic-asset")
                .expect("protocol component");
            assert_eq!(comp["cryptoProperties"]["assetType"], "protocol");
            assert_eq!(
                comp["cryptoProperties"]["protocolProperties"]["type"],
                expected_type
            );
            assert!(comp["cryptoProperties"]
                .get("algorithmProperties")
                .is_none());
            assert!(
                !loss.entries.iter().any(|e| {
                    e.reason.contains("protocol")
                        || e.reason.contains("primitive")
                        || e.reason.contains("algorithmFamily")
                }),
                "unexpected loss: {:?}",
                loss.entries
            );
            let proto_prop = comp
                .get("properties")
                .and_then(JsonValue::as_array)
                .and_then(|arr| arr.iter().find(|p| p["name"] == CBOM_PROP_PROTOCOL))
                .and_then(|p| p["value"].as_str());
            assert_eq!(proto_prop, expected_fallback);
        }
    }

    #[test]
    fn cbom_serial_number_uses_deterministic_uuid_v5() {
        let a = derive_serial_number_uuid("urn:qlg:scan:01HTEST0000000000000000001");
        let a_repeat = derive_serial_number_uuid("urn:qlg:scan:01HTEST0000000000000000001");
        let b = derive_serial_number_uuid("urn:qlg:scan:01HTEST0000000000000000002");
        assert_eq!(a, a_repeat);
        assert_ne!(a, b);
        let parsed = uuid::Uuid::parse_str(a.strip_prefix("urn:uuid:").expect("urn:uuid: prefix"))
            .expect("valid UUID");
        assert_eq!(parsed.get_version_num(), 5);
        assert_eq!(
            QLENS_CBOM_NAMESPACE,
            uuid::Uuid::new_v5(
                &uuid::Uuid::NAMESPACE_URL,
                b"https://github.com/kaoticon/qlens/cbom"
            )
        );
    }
}
