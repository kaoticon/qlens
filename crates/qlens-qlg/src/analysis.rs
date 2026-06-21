// Breadcrumb: crates/qlens-qlg/src/analysis.rs — Direct evidence and workspace decisions.
//! Validated, redaction-safe preservation records for source scans.
//!
//! All variable content from the input is represented by a digest. Only the
//! active fact graph carries model names, parameter values or presentation data.

use crate::model::{Evidence, Site, Usage};
use crate::{DocKind, Document};
use qlens_core::{
    ApiCallCoverageStatus, ApiCallRecord, ApiCallRole, CalleeResolution, ConfigurationRecord,
    Digest, DigestAlgorithm, EvidenceId, EvidenceKind, IdInput, Operation, SiteId, UsageId,
};
use serde::{de::Error as _, Deserialize, Serialize};
use serde_json::{Error, Result, Value};
use std::collections::{BTreeMap, BTreeSet};

/// QLG namespace for the shared direct observation inventory.
pub const EXTENSION_KEY: &str = "com.kaoticon.qlens.analysis";

/// Independent units in the direct inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A single source invocation.
    Call,
    /// An operation, possibly spanning multiple invocations.
    Usage,
    /// Setup whose consumer was unknown during direct analysis.
    Configuration,
}

/// Outcome of reconciling one direct observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// All direct evidence remains active.
    Retained,
    /// An additional compatible assertion is active.
    Refined,
    /// The setup has a proven consumer.
    Linked,
    /// Positive binding evidence disproved the claim.
    Superseded,
    /// Both alternatives must remain visible for review.
    Unresolved,
}

/// Closed vocabulary of proof requirements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// An equivalent observation survived.
    Unchanged,
    /// Additional argument, callee, algorithm or chain evidence.
    AdditionalEvidence,
    /// The consumer lists the configuration calls as members.
    Consumer,
    /// An indexed declaration resolves the occurrence to a local symbol.
    LocalDeclaration,
    /// A typed composite configuration proves this expression is a literal.
    CompositeLiteral,
    /// The available evidence is inconsistent.
    Conflict,
}

impl Reason {
    /// Returns the only disposition justified by this reason.
    #[must_use]
    pub const fn outcome(self) -> Outcome {
        match self {
            Self::Unchanged => Outcome::Retained,
            Self::AdditionalEvidence => Outcome::Refined,
            Self::Consumer => Outcome::Linked,
            Self::LocalDeclaration | Self::CompositeLiteral => Outcome::Superseded,
            Self::Conflict => Outcome::Unresolved,
        }
    }
}

/// The original assertion, excluding paths, excerpts, literals and opaque payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    /// Type of direct fact.
    pub kind: Kind,
    /// Hash of normalized arguments, binding or algorithm and membership.
    pub claim: Digest,
    /// Handles in the original collection order, independently of wire identity.
    pub members: Vec<Digest>,
    /// Directly observed operation, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<Operation>,
    /// Direct invocation category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_kind: Option<ApiCallRole>,
    /// Direct binding status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<CalleeResolution>,
}

fn digest(handle: Digest, kind: Kind, members: &[Digest], fields: &[u8]) -> Digest {
    let mut input = IdInput::new();
    input
        .with_field_str("qlens:direct-claim:v1")
        .with_field_str(match kind {
            Kind::Call => "call",
            Kind::Usage => "usage",
            Kind::Configuration => "configuration",
        })
        .with_field_bytes(&handle.bytes);
    for member in members {
        input.with_field_bytes(&member.bytes);
    }
    input.with_field_bytes(fields);
    Digest::blake3_of(input.as_bytes())
}

fn operation_digest(
    source: Digest,
    members: &[Digest],
    operation: Operation,
    algorithm: &qlens_core::Value<qlens_core::Calg>,
    params: &BTreeMap<qlens_core::ParamRole, qlens_core::Value<qlens_core::ParamValue>>,
) -> Result<Digest> {
    let fields = serde_jcs::to_vec(&(operation, algorithm, params))?;
    Ok(digest(source, Kind::Usage, members, &fields))
}

impl Assertion {
    /// Projects the stable fields of an invocation and binding into an assertion.
    ///
    /// # Errors
    /// Fails if a typed input field cannot be encoded.
    pub fn call(source: Digest, call: &ApiCallRecord) -> Result<Self> {
        let fields = serde_jcs::to_vec(&(
            call.role,
            &call.resolution,
            call.model.as_ref().map(|m| &m.id),
            &call.arguments,
        ))?;

        Ok(Self {
            kind: Kind::Call,
            claim: digest(source, Kind::Call, &[source], &fields),
            members: vec![source],
            operation: None,
            call_kind: Some(call.role),
            resolution: Some(call.resolution.clone()),
        })
    }

    /// Projects the stable fields of a standalone setup into an assertion.
    ///
    /// # Errors
    /// Fails if a typed input field cannot be encoded.
    pub fn configuration(
        source: Digest,
        cfg: &ConfigurationRecord,
        members: Vec<Digest>,
    ) -> Result<Self> {
        let fields =
            serde_jcs::to_vec(&(cfg.operation, &cfg.algorithm, &cfg.params, cfg.disposition))?;

        Ok(Self {
            kind: Kind::Configuration,
            claim: digest(source, Kind::Configuration, &members, &fields),
            members,
            operation: cfg.operation,
            call_kind: None,
            resolution: None,
        })
    }

    /// Projects the stable fields of an operation into an assertion.
    ///
    /// # Errors
    /// Fails if a typed input field cannot be encoded.
    pub fn usage(source: Digest, usage: &Usage, members: Vec<Digest>) -> Result<Self> {
        Ok(Self {
            kind: Kind::Usage,
            claim: operation_digest(
                source,
                &members,
                usage.operation,
                &usage.algorithm,
                &usage.params,
            )?,
            members,
            operation: Some(usage.operation),
            call_kind: None,
            resolution: None,
        })
    }
}

/// One decision. Membership positions correspond to the original handle sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// Identity of the original instruction.
    pub handle: Digest,
    /// Assertion before additional analysis.
    pub prior: Assertion,
    /// Disposition after additional analysis.
    pub outcome: Outcome,
    /// Evidence required to justify that disposition.
    pub reason: Reason,
    /// Supporting graph evidence in canonical order.
    pub proof: Vec<EvidenceId>,
    /// Remapped graph sites ordered by direct membership.
    pub sites: Vec<SiteId>,
    /// Resulting operations or consumers in canonical order.
    pub usages: Vec<UsageId>,
}

impl Decision {
    /// A literal can supersede a constructor claim and a dependent setup only
    /// when the same configuration accounts for every actual invocation.
    #[must_use]
    pub fn has_composite_proof<'a>(
        &self,
        non_call_configurations: impl Fn(&SiteId) -> Option<&'a [ConfigurationRecord]>,
        evidence_site: impl Fn(&EvidenceId) -> Option<SiteId>,
    ) -> bool {
        self.prior.kind != Kind::Usage
            && self.sites.iter().any(|id| {
                non_call_configurations(id).is_some_and(|configurations| {
                    configurations.iter().any(|cfg| {
                        cfg.anchor_kind == qlens_core::ConfigurationAnchorKind::CompositeLiteral
                            && !cfg.member_sites.contains(id)
                            && self
                                .sites
                                .iter()
                                .all(|member| member == id || cfg.member_sites.contains(member))
                    }) && self.proof.iter().any(|p| evidence_site(p) == Some(*id))
                })
            })
    }
}

/// Separate counts for every possible outcome.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    /// Direct facts preserved without change.
    pub retained: u64,
    /// Direct facts with stronger supporting information.
    pub refined: u64,
    /// Configurations linked to one or more consumers.
    pub linked: u64,
    /// Disproven assertions.
    pub superseded: u64,
    /// Conflicts requiring review.
    pub unresolved: u64,
}

impl Counts {
    fn record(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Retained => self.retained += 1,
            Outcome::Refined => self.refined += 1,
            Outcome::Linked => self.linked += 1,
            Outcome::Superseded => self.superseded += 1,
            Outcome::Unresolved => self.unresolved += 1,
        }
    }
}

/// Compact direct inventory attestation. Only changed decisions appear on the wire.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisReport {
    version: u8,
    /// Digest over the contributing direct inputs.
    pub input_digest: Digest,
    /// Digest over all original direct claims.
    pub observation_digest: Digest,
    /// Direct assertion count before enrichment.
    pub total: u64,
    /// Totals partitioned by disposition.
    pub counts: Counts,
    /// Changed observations in canonical claim order.
    pub decisions: Vec<Decision>,
    // Keep unchanged references until the final graph has been checked.
    #[serde(skip)]
    retained: Vec<Decision>,
}

fn require(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::custom(message))
    }
}

fn distinct<T: Ord>(ids: &[T]) -> bool {
    ids.windows(2).all(|w| w[0] < w[1])
}

fn check_row(row: &Decision) -> Result<()> {
    let prior = &row.prior;
    require(
        prior.claim.algorithm == DigestAlgorithm::Blake3
            && prior
                .members
                .iter()
                .all(|h| h.algorithm == DigestAlgorithm::Blake3)
            && prior.members.contains(&row.handle)
            && prior
                .members
                .iter()
                .map(|h| h.bytes)
                .collect::<BTreeSet<_>>()
                .len()
                == prior.members.len(),
        "invalid direct instruction membership",
    )?;
    require(
        match prior.kind {
            Kind::Call => {
                prior.members.len() == 1
                    && prior.call_kind.is_some()
                    && prior.resolution.is_some()
                    && prior.operation.is_none()
            }
            Kind::Usage => {
                prior.call_kind.is_none() && prior.resolution.is_none() && prior.operation.is_some()
            }
            Kind::Configuration => prior.call_kind.is_none() && prior.resolution.is_none(),
        },
        "invalid direct assertion",
    )?;
    require(
        row.reason.outcome() == row.outcome
            && !row.proof.is_empty()
            && distinct(&row.proof)
            && distinct(&row.usages)
            && row.sites.len() == prior.members.len()
            && row.sites.iter().collect::<BTreeSet<_>>().len() == row.sites.len(),
        "invalid analysis decision or proof",
    )?;
    require(
        match (prior.kind, row.outcome) {
            (Kind::Configuration, Outcome::Linked) => !row.usages.is_empty(),
            (_, Outcome::Linked) => false,
            (_, Outcome::Superseded) => row.usages.is_empty(),
            (Kind::Usage, _) => !row.usages.is_empty(),
            _ => row.usages.is_empty(),
        },
        "incompatible analysis target",
    )
}

/// Extracts the definition site only for a compiler-established local binding.
/// The caller must also check the definition belongs to the same component.
#[must_use]
pub fn declaration_site(
    kind: EvidenceKind,
    detail: &BTreeMap<String, qlens_core::DetailValue>,
    occurrence: SiteId,
) -> Option<SiteId> {
    if kind != EvidenceKind::ScipSymbol || detail.get("binding")?.as_str()? != "local_declaration" {
        return None;
    }
    for field in [
        "index_digest",
        "symbol_digest",
        "source_digest",
        "declaration_digest",
    ] {
        if Digest::parse(detail.get(field)?.as_str()?).ok()?.algorithm != DigestAlgorithm::Blake3 {
            return None;
        }
    }
    let definition = SiteId::parse(detail.get("declaration_site")?.as_str()?).ok()?;
    (occurrence != definition).then_some(definition)
}

impl AnalysisReport {
    /// Builds the complete ledger from one decision per unique direct claim.
    ///
    /// # Errors
    /// Rejects inconsistent decisions, duplicates or an incomplete claim partition.
    pub fn new(
        input_digest: Digest,
        observation_digest: Digest,
        total: u64,
        mut rows: Vec<Decision>,
    ) -> Result<Self> {
        rows.sort_by_key(|r| r.prior.claim.bytes);
        let mut digest = blake3::Hasher::new();
        let mut counts = Counts::default();
        let mut previous = None;
        for row in &rows {
            check_row(row)?;
            let claim = row.prior.claim.bytes;
            require(previous != Some(claim), "duplicate direct claim")?;
            previous = Some(claim);
            digest.update(&claim);
            counts.record(row.outcome);
        }
        require(
            rows.len() as u64 == total && digest.finalize().as_bytes() == &observation_digest.bytes,
            "incomplete direct claim accounting",
        )?;
        let (retained, decisions) = rows
            .into_iter()
            .partition(|r| r.outcome == Outcome::Retained);
        let report = Self {
            version: 1,
            input_digest,
            observation_digest,
            total,
            counts,
            decisions,
            retained,
        };
        report.check_header()?;
        Ok(report)
    }

    /// Returns whether the final scan must carry incomplete coverage.
    #[must_use]
    pub const fn unresolved(&self) -> bool {
        self.counts.unresolved != 0
    }

    fn check_header(&self) -> Result<()> {
        require(
            self.version == 1
                && self.observation_digest.algorithm == DigestAlgorithm::Blake3
                && self.input_digest.algorithm == DigestAlgorithm::Blake3,
            "invalid analysis report header",
        )?;
        let mut counts = Counts {
            retained: self.counts.retained,
            ..Counts::default()
        };
        let mut previous = None;
        let mut calls = BTreeSet::new();
        for row in &self.decisions {
            check_row(row)?;
            require(
                row.outcome != Outcome::Retained
                    && (row.prior.kind != Kind::Call || calls.insert(row.handle))
                    && previous.is_none_or(|p| p < row.prior.claim.bytes),
                "noncanonical analysis decisions",
            )?;
            previous = Some(row.prior.claim.bytes);
            counts.record(row.outcome);
        }
        require(
            self.counts == counts
                && counts.retained.checked_add(self.decisions.len() as u64) == Some(self.total),
            "inconsistent analysis counts",
        )
    }

    /// Verifies a single direct-analysis row against finalized site, evidence, and usage maps.
    fn check_row_graph<'a>(
        row: &'a Decision,
        sites: &BTreeMap<SiteId, &Site>,
        evidence: &BTreeMap<EvidenceId, &Evidence>,
        usages: &BTreeMap<UsageId, &Usage>,
        targets: &mut BTreeMap<&'a Digest, &'a SiteId>,
        origins: &mut BTreeMap<&'a SiteId, &'a Digest>,
    ) -> Result<()> {
        for (member, id) in row.prior.members.iter().zip(&row.sites) {
            require(
                targets.insert(member, id).is_none_or(|prior| prior == id)
                    && origins
                        .insert(id, member)
                        .is_none_or(|prior| prior == member),
                "inconsistent analysis site mapping",
            )?;
        }
        let anchor = row
            .prior
            .members
            .iter()
            .zip(&row.sites)
            .find_map(|(member, id)| (*member == row.handle).then_some(id))
            .ok_or_else(|| Error::custom("missing direct anchor"))?;
        require(
            row.proof.iter().all(|id| evidence.contains_key(id))
                && row.sites.iter().all(|id| sites.contains_key(id)),
            "dangling analysis proof",
        )?;
        if row.reason == Reason::CompositeLiteral {
            return require(
                row.has_composite_proof(
                    |id| {
                        let site = sites.get(id)?;
                        site.api_call
                            .is_none()
                            .then_some(site.configurations.as_slice())
                    },
                    |id| evidence.get(id)?.site,
                ),
                "missing composite literal proof",
            );
        }
        if row.outcome == Outcome::Superseded {
            return require(
                row.proof.iter().any(|id| {
                    let ev = evidence[id];
                    ev.site.filter(|s| row.sites.contains(s)).is_some_and(|s| {
                        declaration_site(ev.kind, &ev.detail, s)
                            .and_then(|definition| sites.get(&definition))
                            .is_some_and(|def| {
                                sites[&s].api_call.is_none()
                                    && def.component == sites[&s].component
                                    && def.symbol.as_ref().is_some_and(|name| !name.is_empty())
                            })
                    })
                }),
                "missing declaration proof",
            );
        }
        require(
            row.sites.iter().all(|id| sites[id].api_call.is_some()),
            "missing direct API call",
        )?;
        if row.prior.kind == Kind::Call {
            let call = sites[anchor]
                .api_call
                .as_ref()
                .ok_or_else(|| Error::custom("missing call"))?;
            require(
                row.proof.iter().all(|id| call.evidence.contains(id))
                    && (row.outcome != Outcome::Retained
                        || Assertion::call(row.handle, call)? == row.prior),
                "missing direct binding or evidence",
            )?;
        }
        Self::check_row_usages(row, anchor, usages)?;
        if row.prior.kind == Kind::Configuration && row.outcome != Outcome::Linked {
            let mut found = false;
            for cfg in &sites[anchor].configurations {
                if row.sites.iter().all(|s| cfg.member_sites.contains(s))
                    && row.proof.iter().all(|id| cfg.evidence.contains(id))
                    && (row.outcome != Outcome::Retained
                        || (cfg.member_sites == row.sites
                            && Assertion::configuration(
                                row.handle,
                                cfg,
                                row.prior.members.clone(),
                            )? == row.prior))
                {
                    found = true;
                    break;
                }
            }
            require(found, "missing direct configuration")?;
        }
        require(
            row.proof
                .iter()
                .any(|id| evidence[id].site.is_some_and(|s| row.sites.contains(&s))),
            "analysis proof unrelated to direct sites",
        )
    }

    /// Checks that every usage linked by `row` preserves its required site membership and digest.
    fn check_row_usages(
        row: &Decision,
        anchor: &SiteId,
        usages: &BTreeMap<UsageId, &Usage>,
    ) -> Result<()> {
        for id in &row.usages {
            let usage = usages
                .get(id)
                .ok_or_else(|| Error::custom("missing analysis target"))?;
            require(
                row.sites.iter().all(|s| usage.call_sites.contains(s)),
                "missing operation member",
            )?;
            if row.outcome == Outcome::Retained {
                require(
                    usage.site == *anchor
                        && usage.call_sites == row.sites
                        && operation_digest(
                            row.handle,
                            &row.prior.members,
                            usage.operation,
                            &usage.algorithm,
                            &usage.params,
                        )? == row.prior.claim,
                    "changed retained operation",
                )?;
            }
            if row.prior.kind == Kind::Usage && row.outcome != Outcome::Unresolved {
                require(
                    Some(usage.operation) == row.prior.operation
                        || (row.outcome == Outcome::Refined
                            && matches!(
                                (row.prior.operation, usage.operation),
                                (Some(Operation::Sign), Operation::Mac)
                                    | (Some(Operation::Verify), Operation::MacVerify)
                            )),
                    "changed direct operation",
                )?;
            }
        }
        Ok(())
    }

    /// Verifies that the analysis extension references a consistent scan graph.
    fn check_graph(&self, doc: &Document) -> Result<()> {
        require(
            doc.header.kind == DocKind::Scan,
            "analysis extension requires a scan",
        )?;
        if self.unresolved() {
            require(
                doc.header
                    .scope
                    .as_ref()
                    .and_then(|s| s.api_call_inventory.as_ref())
                    .is_some_and(|i| i.status == ApiCallCoverageStatus::Partial),
                "conflict requires partial coverage",
            )?;
        }
        let sites: BTreeMap<_, _> = doc.facts.sites.iter().map(|s| (s.id, s)).collect();
        let evidence: BTreeMap<_, _> = doc.facts.evidence.iter().map(|e| (e.id, e)).collect();
        let usages: BTreeMap<_, _> = doc.facts.usages.iter().map(|u| (u.id, u)).collect();
        require(
            sites.len() == doc.facts.sites.len()
                && usages.len() == doc.facts.usages.len()
                && evidence.len() == doc.facts.evidence.len(),
            "ambiguous analysis references",
        )?;
        let mut targets = BTreeMap::new();
        let mut origins = BTreeMap::new();
        for row in self.decisions.iter().chain(&self.retained) {
            Self::check_row_graph(row, &sites, &evidence, &usages, &mut targets, &mut origins)?;
        }
        Ok(())
    }

    /// Verifies the finalized graph and attaches its compact report.
    ///
    /// # Errors
    /// Rejects stale references, duplicate extensions or an over-budget explanation.
    pub fn attach(&self, doc: &mut Document) -> Result<()> {
        self.attach_with_limit(doc, crate::ndjson::DEFAULT_MEMORY_LIMIT_BYTES)
    }

    /// Like [Self::attach], with a caller-provided bound on compact JSON size.
    ///
    /// # Errors
    /// Fails without mutating the document if the report cannot be attached in full.
    pub fn attach_with_limit(&self, doc: &mut Document, limit: usize) -> Result<()> {
        require(
            !doc.extensions.contains_key(EXTENSION_KEY),
            "duplicate analysis extension",
        )?;
        require(
            self.counts.retained == self.retained.len() as u64,
            "missing retained claims",
        )?;
        self.check_header()?;
        let claims = self
            .decisions
            .iter()
            .chain(&self.retained)
            .map(|row| row.prior.claim)
            .collect::<BTreeSet<_>>();
        let mut digest = blake3::Hasher::new();
        for claim in &claims {
            digest.update(&claim.bytes);
        }
        require(
            claims.len() as u64 == self.total
                && digest.finalize().as_bytes() == &self.observation_digest.bytes,
            "changed original claims",
        )?;
        self.check_graph(doc)?;
        let value = serde_json::to_value(self)?;
        require(
            serde_json::to_vec(&value)?.len() <= limit,
            "analysis report exceeds output budget",
        )?;
        doc.extensions.insert(EXTENSION_KEY.to_owned(), value);
        Ok(())
    }

    /// Extracts and validates the optional scan history.
    ///
    /// # Errors
    /// Invalid history never degrades to a legacy document without history.
    pub fn read(doc: &Document) -> Result<Option<Self>> {
        let report = header(&doc.extensions)?;
        if let Some(report) = &report {
            report.check_graph(doc)?;
        }
        Ok(report)
    }
}

pub(crate) fn header(extensions: &BTreeMap<String, Value>) -> Result<Option<AnalysisReport>> {
    extensions
        .get(EXTENSION_KEY)
        .map(|v| {
            let report = AnalysisReport::deserialize(v)?;
            report.check_header()?;
            Ok(report)
        })
        .transpose()
}

pub(crate) fn check(doc: &Document) -> Result<()> {
    AnalysisReport::read(doc).map(|_| ())
}

pub(crate) fn schema_error(error: &Error) -> crate::SchemaError {
    crate::SchemaError {
        instance_path: format!("/extensions/{EXTENSION_KEY}"),
        schema_path: format!("/extensions/{EXTENSION_KEY}"),
        message: error.to_string(),
    }
}
