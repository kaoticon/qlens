// Breadcrumb: crates/qlens-core/src/witness.rs — Typed caller/initializer witness and terminal coverage records.
//! Typed caller/initializer witness and terminal-scoped coverage records.
//!
//! Provides strongly-typed Rust representations, validation, deterministic `EvidenceId`
//! derivation, semilattice join helpers, and lossless [`Evidence`] conversions for
//! `EvidenceKind::Summary` records carrying `detail["schema"] == "caller-witness-v1"`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::assets::DetailValue;
use crate::facts::{EvidenceKind, Operation, Tier};
use crate::ids::{EvidenceId, FlowId, IdError, IdInput, SiteId, UsageId};

/// Schema identifier stored in `Evidence.detail["schema"]` for caller-witness records.
pub const CALLER_WITNESS_SCHEMA_V1: &str = "caller-witness-v1";

/// `Evidence.detail["record_type"]` value for per-route caller/initializer witnesses.
pub const RECORD_TYPE_WITNESS: &str = "witness";

/// `Evidence.detail["record_type"]` value for terminal-scoped caller-set coverage.
pub const RECORD_TYPE_TERMINAL_COVERAGE: &str = "terminal_coverage";

/// Allowed keys on a `"witness"` `detail` map.
const WITNESS_ALLOWED_KEYS: [&str; 15] = [
    "schema",
    "record_type",
    "witness_kind",
    "direction",
    "terminal_site",
    "origin_site",
    "caller_site",
    "initializer_site",
    "receiver_id",
    "callee_target",
    "path_condition",
    "proof_flow",
    "proof_sites",
    "correlated_evidence",
    "tier",
];

/// Allowed keys on a `"terminal_coverage"` `detail` map.
const TERMINAL_COVERAGE_ALLOWED_KEYS: [&str; 8] = [
    "schema",
    "record_type",
    "terminal_site",
    "caller_set_status",
    "witnessed_callers",
    "witnessed_initializers",
    "reason",
    "budget_hits",
];

/// Forbidden keys in `detail` that would introduce a forward `UsageId` reference.
const FORBIDDEN_USAGE_KEYS: [&str; 3] = ["usage", "usage_id", "owner_usage_id"];

/// Errors returned when parsing, validating, serializing, or joining `caller-witness-v1` records.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WitnessError {
    /// Evidence record did not use [`EvidenceKind::Summary`].
    #[error("caller-witness-v1 evidence requires kind `{expected:?}`, found `{found:?}`")]
    InvalidEvidenceKind {
        /// Expected evidence kind.
        expected: EvidenceKind,
        /// Actual evidence kind found.
        found: EvidenceKind,
    },

    /// Required field was absent from `Evidence.detail`.
    #[error("missing required caller-witness-v1 field `{0}`")]
    MissingField(&'static str),

    /// Field had an unexpected [`DetailValue`] type (e.g., `Uint` or non-string).
    #[error("invalid type for caller-witness-v1 field `{field}`: expected {expected}")]
    InvalidFieldType {
        /// Field name.
        field: &'static str,
        /// Expected representation.
        expected: &'static str,
    },

    /// Unexpected key present in a closed `caller-witness-v1` `detail` object.
    #[error("unexpected field `{0}` in caller-witness-v1 detail")]
    UnexpectedField(String),

    /// Forward `UsageId` key or `u:<b32>` value found inside `Evidence.detail`.
    #[error("forbidden forward UsageId reference in detail field `{field}`: `{value}`")]
    ForbiddenForwardUsageRef {
        /// Offending field path.
        field: String,
        /// Offending value or key description.
        value: String,
    },

    /// `detail["schema"]` did not equal `"caller-witness-v1"`.
    #[error("invalid caller-witness-v1 schema `{0}`")]
    InvalidSchema(String),

    /// `detail["record_type"]` was neither `"witness"` nor `"terminal_coverage"`.
    #[error("invalid caller-witness-v1 record_type `{0}`")]
    InvalidRecordType(String),

    /// `witness_kind` string did not match `"caller"` or `"initializer"`.
    #[error("invalid witness_kind `{0}`")]
    InvalidWitnessKind(String),

    /// `caller_set_status` string did not match any known [`CallerSetStatus`] variant.
    #[error("invalid caller_set_status `{0}`")]
    InvalidCallerSetStatus(String),

    /// `"not_collected"` is an implicit legacy state and must not appear on the wire.
    #[error("caller_set_status `not_collected` cannot be serialized in terminal_coverage records")]
    NonRecordedCallerSetStatus,

    /// `"unknown"` is forbidden as a witness `direction`.
    #[error("witness direction must be a concrete operation, never `unknown`")]
    UnknownDirectionNotAllowed,

    /// `direction` string did not match any [`Operation`] variant.
    #[error("invalid witness direction `{0}`")]
    InvalidDirection(String),

    /// Embedded site identifier failed [`SiteId::parse`].
    #[error("invalid SiteId in field `{field}`: {source}")]
    InvalidSiteId {
        /// Field name.
        field: &'static str,
        /// Underlying identifier parse error.
        #[source]
        source: IdError,
    },

    /// Embedded flow identifier failed [`FlowId::parse`].
    #[error("invalid FlowId in field `{field}`: {source}")]
    InvalidFlowId {
        /// Field name.
        field: &'static str,
        /// Underlying identifier parse error.
        #[source]
        source: IdError,
    },

    /// Embedded evidence identifier failed [`EvidenceId::parse`].
    #[error("invalid EvidenceId in field `{field}`: {source}")]
    InvalidEvidenceId {
        /// Field name.
        field: &'static str,
        /// Underlying identifier parse error.
        #[source]
        source: IdError,
    },

    /// Resolution `tier` was outside `0..=2`.
    #[error("invalid witness tier `{0}`: must be 0, 1, or 2")]
    InvalidTier(i64),

    /// Integer count field was negative.
    #[error("negative count `{value}` in field `{field}`")]
    NegativeCount {
        /// Field name.
        field: &'static str,
        /// Negative integer encountered.
        value: i64,
    },

    /// Unsigned count exceeded `i64::MAX`, violating `DetailValue::Int(i64)` hygiene.
    #[error("count `{value}` in field `{field}` exceeds i64::MAX")]
    CountOutOfRange {
        /// Field name.
        field: &'static str,
        /// Out-of-range unsigned integer.
        value: u64,
    },

    /// `Evidence.site` was missing on a `caller-witness-v1` record.
    #[error("caller-witness-v1 evidence requires `Evidence.site` to be set")]
    MissingEvidenceSite,

    /// A required site equality invariant (`Evidence.site`, `caller_site`, or `initializer_site`) failed.
    #[error("site mismatch for `{field}`: expected `{expected}`, found `{actual}`")]
    SiteMismatch {
        /// Field name.
        field: &'static str,
        /// Expected site ID.
        expected: SiteId,
        /// Actual site ID found.
        actual: SiteId,
    },

    /// `caller_site` was omitted on a `"caller"` witness.
    #[error("caller_site is required when witness_kind is `caller`")]
    CallerSiteRequired,

    /// `caller_site` was provided on an `"initializer"` witness.
    #[error("caller_site must be omitted when witness_kind is `initializer`")]
    CallerSiteForbiddenForInitializer,

    /// `initializer_site` was omitted on an `"initializer"` witness.
    #[error("initializer_site is required when witness_kind is `initializer`")]
    InitializerSiteRequired,

    /// Required or optional string field was empty.
    #[error("string field `{0}` must not be empty")]
    EmptyStringField(&'static str),

    /// `reason` was omitted when `caller_set_status` requires one.
    #[error("reason is required when caller_set_status is `{0}`")]
    ReasonRequired(CallerSetStatus),

    /// A `reason` string or token violated the canonical `"; "`-separated semicolon-free token syntax.
    #[error("invalid terminal_coverage reason `{0}`: tokens must be trimmed, non-empty, and semicolon-free")]
    InvalidReasonToken(String),

    /// `"none_observed"` coverage must carry zero witnessed callers and initializers.
    #[error("caller_set_status `none_observed` requires zero callers and initializers (found {callers} callers, {initializers} initializers)")]
    NonZeroCountOnNoneObserved {
        /// Caller count found.
        callers: u64,
        /// Initializer count found.
        initializers: u64,
    },

    /// Attempted to join two [`TerminalCoverage`] records with different `terminal_site` values.
    #[error("cannot join terminal_coverage records for different terminal sites (`{expected}` vs `{actual}`)")]
    ConflictingTerminalSite {
        /// First terminal site.
        expected: SiteId,
        /// Second terminal site.
        actual: SiteId,
    },
}

/// Classification of a per-route witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WitnessKind {
    /// A consumer invocation reaches the terminal; increments `witnessed_callers`.
    Caller,
    /// A setup or factory initializes a returned or escaped receiver; increments `witnessed_initializers`.
    Initializer,
}

impl WitnessKind {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[Self::Caller, Self::Initializer];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Caller => "caller",
            Self::Initializer => "initializer",
        }
    }
}

impl fmt::Display for WitnessKind {
    /// Formats the witness kind using its canonical wire string.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WitnessKind {
    type Err = WitnessError;

    /// Parses a canonical wire string into a [`WitnessKind`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "caller" => Ok(Self::Caller),
            "initializer" => Ok(Self::Initializer),
            other => Err(WitnessError::InvalidWitnessKind(other.to_owned())),
        }
    }
}

/// Completeness status of caller-set provenance for a physical terminal.
///
/// Variant declaration order encodes the total join-semilattice order:
/// `NotCollected < NoneObserved < Closed < Open < Partial`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CallerSetStatus {
    /// Implicit state on earlier QLG documents lacking `terminal_coverage` metadata.
    NotCollected,
    /// Collection ran completely on a closed scope and found zero valid reaching witnesses.
    NoneObserved,
    /// Closed caller set; all incoming paths traversed without dynamic, escape, or budget boundaries.
    Closed,
    /// Externally callable helper or unmodeled callback boundary; stays open even if callers agree.
    Open,
    /// Search hit budget, diamond/recursion bound, unresolved dispatch, receiver escape, or missing source.
    Partial,
}

impl CallerSetStatus {
    /// All variants including the implicit legacy [`Self::NotCollected`] bottom element.
    pub const ALL: &'static [Self] = &[
        Self::NotCollected,
        Self::NoneObserved,
        Self::Closed,
        Self::Open,
        Self::Partial,
    ];

    /// Recorded wire variants allowed in serialized `terminal_coverage` records, in schema order.
    pub const RECORDED: &'static [Self] =
        &[Self::NoneObserved, Self::Closed, Self::Open, Self::Partial];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotCollected => "not_collected",
            Self::NoneObserved => "none_observed",
            Self::Closed => "closed",
            Self::Open => "open",
            Self::Partial => "partial",
        }
    }

    /// Parses a recorded wire `caller_set_status` string, rejecting `"not_collected"`.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError::NonRecordedCallerSetStatus`] for `"not_collected"`, or
    /// [`WitnessError::InvalidCallerSetStatus`] for any unrecognized string.
    pub fn parse_recorded(s: &str) -> Result<Self, WitnessError> {
        match s.parse::<Self>()? {
            Self::NotCollected => Err(WitnessError::NonRecordedCallerSetStatus),
            recorded => Ok(recorded),
        }
    }

    /// Semilattice join (`max`) under `NotCollected < NoneObserved < Closed < Open < Partial`.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        if (self as u8) >= (other as u8) {
            self
        } else {
            other
        }
    }

    /// Returns `true` if caller coverage collection was recorded (not [`Self::NotCollected`]).
    #[must_use]
    pub const fn is_recorded(self) -> bool {
        !matches!(self, Self::NotCollected)
    }

    /// Returns `true` when this status permits specializing `Operation::Unknown` (`Closed` only).
    #[must_use]
    pub const fn can_specialize_operation(self) -> bool {
        matches!(self, Self::Closed)
    }
}

impl fmt::Display for CallerSetStatus {
    /// Formats the caller-set status using its canonical wire string.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CallerSetStatus {
    type Err = WitnessError;

    /// Parses a canonical wire string into a [`CallerSetStatus`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "not_collected" => Ok(Self::NotCollected),
            "none_observed" => Ok(Self::NoneObserved),
            "closed" => Ok(Self::Closed),
            "open" => Ok(Self::Open),
            "partial" => Ok(Self::Partial),
            other => Err(WitnessError::InvalidCallerSetStatus(other.to_owned())),
        }
    }
}

/// Typed representation of a `caller-witness-v1` `"witness"` record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallerWitness {
    /// Whether this route is a `"caller"` invocation or an `"initializer"` setup/factory.
    pub witness_kind: WitnessKind,
    /// Concrete cryptographic [`Operation`] proved along this route (never [`Operation::Unknown`]).
    pub direction: Operation,
    /// Physical terminal [`SiteId`] of the owning usage.
    pub terminal_site: SiteId,
    /// Origin call/setup [`SiteId`], matching `Evidence.site`.
    pub origin_site: SiteId,
    /// Consumer call site (`Some(origin_site)` for `"caller"`, `None` for `"initializer"`).
    pub caller_site: Option<SiteId>,
    /// Setup/factory site (`Some(origin_site)` for `"initializer"`, optional for `"caller"`).
    pub initializer_site: Option<SiteId>,
    /// Deterministic, source-stable receiver identity (never an arena or value index).
    pub receiver_id: String,
    /// Canonical, overload-qualified target symbol at the witnessed edge.
    pub callee_target: String,
    /// Optional branch/guard predicate when the witnessed route is conditional.
    pub path_condition: Option<String>,
    /// Optional [`FlowId`] (`Link` or `ParamOrigin`) capturing ordered intermediate proof steps.
    pub proof_flow: Option<FlowId>,
    /// Ordered intermediate [`SiteId`] chain from origin to terminal (order preserved).
    pub proof_sites: Vec<SiteId>,
    /// Supporting [`EvidenceId`] values along this route (sorted & deduplicated on canonicalize).
    pub correlated_evidence: Vec<EvidenceId>,
    /// Optional type-resolution [`Tier`] (`0..=2`).
    pub tier: Option<Tier>,
}

impl CallerWitness {
    /// Validates all structural and enum invariants of this witness.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError`] if `direction` is `Unknown`, site equality rules fail,
    /// required string fields are empty, or embedded strings contain forward `UsageId`s.
    pub fn validate(&self) -> Result<(), WitnessError> {
        if !self.direction.is_known() {
            return Err(WitnessError::UnknownDirectionNotAllowed);
        }
        match self.witness_kind {
            WitnessKind::Caller => match self.caller_site {
                None => return Err(WitnessError::CallerSiteRequired),
                Some(cs) if cs != self.origin_site => {
                    return Err(WitnessError::SiteMismatch {
                        field: "caller_site",
                        expected: self.origin_site,
                        actual: cs,
                    });
                }
                Some(_) => {}
            },
            WitnessKind::Initializer => {
                if self.caller_site.is_some() {
                    return Err(WitnessError::CallerSiteForbiddenForInitializer);
                }
                match self.initializer_site {
                    None => return Err(WitnessError::InitializerSiteRequired),
                    Some(is) if is != self.origin_site => {
                        return Err(WitnessError::SiteMismatch {
                            field: "initializer_site",
                            expected: self.origin_site,
                            actual: is,
                        });
                    }
                    Some(_) => {}
                }
            }
        }
        if self.receiver_id.is_empty() {
            return Err(WitnessError::EmptyStringField("receiver_id"));
        }
        if UsageId::parse(&self.receiver_id).is_ok() {
            return Err(WitnessError::ForbiddenForwardUsageRef {
                field: "receiver_id".to_owned(),
                value: self.receiver_id.clone(),
            });
        }
        if self.callee_target.is_empty() {
            return Err(WitnessError::EmptyStringField("callee_target"));
        }
        if UsageId::parse(&self.callee_target).is_ok() {
            return Err(WitnessError::ForbiddenForwardUsageRef {
                field: "callee_target".to_owned(),
                value: self.callee_target.clone(),
            });
        }
        if let Some(ref cond) = self.path_condition {
            if cond.is_empty() {
                return Err(WitnessError::EmptyStringField("path_condition"));
            }
            if UsageId::parse(cond).is_ok() {
                return Err(WitnessError::ForbiddenForwardUsageRef {
                    field: "path_condition".to_owned(),
                    value: cond.clone(),
                });
            }
        }
        Ok(())
    }

    /// Canonicalizes `correlated_evidence` (sorted ascending and deduplicated) while preserving
    /// the origin-to-terminal order of `proof_sites`.
    pub fn canonicalize(&mut self) {
        self.correlated_evidence.sort();
        self.correlated_evidence.dedup();
    }

    /// Returns `true` when `correlated_evidence` is strictly sorted in ascending order with no duplicates.
    #[must_use]
    pub fn has_canonical_correlated_evidence(&self) -> bool {
        self.correlated_evidence.windows(2).all(|w| w[0] < w[1])
    }

    /// Derives the deterministic [`EvidenceId`] for this witness under `owner_usage_id`.
    ///
    /// Excludes `proof_sites` and `tier` so duplicate logical routes do not diverge, while
    /// canonicalizing `correlated_evidence` order/uniqueness prior to hashing.
    #[must_use]
    pub fn derive_evidence_id(&self, owner_usage_id: &UsageId) -> EvidenceId {
        let mut correlated: Vec<String> = self
            .correlated_evidence
            .iter()
            .map(EvidenceId::to_canonical_string)
            .collect();
        correlated.sort();
        correlated.dedup();

        let owner_str = owner_usage_id.to_canonical_string();
        let origin_str = self.origin_site.to_canonical_string();
        let terminal_str = self.terminal_site.to_canonical_string();
        let init_str = self
            .initializer_site
            .as_ref()
            .map(SiteId::to_canonical_string);
        let flow_str = self.proof_flow.as_ref().map(FlowId::to_canonical_string);

        let mut input = IdInput::new();
        input
            .with_field_str("evidence")
            .with_field_str("caller_witness")
            .with_field_str(CALLER_WITNESS_SCHEMA_V1)
            .with_field_str(&owner_str)
            .with_field_str(self.witness_kind.as_str())
            .with_field_str(self.direction.as_str())
            .with_field_str(&origin_str)
            .with_field_str(&terminal_str)
            .with_field_opt_str(init_str.as_deref())
            .with_field_str(&self.receiver_id)
            .with_field_str(&self.callee_target)
            .with_field_opt_str(self.path_condition.as_deref())
            .with_field_opt_str(flow_str.as_deref())
            .with_field_list(&correlated);
        EvidenceId::derive(&input)
    }

    /// Encodes this witness into its canonical `caller-witness-v1` `detail` map.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError`] if [`Self::validate`] fails.
    pub fn to_detail(&self) -> Result<BTreeMap<String, DetailValue>, WitnessError> {
        self.validate()?;
        let mut correlated = self.correlated_evidence.clone();
        correlated.sort();
        correlated.dedup();

        let mut detail = BTreeMap::new();
        detail.insert(
            "schema".to_owned(),
            DetailValue::String(CALLER_WITNESS_SCHEMA_V1.to_owned()),
        );
        detail.insert(
            "record_type".to_owned(),
            DetailValue::String(RECORD_TYPE_WITNESS.to_owned()),
        );
        detail.insert(
            "witness_kind".to_owned(),
            DetailValue::String(self.witness_kind.as_str().to_owned()),
        );
        detail.insert(
            "direction".to_owned(),
            DetailValue::String(self.direction.as_str().to_owned()),
        );
        detail.insert(
            "terminal_site".to_owned(),
            DetailValue::String(self.terminal_site.to_canonical_string()),
        );
        detail.insert(
            "origin_site".to_owned(),
            DetailValue::String(self.origin_site.to_canonical_string()),
        );
        if let Some(caller_site) = self.caller_site {
            detail.insert(
                "caller_site".to_owned(),
                DetailValue::String(caller_site.to_canonical_string()),
            );
        }
        if let Some(initializer_site) = self.initializer_site {
            detail.insert(
                "initializer_site".to_owned(),
                DetailValue::String(initializer_site.to_canonical_string()),
            );
        }
        detail.insert(
            "receiver_id".to_owned(),
            DetailValue::String(self.receiver_id.clone()),
        );
        detail.insert(
            "callee_target".to_owned(),
            DetailValue::String(self.callee_target.clone()),
        );
        if let Some(ref cond) = self.path_condition {
            detail.insert(
                "path_condition".to_owned(),
                DetailValue::String(cond.clone()),
            );
        }
        if let Some(flow) = self.proof_flow {
            detail.insert(
                "proof_flow".to_owned(),
                DetailValue::String(flow.to_canonical_string()),
            );
        }
        if !self.proof_sites.is_empty() {
            detail.insert(
                "proof_sites".to_owned(),
                DetailValue::Array(
                    self.proof_sites
                        .iter()
                        .map(|s| DetailValue::String(s.to_canonical_string()))
                        .collect(),
                ),
            );
        }
        if !correlated.is_empty() {
            detail.insert(
                "correlated_evidence".to_owned(),
                DetailValue::Array(
                    correlated
                        .iter()
                        .map(|e| DetailValue::String(e.to_canonical_string()))
                        .collect(),
                ),
            );
        }
        if let Some(tier) = self.tier {
            detail.insert("tier".to_owned(), DetailValue::Int(i64::from(tier.as_u8())));
        }

        Ok(detail)
    }

    /// Parses and validates a [`CallerWitness`] from `Evidence.site` and `Evidence.detail`.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError`] if any schema, enum, type, site-equality, or forward-`UsageId`
    /// constraint is violated.
    pub fn from_detail(
        site: Option<SiteId>,
        detail: &BTreeMap<String, DetailValue>,
    ) -> Result<Self, WitnessError> {
        check_no_forward_usage_refs(detail)?;
        check_schema_and_record_type(detail, RECORD_TYPE_WITNESS)?;
        check_allowed_keys(detail, &WITNESS_ALLOWED_KEYS)?;

        let witness_kind = read_required_str(detail, "witness_kind")?.parse::<WitnessKind>()?;
        let direction_str = read_required_str(detail, "direction")?;
        let direction = Operation::from_str(direction_str)
            .map_err(|_| WitnessError::InvalidDirection(direction_str.to_owned()))?;
        if !direction.is_known() {
            return Err(WitnessError::UnknownDirectionNotAllowed);
        }
        let terminal_site = read_required_site_id(detail, "terminal_site")?;
        let origin_site = read_required_site_id(detail, "origin_site")?;

        match site {
            None => return Err(WitnessError::MissingEvidenceSite),
            Some(actual) if actual != origin_site => {
                return Err(WitnessError::SiteMismatch {
                    field: "evidence.site",
                    expected: origin_site,
                    actual,
                });
            }
            Some(_) => {}
        }

        let caller_site = read_optional_site_id(detail, "caller_site")?;
        let initializer_site = read_optional_site_id(detail, "initializer_site")?;
        let receiver_id = read_required_nonempty_str(detail, "receiver_id")?.to_owned();
        let callee_target = read_required_nonempty_str(detail, "callee_target")?.to_owned();
        let path_condition =
            read_optional_nonempty_str(detail, "path_condition")?.map(str::to_owned);
        let proof_flow = read_optional_flow_id(detail, "proof_flow")?;
        let proof_sites = read_optional_site_id_array(detail, "proof_sites")?;
        let correlated_evidence = read_optional_evidence_id_array(detail, "correlated_evidence")?;
        let tier = read_optional_tier(detail)?;

        let witness = Self {
            witness_kind,
            direction,
            terminal_site,
            origin_site,
            caller_site,
            initializer_site,
            receiver_id,
            callee_target,
            path_condition,
            proof_flow,
            proof_sites,
            correlated_evidence,
            tier,
        };
        witness.validate()?;
        Ok(witness)
    }

    /// Remaps embedded [`SiteId`], [`FlowId`], and [`EvidenceId`] references in-place.
    pub fn remap_ids(
        &mut self,
        site_map: &BTreeMap<SiteId, SiteId>,
        flow_map: &BTreeMap<FlowId, FlowId>,
        evidence_map: &BTreeMap<EvidenceId, EvidenceId>,
    ) {
        remap_site(&mut self.terminal_site, site_map);
        remap_site(&mut self.origin_site, site_map);
        if let Some(ref mut sid) = self.caller_site {
            remap_site(sid, site_map);
        }
        if let Some(ref mut sid) = self.initializer_site {
            remap_site(sid, site_map);
        }
        if let Some(ref mut fid) = self.proof_flow {
            if let Some(&mapped) = flow_map.get(fid) {
                *fid = mapped;
            }
        }
        for sid in &mut self.proof_sites {
            remap_site(sid, site_map);
        }
        for eid in &mut self.correlated_evidence {
            if let Some(&mapped) = evidence_map.get(eid) {
                *eid = mapped;
            }
        }
    }
}

/// Typed representation of a `caller-witness-v1` `"terminal_coverage"` record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TerminalCoverage {
    /// Physical terminal [`SiteId`] covered by this record, matching `Evidence.site`.
    pub terminal_site: SiteId,
    /// Completeness status (`none_observed`, `closed`, `open`, or `partial`).
    pub caller_set_status: CallerSetStatus,
    /// Count of distinct `"caller"` witnesses linked to the owning usage.
    pub witnessed_callers: u64,
    /// Count of distinct `"initializer"` witnesses linked to the owning usage.
    pub witnessed_initializers: u64,
    /// Canonical `"; "`-joined reason tokens (required for `NoneObserved`, `Open`, `Partial`).
    pub reason: Option<String>,
    /// Optional non-negative count of budget exhaustions encountered for this terminal.
    pub budget_hits: Option<u64>,
}

impl TerminalCoverage {
    /// Validates all structural, enum, integer-range, and `reason` invariants.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError`] if `caller_set_status` is [`CallerSetStatus::NotCollected`],
    /// counts exceed `i64::MAX`, `reason` is missing when required, or any `reason` token is invalid.
    pub fn validate(&self) -> Result<(), WitnessError> {
        if !self.caller_set_status.is_recorded() {
            return Err(WitnessError::NonRecordedCallerSetStatus);
        }
        if i64::try_from(self.witnessed_callers).is_err() {
            return Err(WitnessError::CountOutOfRange {
                field: "witnessed_callers",
                value: self.witnessed_callers,
            });
        }
        if i64::try_from(self.witnessed_initializers).is_err() {
            return Err(WitnessError::CountOutOfRange {
                field: "witnessed_initializers",
                value: self.witnessed_initializers,
            });
        }
        if let Some(bh) = self.budget_hits {
            if i64::try_from(bh).is_err() {
                return Err(WitnessError::CountOutOfRange {
                    field: "budget_hits",
                    value: bh,
                });
            }
        }
        if self.caller_set_status == CallerSetStatus::NoneObserved
            && (self.witnessed_callers > 0 || self.witnessed_initializers > 0)
        {
            return Err(WitnessError::NonZeroCountOnNoneObserved {
                callers: self.witnessed_callers,
                initializers: self.witnessed_initializers,
            });
        }
        match self.reason.as_deref() {
            None => {
                if matches!(
                    self.caller_set_status,
                    CallerSetStatus::NoneObserved
                        | CallerSetStatus::Open
                        | CallerSetStatus::Partial
                ) {
                    return Err(WitnessError::ReasonRequired(self.caller_set_status));
                }
            }
            Some(raw) => {
                if UsageId::parse(raw).is_ok() {
                    return Err(WitnessError::ForbiddenForwardUsageRef {
                        field: "reason".to_owned(),
                        value: raw.to_owned(),
                    });
                }
                validate_reason_tokens(raw)?;
            }
        }
        Ok(())
    }

    /// Normalizes `reason` tokens into sorted, deduplicated `"; "`-delimited canonical form.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError::InvalidReasonToken`] if `reason` contains malformed tokens.
    pub fn canonicalize(&mut self) -> Result<(), WitnessError> {
        self.reason = merge_reason_strings(self.reason.as_deref(), None)?;
        Ok(())
    }

    /// Derives the deterministic [`EvidenceId`] for a terminal coverage record.
    #[must_use]
    pub fn derive_evidence_id(&self, owner_usage_id: &UsageId) -> EvidenceId {
        Self::derive_id_for(owner_usage_id, &self.terminal_site)
    }

    /// Derives the deterministic [`EvidenceId`] for `(owner_usage_id, terminal_site)`.
    #[must_use]
    pub fn derive_id_for(owner_usage_id: &UsageId, terminal_site: &SiteId) -> EvidenceId {
        let owner_str = owner_usage_id.to_canonical_string();
        let terminal_str = terminal_site.to_canonical_string();
        let mut input = IdInput::new();
        input
            .with_field_str("evidence")
            .with_field_str("terminal_coverage")
            .with_field_str(CALLER_WITNESS_SCHEMA_V1)
            .with_field_str(&owner_str)
            .with_field_str(&terminal_str);
        EvidenceId::derive(&input)
    }

    /// Encodes this coverage record into its canonical `caller-witness-v1` `detail` map.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError`] if [`Self::validate`] fails.
    pub fn to_detail(&self) -> Result<BTreeMap<String, DetailValue>, WitnessError> {
        self.validate()?;
        let canonical_reason = merge_reason_strings(self.reason.as_deref(), None)?;
        let callers_i64 =
            i64::try_from(self.witnessed_callers).map_err(|_| WitnessError::CountOutOfRange {
                field: "witnessed_callers",
                value: self.witnessed_callers,
            })?;
        let initializers_i64 = i64::try_from(self.witnessed_initializers).map_err(|_| {
            WitnessError::CountOutOfRange {
                field: "witnessed_initializers",
                value: self.witnessed_initializers,
            }
        })?;

        let mut detail = BTreeMap::new();
        detail.insert(
            "schema".to_owned(),
            DetailValue::String(CALLER_WITNESS_SCHEMA_V1.to_owned()),
        );
        detail.insert(
            "record_type".to_owned(),
            DetailValue::String(RECORD_TYPE_TERMINAL_COVERAGE.to_owned()),
        );
        detail.insert(
            "terminal_site".to_owned(),
            DetailValue::String(self.terminal_site.to_canonical_string()),
        );
        detail.insert(
            "caller_set_status".to_owned(),
            DetailValue::String(self.caller_set_status.as_str().to_owned()),
        );
        detail.insert(
            "witnessed_callers".to_owned(),
            DetailValue::Int(callers_i64),
        );
        detail.insert(
            "witnessed_initializers".to_owned(),
            DetailValue::Int(initializers_i64),
        );
        if let Some(reason) = canonical_reason {
            detail.insert("reason".to_owned(), DetailValue::String(reason));
        }
        if let Some(bh) = self.budget_hits {
            let bh_i64 = i64::try_from(bh).map_err(|_| WitnessError::CountOutOfRange {
                field: "budget_hits",
                value: bh,
            })?;
            detail.insert("budget_hits".to_owned(), DetailValue::Int(bh_i64));
        }

        Ok(detail)
    }

    /// Parses and validates a [`TerminalCoverage`] record from `Evidence.site` and `Evidence.detail`.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError`] if any schema, enum, integer-hygiene, reason, or site rule fails.
    pub fn from_detail(
        site: Option<SiteId>,
        detail: &BTreeMap<String, DetailValue>,
    ) -> Result<Self, WitnessError> {
        check_no_forward_usage_refs(detail)?;
        check_schema_and_record_type(detail, RECORD_TYPE_TERMINAL_COVERAGE)?;
        check_allowed_keys(detail, &TERMINAL_COVERAGE_ALLOWED_KEYS)?;

        let terminal_site = read_required_site_id(detail, "terminal_site")?;
        match site {
            None => return Err(WitnessError::MissingEvidenceSite),
            Some(actual) if actual != terminal_site => {
                return Err(WitnessError::SiteMismatch {
                    field: "evidence.site",
                    expected: terminal_site,
                    actual,
                });
            }
            Some(_) => {}
        }

        let caller_set_status =
            CallerSetStatus::parse_recorded(read_required_str(detail, "caller_set_status")?)?;
        let witnessed_callers = read_required_nonneg_i64(detail, "witnessed_callers")?;
        let witnessed_initializers = read_required_nonneg_i64(detail, "witnessed_initializers")?;
        let reason = read_optional_str(detail, "reason")?.map(str::to_owned);
        let budget_hits = read_optional_nonneg_i64(detail, "budget_hits")?;

        let cov = Self {
            terminal_site,
            caller_set_status,
            witnessed_callers,
            witnessed_initializers,
            reason,
            budget_hits,
        };
        cov.validate()?;
        Ok(cov)
    }

    /// Associative, commutative, and idempotent semilattice join for two [`TerminalCoverage`] records.
    ///
    /// Uses `witnessed_callers` and `witnessed_initializers` recomputed from the merged owning
    /// usage witness set, joins `caller_set_status` under
    /// `NoneObserved < Closed < Open < Partial`, merges `reason` via pure `BTreeSet` token union,
    /// and joins `budget_hits` via `max`.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError::ConflictingTerminalSite`] if `self.terminal_site != other.terminal_site`,
    /// or [`WitnessError`] if either input or the recomputed result violates invariants.
    pub fn join(
        &self,
        other: &Self,
        witnessed_callers: u64,
        witnessed_initializers: u64,
    ) -> Result<Self, WitnessError> {
        if self.terminal_site != other.terminal_site {
            return Err(WitnessError::ConflictingTerminalSite {
                expected: self.terminal_site,
                actual: other.terminal_site,
            });
        }
        self.validate()?;
        other.validate()?;

        let caller_set_status = self.caller_set_status.join(other.caller_set_status);
        let reason = merge_reason_strings(self.reason.as_deref(), other.reason.as_deref())?;
        let budget_hits = match (self.budget_hits, other.budget_hits) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let joined = Self {
            terminal_site: self.terminal_site,
            caller_set_status,
            witnessed_callers,
            witnessed_initializers,
            reason,
            budget_hits,
        };
        joined.validate()?;
        Ok(joined)
    }

    /// Remaps embedded [`SiteId`] references in-place.
    pub fn remap_ids(&mut self, site_map: &BTreeMap<SiteId, SiteId>) {
        remap_site(&mut self.terminal_site, site_map);
    }
}

/// Discriminated union of typed `caller-witness-v1` records.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallerWitnessRecord {
    /// Per-route caller or initializer witness (`record_type == "witness"`).
    Witness(CallerWitness),
    /// Terminal-scoped caller-set coverage (`record_type == "terminal_coverage"`).
    TerminalCoverage(TerminalCoverage),
}

impl CallerWitnessRecord {
    /// Parses and validates a `caller-witness-v1` record from `Evidence.site` and `Evidence.detail`.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError`] if `schema`, `record_type`, or any typed field fails validation.
    pub fn from_detail(
        site: Option<SiteId>,
        detail: &BTreeMap<String, DetailValue>,
    ) -> Result<Self, WitnessError> {
        check_no_forward_usage_refs(detail)?;
        let schema = read_required_str(detail, "schema")?;
        if schema != CALLER_WITNESS_SCHEMA_V1 {
            return Err(WitnessError::InvalidSchema(schema.to_owned()));
        }
        match read_required_str(detail, "record_type")? {
            RECORD_TYPE_WITNESS => Ok(Self::Witness(CallerWitness::from_detail(site, detail)?)),
            RECORD_TYPE_TERMINAL_COVERAGE => Ok(Self::TerminalCoverage(
                TerminalCoverage::from_detail(site, detail)?,
            )),
            other => Err(WitnessError::InvalidRecordType(other.to_owned())),
        }
    }
}

/// Returns `true` when `detail["schema"] == "caller-witness-v1"`.
#[must_use]
pub fn is_caller_witness_detail(detail: &BTreeMap<String, DetailValue>) -> bool {
    detail.get("schema").and_then(DetailValue::as_str) == Some(CALLER_WITNESS_SCHEMA_V1)
}

/// Splits and validates a canonical `"; "`-delimited `reason` string into non-empty,
/// trimmed, semicolon-free tokens.
///
/// # Errors
///
/// Returns [`WitnessError::InvalidReasonToken`] if `raw` is empty or any token is empty,
/// untrimmed, or contains `';'`.
pub fn parse_reason_tokens(raw: &str) -> Result<Vec<String>, WitnessError> {
    if raw.is_empty() {
        return Err(WitnessError::InvalidReasonToken(raw.to_owned()));
    }
    let mut tokens = Vec::new();
    for part in raw.split("; ") {
        let trimmed = part.trim();
        if part.is_empty() || trimmed != part || part.contains(';') {
            return Err(WitnessError::InvalidReasonToken(raw.to_owned()));
        }
        tokens.push(part.to_owned());
    }
    Ok(tokens)
}

/// Deduplicates, sorts lexicographically, and joins validated reason tokens with `"; "`.
///
/// # Errors
///
/// Returns [`WitnessError::InvalidReasonToken`] if any token is empty, untrimmed, or contains `';'`.
pub fn format_reason_tokens<I, S>(tokens: I) -> Result<Option<String>, WitnessError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut set = BTreeSet::new();
    for tok in tokens {
        let s = tok.as_ref();
        let trimmed = s.trim();
        if s.is_empty() || trimmed != s || s.contains(';') {
            return Err(WitnessError::InvalidReasonToken(s.to_owned()));
        }
        set.insert(s.to_owned());
    }
    if set.is_empty() {
        Ok(None)
    } else {
        Ok(Some(set.into_iter().collect::<Vec<_>>().join("; ")))
    }
}

/// Validates a canonical `"; "`-delimited reason token string without returning allocated tokens.
///
/// # Errors
///
/// Returns [`WitnessError::InvalidReasonToken`] if `raw` is malformed.
pub fn validate_reason_tokens(raw: &str) -> Result<(), WitnessError> {
    parse_reason_tokens(raw).map(|_| ())
}

/// Parses and merges two optional `reason` strings via pure `BTreeSet` token union.
///
/// # Errors
///
/// Returns [`WitnessError::InvalidReasonToken`] if either input contains malformed tokens.
pub fn merge_reason_strings(
    a: Option<&str>,
    b: Option<&str>,
) -> Result<Option<String>, WitnessError> {
    let mut set = BTreeSet::new();
    if let Some(raw_a) = a {
        for tok in parse_reason_tokens(raw_a)? {
            set.insert(tok);
        }
    }
    if let Some(raw_b) = b {
        for tok in parse_reason_tokens(raw_b)? {
            set.insert(tok);
        }
    }
    if set.is_empty() {
        Ok(None)
    } else {
        Ok(Some(set.into_iter().collect::<Vec<_>>().join("; ")))
    }
}

/// Normalizes a `caller-witness-v1` `Evidence.detail` map in-place:
/// sorts and deduplicates `correlated_evidence` (preserving `proof_sites` order) on `"witness"`
/// records, and canonicalizes `reason` tokens on `"terminal_coverage"` records.
///
/// No-op if `detail` is not a `caller-witness-v1` record.
///
/// # Errors
///
/// Returns [`WitnessError`] if the `caller-witness-v1` fields are malformed.
pub fn canonicalize_caller_witness_detail(
    detail: &mut BTreeMap<String, DetailValue>,
) -> Result<(), WitnessError> {
    if !is_caller_witness_detail(detail) {
        return Ok(());
    }
    let Some(record_type) = detail.get("record_type").and_then(DetailValue::as_str) else {
        return Err(WitnessError::MissingField("record_type"));
    };
    match record_type {
        RECORD_TYPE_WITNESS => {
            if let Some(corr) = detail.get_mut("correlated_evidence") {
                let DetailValue::Array(items) = corr else {
                    return Err(WitnessError::InvalidFieldType {
                        field: "correlated_evidence",
                        expected: "Array<EvidenceId>",
                    });
                };
                let mut ids = Vec::with_capacity(items.len());
                for item in items.iter() {
                    let Some(s) = item.as_str() else {
                        return Err(WitnessError::InvalidFieldType {
                            field: "correlated_evidence",
                            expected: "Array<EvidenceId>",
                        });
                    };
                    let id =
                        EvidenceId::parse(s).map_err(|source| WitnessError::InvalidEvidenceId {
                            field: "correlated_evidence",
                            source,
                        })?;
                    ids.push(id);
                }
                ids.sort();
                ids.dedup();
                *items = ids
                    .into_iter()
                    .map(|id| DetailValue::String(id.to_canonical_string()))
                    .collect();
            }
            Ok(())
        }
        RECORD_TYPE_TERMINAL_COVERAGE => {
            if let Some(reason_val) = detail.get_mut("reason") {
                let Some(raw) = reason_val.as_str() else {
                    return Err(WitnessError::InvalidFieldType {
                        field: "reason",
                        expected: "String",
                    });
                };
                if let Some(canonical) = merge_reason_strings(Some(raw), None)? {
                    *reason_val = DetailValue::String(canonical);
                }
            }
            Ok(())
        }
        other => Err(WitnessError::InvalidRecordType(other.to_owned())),
    }
}

/// Checks `schema == "caller-witness-v1"` and `record_type == expected_record_type`.
fn check_schema_and_record_type(
    detail: &BTreeMap<String, DetailValue>,
    expected_record_type: &str,
) -> Result<(), WitnessError> {
    let schema = read_required_str(detail, "schema")?;
    if schema != CALLER_WITNESS_SCHEMA_V1 {
        return Err(WitnessError::InvalidSchema(schema.to_owned()));
    }
    let record_type = read_required_str(detail, "record_type")?;
    if record_type != expected_record_type {
        return Err(WitnessError::InvalidRecordType(record_type.to_owned()));
    }
    Ok(())
}

/// Rejects any key in `detail` outside `allowed`.
fn check_allowed_keys(
    detail: &BTreeMap<String, DetailValue>,
    allowed: &[&str],
) -> Result<(), WitnessError> {
    for key in detail.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(WitnessError::UnexpectedField(key.clone()));
        }
    }
    Ok(())
}

/// Rejects forbidden forward `UsageId` keys and any `u:<b32>` string values inside `detail`.
fn check_no_forward_usage_refs(detail: &BTreeMap<String, DetailValue>) -> Result<(), WitnessError> {
    for (k, v) in detail {
        if FORBIDDEN_USAGE_KEYS.contains(&k.as_str()) {
            return Err(WitnessError::ForbiddenForwardUsageRef {
                field: k.clone(),
                value: format!("{v:?}"),
            });
        }
        check_detail_value_for_usage_id(k, v)?;
    }
    Ok(())
}

/// Recursively verifies a [`DetailValue`] contains no `UsageId`-formatted strings or keys.
fn check_detail_value_for_usage_id(field: &str, val: &DetailValue) -> Result<(), WitnessError> {
    match val {
        DetailValue::String(s) => {
            if UsageId::parse(s).is_ok() {
                return Err(WitnessError::ForbiddenForwardUsageRef {
                    field: field.to_owned(),
                    value: s.clone(),
                });
            }
        }
        DetailValue::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let item_field = format!("{field}[{idx}]");
                check_detail_value_for_usage_id(&item_field, item)?;
            }
        }
        DetailValue::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_USAGE_KEYS.contains(&k.as_str()) {
                    return Err(WitnessError::ForbiddenForwardUsageRef {
                        field: format!("{field}.{k}"),
                        value: format!("{v:?}"),
                    });
                }
                let nested_field = format!("{field}.{k}");
                check_detail_value_for_usage_id(&nested_field, v)?;
            }
        }
        DetailValue::Null | DetailValue::Bool(_) | DetailValue::Int(_) | DetailValue::Uint(_) => {}
    }
    Ok(())
}

/// Reads a required UTF-8 string field from `detail`.
fn read_required_str<'a>(
    detail: &'a BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<&'a str, WitnessError> {
    let Some(val) = detail.get(field) else {
        return Err(WitnessError::MissingField(field));
    };
    val.as_str().ok_or(WitnessError::InvalidFieldType {
        field,
        expected: "String",
    })
}

/// Reads an optional UTF-8 string field from `detail`.
fn read_optional_str<'a>(
    detail: &'a BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<Option<&'a str>, WitnessError> {
    let Some(val) = detail.get(field) else {
        return Ok(None);
    };
    val.as_str()
        .map(Some)
        .ok_or(WitnessError::InvalidFieldType {
            field,
            expected: "String",
        })
}

/// Reads a required non-empty UTF-8 string field from `detail`.
fn read_required_nonempty_str<'a>(
    detail: &'a BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<&'a str, WitnessError> {
    let s = read_required_str(detail, field)?;
    if s.is_empty() {
        return Err(WitnessError::EmptyStringField(field));
    }
    Ok(s)
}

/// Reads an optional non-empty UTF-8 string field from `detail`.
fn read_optional_nonempty_str<'a>(
    detail: &'a BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<Option<&'a str>, WitnessError> {
    let Some(s) = read_optional_str(detail, field)? else {
        return Ok(None);
    };
    if s.is_empty() {
        return Err(WitnessError::EmptyStringField(field));
    }
    Ok(Some(s))
}

/// Reads a required [`SiteId`] field from `detail`.
fn read_required_site_id(
    detail: &BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<SiteId, WitnessError> {
    let raw = read_required_str(detail, field)?;
    SiteId::parse(raw).map_err(|source| WitnessError::InvalidSiteId { field, source })
}

/// Reads an optional [`SiteId`] field from `detail`.
fn read_optional_site_id(
    detail: &BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<Option<SiteId>, WitnessError> {
    let Some(raw) = read_optional_str(detail, field)? else {
        return Ok(None);
    };
    SiteId::parse(raw)
        .map(Some)
        .map_err(|source| WitnessError::InvalidSiteId { field, source })
}

/// Reads an optional [`FlowId`] field from `detail`.
fn read_optional_flow_id(
    detail: &BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<Option<FlowId>, WitnessError> {
    let Some(raw) = read_optional_str(detail, field)? else {
        return Ok(None);
    };
    FlowId::parse(raw)
        .map(Some)
        .map_err(|source| WitnessError::InvalidFlowId { field, source })
}

/// Reads an optional `Array<SiteId>` field from `detail` while preserving element order.
fn read_optional_site_id_array(
    detail: &BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<Vec<SiteId>, WitnessError> {
    let Some(val) = detail.get(field) else {
        return Ok(Vec::new());
    };
    let DetailValue::Array(items) = val else {
        return Err(WitnessError::InvalidFieldType {
            field,
            expected: "Array<SiteId>",
        });
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(WitnessError::InvalidFieldType {
                field,
                expected: "Array<SiteId>",
            });
        };
        let sid =
            SiteId::parse(s).map_err(|source| WitnessError::InvalidSiteId { field, source })?;
        out.push(sid);
    }
    Ok(out)
}

/// Reads an optional `Array<EvidenceId>` field from `detail`.
fn read_optional_evidence_id_array(
    detail: &BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<Vec<EvidenceId>, WitnessError> {
    let Some(val) = detail.get(field) else {
        return Ok(Vec::new());
    };
    let DetailValue::Array(items) = val else {
        return Err(WitnessError::InvalidFieldType {
            field,
            expected: "Array<EvidenceId>",
        });
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(WitnessError::InvalidFieldType {
                field,
                expected: "Array<EvidenceId>",
            });
        };
        let eid = EvidenceId::parse(s)
            .map_err(|source| WitnessError::InvalidEvidenceId { field, source })?;
        out.push(eid);
    }
    Ok(out)
}

/// Reads an optional [`Tier`] strictly encoded as `DetailValue::Int(0..=2)`.
fn read_optional_tier(
    detail: &BTreeMap<String, DetailValue>,
) -> Result<Option<Tier>, WitnessError> {
    let Some(val) = detail.get("tier") else {
        return Ok(None);
    };
    let DetailValue::Int(raw) = val else {
        return Err(WitnessError::InvalidFieldType {
            field: "tier",
            expected: "Int(i64)",
        });
    };
    match *raw {
        0 => Ok(Some(Tier::Tier0)),
        1 => Ok(Some(Tier::Tier1)),
        2 => Ok(Some(Tier::Tier2)),
        other => Err(WitnessError::InvalidTier(other)),
    }
}

/// Reads a required non-negative count strictly encoded as `DetailValue::Int(i64)`.
fn read_required_nonneg_i64(
    detail: &BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<u64, WitnessError> {
    let Some(val) = detail.get(field) else {
        return Err(WitnessError::MissingField(field));
    };
    let DetailValue::Int(raw) = val else {
        return Err(WitnessError::InvalidFieldType {
            field,
            expected: "Int(i64)",
        });
    };
    if *raw < 0 {
        return Err(WitnessError::NegativeCount { field, value: *raw });
    }
    Ok(u64::try_from(*raw).expect("non-negative i64 fits in u64"))
}

/// Reads an optional non-negative count strictly encoded as `DetailValue::Int(i64)`.
fn read_optional_nonneg_i64(
    detail: &BTreeMap<String, DetailValue>,
    field: &'static str,
) -> Result<Option<u64>, WitnessError> {
    let Some(val) = detail.get(field) else {
        return Ok(None);
    };
    let DetailValue::Int(raw) = val else {
        return Err(WitnessError::InvalidFieldType {
            field,
            expected: "Int(i64)",
        });
    };
    if *raw < 0 {
        return Err(WitnessError::NegativeCount { field, value: *raw });
    }
    Ok(Some(
        u64::try_from(*raw).expect("non-negative i64 fits in u64"),
    ))
}

/// Replaces `sid` with its mapped value if present in `site_map`.
fn remap_site(sid: &mut SiteId, site_map: &BTreeMap<SiteId, SiteId>) {
    if let Some(&mapped) = site_map.get(sid) {
        *sid = mapped;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ComponentId;

    /// Builds deterministic realistic crypto sites modeled on JJWT `GcmAesAeadAlgorithm` / `AesAlgorithm#withCipher`.
    fn jjwt_fixture_ids() -> (UsageId, SiteId, SiteId, SiteId, FlowId, EvidenceId) {
        let comp = ComponentId::derive_from_identity("pkg:maven/io.jsonwebtoken/jjwt-impl");
        let origin = SiteId::derive_from_parts(
            &comp,
            "impl/src/main/java/io/jsonwebtoken/impl/security/GcmAesAeadAlgorithm.java",
            Some("io.jsonwebtoken.impl.security.GcmAesAeadAlgorithm#decrypt"),
            &[0x10; 32],
            0,
        );
        let init = SiteId::derive_from_parts(
            &comp,
            "impl/src/main/java/io/jsonwebtoken/impl/security/GcmAesAeadAlgorithm.java",
            Some("io.jsonwebtoken.impl.security.GcmAesAeadAlgorithm#decrypt"),
            &[0x11; 32],
            1,
        );
        let terminal = SiteId::derive_from_parts(
            &comp,
            "impl/src/main/java/io/jsonwebtoken/impl/security/AesAlgorithm.java",
            Some("io.jsonwebtoken.impl.security.AesAlgorithm#withCipher"),
            &[0x12; 32],
            0,
        );
        let usage = UsageId::derive_from_parts(&terminal, "unknown", &[], None);
        let mut f_in = IdInput::new();
        f_in.with_field_str("flow")
            .with_field_str("jjwt-link")
            .with_field_str(&origin.to_canonical_string())
            .with_field_str(&terminal.to_canonical_string());
        let flow = FlowId::derive(&f_in);

        let mut e_in = IdInput::new();
        e_in.with_field_str("ev")
            .with_field_str("cipher-init-decrypt");
        let corr = EvidenceId::derive(&e_in);

        (usage, origin, init, terminal, flow, corr)
    }

    /// Verifies `CallerWitness` detail round-trip, `DetailValue::Int`, `proof_sites` order preservation,
    /// and `EvidenceId` invariance to `tier` and `proof_sites`.
    #[test]
    fn caller_witness_round_trip_and_id_invariance() {
        let (usage, origin, init, terminal, flow, corr1) = jjwt_fixture_ids();
        let mut e_in2 = IdInput::new();
        e_in2.with_field_str("ev").with_field_str("gcm-params");
        let corr2 = EvidenceId::derive(&e_in2);

        let witness_a = CallerWitness {
            witness_kind: WitnessKind::Caller,
            direction: Operation::Decrypt,
            terminal_site: terminal,
            origin_site: origin,
            caller_site: Some(origin),
            initializer_site: Some(init),
            receiver_id: format!("alloc:{}", init.to_canonical_string()),
            callee_target: "io.jsonwebtoken.impl.security.AesAlgorithm#withCipher(javax.crypto.Cipher,java.io.InputStream,java.io.InputStream,java.io.OutputStream)".to_owned(),
            path_condition: Some("decryptRequest != null".to_owned()),
            proof_flow: Some(flow),
            proof_sites: vec![origin, init, terminal],
            correlated_evidence: vec![corr2, corr1, corr2],
            tier: Some(Tier::Tier2),
        };
        let witness_b = CallerWitness {
            proof_sites: vec![terminal, init, origin],
            tier: Some(Tier::Tier1),
            correlated_evidence: vec![corr1, corr2],
            ..witness_a.clone()
        };

        assert_eq!(
            witness_a.derive_evidence_id(&usage),
            witness_b.derive_evidence_id(&usage)
        );

        let detail = witness_a.to_detail().expect("valid witness");
        assert!(matches!(detail.get("tier"), Some(DetailValue::Int(2))));

        let parsed = CallerWitness::from_detail(Some(origin), &detail).expect("parse back");
        assert!(parsed.has_canonical_correlated_evidence());
        assert_eq!(parsed.proof_sites, vec![origin, init, terminal]);
        assert_ne!(parsed.proof_sites, witness_b.proof_sites);

        // JSON round-trip preserves DetailValue::Int equality.
        let json = serde_json::to_string(&detail).expect("serialize");
        let reparsed_detail: BTreeMap<String, DetailValue> =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(reparsed_detail, detail);
    }

    /// Verifies `CallerWitness` and `TerminalCoverage` reject `Uint`, `Unknown` direction,
    /// forward `UsageId` keys/values, `"not_collected"` on wire, and malformed `reason` tokens.
    #[test]
    fn witness_hygiene_and_rejection_rules() {
        let (usage, origin, init, terminal, _, _) = jjwt_fixture_ids();
        let valid = CallerWitness {
            witness_kind: WitnessKind::Caller,
            direction: Operation::Decrypt,
            terminal_site: terminal,
            origin_site: origin,
            caller_site: Some(origin),
            initializer_site: Some(init),
            receiver_id: format!("alloc:{}", init.to_canonical_string()),
            callee_target: "AesAlgorithm#withCipher".to_owned(),
            path_condition: None,
            proof_flow: None,
            proof_sites: vec![origin, terminal],
            correlated_evidence: Vec::new(),
            tier: Some(Tier::Tier2),
        };
        let base_detail = valid.to_detail().expect("valid");

        // Reject DetailValue::Uint(2) for tier.
        let mut uint_detail = base_detail.clone();
        uint_detail.insert("tier".to_owned(), DetailValue::Uint(2));
        assert!(matches!(
            CallerWitness::from_detail(Some(origin), &uint_detail),
            Err(WitnessError::InvalidFieldType { field: "tier", .. })
        ));

        // Reject forward UsageId key and value.
        let mut usage_key_detail = base_detail.clone();
        usage_key_detail.insert(
            "owner_usage_id".to_owned(),
            DetailValue::String(usage.to_canonical_string()),
        );
        assert!(matches!(
            CallerWitness::from_detail(Some(origin), &usage_key_detail),
            Err(WitnessError::ForbiddenForwardUsageRef { .. })
        ));

        let mut usage_val_detail = base_detail.clone();
        usage_val_detail.insert(
            "receiver_id".to_owned(),
            DetailValue::String(usage.to_canonical_string()),
        );
        assert!(matches!(
            CallerWitness::from_detail(Some(origin), &usage_val_detail),
            Err(WitnessError::ForbiddenForwardUsageRef { .. })
        ));

        // Reject unknown direction.
        let mut unknown_dir_detail = base_detail;
        unknown_dir_detail.insert(
            "direction".to_owned(),
            DetailValue::String("unknown".to_owned()),
        );
        assert!(matches!(
            CallerWitness::from_detail(Some(origin), &unknown_dir_detail),
            Err(WitnessError::UnknownDirectionNotAllowed)
        ));

        // Reject NotCollected on TerminalCoverage wire.
        let bad_cov = TerminalCoverage {
            terminal_site: terminal,
            caller_set_status: CallerSetStatus::NotCollected,
            witnessed_callers: 0,
            witnessed_initializers: 0,
            reason: None,
            budget_hits: None,
        };
        assert!(matches!(
            bad_cov.validate(),
            Err(WitnessError::NonRecordedCallerSetStatus)
        ));

        // Reject raw semicolon without canonical `"; "` separation.
        assert!(parse_reason_tokens("public_exported_helper;unresolved_callback").is_err());
        assert!(parse_reason_tokens("public_exported_helper; ").is_err());
        assert!(parse_reason_tokens(" public_exported_helper").is_err());
        assert_eq!(
            parse_reason_tokens("open_helper; unresolved_callback").expect("valid tokens"),
            vec!["open_helper", "unresolved_callback"]
        );
    }

    /// Verifies `TerminalCoverage::join` semilattice laws and status ordering.
    #[test]
    fn terminal_coverage_semilattice_order_and_join() {
        assert!(CallerSetStatus::NotCollected < CallerSetStatus::NoneObserved);
        assert!(CallerSetStatus::NoneObserved < CallerSetStatus::Closed);
        assert!(CallerSetStatus::Closed < CallerSetStatus::Open);
        assert!(CallerSetStatus::Open < CallerSetStatus::Partial);

        let (_usage, _, _, terminal, _, _) = jjwt_fixture_ids();
        let none_obs = TerminalCoverage {
            terminal_site: terminal,
            caller_set_status: CallerSetStatus::NoneObserved,
            witnessed_callers: 0,
            witnessed_initializers: 0,
            reason: Some("no_callers_in_module".to_owned()),
            budget_hits: Some(0),
        };
        let closed = TerminalCoverage {
            terminal_site: terminal,
            caller_set_status: CallerSetStatus::Closed,
            witnessed_callers: 1,
            witnessed_initializers: 0,
            reason: None,
            budget_hits: None,
        };
        let open = TerminalCoverage {
            terminal_site: terminal,
            caller_set_status: CallerSetStatus::Open,
            witnessed_callers: 1,
            witnessed_initializers: 1,
            reason: Some("public_exported_helper".to_owned()),
            budget_hits: Some(2),
        };

        let ab = none_obs.join(&closed, 1, 0).expect("ab");
        let ab_c = ab.join(&open, 2, 1).expect("ab_c");
        let bc = closed.join(&open, 2, 1).expect("bc");
        let a_bc = none_obs.join(&bc, 2, 1).expect("a_bc");
        assert_eq!(ab_c, a_bc);
        assert_eq!(ab_c.caller_set_status, CallerSetStatus::Open);
        assert_eq!(
            ab_c.reason.as_deref(),
            Some("no_callers_in_module; public_exported_helper")
        );
        assert_eq!(ab_c.budget_hits, Some(2));
        assert!(ab_c.to_detail().is_ok());
    }
}
