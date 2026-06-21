// Breadcrumb: crates/qlens-qlg/src/witness.rs — Evidence-typed adapters for caller-witness-v1 records.
//! Conversions between typed `qlens_core` caller-witness records and QLG [`Evidence`] entities.

use std::collections::BTreeMap;

use qlens_core::{
    is_caller_witness_detail, CallerWitness, CallerWitnessRecord, EvidenceId, EvidenceKind, FlowId,
    SiteId, TerminalCoverage, UsageId, WitnessError,
};

use crate::model::Evidence;

/// Returns `true` when `evidence` represents a `caller-witness-v1` summary record.
#[must_use]
pub fn is_caller_witness_evidence(evidence: &Evidence) -> bool {
    evidence.kind == EvidenceKind::Summary && is_caller_witness_detail(&evidence.detail)
}

/// Encodes a [`CallerWitness`] into a canonical [`Evidence`] record with a derived [`EvidenceId`].
///
/// # Errors
///
/// Returns [`WitnessError`] if [`CallerWitness::to_detail`] rejects any invariant.
pub fn caller_witness_to_evidence(
    witness: &CallerWitness,
    owner_usage_id: &UsageId,
) -> Result<Evidence, WitnessError> {
    caller_witness_to_evidence_with_id(witness, witness.derive_evidence_id(owner_usage_id))
}

/// Encodes a [`CallerWitness`] into an [`Evidence`] record using an explicit [`EvidenceId`].
///
/// # Errors
///
/// Returns [`WitnessError`] if [`CallerWitness::to_detail`] rejects any invariant.
pub fn caller_witness_to_evidence_with_id(
    witness: &CallerWitness,
    id: EvidenceId,
) -> Result<Evidence, WitnessError> {
    let detail = witness.to_detail()?;
    Ok(Evidence {
        id,
        kind: EvidenceKind::Summary,
        site: Some(witness.origin_site),
        model: None,
        detail,
        extra: BTreeMap::new(),
    })
}

/// Parses and validates a [`CallerWitness`] from an [`Evidence`] record.
///
/// # Errors
///
/// Returns [`WitnessError::InvalidEvidenceKind`] when `evidence.kind != EvidenceKind::Summary`,
/// or any [`WitnessError`] reported by [`CallerWitness::from_detail`].
pub fn caller_witness_from_evidence(evidence: &Evidence) -> Result<CallerWitness, WitnessError> {
    if evidence.kind != EvidenceKind::Summary {
        return Err(WitnessError::InvalidEvidenceKind {
            expected: EvidenceKind::Summary,
            found: evidence.kind,
        });
    }
    CallerWitness::from_detail(evidence.site, &evidence.detail)
}

/// Encodes a [`TerminalCoverage`] record into a canonical [`Evidence`] item with a derived ID.
///
/// # Errors
///
/// Returns [`WitnessError`] if [`TerminalCoverage::to_detail`] rejects any invariant.
pub fn terminal_coverage_to_evidence(
    coverage: &TerminalCoverage,
    owner_usage_id: &UsageId,
) -> Result<Evidence, WitnessError> {
    terminal_coverage_to_evidence_with_id(coverage, coverage.derive_evidence_id(owner_usage_id))
}

/// Encodes a [`TerminalCoverage`] record into an [`Evidence`] item with an explicit [`EvidenceId`].
///
/// # Errors
///
/// Returns [`WitnessError`] if [`TerminalCoverage::to_detail`] rejects any invariant.
pub fn terminal_coverage_to_evidence_with_id(
    coverage: &TerminalCoverage,
    id: EvidenceId,
) -> Result<Evidence, WitnessError> {
    let detail = coverage.to_detail()?;
    Ok(Evidence {
        id,
        kind: EvidenceKind::Summary,
        site: Some(coverage.terminal_site),
        model: None,
        detail,
        extra: BTreeMap::new(),
    })
}

/// Parses and validates a [`TerminalCoverage`] record from an [`Evidence`] item.
///
/// # Errors
///
/// Returns [`WitnessError::InvalidEvidenceKind`] when `evidence.kind != EvidenceKind::Summary`,
/// or any [`WitnessError`] reported by [`TerminalCoverage::from_detail`].
pub fn terminal_coverage_from_evidence(
    evidence: &Evidence,
) -> Result<TerminalCoverage, WitnessError> {
    if evidence.kind != EvidenceKind::Summary {
        return Err(WitnessError::InvalidEvidenceKind {
            expected: EvidenceKind::Summary,
            found: evidence.kind,
        });
    }
    TerminalCoverage::from_detail(evidence.site, &evidence.detail)
}

/// Parses and validates either a witness or terminal-coverage record from an [`Evidence`] item.
///
/// # Errors
///
/// Returns [`WitnessError::InvalidEvidenceKind`] when `evidence.kind != EvidenceKind::Summary`,
/// or any [`WitnessError`] reported by [`CallerWitnessRecord::from_detail`].
pub fn caller_witness_record_from_evidence(
    evidence: &Evidence,
) -> Result<CallerWitnessRecord, WitnessError> {
    if evidence.kind != EvidenceKind::Summary {
        return Err(WitnessError::InvalidEvidenceKind {
            expected: EvidenceKind::Summary,
            found: evidence.kind,
        });
    }
    CallerWitnessRecord::from_detail(evidence.site, &evidence.detail)
}

/// Remaps embedded site, flow, and evidence IDs inside a `caller-witness-v1` [`Evidence`] record
/// and writes back canonicalized `detail` fields in place.
///
/// No-op when `evidence` is not a `caller-witness-v1` summary record.
///
/// # Errors
///
/// Returns [`WitnessError`] if the embedded record fails validation or re-encoding.
pub fn remap_and_canonicalize_evidence(
    evidence: &mut Evidence,
    site_map: &BTreeMap<SiteId, SiteId>,
    flow_map: &BTreeMap<FlowId, FlowId>,
    evidence_map: &BTreeMap<EvidenceId, EvidenceId>,
) -> Result<(), WitnessError> {
    if !is_caller_witness_evidence(evidence) {
        return Ok(());
    }
    match caller_witness_record_from_evidence(evidence)? {
        CallerWitnessRecord::Witness(mut witness) => {
            witness.remap_ids(site_map, flow_map, evidence_map);
            witness.canonicalize();
            evidence.site = Some(witness.origin_site);
            evidence.detail = witness.to_detail()?;
        }
        CallerWitnessRecord::TerminalCoverage(mut coverage) => {
            coverage.remap_ids(site_map);
            coverage.canonicalize()?;
            evidence.site = Some(coverage.terminal_site);
            evidence.detail = coverage.to_detail()?;
        }
    }
    Ok(())
}
