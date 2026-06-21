// Breadcrumb: crates/qlens-kb/src/kb/index/oid.rs — Algorithm registry, curve, and OID index builders.
//! Builds algorithm ID, curve, and OID lookup tables.

use std::collections::BTreeMap;

use qlens_core::{Calg, ParamRole, ParamValue, PqAssumption};

use crate::model::{AlgorithmDef, CurveDef, OidResolution};

use super::super::validate::{
    validate_algorithm_bit_lengths, validate_algorithm_codepoints, validate_algorithm_cyclonedx,
    validate_algorithm_oids, validate_algorithm_registry_assumptions, validate_algorithm_spki,
};
use super::super::KbError;
use super::FxMap;

/// Indexed algorithm and OID lookup tables.
pub(super) struct AlgorithmOidIndex {
    pub(super) alg_by_id: FxMap<String, usize>,
    pub(super) oid_to_alg: FxMap<String, usize>,
    pub(super) oid_resolutions: FxMap<String, OidResolution>,
    pub(super) pgp_pubkey_alg_to_alg: FxMap<u8, usize>,
}

/// Indexed elliptic curve name and OID lookup tables.
pub(super) struct CurveOidIndex {
    pub(super) curve_by_key: FxMap<String, usize>,
    pub(super) oid_to_curve: FxMap<String, usize>,
}

/// Validates algorithms and constructs algorithm and OID indexes.
pub(super) fn build_algorithm_and_oid_index(
    algorithms: &[AlgorithmDef],
    declared_pq_assumptions: &BTreeMap<PqAssumption, Vec<String>>,
) -> Result<AlgorithmOidIndex, KbError> {
    let mut alg_by_id = FxMap::default();
    let mut oid_to_alg: FxMap<String, usize> = FxMap::default();
    let mut oid_resolutions = FxMap::default();
    let mut pgp_pubkey_alg_to_alg: FxMap<u8, usize> = FxMap::default();

    for (idx, alg) in algorithms.iter().enumerate() {
        if alg_by_id.insert(alg.id.to_ascii_lowercase(), idx).is_some() {
            return Err(KbError::Schema(format!(
                "duplicate algorithm ID `{}`",
                alg.id
            )));
        }
        for oid in &alg.oids {
            if let Some(&prev_idx) = oid_to_alg.get(oid.as_str()) {
                if prev_idx != idx {
                    return Err(KbError::Schema(format!(
                        "OID `{oid}` is listed in two algorithm families: `{}` and `{}`",
                        algorithms[prev_idx].id, alg.id
                    )));
                }
            }
            oid_to_alg.insert(oid.as_str().to_owned(), idx);
            let calg = Calg::from_id(&alg.id).map_err(|_| KbError::InvalidAlgorithmReference {
                file: "algorithms".to_owned(),
                pointer: format!("/{idx}/id"),
                value: alg.id.clone(),
            })?;
            oid_resolutions
                .entry(oid.as_str().to_owned())
                .or_insert_with(|| OidResolution {
                    calg,
                    algorithm: alg.id.clone(),
                    parameter_set: None,
                    curve: None,
                    params: BTreeMap::new(),
                });
        }
        for (pset_name, pset_def) in &alg.parameter_sets {
            if let Some(oid) = &pset_def.oid {
                if let Some(&prev_idx) = oid_to_alg.get(oid.as_str()) {
                    if prev_idx != idx {
                        return Err(KbError::Schema(format!(
                            "OID `{oid}` is listed in two algorithm families: `{}` and `{}`",
                            algorithms[prev_idx].id, alg.id
                        )));
                    }
                }
                oid_to_alg.insert(oid.as_str().to_owned(), idx);
                let mut params = BTreeMap::new();
                for (k, v) in &pset_def.params {
                    params.insert(k.clone(), v.to_param_value());
                }
                let calg = Calg::new(&alg.id, Some(pset_name.clone())).map_err(|source| {
                    KbError::InvalidCalg {
                        calg: alg.id.clone(),
                        source,
                    }
                })?;
                oid_resolutions.insert(
                    oid.as_str().to_owned(),
                    OidResolution {
                        calg,
                        algorithm: alg.id.clone(),
                        parameter_set: Some(pset_name.clone()),
                        curve: None,
                        params,
                    },
                );
            }
        }
    }

    validate_algorithm_registry_assumptions(algorithms, &alg_by_id, declared_pq_assumptions)?;
    validate_algorithm_cyclonedx(algorithms)?;
    validate_algorithm_bit_lengths(algorithms)?;
    validate_algorithm_codepoints(algorithms)?;
    validate_algorithm_oids(algorithms)?;
    validate_algorithm_spki(algorithms)?;

    for (idx, alg) in algorithms.iter().enumerate() {
        if let Some(cp) = &alg.codepoints {
            for &pgp_id in &cp.pgp_pubkey_alg {
                if let Some(&prev_idx) = pgp_pubkey_alg_to_alg.get(&pgp_id) {
                    if prev_idx != idx {
                        return Err(KbError::Schema(format!(
                            "pgp_pubkey_alg `{pgp_id}` is listed in two algorithm families: `{}` and `{}`",
                            algorithms[prev_idx].id, alg.id
                        )));
                    }
                }
                pgp_pubkey_alg_to_alg.insert(pgp_id, idx);
            }
        }
    }

    Ok(AlgorithmOidIndex {
        alg_by_id,
        oid_to_alg,
        oid_resolutions,
        pgp_pubkey_alg_to_alg,
    })
}

/// Validates curve references and populates curve name and OID lookup tables.
pub(super) fn index_curves(
    curves: &[CurveDef],
    alg_by_id: &FxMap<String, usize>,
    oid_to_alg: &mut FxMap<String, usize>,
    oid_resolutions: &mut FxMap<String, OidResolution>,
) -> Result<CurveOidIndex, KbError> {
    let mut curve_by_key = FxMap::default();
    let mut oid_to_curve = FxMap::default();
    for (idx, curve) in curves.iter().enumerate() {
        let alg_key = curve.algorithm.to_ascii_lowercase();
        let Some(&alg_idx) = alg_by_id.get(&alg_key) else {
            return Err(KbError::Schema(format!(
                "curve `{}` references unknown algorithm `{}`",
                curve.id, curve.algorithm
            )));
        };
        curve_by_key.insert(curve.id.to_ascii_lowercase(), idx);
        for alias in &curve.aliases {
            curve_by_key.insert(alias.to_ascii_lowercase(), idx);
        }
        for oid in &curve.oids {
            oid_to_curve.insert(oid.as_str().to_owned(), idx);
            oid_to_alg.entry(oid.as_str().to_owned()).or_insert(alg_idx);
            let params = BTreeMap::from([(
                ParamRole::CURVE.to_owned(),
                ParamValue::String(curve.id.clone()),
            )]);
            let calg = Calg::from_id(&curve.algorithm).map_err(|source| KbError::InvalidCalg {
                calg: curve.algorithm.clone(),
                source,
            })?;
            oid_resolutions
                .entry(oid.as_str().to_owned())
                .or_insert_with(|| OidResolution {
                    calg,
                    algorithm: curve.algorithm.clone(),
                    parameter_set: None,
                    curve: Some(curve.id.clone()),
                    params,
                });
        }
    }

    Ok(CurveOidIndex {
        curve_by_key,
        oid_to_curve,
    })
}
