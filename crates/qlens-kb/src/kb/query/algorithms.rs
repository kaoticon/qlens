// Breadcrumb: crates/qlens-kb/src/kb/query/algorithms.rs — Algorithm, curve, OID, and quantum-status queries.
//! Algorithm registry, curve, OID, classical bit-strength, and quantum-status queries.

use std::collections::BTreeMap;

use qlens_core::{
    AlgorithmDescriptor, Calg, CycloneDxData, DetailValue, Oid, ParamRole, ParamValue,
    PqAssumption, QuantumStatus, QuantumStatusKind,
};

use crate::model::{
    AlgorithmDef, CurveDef, EffectiveBitsSpec, ModeProperties, OidResolution, ParameterSetDef,
    SecurityStatus, YamlScalar,
};

use super::super::validate::{algorithm_cyclonedx_enums, derive_pq_legs_for_alg};
use super::super::Kb;

impl Kb {
    /// Looks up a canonical algorithm definition by its lowercase registry ID (`aes`, `ml-kem`, ...).
    #[must_use]
    pub fn algorithm(&self, id: &str) -> Option<&AlgorithmDef> {
        let lower;
        let key = if id.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = id.to_ascii_lowercase();
            lower.as_str()
        } else {
            id
        };
        let &idx = self.inner.alg_by_id.get(key)?;
        self.inner.algorithms.get(idx)
    }

    /// Returns the optional KB cryptographic hygiene status for algorithm registry ID `id`.
    #[must_use]
    pub fn algorithm_security_status(&self, id: &str) -> Option<SecurityStatus> {
        self.algorithm(id)?.security_status
    }

    /// Returns the optional KB cryptographic hygiene status for elliptic curve `name` or alias.
    #[must_use]
    pub fn curve_security_status(&self, name: &str) -> Option<SecurityStatus> {
        self.curve(name)?.security_status
    }

    /// Returns the CycloneDX 1.7 `mode` enum tokens declared in `algorithm-registry.schema.json`.
    pub fn cyclonedx_modes(&self) -> impl Iterator<Item = &str> {
        algorithm_cyclonedx_enums()
            .enums
            .get("mode")
            .into_iter()
            .flat_map(|set| set.iter().map(String::as_str))
    }

    /// Returns behavioral properties declared for cipher `mode` in `algorithms/families.yaml`.
    #[must_use]
    pub fn mode_properties(&self, mode: &str) -> Option<&ModeProperties> {
        let key = mode.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        self.inner.mode_properties.get(&key)
    }

    /// Returns the KB-declared post-quantum assumption identifiers mapped to their ancestor prefixes.
    #[must_use]
    pub fn pq_assumptions(&self) -> &BTreeMap<PqAssumption, Vec<String>> {
        &self.inner.pq_assumptions
    }

    /// Returns the KB-declared ancestor prefixes for `assumption`, if present.
    #[must_use]
    pub fn pq_assumption_ancestors(&self, assumption: &PqAssumption) -> Option<&[String]> {
        self.inner.pq_assumptions.get(assumption).map(Vec::as_slice)
    }

    /// Returns `true` when `value` matches a KB-declared PQ assumption ID or ancestor prefix.
    ///
    /// When the loaded KB defines no `pq_assumptions` hierarchy (for example in minimal fixtures),
    /// accepts any syntactically valid three-segment [`PqAssumption`] or its structural ancestors.
    #[must_use]
    pub fn is_valid_pq_assumption_or_ancestor(&self, value: &str) -> bool {
        if self.inner.pq_assumption_tokens.is_empty() {
            return PqAssumption::parse(value).is_ok()
                || (!value.is_empty()
                    && value.split('.').count() <= 2
                    && value.split('.').all(|seg| {
                        let bytes = seg.as_bytes();
                        !bytes.is_empty()
                            && bytes[0].is_ascii_lowercase()
                            && bytes[1..]
                                .iter()
                                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    }));
        }
        self.inner.pq_assumption_tokens.contains(value)
    }

    /// Builds the canonical algorithm asset enriched with KB security metadata,
    /// resolved PKIX / ASN.1 object identifier, and CycloneDX properties before
    /// attaching evidence-specific site references.
    #[must_use]
    pub fn algorithm_asset(&self, calg: &Calg) -> AlgorithmDescriptor {
        self.algorithm_asset_with_params(calg, &BTreeMap::new())
    }

    /// Builds an [`AlgorithmDescriptor`] for `calg` evaluated with separate parameter bindings.
    #[must_use]
    pub fn algorithm_asset_with_params(
        &self,
        calg: &Calg,
        raw_params: &BTreeMap<String, ParamValue>,
    ) -> AlgorithmDescriptor {
        let alg_def = self.algorithm(calg.registry_id());
        let family = alg_def.map_or_else(
            || calg.registry_id().to_ascii_uppercase(),
            |d| d.family.clone(),
        );
        let primitive =
            alg_def.map_or_else(|| "other".to_owned(), |d| d.primitive.as_str().to_owned());
        let quantum = self.quantum_status_with_params(calg, raw_params);
        let classical_bits = self.classical_bits_with_params(calg, raw_params);
        let pset_def = calg
            .parameter_set()
            .and_then(|ps| alg_def.and_then(|d| d.parameter_sets.get(ps)));
        let nist_level = pset_def
            .and_then(|p| p.nist_level)
            .or_else(|| alg_def.and_then(|d| d.nist_level));
        let oid = alg_def.and_then(|def| resolve_algorithm_oid(def, pset_def, raw_params));
        let cyclonedx = build_cyclonedx_data(self, alg_def, pset_def, raw_params);

        let mut params = BTreeMap::new();
        for (k, v) in raw_params {
            let dv = match v {
                ParamValue::Bool(b) => DetailValue::Bool(*b),
                ParamValue::Int(i) => DetailValue::Int(*i),
                ParamValue::String(s) => DetailValue::String(s.clone()),
                ParamValue::List(items) => {
                    DetailValue::Array(items.iter().cloned().map(DetailValue::String).collect())
                }
            };
            params.insert(k.clone(), dv);
        }

        AlgorithmDescriptor {
            id: calg.clone(),
            family,
            primitive,
            parameter_set: calg.parameter_set().map(str::to_owned),
            params,
            quantum,
            classical_bits,
            oid,
            nist_level,
            cyclonedx,
        }
    }

    /// Looks up the primary canonical [`AlgorithmDef`] associated with an X.509/PKIX [`Oid`].
    #[must_use]
    pub fn by_oid(&self, oid: &Oid) -> Option<&AlgorithmDef> {
        let &idx = self.inner.oid_to_alg.get(oid.as_str())?;
        self.inner.algorithms.get(idx)
    }

    /// Looks up the canonical [`AlgorithmDef`] associated with an IANA OpenPGP public-key algorithm ID.
    #[must_use]
    pub fn by_pgp_pubkey_alg(&self, id: u8) -> Option<&AlgorithmDef> {
        let &idx = self.inner.pgp_pubkey_alg_to_alg.get(&id)?;
        self.inner.algorithms.get(idx)
    }

    /// Resolves an [`Oid`] to a full [`OidResolution`] including `calg`, parameter set, and curve.
    #[must_use]
    pub fn resolve_oid(&self, oid: &Oid) -> Option<OidResolution> {
        self.inner.oid_resolutions.get(oid.as_str()).cloned()
    }

    /// Looks up a named elliptic curve by canonical ID or alias (`secp256r1`, `P-256`, `prime256v1`).
    #[must_use]
    pub fn curve(&self, name: &str) -> Option<&CurveDef> {
        let key = name.trim().to_ascii_lowercase();
        let &idx = self.inner.curve_by_key.get(&key)?;
        self.inner.curves.get(idx)
    }

    /// Looks up a named elliptic curve by its ASN.1 curve [`Oid`].
    #[must_use]
    pub fn curve_by_oid(&self, oid: &Oid) -> Option<&CurveDef> {
        let &idx = self.inner.oid_to_curve.get(oid.as_str())?;
        self.inner.curves.get(idx)
    }

    /// Derives the post-quantum hardness assumption legs for `calg`.
    ///
    /// Returns `None` if `calg.registry_id()` is not a known registry entry, or `Some(legs)` (which
    /// is empty for algorithms with no post-quantum leg).
    #[must_use]
    pub fn pq_legs(&self, calg: &Calg) -> Option<Vec<Vec<PqAssumption>>> {
        let alg = self.algorithm(calg.registry_id())?;
        let mut visited = Vec::new();
        Some(derive_pq_legs_for_alg(
            alg,
            &self.inner.algorithms,
            &self.inner.alg_by_id,
            &mut visited,
        ))
    }

    /// Computes post-quantum vulnerability status, effective bit strength, and hardness assumption
    /// legs for `calg` without runtime parameters.
    #[must_use]
    pub fn quantum_status(&self, calg: &Calg) -> QuantumStatus {
        self.quantum_status_with_params(calg, &BTreeMap::new())
    }

    /// Computes post-quantum vulnerability status, effective bit strength, and hardness assumption
    /// legs for `calg` using separate parameter bindings.
    #[must_use]
    pub fn quantum_status_with_params(
        &self,
        calg: &Calg,
        params: &BTreeMap<String, ParamValue>,
    ) -> QuantumStatus {
        let Some(alg) = self.algorithm(calg.registry_id()) else {
            return QuantumStatus {
                status: QuantumStatusKind::Unknown,
                effective_bits: None,
                pq_assumptions: Vec::new(),
            };
        };

        let status = alg.quantum.status;
        let pq_assumptions = self.pq_legs(calg).unwrap_or_default();
        if let Some(pset_name) = calg.parameter_set() {
            if let Some(pset) = find_param_set(&alg.parameter_sets, pset_name) {
                if let Some(eff) = pset.effective_bits {
                    return QuantumStatus {
                        status,
                        effective_bits: Some(eff),
                        pq_assumptions,
                    };
                }
            }
        }

        if status == QuantumStatusKind::ShorBroken {
            return QuantumStatus {
                status,
                effective_bits: Some(0),
                pq_assumptions: Vec::new(),
            };
        }

        let effective_bits = match &alg.quantum.effective_bits {
            Some(EffectiveBitsSpec::Fixed(bits)) => Some(*bits),
            Some(EffectiveBitsSpec::Parameterized { fixed, by_key_size }) => {
                if let Some(key_bits) = extract_key_size_param(params) {
                    by_key_size.get(&key_bits.to_string()).copied().or(*fixed)
                } else {
                    *fixed
                }
            }
            None => None,
        };

        QuantumStatus {
            status,
            effective_bits,
            pq_assumptions,
        }
    }

    /// Computes the classical security strength in bits for `calg` without runtime parameters.
    #[must_use]
    pub fn classical_bits(&self, calg: &Calg) -> Option<u16> {
        self.classical_bits_with_params(calg, &BTreeMap::new())
    }

    /// Computes the classical security strength in bits for `calg` using separate parameter
    /// bindings.
    #[must_use]
    pub fn classical_bits_with_params(
        &self,
        calg: &Calg,
        params: &BTreeMap<String, ParamValue>,
    ) -> Option<u16> {
        let alg = self.algorithm(calg.registry_id())?;

        if let Some(pset_name) = calg.parameter_set() {
            if let Some(pset) = find_param_set(&alg.parameter_sets, pset_name) {
                if let Some(bits) = pset.classical_bits {
                    return Some(bits);
                }
            }
        }

        if let Some(sec) = &alg.classical_security {
            if let Some(key_bits) = extract_key_size_param(params) {
                if let Some(&bits) = sec.by_key_size.get(&key_bits.to_string()) {
                    return Some(bits);
                }
            }
            if let Some(ParamValue::String(curve_name)) = params.get(ParamRole::CURVE) {
                if let Some(&bits) = sec.by_curve.get(curve_name) {
                    return Some(bits);
                }
                if let Some(curve) = self.curve(curve_name) {
                    return Some(curve.classical_bits);
                }
            }
            if let Some(fixed) = sec.fixed {
                return Some(fixed);
            }
        }

        None
    }

    /// Returns all canonical algorithm definitions loaded in the KB.
    #[must_use]
    pub fn algorithms(&self) -> &[AlgorithmDef] {
        &self.inner.algorithms
    }

    /// Returns all canonical elliptic curve definitions loaded in the KB.
    #[must_use]
    pub fn curves(&self) -> &[CurveDef] {
        &self.inner.curves
    }
}

/// Merges family-level, parameter-set-level, and referenced-curve KB `cyclonedx` metadata into
/// the nested `algorithmProperties` structure consumed by CBOM exporters.
fn build_cyclonedx_data(
    kb: &Kb,
    alg_def: Option<&AlgorithmDef>,
    pset_def: Option<&ParameterSetDef>,
    params: &BTreeMap<String, ParamValue>,
) -> Option<CycloneDxData> {
    let mut alg_props = BTreeMap::new();
    if let Some(cdx) = alg_def.and_then(|d| d.cyclonedx.as_ref()) {
        for (k, v) in cdx {
            alg_props.insert(k.clone(), DetailValue::String(v.clone()));
        }
    }
    if let Some(cdx) = pset_def.and_then(|p| p.cyclonedx.as_ref()) {
        for (k, v) in cdx {
            alg_props.insert(k.clone(), DetailValue::String(v.clone()));
        }
    }
    if !alg_props.contains_key(ParamRole::CURVE) {
        if let Some(ParamValue::String(curve_name)) = params.get(ParamRole::CURVE) {
            if let Some(cdx_curve) = kb
                .curve(curve_name)
                .and_then(|curve| kb.algorithm(&curve.algorithm))
                .and_then(|alg| alg.cyclonedx.as_ref())
                .and_then(|cdx| cdx.get(ParamRole::CURVE))
            {
                alg_props.insert(
                    ParamRole::CURVE.to_owned(),
                    DetailValue::String(cdx_curve.clone()),
                );
            }
        }
    }
    if alg_props.is_empty() {
        return None;
    }
    let mut root = BTreeMap::new();
    root.insert(
        "algorithmProperties".to_owned(),
        DetailValue::Object(alg_props),
    );
    Some(root)
}

/// Finds a parameter set definition by exact or ASCII case-insensitive name.
fn find_param_set<'a>(
    map: &'a BTreeMap<String, ParameterSetDef>,
    query: &str,
) -> Option<&'a ParameterSetDef> {
    map.get(query).or_else(|| {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(query))
            .map(|(_, v)| v)
    })
}

/// Resolves the canonical PKIX / ASN.1 OID for an algorithm definition and parameter map.
///
/// Precedence: parameter-set OID, first matching `oid_by_params` rule, family `primary_oid`, and
/// finally a sole entry in `oids`.
fn resolve_algorithm_oid(
    alg_def: &AlgorithmDef,
    pset_def: Option<&ParameterSetDef>,
    params: &BTreeMap<String, ParamValue>,
) -> Option<Oid> {
    if let Some(oid) = pset_def.and_then(|p| p.oid.as_ref()) {
        return Some(oid.clone());
    }
    if let Some(rule) = alg_def.oid_by_params.iter().find(|rule| {
        !rule.when.is_empty()
            && rule.when.iter().all(|(key, expected)| {
                params
                    .get(key)
                    .is_some_and(|actual| param_matches_scalar(actual, expected))
            })
    }) {
        return Some(rule.oid.clone());
    }
    single_or_primary_oid(alg_def)
}

/// Returns `def.primary_oid` when set, otherwise its sole entry in `def.oids`.
fn single_or_primary_oid(def: &AlgorithmDef) -> Option<Oid> {
    if let Some(oid) = def.primary_oid.as_ref() {
        return Some(oid.clone());
    }
    match def.oids.as_slice() {
        [oid] => Some(oid.clone()),
        _ => None,
    }
}

/// Returns whether a runtime [`ParamValue`] matches a KB [`YamlScalar`] constraint.
fn param_matches_scalar(actual: &ParamValue, expected: &YamlScalar) -> bool {
    match (actual, expected) {
        (ParamValue::String(a), YamlScalar::String(e)) => a.eq_ignore_ascii_case(e),
        (ParamValue::Int(a), YamlScalar::Int(e)) => a == e,
        (ParamValue::Bool(a), YamlScalar::Bool(e)) => a == e,
        _ => false,
    }
}

/// Extracts a non-negative `component_key_size` (for multi-key constructions) or `key_size`
/// parameter from `params`, if present and numeric.
fn extract_key_size_param(params: &BTreeMap<String, ParamValue>) -> Option<u64> {
    let val = params
        .get(ParamRole::COMPONENT_KEY_SIZE)
        .or_else(|| params.get(ParamRole::KEY_SIZE))?;
    match val {
        ParamValue::Int(i) => u64::try_from(*i).ok(),
        ParamValue::String(s) => s.parse::<u64>().ok(),
        ParamValue::Bool(_) | ParamValue::List(_) => None,
    }
}
