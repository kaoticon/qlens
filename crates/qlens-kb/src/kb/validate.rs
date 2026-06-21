// Breadcrumb: crates/qlens-kb/src/kb/validate.rs — Cross-document KB semantic validation helpers.
//! Cross-document validation checks applied when decoding and indexing KB files.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use qlens_core::{
    BehaviorTestKind, Calg, KeyOrigin, Operation, ParamValue, PqAssumption, ProtocolKind,
    QuantumStatusKind, StageKind,
};
use semver::VersionReq;
use serde_json::Value as JsonValue;

use crate::model::{
    AlgorithmDef, AliasEntry, ApiModel, BehaviorTestSpec, CallLifecycle, ClearField, Implies,
    ParamType, PolicyPackDef, RecipeChoice, RecipeDef, RecipePatch, RecipeSelectors, ReturnSpec,
    SpkiEncoding, TypeModel, TypeParamSpec, WhenArgRule, YamlScalar,
};

use super::index::alias::extract_alias_target_params;
use super::index::FxMap;
use super::KbError;

/// Derives canonical post-quantum hardness assumption legs for `alg`, traversing components.
pub(super) fn derive_pq_legs_for_alg(
    alg: &AlgorithmDef,
    algorithms: &[AlgorithmDef],
    alg_by_id: &FxMap<String, usize>,
    visited: &mut Vec<String>,
) -> Vec<Vec<PqAssumption>> {
    if !alg.assumptions.is_empty() {
        let mut leg = alg.assumptions.clone();
        leg.sort();
        leg.dedup();
        return vec![leg];
    }
    if alg.components.is_empty() {
        return Vec::new();
    }
    let alg_key = alg.id.to_ascii_lowercase();
    if visited.contains(&alg_key) {
        return Vec::new();
    }
    visited.push(alg_key);
    let mut legs = Vec::new();
    for comp in &alg.components {
        let comp_id = comp
            .split_once('#')
            .map_or(comp.as_str(), |(base, _)| base)
            .to_ascii_lowercase();
        if let Some(&comp_idx) = alg_by_id.get(&comp_id) {
            if let Some(comp_def) = algorithms.get(comp_idx) {
                if !matches!(
                    comp_def.quantum.status,
                    QuantumStatusKind::ShorBroken
                        | QuantumStatusKind::GroverReduced
                        | QuantumStatusKind::NotApplicable
                ) {
                    let sub_legs = derive_pq_legs_for_alg(comp_def, algorithms, alg_by_id, visited);
                    legs.extend(sub_legs);
                }
            }
        }
    }
    visited.pop();
    for leg in &mut legs {
        leg.sort();
        leg.dedup();
    }
    legs.retain(|leg| !leg.is_empty());
    legs.sort();
    legs.dedup();
    legs
}

/// Closed CycloneDX `algorithmProperties` schema constraints keyed by property name, extracted
/// from the embedded KB algorithm schema.
pub(super) struct AlgorithmCycloneDxEnums {
    allowed_fields: BTreeSet<String>,
    pub(super) enums: BTreeMap<String, BTreeSet<String>>,
}

/// Returns the cached CycloneDX field and enum constraints from `algorithm-registry.schema.json`.
pub(super) fn algorithm_cyclonedx_enums() -> &'static AlgorithmCycloneDxEnums {
    static ENUMS: LazyLock<AlgorithmCycloneDxEnums> = LazyLock::new(|| {
        let schema: JsonValue = serde_json::from_str(crate::schema::ALGORITHM_REGISTRY_SCHEMA_JSON)
            .expect("embedded algorithm-registry.schema.json parses cleanly");
        let props = schema
            .pointer("/$defs/cyclonedxAlgorithmProperties/properties")
            .and_then(JsonValue::as_object)
            .expect("algorithm-registry.schema.json defines cyclonedxAlgorithmProperties");
        let mut allowed_fields = BTreeSet::new();
        let mut enums = BTreeMap::new();
        for (name, spec) in props {
            allowed_fields.insert(name.clone());
            if let Some(values) = spec.get("enum").and_then(JsonValue::as_array) {
                let set = values
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .map(ToOwned::to_owned)
                    .collect();
                enums.insert(name.clone(), set);
            }
        }
        AlgorithmCycloneDxEnums {
            allowed_fields,
            enums,
        }
    });
    &ENUMS
}

/// Validates a single KB `cyclonedx` mapping against the embedded CycloneDX enum sets.
fn validate_cyclonedx_map(
    alg_id: &str,
    scope: &str,
    cdx: &BTreeMap<String, String>,
    schema_enums: &AlgorithmCycloneDxEnums,
) -> Result<(), KbError> {
    for (field, value) in cdx {
        if !schema_enums.allowed_fields.contains(field) {
            return Err(KbError::Schema(format!(
                "algorithm `{alg_id}` ({scope}) has unknown cyclonedx field `{field}`"
            )));
        }
        if let Some(allowed) = schema_enums.enums.get(field) {
            if !allowed.contains(value) {
                return Err(KbError::Schema(format!(
                    "algorithm `{alg_id}` ({scope}) has invalid cyclonedx.{field} value `{value}`"
                )));
            }
        }
    }
    Ok(())
}

/// Validates that declared algorithm `block_bits` and `iv_bits` values are strictly positive.
pub(in crate::kb) fn validate_algorithm_bit_lengths(
    algorithms: &[AlgorithmDef],
) -> Result<(), KbError> {
    for alg in algorithms {
        if alg.block_bits == Some(0) {
            return Err(KbError::Schema(format!(
                "algorithm `{}` has invalid block_bits value `0`",
                alg.id
            )));
        }
        if alg.iv_bits == Some(0) {
            return Err(KbError::Schema(format!(
                "algorithm `{}` has invalid iv_bits value `0`",
                alg.id
            )));
        }
    }
    Ok(())
}

/// Validates that declared OpenPGP public-key algorithm codepoints are strictly non-zero.
pub(in crate::kb) fn validate_algorithm_codepoints(
    algorithms: &[AlgorithmDef],
) -> Result<(), KbError> {
    for alg in algorithms {
        if let Some(cp) = &alg.codepoints {
            if cp.pgp_pubkey_alg.contains(&0) {
                return Err(KbError::Schema(format!(
                    "algorithm `{}` has invalid pgp_pubkey_alg value `0`",
                    alg.id
                )));
            }
        }
    }
    Ok(())
}

/// Returns `true` when `raw` matches `^[a-z][a-z0-9-]*$`.
fn is_valid_ecosystem_token(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates `protocol_aliases` keys and alias entries and returns the lowercased lookup table.
pub(crate) fn validate_and_index_protocol_aliases(
    protocol_aliases: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, String>, KbError> {
    let mut alias_to_canonical: BTreeMap<String, String> = BTreeMap::new();
    for (canonical, aliases) in protocol_aliases {
        if !is_valid_ecosystem_token(canonical) {
            return Err(KbError::Schema(format!(
                "invalid protocol_aliases canonical key `{canonical}`: expected ^[a-z][a-z0-9-]*$"
            )));
        }
        if aliases.is_empty() {
            return Err(KbError::Schema(format!(
                "protocol_aliases entry `{canonical}` requires at least one alias"
            )));
        }
        if let Some(prev) = alias_to_canonical.get(canonical) {
            if prev != canonical {
                return Err(KbError::Schema(format!(
                    "protocol_aliases canonical key `{canonical}` conflicts with alias of `{prev}`"
                )));
            }
        }
        alias_to_canonical.insert(canonical.clone(), canonical.clone());
        let mut seen = BTreeSet::new();
        for alias in aliases {
            if !is_valid_ecosystem_token(alias) {
                return Err(KbError::Schema(format!(
                    "invalid protocol_aliases value `{alias}` under `{canonical}`: expected ^[a-z][a-z0-9-]*$"
                )));
            }
            if !seen.insert(alias.as_str()) {
                return Err(KbError::Schema(format!(
                    "duplicate protocol_aliases value `{alias}` under `{canonical}`"
                )));
            }
            if let Some(prev) = alias_to_canonical.get(alias) {
                if prev != canonical {
                    return Err(KbError::Schema(format!(
                        "protocol_aliases value `{alias}` is claimed by both `{prev}` and `{canonical}`"
                    )));
                }
            }
            alias_to_canonical.insert(alias.clone(), canonical.clone());
        }
    }
    Ok(alias_to_canonical)
}

/// Validates declared ecosystem identifiers and checks language, fallback, and alias references.
///
/// When `declared` is non-empty, every ecosystem referenced in `languages`, `fallbacks`, or
/// `alias_tables` must appear in `declared`. When `declared` is empty (minimal unit-test fixtures
/// without `algorithms/ecosystems.yaml`), returns the union of referenced ecosystems.
pub(crate) fn validate_declared_ecosystems(
    declared: &[crate::Ecosystem],
    languages: &BTreeMap<String, Vec<crate::Ecosystem>>,
    fallbacks: &BTreeMap<crate::Ecosystem, Vec<crate::Ecosystem>>,
    alias_tables: &[crate::AliasTable],
) -> Result<BTreeSet<crate::Ecosystem>, KbError> {
    let mut set: BTreeSet<crate::Ecosystem> = declared.iter().cloned().collect();
    let enforce_declared = !set.is_empty();
    let mut check = |eco: &crate::Ecosystem, context: &str| -> Result<(), KbError> {
        if enforce_declared {
            if !set.contains(eco) {
                return Err(KbError::Schema(format!(
                    "{context} references undeclared ecosystem `{eco}`"
                )));
            }
        } else {
            set.insert(eco.clone());
        }
        Ok(())
    };
    for (lang, list) in languages {
        for eco in list {
            check(eco, &format!("ecosystems.languages.{lang}"))?;
        }
    }
    for (eco, list) in fallbacks {
        check(eco, &format!("ecosystems.fallbacks.{eco}"))?;
        for fb in list {
            check(fb, &format!("ecosystems.fallbacks.{eco}"))?;
        }
    }
    for table in alias_tables {
        check(&table.ecosystem, "alias table")?;
    }
    Ok(set)
}

/// Validates and merges `mode_properties` declared across all algorithm definitions.
pub(crate) fn validate_algorithm_mode_properties(
    algorithms: &[AlgorithmDef],
) -> Result<BTreeMap<String, crate::ModeProperties>, KbError> {
    let mut out: BTreeMap<String, crate::ModeProperties> = BTreeMap::new();
    for alg in algorithms {
        for (mode, &props) in &alg.mode_properties {
            if !is_valid_ecosystem_token(mode) {
                return Err(KbError::Schema(format!(
                    "invalid mode_properties key `{mode}` on algorithm `{}`: expected ^[a-z][a-z0-9-]*$",
                    alg.id
                )));
            }
            if let Some(prev) = out.insert(mode.clone(), props) {
                if prev != props {
                    return Err(KbError::Schema(format!(
                        "conflicting mode_properties entry for `{mode}` on algorithm `{}`",
                        alg.id
                    )));
                }
            }
        }
    }
    Ok(out)
}

/// Validated post-quantum assumption ancestry map paired with all accepted tokens/prefixes.
pub(crate) type ValidatedPqAssumptions = (BTreeMap<PqAssumption, Vec<String>>, BTreeSet<String>);

/// Validates KB-declared `pq_assumptions` and returns the hierarchy map and flattened token set.
pub(crate) fn validate_pq_assumptions(
    declared: &BTreeMap<PqAssumption, Vec<String>>,
) -> Result<ValidatedPqAssumptions, KbError> {
    let mut tokens = BTreeSet::new();
    for (assumption, ancestors) in declared {
        if ancestors.is_empty() {
            return Err(KbError::Schema(format!(
                "pq_assumptions entry `{assumption}` requires at least one ancestor prefix"
            )));
        }
        tokens.insert(assumption.as_str().to_owned());
        for ancestor in ancestors {
            let valid = !ancestor.is_empty() && ancestor.split('.').all(is_valid_ecosystem_token);
            if !valid {
                return Err(KbError::Schema(format!(
                    "invalid pq_assumptions ancestor `{ancestor}` under `{assumption}`"
                )));
            }
            tokens.insert(ancestor.clone());
        }
    }
    Ok((declared.clone(), tokens))
}

/// Validates `primary_oid` and `oid_by_params` consistency against each algorithm's `oids` and `params`.
pub(in crate::kb) fn validate_algorithm_oids(algorithms: &[AlgorithmDef]) -> Result<(), KbError> {
    for alg in algorithms {
        if let Some(primary) = &alg.primary_oid {
            if !alg.oids.contains(primary) {
                return Err(KbError::Schema(format!(
                    "algorithm `{}` primary_oid `{primary}` is absent from `oids`",
                    alg.id
                )));
            }
        }
        for (idx, rule) in alg.oid_by_params.iter().enumerate() {
            if rule.when.is_empty() {
                return Err(KbError::Schema(format!(
                    "algorithm `{}` oid_by_params[{idx}] requires non-empty `when`",
                    alg.id
                )));
            }
            for param in rule.when.keys() {
                if !alg.params.contains_key(param) {
                    return Err(KbError::Schema(format!(
                        "algorithm `{}` oid_by_params[{idx}] references undeclared param `{param}`",
                        alg.id
                    )));
                }
            }
            if !alg.oids.contains(&rule.oid) {
                return Err(KbError::Schema(format!(
                    "algorithm `{}` oid_by_params[{idx}] oid `{}` is absent from `oids`",
                    alg.id, rule.oid
                )));
            }
        }
    }
    Ok(())
}

/// Validates optional `spki` encoding declarations on algorithm families.
pub(in crate::kb) fn validate_algorithm_spki(algorithms: &[AlgorithmDef]) -> Result<(), KbError> {
    for alg in algorithms {
        let Some(spki) = &alg.spki else {
            continue;
        };
        match spki.encoding {
            SpkiEncoding::Rsa => {
                if spki.raw_key_bytes.is_some() {
                    return Err(KbError::Schema(format!(
                        "algorithm `{}` spki with `encoding: rsa` must not declare `raw_key_bytes`",
                        alg.id
                    )));
                }
            }
            SpkiEncoding::RawFixed => {
                if spki.raw_key_bytes.is_none_or(|n| n == 0) {
                    return Err(KbError::Schema(format!(
                        "algorithm `{}` spki with `encoding: raw_fixed` requires positive `raw_key_bytes`",
                        alg.id
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Validates all top-level and parameter-set `cyclonedx` mappings in the algorithm registry.
pub(in crate::kb) fn validate_algorithm_cyclonedx(
    algorithms: &[AlgorithmDef],
) -> Result<(), KbError> {
    let enums = algorithm_cyclonedx_enums();
    for alg in algorithms {
        if let Some(cdx) = &alg.cyclonedx {
            validate_cyclonedx_map(&alg.id, "cyclonedx", cdx, enums)?;
        }
        for (pset_name, pset_def) in &alg.parameter_sets {
            if let Some(cdx) = &pset_def.cyclonedx {
                validate_cyclonedx_map(
                    &alg.id,
                    &format!("parameter_sets.{pset_name}.cyclonedx"),
                    cdx,
                    enums,
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn validate_algorithm_registry_assumptions(
    algorithms: &[AlgorithmDef],
    alg_by_id: &FxMap<String, usize>,
    declared_pq_assumptions: &BTreeMap<PqAssumption, Vec<String>>,
) -> Result<(), KbError> {
    let enforce_declared = !declared_pq_assumptions.is_empty();
    for alg in algorithms {
        if alg.quantum.status == QuantumStatusKind::PqSafe && alg.assumptions.is_empty() {
            return Err(KbError::Schema(format!(
                "pq_safe algorithm `{}` has no `assumptions`",
                alg.id
            )));
        }
        if alg.quantum.status != QuantumStatusKind::PqSafe && !alg.assumptions.is_empty() {
            return Err(KbError::Schema(format!(
                "non-pq_safe algorithm `{}` has `assumptions`",
                alg.id
            )));
        }
        if enforce_declared {
            for assumption in &alg.assumptions {
                if !declared_pq_assumptions.contains_key(assumption) {
                    return Err(KbError::Schema(format!(
                        "algorithm `{}` references undeclared pq assumption `{assumption}`",
                        alg.id
                    )));
                }
            }
        }
        if alg.quantum.status == QuantumStatusKind::HybridPq && alg.components.is_empty() {
            return Err(KbError::Schema(format!(
                "hybrid_pq algorithm `{}` has no `components`",
                alg.id
            )));
        }
        for comp in &alg.components {
            let comp_id = comp
                .split_once('#')
                .map_or(comp.as_str(), |(base, _)| base)
                .to_ascii_lowercase();
            if !alg_by_id.contains_key(&comp_id) {
                return Err(KbError::Schema(format!(
                    "algorithm `{}` component `{comp}` does not resolve to a registry id",
                    alg.id
                )));
            }
        }
    }

    for alg in algorithms {
        let mut path = Vec::new();
        if has_component_cycle(&alg.id, algorithms, alg_by_id, &mut path) {
            return Err(KbError::Schema(format!(
                "algorithm `{}` has a cycle in `components`",
                alg.id
            )));
        }
        if alg.quantum.status == QuantumStatusKind::HybridPq {
            let mut visited = Vec::new();
            let legs = derive_pq_legs_for_alg(alg, algorithms, alg_by_id, &mut visited);
            if legs.is_empty() {
                return Err(KbError::Schema(format!(
                    "hybrid_pq algorithm `{}` derives no post-quantum leg",
                    alg.id
                )));
            }
        }
    }
    Ok(())
}

/// Returns whether `current_id` participates in a cycle through algorithm `components`.
fn has_component_cycle(
    current_id: &str,
    algorithms: &[AlgorithmDef],
    alg_by_id: &FxMap<String, usize>,
    path: &mut Vec<String>,
) -> bool {
    let key = current_id.to_ascii_lowercase();
    if path.contains(&key) {
        return true;
    }
    let Some(&idx) = alg_by_id.get(&key) else {
        return false;
    };
    let Some(alg) = algorithms.get(idx) else {
        return false;
    };
    if alg.components.is_empty() {
        return false;
    }
    path.push(key);
    for comp in &alg.components {
        let comp_id = comp.split_once('#').map_or(comp.as_str(), |(base, _)| base);
        if has_component_cycle(comp_id, algorithms, alg_by_id, path) {
            return true;
        }
    }
    path.pop();
    false
}

/// Validates lifecycle emission prerequisites declared on a terminal method.
pub(super) fn validate_emission_prerequisites(
    path: &str,
    owner: &str,
    ty: &TypeModel,
    terminal: &str,
    method: &crate::MethodModel,
    prerequisites: &crate::EmissionPrerequisites,
) -> Result<(), KbError> {
    let error = |reason: &str| {
        KbError::Schema(format!(
            "emits_when on {owner}.{terminal} in {path}: {reason}"
        ))
    };
    if method.implicit
        || !ty.emits_operation_at(terminal)
        || method.lifecycle.is_some_and(|lifecycle| {
            !matches!(
                lifecycle,
                CallLifecycle::Terminal | CallLifecycle::KeyLoad | CallLifecycle::KeyGeneration
            )
        })
        || (!method.inherit_factory_operation
            && method.operation.is_none()
            && ty.operation.is_none()
            && ty
                .operation_from
                .as_ref()
                .is_none_or(|op| op.kind_from.is_none()))
    {
        return Err(error(
            "requires a declared operation and an operation-emitting terminal transition",
        ));
    }
    if prerequisites.all_calls.is_empty() {
        return Err(error("all_calls requires at least one configure method"));
    }
    let mut seen = HashSet::new();
    for name in prerequisites
        .all_calls
        .iter()
        .chain(&prerequisites.no_calls)
    {
        if !seen.insert(name) {
            return Err(error(
                "all_calls and no_calls must contain distinct, disjoint method names",
            ));
        }
        let Some(setup) = ty.methods.get(name) else {
            return Err(error(&format!("unknown configure method {name}")));
        };
        if setup.lifecycle != Some(CallLifecycle::Configure)
            || setup.implicit
            || setup.reinitializes
            || setup.operation.is_some()
            || ty.emits_operation_at(name)
        {
            return Err(error(&format!(
                "{name} must be a cumulative non-reinitializing, non-emitting configure method"
            )));
        }
    }
    Ok(())
}

/// Validates static or dynamic return specifications on a modeled call.
pub(super) fn validate_return_spec(
    path: &str,
    location: &str,
    spec: &ReturnSpec,
) -> Result<(), KbError> {
    if let ReturnSpec::Dynamic(dyn_ret) = spec {
        if dyn_ret.map.is_empty() && dyn_ret.fallback.is_none() {
            return Err(KbError::Schema(format!(
                "invalid dynamic returns on {location} in {path}: must declare `map` or `fallback`"
            )));
        }
    }
    Ok(())
}

/// Validates [`TypeParamSpec`] entries (typed enum guarantees non-empty meaning).
fn validate_type_params(
    _path: &str,
    _location: &str,
    _specs: &[TypeParamSpec],
) -> Result<(), KbError> {
    Ok(())
}

/// Validates `type_params`, `companion_operations`, and `inherit_factory_operation` on a
/// modeled method or free function.
pub(super) fn validate_method_extensions(
    path: &str,
    location: &str,
    method: &crate::MethodModel,
    is_free_function: bool,
) -> Result<(), KbError> {
    if is_free_function && method.inherit_factory_operation {
        return Err(KbError::Schema(format!(
            "inherit_factory_operation on free function {location} in {path} requires a typed lifecycle method"
        )));
    }
    validate_type_params(path, location, &method.type_params)?;
    for (idx, comp) in method.companion_operations.iter().enumerate() {
        let comp_loc = format!("{location}.companion_operations[{idx}]");
        validate_type_params(path, &comp_loc, &comp.type_params)?;
        validate_when_arg_rules(path, &comp_loc, &comp.when_arg)?;
        let require_known_op = |op: qlens_core::Operation| -> Result<(), KbError> {
            if !op.is_known() {
                return Err(KbError::Schema(format!(
                    "companion operation `{}` on {comp_loc} in {path} must be a concrete operation",
                    op.as_str()
                )));
            }
            Ok(())
        };
        let has_base_op = match comp.operation {
            Some(op) => {
                require_known_op(op)?;
                true
            }
            None => false,
        };
        let mut has_when_op = false;
        for rule in &comp.when_arg {
            if let Some(op) = rule.then.operation {
                require_known_op(op)?;
                has_when_op = true;
            }
        }
        if !has_base_op && !has_when_op {
            return Err(KbError::Schema(format!(
                "companion operation on {comp_loc} in {path} requires `operation` or a `when_arg` rule specifying `then.operation`"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_when_arg_rules(
    path: &str,
    location: &str,
    rules: &[WhenArgRule],
) -> Result<(), KbError> {
    for (idx, rule) in rules.iter().enumerate() {
        if !rule.is_valid() {
            return Err(KbError::Schema(format!(
                "invalid when_arg rule #{idx} on {location} in {path}: requires selector and predicate"
            )));
        }
        if rule.then.operation.is_some() && rule.then.clear.contains(&ClearField::Operation) {
            return Err(KbError::Schema(format!(
                "invalid when_arg rule #{idx} on {location} in {path}: cannot set and clear `operation` together"
            )));
        }
        if (rule.then.implies.is_some() || !rule.then.implies_any.is_empty())
            && rule.then.clear.contains(&ClearField::Implies)
        {
            return Err(KbError::Schema(format!(
                "invalid when_arg rule #{idx} on {location} in {path}: cannot set and clear `implies` together"
            )));
        }
        if let Some(ret) = &rule.then.returns {
            validate_return_spec(path, location, ret)?;
        }
        if let Some(params) = &rule.then.params {
            for param in params {
                if !param.is_valid() {
                    return Err(KbError::Schema(format!(
                        "invalid param in when_arg rule #{idx} on {location} in {path}: must have index, keyword, or both"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Validates that a KB-declared `key_origin` belongs to the closed static origin subset
/// (`kms`, `hsm`, `negotiated`).
pub(super) fn validate_kb_key_origin(
    path: &str,
    location: &str,
    origin: KeyOrigin,
) -> Result<(), KbError> {
    if matches!(
        origin,
        KeyOrigin::Kms | KeyOrigin::Hsm | KeyOrigin::Negotiated
    ) {
        Ok(())
    } else {
        Err(KbError::Schema(format!(
            "invalid key_origin `{}` on {location} in {path}: expected kms, hsm, or negotiated",
            origin.as_str()
        )))
    }
}

/// Validates that a recipe extension selector key uses a `<namespace>:<key>` or `<namespace>.<key>`
/// prefix where `<namespace>` is a lowercase identifier.
fn is_namespaced_ext_key(key: &str) -> bool {
    let Some((ns, name)) = key.split_once(':').or_else(|| key.split_once('.')) else {
        return false;
    };
    let valid_ns = !ns.is_empty()
        && ns.as_bytes()[0].is_ascii_lowercase()
        && ns
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    let valid_name = !name.is_empty()
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'));
    valid_ns && valid_name
}

/// Validates `protocol`, `provider_version`, and namespaced `ext` keys on [`RecipeSelectors`].
fn validate_selector_fields(
    recipe_id: &str,
    context: &str,
    selectors: &RecipeSelectors,
) -> Result<(), KbError> {
    if let Some(proto) = selectors.protocol.as_deref() {
        if proto != ProtocolKind::Tls.as_str() {
            return Err(KbError::Schema(format!(
                "recipe `{recipe_id}` {context}.protocol must be `tls`, got `{proto}`"
            )));
        }
    }
    if selectors.provider_version.is_some() && selectors.provider.is_none() {
        return Err(KbError::Schema(format!(
            "recipe `{recipe_id}` {context}.provider_version requires `provider`"
        )));
    }
    for key in selectors.ext.keys() {
        if !is_namespaced_ext_key(key) {
            return Err(KbError::Schema(format!(
                "recipe `{recipe_id}` {context}.ext key `{key}` must be namespaced (<ns>:<name> or <ns>.<name>)"
            )));
        }
    }
    Ok(())
}

/// Reference indexes supplied when validating algorithm parameter bindings at KB load time.
pub(super) struct ParamRegistryContext<'a> {
    pub(super) algorithms: &'a [AlgorithmDef],
    pub(super) alg_by_id: &'a FxMap<String, usize>,
    pub(super) curve_by_key: &'a FxMap<String, usize>,
    pub(super) mode_properties: &'a FxMap<String, crate::ModeProperties>,
}

/// Returns `true` when `value` matches `expected` (case-insensitive for strings).
fn param_value_eq_scalar(value: &ParamValue, expected: &YamlScalar) -> bool {
    match (value, expected) {
        (ParamValue::Bool(a), YamlScalar::Bool(b)) => a == b,
        (ParamValue::Int(a), YamlScalar::Int(b)) => a == b,
        (ParamValue::String(a), YamlScalar::String(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// Validates a parameter key and value against `alg`'s declared schema, domain type, and enum.
pub(super) fn validate_param_value(
    file: &str,
    pointer: &str,
    alg: &AlgorithmDef,
    key: &str,
    value: &ParamValue,
    ctx: &ParamRegistryContext<'_>,
) -> Result<(), KbError> {
    let Some(spec) = alg.params.get(key) else {
        return Err(KbError::Schema(format!(
            "{file} at `{pointer}`: algorithm `{}` does not declare parameter `{key}`",
            alg.id
        )));
    };
    let domain_ok = match spec.param_type {
        ParamType::Int => matches!(value, ParamValue::Int(_)),
        ParamType::Bool => matches!(value, ParamValue::Bool(_)),
        ParamType::String => matches!(value, ParamValue::String(_)),
        ParamType::AlgorithmRef | ParamType::HashRef => matches!(
            value,
            ParamValue::String(s) if ctx.alg_by_id.contains_key(&s.to_ascii_lowercase())
        ),
        ParamType::CurveRef => matches!(
            value,
            ParamValue::String(s) if ctx.curve_by_key.contains_key(&s.to_ascii_lowercase())
        ),
        ParamType::ModeRef => matches!(value, ParamValue::String(s) if {
            let lower = s.to_ascii_lowercase();
            ctx.mode_properties.contains_key(&lower)
                || algorithm_cyclonedx_enums()
                    .enums
                    .get("mode")
                    .is_some_and(|modes| modes.contains(&lower))
        }),
    };
    if !domain_ok {
        return Err(KbError::Schema(format!(
            "{file} at `{pointer}`: parameter `{key}` value `{value}` violates domain `{:?}` on algorithm `{}`",
            spec.param_type, alg.id
        )));
    }
    if !spec.allowed.is_empty()
        && !spec
            .allowed
            .iter()
            .any(|allowed| param_value_eq_scalar(value, allowed))
    {
        return Err(KbError::Schema(format!(
            "{file} at `{pointer}`: parameter `{key}` value `{value}` is not in declared enum on algorithm `{}`",
            alg.id
        )));
    }
    Ok(())
}

/// Validates parameter defaults, parameter-set bindings, and `oid_by_params` conditions across
/// all loaded algorithm definitions.
pub(super) fn validate_algorithm_param_bindings(
    ctx: &ParamRegistryContext<'_>,
) -> Result<(), KbError> {
    for (idx, alg) in ctx.algorithms.iter().enumerate() {
        for (key, spec) in &alg.params {
            if let Some(default) = &spec.default {
                validate_param_value(
                    "algorithms",
                    &format!("/{idx}/params/{key}/default"),
                    alg,
                    key,
                    &default.to_param_value(),
                    ctx,
                )?;
            }
        }
        for (pset_name, pset_def) in &alg.parameter_sets {
            for (key, val) in &pset_def.params {
                validate_param_value(
                    "algorithms",
                    &format!("/{idx}/parameter_sets/{pset_name}/params/{key}"),
                    alg,
                    key,
                    &val.to_param_value(),
                    ctx,
                )?;
            }
        }
        for (rule_idx, rule) in alg.oid_by_params.iter().enumerate() {
            for (key, val) in &rule.when {
                validate_param_value(
                    "algorithms",
                    &format!("/{idx}/oid_by_params/{rule_idx}/when/{key}"),
                    alg,
                    key,
                    &val.to_param_value(),
                    ctx,
                )?;
            }
        }
    }
    Ok(())
}

/// Validates every `implies`, `implies_any`, and `tests[].expected_algorithm` value in `model`
/// against the loaded algorithm registry, parameter sets, and parameter domains.
///
/// # Errors
///
/// Returns [`KbError::InvalidImplies`] or [`KbError::Schema`] if any reference or parameter
/// binding fails validation.
pub(super) fn validate_api_model_implies(
    model: &ApiModel,
    ctx: &ParamRegistryContext<'_>,
) -> Result<(), KbError> {
    let registry: BTreeMap<String, &AlgorithmDef> = ctx
        .alg_by_id
        .iter()
        .map(|(k, &idx)| (k.clone(), &ctx.algorithms[idx]))
        .collect();
    let file = model.model.as_str();
    let check_one = |val: &Implies, pointer: &str| -> Result<(), KbError> {
        val.validate_against_registry(&registry, file, pointer)?;
        let alg_key = val.registry_id().to_ascii_lowercase();
        let alg = registry[&alg_key];
        for (param_key, param_val) in val.params() {
            validate_param_value(
                file,
                &format!("{pointer}?{param_key}"),
                alg,
                param_key,
                param_val,
                ctx,
            )?;
        }
        Ok(())
    };
    let check_list = |list: &[Implies], pointer: &str| -> Result<(), KbError> {
        for (idx, val) in list.iter().enumerate() {
            check_one(val, &format!("{pointer}/{idx}"))?;
        }
        Ok(())
    };

    for (sym, val) in &model.implies {
        check_one(val, &format!("/implies/{sym}"))?;
    }
    for (sym, candidates) in &model.implies_any {
        check_list(candidates, &format!("/implies_any/{sym}"))?;
    }
    for (idx, tc) in model.tests.iter().enumerate() {
        if let Some(val) = &tc.expected_algorithm {
            check_one(val, &format!("/tests/{idx}/expected_algorithm"))?;
        }
    }
    for (type_name, tm) in &model.types {
        if let Some(val) = &tm.implies {
            check_one(val, &format!("/types/{type_name}/implies"))?;
        }
        check_list(&tm.implies_any, &format!("/types/{type_name}/implies_any"))?;
        for (fi, factory) in tm.factory.iter().enumerate() {
            if let Some(val) = &factory.implies {
                check_one(val, &format!("/types/{type_name}/factory/{fi}/implies"))?;
            }
            for (ri, rule) in factory.when_arg.iter().enumerate() {
                if let Some(val) = &rule.then.implies {
                    check_one(
                        val,
                        &format!("/types/{type_name}/factory/{fi}/when_arg/{ri}/then/implies"),
                    )?;
                }
                check_list(
                    &rule.then.implies_any,
                    &format!("/types/{type_name}/factory/{fi}/when_arg/{ri}/then/implies_any"),
                )?;
            }
        }
        for (method_name, method) in &tm.methods {
            let base = format!("/types/{type_name}/methods/{method_name}");
            if let Some(val) = &method.implies {
                check_one(val, &format!("{base}/implies"))?;
            }
            check_list(&method.implies_any, &format!("{base}/implies_any"))?;
            for (ri, rule) in method.when_arg.iter().enumerate() {
                if let Some(val) = &rule.then.implies {
                    check_one(val, &format!("{base}/when_arg/{ri}/then/implies"))?;
                }
                check_list(
                    &rule.then.implies_any,
                    &format!("{base}/when_arg/{ri}/then/implies_any"),
                )?;
            }
            for (ci, comp) in method.companion_operations.iter().enumerate() {
                let cbase = format!("{base}/companion_operations/{ci}");
                if let Some(val) = &comp.implies {
                    check_one(val, &format!("{cbase}/implies"))?;
                }
                check_list(&comp.implies_any, &format!("{cbase}/implies_any"))?;
                for (ri, rule) in comp.when_arg.iter().enumerate() {
                    if let Some(val) = &rule.then.implies {
                        check_one(val, &format!("{cbase}/when_arg/{ri}/then/implies"))?;
                    }
                    check_list(
                        &rule.then.implies_any,
                        &format!("{cbase}/when_arg/{ri}/then/implies_any"),
                    )?;
                }
            }
        }
    }
    for (func_name, func) in &model.functions {
        let base = format!("/functions/{func_name}");
        if let Some(val) = &func.implies {
            check_one(val, &format!("{base}/implies"))?;
        }
        check_list(&func.implies_any, &format!("{base}/implies_any"))?;
        for (ri, rule) in func.when_arg.iter().enumerate() {
            if let Some(val) = &rule.then.implies {
                check_one(val, &format!("{base}/when_arg/{ri}/then/implies"))?;
            }
            check_list(
                &rule.then.implies_any,
                &format!("{base}/when_arg/{ri}/then/implies_any"),
            )?;
        }
        for (ci, comp) in func.companion_operations.iter().enumerate() {
            let cbase = format!("{base}/companion_operations/{ci}");
            if let Some(val) = &comp.implies {
                check_one(val, &format!("{cbase}/implies"))?;
            }
            check_list(&comp.implies_any, &format!("{cbase}/implies_any"))?;
            for (ri, rule) in comp.when_arg.iter().enumerate() {
                if let Some(val) = &rule.then.implies {
                    check_one(val, &format!("{cbase}/when_arg/{ri}/then/implies"))?;
                }
                check_list(
                    &rule.then.implies_any,
                    &format!("{cbase}/when_arg/{ri}/then/implies_any"),
                )?;
            }
        }
    }
    Ok(())
}

/// Validated alias target references and extracted parameter bindings.
pub(super) struct ValidatedAliasTarget {
    pub(super) alg_idx: usize,
    pub(super) calg: Calg,
    pub(super) params: BTreeMap<String, ParamValue>,
}

/// Validates all algorithm references, parameter sets, candidate URIs, and parameter bindings in
/// a KB alias entry during load.
pub(super) fn validate_alias_entry_refs(
    file: &str,
    entry_idx: usize,
    entry: &AliasEntry,
    ctx: &ParamRegistryContext<'_>,
) -> Result<ValidatedAliasTarget, KbError> {
    let alg_key = entry.to.algorithm.to_ascii_lowercase();
    let Some(&alg_idx) = ctx.alg_by_id.get(&alg_key) else {
        return Err(KbError::InvalidAlgorithmReference {
            file: file.to_owned(),
            pointer: format!("/entries/{entry_idx}/to/algorithm"),
            value: entry.to.algorithm.clone(),
        });
    };
    let alg = &ctx.algorithms[alg_idx];
    if let Some(pset) = entry.to.parameter_set.as_deref() {
        if !alg.parameter_sets.contains_key(pset) {
            return Err(KbError::InvalidAlgorithmReference {
                file: file.to_owned(),
                pointer: format!("/entries/{entry_idx}/to/parameter_set"),
                value: pset.to_owned(),
            });
        }
    }
    for (cand_idx, candidate) in entry.to.candidates.iter().enumerate() {
        let Some(&cand_idx_alg) = ctx
            .alg_by_id
            .get(&candidate.registry_id().to_ascii_lowercase())
        else {
            return Err(KbError::InvalidAlgorithmReference {
                file: file.to_owned(),
                pointer: format!("/entries/{entry_idx}/to/candidates/{cand_idx}"),
                value: candidate.as_str().to_owned(),
            });
        };
        if let Some(ps) = candidate.calg().parameter_set() {
            if !ctx.algorithms[cand_idx_alg].parameter_sets.contains_key(ps) {
                return Err(KbError::InvalidAlgorithmReference {
                    file: file.to_owned(),
                    pointer: format!("/entries/{entry_idx}/to/candidates/{cand_idx}"),
                    value: candidate.as_str().to_owned(),
                });
            }
        }
        for key in candidate.params().keys() {
            if !ctx.algorithms[cand_idx_alg].params.contains_key(key) {
                return Err(KbError::InvalidAlgorithmReference {
                    file: file.to_owned(),
                    pointer: format!("/entries/{entry_idx}/to/candidates/{cand_idx}"),
                    value: candidate.as_str().to_owned(),
                });
            }
        }
    }
    for (service, svc_alg) in &entry.service_algorithms {
        if !ctx.alg_by_id.contains_key(&svc_alg.to_ascii_lowercase()) {
            return Err(KbError::InvalidAlgorithmReference {
                file: file.to_owned(),
                pointer: format!("/entries/{entry_idx}/service_algorithms/{service}"),
                value: svc_alg.clone(),
            });
        }
    }
    if let Some(generic) = &entry.generic_algorithm {
        if !ctx.alg_by_id.contains_key(&generic.to_ascii_lowercase()) {
            return Err(KbError::InvalidAlgorithmReference {
                file: file.to_owned(),
                pointer: format!("/entries/{entry_idx}/generic_algorithm"),
                value: generic.clone(),
            });
        }
    }
    let (params, _defaulted) = extract_alias_target_params(&entry.to, None);
    for (key, value) in &params {
        validate_param_value(
            file,
            &format!("/entries/{entry_idx}/to/params/{key}"),
            alg,
            key,
            value,
            ctx,
        )?;
    }
    let calg = Calg::new(&entry.to.algorithm, entry.to.parameter_set.clone()).map_err(|_| {
        KbError::InvalidAlgorithmReference {
            file: file.to_owned(),
            pointer: format!("/entries/{entry_idx}/to"),
            value: entry.to.algorithm.clone(),
        }
    })?;
    Ok(ValidatedAliasTarget {
        alg_idx,
        calg,
        params,
    })
}

/// Validates `when` selectors on a remediation recipe strategy or snippet.
pub(super) fn validate_when_selectors(
    when: &RecipeSelectors,
    recipe_id: &str,
    strategy_id: &str,
) -> Result<(), KbError> {
    if let Some(range_str) = when.provider_version.as_deref() {
        if when.provider.is_none() {
            return Err(KbError::Schema(format!(
                "recipe `{recipe_id}` strategy `{strategy_id}`: `provider_version` requires `provider`"
            )));
        }
        VersionReq::parse(range_str).map_err(|e| {
            KbError::Schema(format!(
                "recipe `{recipe_id}` strategy `{strategy_id}`: invalid `provider_version` `{range_str}`: {e}"
            ))
        })?;
    }
    Ok(())
}

/// Validates a recipe patch, including non-empty non-nested `edit_set` members and semver ranges.
pub(super) fn validate_recipe_patch(
    patch: &RecipePatch,
    recipe_id: &str,
    strategy_id: &str,
) -> Result<(), KbError> {
    if let RecipePatch::EditSet {
        members,
        dependency,
    } = patch
    {
        if members.is_empty() {
            return Err(KbError::Schema(format!(
                "recipe `{recipe_id}` strategy `{strategy_id}`: edit_set must declare at least one member"
            )));
        }
        let mut seen_ids = std::collections::BTreeSet::new();
        for member in members {
            if !seen_ids.insert(&member.id) {
                return Err(KbError::Schema(format!(
                    "recipe `{recipe_id}` strategy `{strategy_id}`: duplicate edit_set member ID `{}`",
                    member.id
                )));
            }
            if matches!(*member.codemod, RecipePatch::EditSet { .. }) {
                return Err(KbError::Schema(format!(
                    "recipe `{recipe_id}` strategy `{strategy_id}` member `{}`: edit_set cannot nest",
                    member.id
                )));
            }
        }
        for dep in dependency {
            VersionReq::parse(&dep.version).map_err(|e| {
                KbError::Schema(format!(
                    "recipe `{recipe_id}` strategy `{strategy_id}` dependency `{}`: invalid semver range `{}`: {e}",
                    dep.package, dep.version
                ))
            })?;
        }
    }
    Ok(())
}

/// Converts a JSON scalar used inside `RecipeDef.applies_to["params"]` into a [`ParamValue`].
fn json_scalar_to_param_value(value: &JsonValue) -> Option<ParamValue> {
    match value {
        JsonValue::Bool(b) => Some(ParamValue::Bool(*b)),
        JsonValue::Number(n) => n.as_i64().map(ParamValue::Int),
        JsonValue::String(s) => Some(ParamValue::String(s.clone())),
        _ => None,
    }
}

/// Validates cross-field strategy, behavior-test, algorithm, and parameter contracts for a recipe.
pub(super) fn validate_recipe_contracts(
    recipe: &RecipeDef,
    ctx: &ParamRegistryContext<'_>,
) -> Result<(), KbError> {
    let recipe_file = format!("recipes/{}", recipe.recipe);
    validate_selector_fields(&recipe.recipe, "applies_to", &recipe.applies_to)?;
    let mut target_algs: Vec<&AlgorithmDef> = Vec::new();
    if let Some(alg_choice) = &recipe.applies_to.algorithm {
        for (idx, raw_id) in alg_choice.iter().enumerate() {
            let pointer = format!("/applies_to/algorithm/{idx}");
            let lower = raw_id.to_ascii_lowercase();
            let parsed = Implies::parse(&lower, &recipe_file, &pointer).map_err(|_| {
                KbError::InvalidAlgorithmReference {
                    file: recipe_file.clone(),
                    pointer: pointer.clone(),
                    value: raw_id.to_owned(),
                }
            })?;
            let Some(&alg_idx) = ctx.alg_by_id.get(parsed.calg().registry_id()) else {
                return Err(KbError::InvalidAlgorithmReference {
                    file: recipe_file,
                    pointer,
                    value: raw_id.to_owned(),
                });
            };
            let alg = &ctx.algorithms[alg_idx];
            for (key, pv) in parsed.params() {
                validate_param_value(&recipe_file, &pointer, alg, key, pv, ctx)?;
            }
            target_algs.push(alg);
        }
    }
    if !recipe.applies_to.params.is_empty() {
        for (key, raw_val) in &recipe.applies_to.params {
            let values: Vec<&JsonValue> = match raw_val {
                JsonValue::Array(items) => items.iter().collect(),
                scalar => vec![scalar],
            };
            let candidates: Vec<&AlgorithmDef> = if target_algs.is_empty() {
                ctx.algorithms
                    .iter()
                    .filter(|alg| alg.params.contains_key(key))
                    .collect()
            } else {
                target_algs.clone()
            };
            if candidates.is_empty() {
                return Err(KbError::Schema(format!(
                    "recipe `{}` applies_to.params references undeclared parameter `{key}`",
                    recipe.recipe
                )));
            }
            for (vi, item) in values.iter().enumerate() {
                let Some(pv) = json_scalar_to_param_value(item) else {
                    return Err(KbError::Schema(format!(
                        "recipe `{}` applies_to.params.{key}[{vi}] must be a scalar value",
                        recipe.recipe
                    )));
                };
                let pointer = format!("/applies_to/params/{key}/{vi}");
                let mut last_err = None;
                let mut matched = false;
                for alg in &candidates {
                    match validate_param_value(&recipe_file, &pointer, alg, key, &pv, ctx) {
                        Ok(()) => {
                            matched = true;
                            break;
                        }
                        Err(err) => last_err = Some(err),
                    }
                }
                if !matched {
                    return Err(last_err.unwrap_or_else(|| {
                        KbError::Schema(format!(
                            "recipe `{}` applies_to.params.{key} value `{pv}` failed validation",
                            recipe.recipe
                        ))
                    }));
                }
            }
        }
    }
    for strategy in &recipe.strategies {
        validate_selector_fields(
            &recipe.recipe,
            &format!("strategies.{}.when", strategy.id),
            &strategy.when,
        )?;
        for (sn_idx, snippet) in strategy.snippets.iter().enumerate() {
            validate_selector_fields(
                &recipe.recipe,
                &format!("strategies.{}.snippets[{sn_idx}].when", strategy.id),
                &snippet.when,
            )?;
        }
        if strategy.profile_provider.is_some() && strategy.profile_edit.is_none() {
            return Err(KbError::Schema(format!(
                "recipe `{}` strategy `{}`: `profile_provider` requires `profile_edit`",
                recipe.recipe, strategy.id
            )));
        }
        validate_strategy_behavior_tests(
            recipe,
            &strategy.id,
            None,
            strategy.patch.as_ref(),
            &strategy.behavior_tests,
            !strategy.stages.is_empty(),
        )?;
        for stage in &strategy.stages {
            validate_strategy_behavior_tests(
                recipe,
                &strategy.id,
                Some(stage.kind),
                stage.patch.as_ref(),
                &stage.behavior_tests,
                true,
            )?;
        }
    }
    Ok(())
}

/// Returns whether a [`RecipeChoice`] contains any target literal.
fn choice_contains_any(value: Option<&RecipeChoice>, targets: &[&str]) -> bool {
    value.is_some_and(|choice| choice.contains_any(targets))
}

/// Validates required behavior test kinds for v2 remediation strategies and stages.
fn validate_strategy_behavior_tests(
    recipe: &RecipeDef,
    strategy_id: &str,
    stage_kind: Option<StageKind>,
    patch: Option<&RecipePatch>,
    tests: &[BehaviorTestSpec],
    has_stages: bool,
) -> Result<(), KbError> {
    let uses_v2 =
        !tests.is_empty() || has_stages || matches!(patch, Some(RecipePatch::EditSet { .. }));
    if !uses_v2 || patch.is_none() {
        return Ok(());
    }
    let present: std::collections::BTreeSet<BehaviorTestKind> =
        tests.iter().map(|t| t.kind).collect();

    let needs_core_pair = choice_contains_any(
        recipe.applies_to.operation.as_ref(),
        &[
            Operation::KeyAgreement.as_str(),
            Operation::KeyTransport.as_str(),
            Operation::Encapsulate.as_str(),
            Operation::Decapsulate.as_str(),
            Operation::Encrypt.as_str(),
            Operation::Sign.as_str(),
            Operation::Verify.as_str(),
        ],
    ) || choice_contains_any(
        recipe.applies_to.primitive.as_ref(),
        &["kem", "pke", "key-agree", "sig"],
    );
    if needs_core_pair
        && (!present.contains(&BehaviorTestKind::RoundTrip)
            || !present.contains(&BehaviorTestKind::Negative))
    {
        return Err(KbError::Schema(format!(
            "recipe `{}` strategy `{strategy_id}` requires both `round_trip` and `negative` behavior_tests",
            recipe.recipe
        )));
    }
    let needs_fallback = choice_contains_any(
        recipe.applies_to.operation.as_ref(),
        &[
            Operation::KeyAgreement.as_str(),
            Operation::Encapsulate.as_str(),
            Operation::Decapsulate.as_str(),
        ],
    ) || recipe.applies_to.protocol.as_deref()
        == Some(ProtocolKind::Tls.as_str())
        || strategy_id.contains("hybrid")
        || strategy_id.contains("dual");
    if needs_fallback && !present.contains(&BehaviorTestKind::NegotiationFallback) {
        return Err(KbError::Schema(format!(
            "recipe `{}` strategy `{strategy_id}` requires a `negotiation_fallback` behavior test",
            recipe.recipe
        )));
    }
    if stage_kind == Some(StageKind::DualRead) && !present.contains(&BehaviorTestKind::LegacyRead) {
        return Err(KbError::Schema(format!(
            "recipe `{}` strategy `{strategy_id}` dual_read stage requires a `legacy_read` behavior test",
            recipe.recipe
        )));
    }
    Ok(())
}

/// Validates that policy-pack remediation links resolve to loaded recipes.
pub(super) fn validate_policy_pack_refs(
    pack: &PolicyPackDef,
    recipes: &BTreeMap<String, RecipeDef>,
) -> Result<(), KbError> {
    for rule in &pack.rules {
        for link in &rule.remediation {
            let Some(recipe_id) = link.strip_prefix("kb:recipe/") else {
                return Err(KbError::Schema(format!(
                    "policy `{}` rule `{}` has invalid remediation URI `{link}`",
                    pack.policy, rule.id
                )));
            };
            if !recipes.contains_key(recipe_id) {
                return Err(KbError::Schema(format!(
                    "policy `{}` rule `{}` references unknown remediation recipe `{recipe_id}`",
                    pack.policy, rule.id
                )));
            }
        }
    }
    Ok(())
}
