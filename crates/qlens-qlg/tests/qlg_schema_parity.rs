// Breadcrumb: crates/qlens-qlg/tests/qlg_schema_parity.rs
//! Check the shipped QLG schema against the core enums and assumption syntax.

use std::collections::BTreeMap;

use qlens_core::{
    AgilityBinding, AlgorithmSelection, ApiCallCoverageStatus, ApiCallRole, AssetKind,
    BaselineState, BehaviorTestKind, BehaviorTestOutcome, CallerSetStatus, ComponentRole,
    ConfigurationAnchorKind, ConfigurationDisposition, CryptoClass, DefaultSource, DerivationKind,
    DiagnosticLevel, EvidenceKind, Exposure, FlowRole, FlowStepKind, Implementation, KeyOrigin,
    KeyStorage, KeyType, NegotiationFloor, NistQuantumLevel, Operation, Origin, PqAssumption,
    PqCapabilityStatus, PqUpgradeDistance, ProtocolKind, ProtocolRole, Purpose, QuantumStatusKind,
    RandomnessTarget, Reachability, Scope, SeriesEvidence, SeriesStageStatus, StageKind,
    StoredFormat, SubjectKind, SummarySource, Tier, TransitionPosture, UnresolvedReason, VcsType,
    WitnessKind,
};
use serde_json::Value as JsonValue;

fn collect_enums(val: &JsonValue, path: &str, out: &mut BTreeMap<String, Vec<JsonValue>>) {
    match val {
        JsonValue::Object(map) => {
            if let Some(JsonValue::Array(arr)) = map.get("enum") {
                out.insert(path.to_owned(), arr.clone());
            }
            for (k, v) in map {
                let next = format!("{path}/{k}");
                collect_enums(v, &next, out);
            }
        }
        JsonValue::Array(arr) => {
            for (idx, v) in arr.iter().enumerate() {
                let next = format!("{path}[{idx}]");
                collect_enums(v, &next, out);
            }
        }
        _ => {}
    }
}

fn str_variants<T: Copy>(all: &[T], as_str: fn(T) -> &'static str) -> Vec<JsonValue> {
    all.iter()
        .map(|&v| JsonValue::String(as_str(v).to_owned()))
        .collect()
}

fn u8_variants<T: Copy>(all: &[T], as_u8: fn(T) -> u8) -> Vec<JsonValue> {
    all.iter().map(|&v| JsonValue::from(as_u8(v))).collect()
}

fn expected_core_enums() -> BTreeMap<&'static str, Vec<JsonValue>> {
    BTreeMap::from([
        ("/$defs/tier", u8_variants(Tier::ALL, Tier::as_u8)),
        ("/$defs/value/oneOf[1]/properties/source", str_variants(DefaultSource::ALL, DefaultSource::as_str)),
        ("/$defs/value/oneOf[2]/properties/reason", str_variants(UnresolvedReason::ALL, UnresolvedReason::as_str)),
        ("/$defs/subject/properties/kind", str_variants(SubjectKind::ALL, SubjectKind::as_str)),
        ("/$defs/subject/properties/vcs/properties/type", str_variants(VcsType::ALL, VcsType::as_str)),
        ("/$defs/component/properties/role", str_variants(ComponentRole::ALL, ComponentRole::as_str)),
        ("/$defs/component/properties/scope", str_variants(Scope::ALL, Scope::as_str)),
        ("/$defs/component/properties/crypto_class", str_variants(CryptoClass::ALL, CryptoClass::as_str)),
        (
            "/$defs/component/properties/pq_capability/properties/status",
            str_variants(PqCapabilityStatus::ALL, PqCapabilityStatus::as_str),
        ),
        (
            "/$defs/component/properties/pq_capability/properties/upgrade",
            str_variants(PqUpgradeDistance::ALL, PqUpgradeDistance::as_str),
        ),
        ("/$defs/component/properties/summary_source", str_variants(SummarySource::ALL, SummarySource::as_str)),
        (
            "/$defs/component/properties/algorithm_selection",
            str_variants(AlgorithmSelection::ALL, AlgorithmSelection::as_str),
        ),
        ("/$defs/asset/properties/kind", str_variants(AssetKind::ALL, AssetKind::as_str)),
        ("/$defs/asset/allOf[0]/then/properties/nist_level", u8_variants(NistQuantumLevel::ALL, NistQuantumLevel::as_u8)),
        ("/$defs/asset/allOf[1]/then/properties/key_type", str_variants(KeyType::ALL, KeyType::as_str)),
        ("/$defs/asset/allOf[1]/then/properties/storage", str_variants(KeyStorage::ALL, KeyStorage::as_str)),
        ("/$defs/asset/allOf[3]/then/properties/protocol", str_variants(ProtocolKind::ALL, ProtocolKind::as_str)),
        ("/$defs/asset/allOf[3]/then/properties/role", str_variants(ProtocolRole::ALL, ProtocolRole::as_str)),
        ("/$defs/quantum/properties/status", str_variants(QuantumStatusKind::ALL, QuantumStatusKind::as_str)),
        ("/$defs/site/properties/origin", str_variants(Origin::ALL, Origin::as_str)),
        ("/$defs/apiCallRole", str_variants(ApiCallRole::ALL, ApiCallRole::as_str)),
        (
            "/$defs/configurationAnchorKind",
            str_variants(
                &ConfigurationAnchorKind::ALL,
                ConfigurationAnchorKind::as_str,
            ),
        ),
        (
            "/$defs/configurationDisposition",
            str_variants(ConfigurationDisposition::ALL, ConfigurationDisposition::as_str),
        ),
        (
            "/$defs/apiCallCoverageStatus",
            str_variants(ApiCallCoverageStatus::ALL, ApiCallCoverageStatus::as_str),
        ),
        ("/$defs/flow/properties/role", str_variants(FlowRole::ALL, FlowRole::as_str)),
        ("/$defs/flow/properties/steps/items/properties/kind", str_variants(FlowStepKind::ALL, FlowStepKind::as_str)),
        ("/$defs/evidence/properties/kind", str_variants(EvidenceKind::ALL, EvidenceKind::as_str)),
        ("/$defs/witnessKind", str_variants(WitnessKind::ALL, WitnessKind::as_str)),
        (
            "/$defs/callerSetStatus",
            str_variants(CallerSetStatus::RECORDED, CallerSetStatus::as_str),
        ),
        (
            "/$defs/witnessDirection",
            Operation::ALL
                .iter()
                .copied()
                .filter(|op| op.is_known())
                .map(|op| JsonValue::String(op.as_str().to_owned()))
                .collect(),
        ),
        ("/$defs/usage/properties/operation", str_variants(Operation::ALL, Operation::as_str)),
        ("/$defs/usage/properties/key/properties/origin", str_variants(KeyOrigin::ALL, KeyOrigin::as_str)),
        ("/$defs/usage/properties/purpose/properties/for", str_variants(RandomnessTarget::ALL, RandomnessTarget::as_str)),
        ("/$defs/usage/properties/exposure", str_variants(Exposure::ALL, Exposure::as_str)),
        (
            "/$defs/usage/properties/contingent/properties/exposure",
            str_variants(
                &[Exposure::Hndl, Exposure::ForgeryFuture, Exposure::Unknown],
                Exposure::as_str,
            ),
        ),
        ("/$defs/usage/properties/agility/properties/binding", str_variants(AgilityBinding::ALL, AgilityBinding::as_str)),
        (
            "/$defs/usage/properties/transition_posture",
            str_variants(TransitionPosture::ALL, TransitionPosture::as_str),
        ),
        (
            "/$defs/usage/properties/negotiation_floor",
            str_variants(NegotiationFloor::ALL, NegotiationFloor::as_str),
        ),
        (
            "/$defs/usage/properties/stored_format",
            str_variants(StoredFormat::ALL, StoredFormat::as_str),
        ),
        ("/$defs/usage/properties/reachability", str_variants(Reachability::ALL, Reachability::as_str)),
        ("/$defs/usage/properties/origin", str_variants(Origin::ALL, Origin::as_str)),
        ("/$defs/usage/properties/implementation", str_variants(Implementation::ALL, Implementation::as_str)),
        ("/$defs/usage/properties/baseline", str_variants(BaselineState::ALL, BaselineState::as_str)),
        ("/$defs/usage/properties/derivation/items/properties/kind", str_variants(DerivationKind::ALL, DerivationKind::as_str)),
        ("/$defs/purposeEnum", str_variants(Purpose::ALL, Purpose::as_str)),
        ("/$defs/priority/properties/inputs/properties/exposure", str_variants(Exposure::ALL, Exposure::as_str)),
        ("/$defs/priority/properties/inputs/properties/reachability", str_variants(Reachability::ALL, Reachability::as_str)),
        ("/$defs/priority/properties/inputs/properties/origin", str_variants(Origin::ALL, Origin::as_str)),
        (
            "/$defs/metrics/properties/agility/properties/top_contributors/items/properties/binding",
            str_variants(AgilityBinding::ALL, AgilityBinding::as_str),
        ),
        ("/$defs/diagnostic/properties/level", str_variants(DiagnosticLevel::ALL, DiagnosticLevel::as_str)),
        ("/$defs/stageKind", str_variants(StageKind::ALL, StageKind::as_str)),
        ("/$defs/seriesEvidence", str_variants(SeriesEvidence::ALL, SeriesEvidence::as_str)),
        ("/$defs/seriesStageStatus", str_variants(SeriesStageStatus::ALL, SeriesStageStatus::as_str)),
        ("/$defs/behaviorTestKind", str_variants(BehaviorTestKind::ALL, BehaviorTestKind::as_str)),
        ("/$defs/defaultSource", str_variants(DefaultSource::ALL, DefaultSource::as_str)),
        ("/$defs/keyOrigin", str_variants(KeyOrigin::ALL, KeyOrigin::as_str)),
        ("/$defs/operation", str_variants(Operation::ALL, Operation::as_str)),
        ("/$defs/origin", str_variants(Origin::ALL, Origin::as_str)),
        ("/$defs/reachability", str_variants(Reachability::ALL, Reachability::as_str)),
        ("/$defs/unresolvedReason", str_variants(UnresolvedReason::ALL, UnresolvedReason::as_str)),
        ("/$defs/behaviorTestOutcome", str_variants(BehaviorTestOutcome::ALL, BehaviorTestOutcome::as_str)),
    ])
}

fn qlg_schema() -> JsonValue {
    serde_json::from_str(include_str!("../schema/qlg-1.0.schema.json"))
        .expect("valid QLG 1.0 JSON schema")
}

#[test]
fn core_enums_match_qlg_schema() {
    let schema = qlg_schema();
    let mut found = BTreeMap::new();
    collect_enums(&schema, "", &mut found);

    let expected_core = expected_core_enums();

    // Judgment/wire-only enums owned by `qlens-qlg` / `qlens-policy` or checked separately.
    // Tagged `oneOf` unions (`calleeResolution`, `patch.author`, `annotation.author`) are no
    // longer flat `enum` arrays and are validated by their tagged variants directly.
    let deferred_wire_enums: [&str; 16] = [
        "/properties/type",
        "/$defs/priorityLevel",
        "/$defs/prerequisiteUpgrade",
        "/$defs/verdict",
        "/$defs/remediationDecision/properties/outcome",
        "/$defs/remediationDecision/properties/verification",
        "/$defs/remediation/properties/prerequisites/items/properties/upgrade",
        "/$defs/remediation/properties/safety",
        "/$defs/remediationOrigin",
        "/$defs/patch/properties/safety",
        "/$defs/patch/properties/verification/properties/status",
        "/$defs/subScore/properties/status",
        "/$defs/metrics/properties/agility/properties/reason",
        "/$defs/annotation/properties/kind",
        "/$defs/change/properties/change",
        "/$defs/change/properties/entity",
    ];

    for (path, expected_vals) in &expected_core {
        let actual_vals = found
            .remove(*path)
            .unwrap_or_else(|| panic!("schema missing expected enum at {path}"));
        assert_eq!(
            &actual_vals, expected_vals,
            "enum mismatch at schema path {path}"
        );
    }

    let local = found
        .remove("/$defs/kbProvenance/properties/local/items/properties/kind")
        .expect("local provenance requires a restricted kind");
    assert_eq!(
        local,
        [JsonValue::from("api_model"), JsonValue::from("recipe")]
    );
    for path in deferred_wire_enums {
        assert!(
            found.remove(path).is_some(),
            "expected deferred enum missing from schema: {path}"
        );
    }

    assert!(
        found.is_empty(),
        "unaccounted schema enums (add to qlens-core or explicit deferred allowlist): {found:?}"
    );
}

#[test]
fn pq_assumption_matches_qlg_schema() {
    let schema = qlg_schema();
    let qlg_pat = schema
        .pointer("/$defs/pqAssumption/pattern")
        .and_then(JsonValue::as_str)
        .expect("QLG schema must define pqAssumption pattern");
    assert_eq!(qlg_pat, PqAssumption::PATTERN);
}
