// Breadcrumb: crates/qlens-kb/tests/kb_schema_parity.rs
//! Check the shipped algorithm registry schema against the core assumption syntax.

use qlens_core::PqAssumption;
use qlens_kb::schema::ALGORITHM_REGISTRY_SCHEMA_JSON;
use serde_json::Value as JsonValue;

#[test]
fn pq_assumption_matches_algorithm_registry_schema() {
    let kb_schema: JsonValue = serde_json::from_str(ALGORITHM_REGISTRY_SCHEMA_JSON)
        .expect("valid KB algorithm-registry JSON schema");
    let kb_pat = kb_schema
        .pointer("/items/properties/assumptions/items/pattern")
        .and_then(JsonValue::as_str)
        .expect("KB algorithm-registry schema must define assumptions pattern");
    assert_eq!(kb_pat, PqAssumption::PATTERN);
}
