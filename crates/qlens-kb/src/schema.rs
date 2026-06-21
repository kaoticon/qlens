// Breadcrumb: crates/qlens-kb/src/schema.rs — Embedded Draft 2020-12 JSON Schemas and validator helpers for core KB files.
//! Embedded Draft 2020-12 JSON Schemas and validation entry points for core KB files.

use std::fmt;
use std::sync::OnceLock;

use jsonschema::Validator;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Embedded JSON Schema for `algorithms/families.*`.
pub const ALGORITHM_REGISTRY_SCHEMA_JSON: &str =
    include_str!("../schema/algorithm-registry.schema.json");
/// Embedded JSON Schema for `algorithms/curves.*`.
pub const CURVES_SCHEMA_JSON: &str = include_str!("../schema/curves.schema.json");
/// Embedded JSON Schema for `algorithms/ecosystems.*`.
pub const ECOSYSTEMS_SCHEMA_JSON: &str = include_str!("../schema/ecosystems.schema.json");
/// Embedded JSON Schema for `algorithms/aliases/*`.
pub const ALIAS_TABLE_SCHEMA_JSON: &str = include_str!("../schema/alias-table.schema.json");
/// Embedded JSON Schema for `models/**/*`.
pub const API_MODEL_SCHEMA_JSON: &str = include_str!("../schema/api-model.schema.json");
/// Embedded JSON Schema for `sinks/*`.
pub const SINK_MODEL_SCHEMA_JSON: &str = include_str!("../schema/sink-model.schema.json");
/// Embedded JSON Schema for `recipes/*`.
pub const RECIPE_SCHEMA_JSON: &str = include_str!("../schema/recipe.schema.json");
/// Embedded JSON Schema for `policies/*`.
pub const POLICY_PACK_SCHEMA_JSON: &str = include_str!("../schema/policy-pack.schema.json");
/// Embedded JSON Schema for `manifest.json`.
pub const MANIFEST_SCHEMA_JSON: &str = include_str!("../schema/manifest.schema.json");

fn compile_schema(raw: &str, name: &str) -> Validator {
    let parsed: Value = serde_json::from_str(raw)
        .unwrap_or_else(|e| panic!("embedded KB schema {name} is invalid JSON: {e}"));
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&parsed)
        .unwrap_or_else(|e| panic!("embedded KB schema {name} failed Draft 2020-12 build: {e}"))
}

struct SchemaEntry {
    kind: KbFileKind,
    file_name: &'static str,
    raw: &'static str,
    validator: OnceLock<Validator>,
}

impl SchemaEntry {
    /// Creates a table entry whose Draft 2020-12 validator compiles on first use.
    const fn new(kind: KbFileKind, file_name: &'static str, raw: &'static str) -> Self {
        Self {
            kind,
            file_name,
            raw,
            validator: OnceLock::new(),
        }
    }

    /// Returns the lazily compiled validator for this KB file kind.
    fn validator(&self) -> &Validator {
        self.validator
            .get_or_init(|| compile_schema(self.raw, self.file_name))
    }
}

static SCHEMAS: [SchemaEntry; 9] = [
    SchemaEntry::new(
        KbFileKind::AlgorithmRegistry,
        "algorithm-registry.schema.json",
        ALGORITHM_REGISTRY_SCHEMA_JSON,
    ),
    SchemaEntry::new(KbFileKind::Curves, "curves.schema.json", CURVES_SCHEMA_JSON),
    SchemaEntry::new(
        KbFileKind::Ecosystems,
        "ecosystems.schema.json",
        ECOSYSTEMS_SCHEMA_JSON,
    ),
    SchemaEntry::new(
        KbFileKind::AliasTable,
        "alias-table.schema.json",
        ALIAS_TABLE_SCHEMA_JSON,
    ),
    SchemaEntry::new(
        KbFileKind::ApiModel,
        "api-model.schema.json",
        API_MODEL_SCHEMA_JSON,
    ),
    SchemaEntry::new(
        KbFileKind::SinkModel,
        "sink-model.schema.json",
        SINK_MODEL_SCHEMA_JSON,
    ),
    SchemaEntry::new(KbFileKind::Recipe, "recipe.schema.json", RECIPE_SCHEMA_JSON),
    SchemaEntry::new(
        KbFileKind::PolicyPack,
        "policy-pack.schema.json",
        POLICY_PACK_SCHEMA_JSON,
    ),
    SchemaEntry::new(
        KbFileKind::Manifest,
        "manifest.schema.json",
        MANIFEST_SCHEMA_JSON,
    ),
];

/// Structural kind of a core Knowledge Base file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KbFileKind {
    /// Algorithm registry (`algorithms/families.*`).
    #[serde(rename = "qlens.algorithms")]
    AlgorithmRegistry,
    /// Elliptic curve registry (`algorithms/curves.*`).
    #[serde(rename = "qlens.curves")]
    Curves,
    /// Alias fallback and language-to-ecosystem ordering (`algorithms/ecosystems.*`).
    #[serde(rename = "qlens.ecosystems")]
    Ecosystems,
    /// Ecosystem alias mapping (`algorithms/aliases/*`).
    #[serde(rename = "qlens.aliases")]
    AliasTable,
    /// Library API model (`models/**/*`).
    #[serde(rename = "qlens.api-model")]
    ApiModel,
    /// Source/sink purpose model (`sinks/*`).
    #[serde(rename = "qlens.sinks")]
    SinkModel,
    /// Remediation recipe (`recipes/*`).
    #[serde(rename = "qlens.recipe")]
    Recipe,
    /// Policy pack (`policies/*`).
    #[serde(rename = "qlens.policy-pack")]
    PolicyPack,
    /// Bundle manifest (`manifest.json`).
    #[serde(rename = "qlens.manifest")]
    Manifest,
}

impl KbFileKind {
    /// All known core KB file kinds.
    pub const ALL: &'static [Self] = &[
        Self::AlgorithmRegistry,
        Self::Curves,
        Self::Ecosystems,
        Self::AliasTable,
        Self::ApiModel,
        Self::SinkModel,
        Self::Recipe,
        Self::PolicyPack,
        Self::Manifest,
    ];

    /// Canonical namespaced document kind identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlgorithmRegistry => "qlens.algorithms",
            Self::Curves => "qlens.curves",
            Self::Ecosystems => "qlens.ecosystems",
            Self::AliasTable => "qlens.aliases",
            Self::ApiModel => "qlens.api-model",
            Self::SinkModel => "qlens.sinks",
            Self::Recipe => "qlens.recipe",
            Self::PolicyPack => "qlens.policy-pack",
            Self::Manifest => "qlens.manifest",
        }
    }

    /// Parses a canonical core `qlens.*` document kind identifier.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.as_str() == id)
    }

    fn validator(self) -> &'static Validator {
        let entry = SCHEMAS
            .iter()
            .find(|entry| entry.kind == self)
            .unwrap_or_else(|| unreachable!("every KbFileKind is registered in SCHEMAS"));
        entry.validator()
    }
}

impl fmt::Display for KbFileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// JSON Schema validation error on a KB artifact.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{source_path} ({kind}) at `{instance_path}`: {message}")]
pub struct KbSchemaError {
    /// File kind being validated.
    pub kind: KbFileKind,
    /// Relative or display path of the offending file.
    pub source_path: String,
    /// JSON pointer to the failing instance value.
    pub instance_path: String,
    /// Validation error message.
    pub message: String,
}

/// Validates a parsed KB document value against its JSON Schema.
///
/// # Errors
///
/// Returns every schema validation error produced by the Draft 2020-12 validator.
pub fn validate_kb_value(
    kind: KbFileKind,
    source_path: &str,
    value: &Value,
) -> Result<(), Vec<KbSchemaError>> {
    let errors: Vec<KbSchemaError> = kind
        .validator()
        .iter_errors(value)
        .map(|err| KbSchemaError {
            kind,
            source_path: source_path.to_owned(),
            instance_path: err.instance_path().to_string(),
            message: err.to_string(),
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Infers core [`KbFileKind`] from a relative path inside a KB directory or bundle.
#[must_use]
pub fn classify_kb_rel_path(rel_path: &str) -> Option<KbFileKind> {
    let norm = rel_path.trim_start_matches("./");
    let is_data = norm.ends_with(".yaml") || norm.ends_with(".yml") || norm.ends_with(".json");
    if !is_data {
        return None;
    }
    if norm == "manifest.json" || norm == "manifest.yaml" {
        return Some(KbFileKind::Manifest);
    }
    if norm.starts_with("algorithms/aliases/") || norm.starts_with("aliases/") {
        return Some(KbFileKind::AliasTable);
    }
    if norm == "algorithms/families.yaml"
        || norm == "algorithms/families.yml"
        || norm == "algorithms/families.json"
    {
        return Some(KbFileKind::AlgorithmRegistry);
    }
    if norm == "algorithms/curves.yaml"
        || norm == "algorithms/curves.yml"
        || norm == "algorithms/curves.json"
    {
        return Some(KbFileKind::Curves);
    }
    if norm == "algorithms/ecosystems.yaml"
        || norm == "algorithms/ecosystems.yml"
        || norm == "algorithms/ecosystems.json"
    {
        return Some(KbFileKind::Ecosystems);
    }
    if norm.starts_with("models/") {
        return Some(KbFileKind::ApiModel);
    }
    if norm.starts_with("sinks/") {
        return Some(KbFileKind::SinkModel);
    }
    if norm.starts_with("recipes/") && !norm.starts_with("recipes/behavior/") {
        return Some(KbFileKind::Recipe);
    }
    if norm.starts_with("policies/") {
        return Some(KbFileKind::PolicyPack);
    }
    None
}

#[cfg(test)]
mod schema_id_tests {
    use super::*;
    use crate::SUPPORTED_KB_SCHEMA_VERSION;

    #[test]
    fn embedded_kb_schemas_use_versioned_kaoticon_ids() {
        let expected_prefix =
            format!("https://qlens.kaoticon.com/schema/kb/{SUPPORTED_KB_SCHEMA_VERSION}/");
        assert_eq!(SCHEMAS.len(), KbFileKind::ALL.len());
        for kind in KbFileKind::ALL {
            assert_eq!(
                SCHEMAS.iter().filter(|entry| entry.kind == *kind).count(),
                1,
                "expected exactly one schema registration for {kind}"
            );
        }
        for entry in &SCHEMAS {
            let parsed: Value = serde_json::from_str(entry.raw).expect("valid schema JSON");
            let id = parsed["$id"].as_str().expect("schema $id");
            assert_eq!(
                id,
                format!("{expected_prefix}{}", entry.file_name),
                "unexpected $id in {}",
                entry.file_name
            );
            assert!(id.starts_with("https://qlens.kaoticon.com/schema/"));
        }
    }
}
