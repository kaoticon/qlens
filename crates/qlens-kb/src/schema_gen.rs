// Breadcrumb: crates/qlens-kb/src/schema_gen.rs — Deterministic Draft 2020-12 JSON Schema generation from Rust KB types.
//! Generates all nine core Knowledge Base Draft 2020-12 JSON Schemas from the Rust serde types
//! (`--features schema`), preserving closed domain constraints, cross-field guards, doc-comment
//! descriptions, and the embedded CycloneDX `algorithmProperties` `$def`.

use std::collections::BTreeMap;

use qlens_core::Operation;
use schemars::generate::SchemaSettings;
use schemars::Schema;
use serde_json::{json, Map, Value};

use crate::bundle::{BundleManifest, MIN_SUPPORTED_KB_SCHEMA_VERSION, SUPPORTED_KB_SCHEMA_VERSION};
use crate::model::{
    AlgorithmDef, AliasTable, ApiModel, CurveDef, EcosystemsDef, PolicyPackDef, Primitive, SinkDef,
};
use crate::recipe::RecipeDef;

/// Draft 2020-12 meta-schema URI emitted on every generated KB schema.
const DRAFT_2020_12_URI: &str = "https://json-schema.org/draft/2020-12/schema";

/// Canonical `$id` prefix for versioned KB schemas.
const SCHEMA_ID_PREFIX: &str = "https://qlens.kaoticon.com/schema/kb";

/// Existing algorithm registry schema used verbatim to preserve `$defs/cyclonedxAlgorithmProperties`.
const EXISTING_ALGORITHM_REGISTRY_SCHEMA: &str =
    include_str!("../schema/algorithm-registry.schema.json");

/// Bare canonical algorithm implication pattern (without `calg:` prefix).
const IMPLIES_PATTERN: &str =
    r"^[a-z0-9][a-z0-9-]*(@[A-Za-z0-9-]+)?(\?[a-z_]+=[a-z0-9-]+(&[a-z_]+=[a-z0-9-]+)*)?$";

/// Dotted ASN.1 / PKIX OID pattern.
const OID_PATTERN: &str = r"^[0-9]+(\.[0-9]+)+$";

/// Lowercase algorithm registry ID pattern.
const ALG_ID_PATTERN: &str = r"^[a-z0-9][a-z0-9-]*$";

/// Lowercase ecosystem / mode identifier pattern.
const ECOSYSTEM_PATTERN: &str = r"^[a-z][a-z0-9-]*$";

/// General lowercase dotted/dashed KB identifier pattern.
const KB_ID_PATTERN: &str = r"^[a-z0-9][a-z0-9._-]*$";

/// Lowercase SHA-256 content digest URI pattern (`sha256:<64 hex>`).
const DIGEST_URI_PATTERN: &str = r"^sha256:[0-9a-f]{64}$";

/// Pinned upstream GitHub repository URL pattern.
const GITHUB_REPO_PATTERN: &str = r"^https://github\.com/[\w.-]+/[\w.-]+$";

/// Full 40-character lowercase hex Git commit SHA pattern.
const COMMIT_SHA_PATTERN: &str = r"^[0-9a-f]{40}$";

/// Inclusive 1-based line span pattern (`L12-L34`).
const LINE_SPAN_PATTERN: &str = r"^L[1-9]\d*-L[1-9]\d*$";

/// Namespaced extension key pattern (`<namespace>:<name>` or `<namespace>.<name>`).
const NAMESPACED_EXT_KEY_PATTERN: &str = r"^[a-z][a-z0-9-]*[:.][a-z0-9_.-]+$";

/// Policy deadline pattern (`YYYY-MM-DD` or `${params....}` template).
const POLICY_DEADLINE_PATTERN: &str = r"^([0-9]{4}-[0-9]{2}-[0-9]{2}|\$\{params\.[a-z0-9_.]+(\[params\.[a-z0-9_.]+\](\.[a-z0-9_.]+)*)?\})$";

/// Closed list of allowed `key_origin` values inside KB API models.
const KB_KEY_ORIGINS: &[&str] = &["kms", "hsm", "negotiated"];

/// Closed list of KB observation rule identifiers.
const OBSERVATION_RULE_IDS: &[&str] = &[
    "mode_defaulted",
    "static_iv",
    "nonce_reuse",
    "hardcoded_key",
    "hardcoded_password",
    "constant_salt",
    "iterations_stored_with_hash",
    "non_csprng_source",
    "verification_disabled",
    "jwt_alg_not_pinned",
    "typestate_violation",
    "unauthenticated_encryption",
];

/// Closed list of extensible core KB document kinds accepted in `manifest.extension.extensions[].kind`.
const EXTENSIBLE_KB_KINDS: &[&str] = &["qlens.api-model", "qlens.recipe", "qlens.policy-pack"];

/// Converts a raw JSON object value into a [`Schema`].
///
/// # Panics
///
/// Panics only if a static schema definition inside this module is not a JSON object or boolean.
fn schema_from_value(value: Value) -> Schema {
    Schema::try_from(value).expect("static KB schema value must be a JSON object or boolean")
}

/// Returns the versioned `$id` URI for `filename`.
fn schema_id(filename: &str) -> String {
    format!("{SCHEMA_ID_PREFIX}/{SUPPORTED_KB_SCHEMA_VERSION}/{filename}")
}

/// Constructs a Draft 2020-12 [`schemars::SchemaGenerator`] with the requested inlining policy.
fn new_generator(inline_subschemas: bool) -> schemars::SchemaGenerator {
    let settings = SchemaSettings::draft2020_12().with(|s| {
        s.inline_subschemas = inline_subschemas;
        s.meta_schema = Some(DRAFT_2020_12_URI.into());
    });
    settings.into_generator()
}

/// Stamps `$schema`, `$id`, and `title` on a generated root schema object.
fn stamp_header(root: &mut Map<String, Value>, filename: &str, title: &str) {
    root.insert("$schema".to_owned(), json!(DRAFT_2020_12_URI));
    root.insert("$id".to_owned(), json!(schema_id(filename)));
    root.insert("title".to_owned(), json!(title));
}

/// Generates all nine core KB Draft 2020-12 schemas as `(filename, formatted_json)` pairs.
///
/// Output JSON uses sorted object keys, 2-space indentation, and a single trailing newline.
#[must_use]
pub fn generate_all_schemas() -> Vec<(&'static str, String)> {
    let builders: [(&'static str, fn() -> Value); 9] = [
        (
            "algorithm-registry.schema.json",
            generate_algorithm_registry,
        ),
        ("curves.schema.json", generate_curves),
        ("ecosystems.schema.json", generate_ecosystems),
        ("alias-table.schema.json", generate_alias_table),
        ("api-model.schema.json", generate_api_model),
        ("sink-model.schema.json", generate_sink_model),
        ("recipe.schema.json", generate_recipe),
        ("policy-pack.schema.json", generate_policy_pack),
        ("manifest.schema.json", generate_manifest),
    ];
    builders
        .into_iter()
        .map(|(name, build)| {
            let mut schema = build();
            collapse_string_const_unions(&mut schema);
            (name, format_schema(&schema))
        })
        .collect()
}

/// Formats a schema value deterministically with 2-space indentation and a trailing newline.
///
/// # Panics
///
/// Panics only if `serde_json::to_string_pretty` fails on an in-memory JSON value.
fn format_schema(value: &Value) -> String {
    let mut rendered =
        serde_json::to_string_pretty(value).expect("serializing generated JSON Schema succeeds");
    rendered.push('\n');
    rendered
}

/// Generates the `Implies` bare canonical algorithm grammar schema.
#[must_use]
pub(crate) fn implies_schema() -> Schema {
    schema_from_value(json!({
        "type": "string",
        "description": "Canonical algorithm implication without the calg: URI prefix.",
        "allOf": [
            { "pattern": IMPLIES_PATTERN },
            { "not": { "const": "none" } },
            { "not": { "pattern": "^calg:" } }
        ]
    }))
}

/// Generates the `ModelId` string pattern schema.
#[must_use]
pub(crate) fn model_id_schema() -> Schema {
    schema_from_value(json!({
        "type": "string",
        "pattern": KB_ID_PATTERN,
        "description": "Unique dotted API model identifier."
    }))
}

/// Generates the explicitly nullable `whenArgScalar` schema.
#[must_use]
pub(crate) fn when_arg_scalar_schema() -> Schema {
    schema_from_value(json!({
        "type": ["string", "integer", "number", "boolean", "null"]
    }))
}

/// Generates the `$ref` schema for `AlgorithmDef.cyclonedx`.
#[must_use]
pub(crate) fn cyclonedx_ref_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "$ref": "#/$defs/cyclonedxAlgorithmProperties",
        "description": "CycloneDX cryptographic properties metadata."
    }))
}

/// Generates the `$ref` schema for `ParameterSetDef.cyclonedx`.
#[must_use]
pub(crate) fn parameter_set_cyclonedx_ref_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "$ref": "#/$defs/cyclonedxAlgorithmProperties",
        "description": "CycloneDX cryptographic properties metadata overrides for this parameter set."
    }))
}

/// Generates the inline `AlgorithmDef.operations` schema excluding `Operation::Unknown`.
#[must_use]
pub(crate) fn algorithm_operations_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    let ops: Vec<&str> = Operation::ALL
        .iter()
        .copied()
        .filter(|&op| op != Operation::Unknown)
        .map(Operation::as_str)
        .collect();
    schema_from_value(json!({
        "type": "array",
        "items": {
            "enum": ops
        },
        "description": "Real cryptographic operations this algorithm can perform (never unknown)."
    }))
}

/// Generates the tightened 6-property `AlgorithmDef.codepoints` schema.
#[must_use]
pub(crate) fn algorithm_codepoints_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "tls_group": {
                "type": "integer",
                "minimum": 0,
                "description": "IANA TLS Supported Groups codepoint."
            },
            "tls_sigalg": {
                "type": "integer",
                "minimum": 0,
                "description": "IANA TLS SignatureScheme codepoint."
            },
            "tls_ciphersuite": {
                "type": "integer",
                "minimum": 0,
                "description": "IANA TLS Cipher Suite codepoint."
            },
            "cose_alg": {
                "type": ["integer", "string"],
                "description": "IANA COSE algorithm identifier."
            },
            "jose_alg": {
                "type": "string",
                "description": "IANA JOSE algorithm identifier."
            },
            "pgp_pubkey_alg": {
                "type": "array",
                "items": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 255
                },
                "uniqueItems": true,
                "description": "IANA OpenPGP public-key algorithm numeric identifiers mapped to this algorithm."
            }
        },
        "description": "Protocol wire codepoints mapped to this algorithm."
    }))
}

/// Generates the tightened 3-property `CurveDef.codepoints` schema.
#[must_use]
pub(crate) fn curve_codepoints_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "tls_group": {
                "type": "integer",
                "minimum": 0,
                "description": "IANA TLS Supported Groups codepoint."
            },
            "jose_crv": {
                "type": "string",
                "description": "IANA JOSE curve name."
            },
            "cose_crv": {
                "type": "integer",
                "description": "IANA COSE curve identifier."
            }
        },
        "description": "Protocol wire codepoints mapped to this elliptic curve."
    }))
}

/// Generates the tightened `CurveDef.quantum` schema (integer `effective_bits` only).
#[must_use]
pub(crate) fn curve_quantum_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "object",
        "required": ["status"],
        "additionalProperties": false,
        "properties": {
            "status": {
                "enum": [
                    "shor_broken",
                    "grover_reduced",
                    "pq_safe",
                    "hybrid_pq",
                    "not_applicable",
                    "unknown"
                ],
                "description": "Quantum security status classification."
            },
            "effective_bits": {
                "type": "integer",
                "minimum": 0,
                "description": "Post-quantum effective security strength in bits."
            }
        },
        "description": "Quantum vulnerability specification for this elliptic curve."
    }))
}

/// Generates the `TypestateTarget` string schema (`updated` or non-empty state name).
#[must_use]
pub(crate) fn typestate_target_schema() -> Schema {
    schema_from_value(json!({
        "type": "string",
        "minLength": 1,
        "description": "Post-transition typestate target (`updated` or named state)."
    }))
}

/// Generates the `OperationKindSource` schema (`creator_operation` or `#/$defs/paramMeaning`).
#[must_use]
pub(crate) fn operation_kind_source_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "oneOf": [
            { "const": "creator_operation" },
            { "$ref": "#/$defs/paramMeaning" }
        ],
        "description": "Operation-kind source (`creator_operation` or a parameter meaning)."
    }))
}

/// Generates the `PolicyDeadline` schema (`YYYY-MM-DD` or `${params....}` template).
#[must_use]
pub(crate) fn policy_deadline_schema() -> Schema {
    schema_from_value(json!({
        "type": "string",
        "pattern": POLICY_DEADLINE_PATTERN,
        "description": "ISO-8601 date (YYYY-MM-DD) or ${params....} deadline template expression."
    }))
}

/// Generates the closed 3-variant `key_origin` enum schema (`kms`, `hsm`, `negotiated`).
#[must_use]
pub(crate) fn key_origin_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "string",
        "enum": KB_KEY_ORIGINS,
        "description": "Hardware or protocol origin of key material (kms, hsm, negotiated)."
    }))
}

/// Generates the closed 12-variant `ObservationRule.id` enum schema.
#[must_use]
pub(crate) fn observation_rule_id_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "string",
        "enum": OBSERVATION_RULE_IDS,
        "description": "Observation rule identifier."
    }))
}

/// Generates the closed 14-property `ObservationWhen` schema.
#[must_use]
pub(crate) fn observation_when_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "object",
        "minProperties": 1,
        "additionalProperties": false,
        "properties": {
            "always": {
                "type": "boolean",
                "description": "Unconditionally matches the observation rule when true."
            },
            "param": {
                "type": "string",
                "minLength": 1,
                "description": "Parameter meaning inspected by the observation rule."
            },
            "origin": {
                "type": "string",
                "enum": ["const", "non_csprng", "random", "external", "token"],
                "description": "Observed data origin required by the predicate."
            },
            "defaulted": {
                "type": "boolean",
                "description": "Whether the parameter relied on a library default value."
            },
            "equals": {
                "type": ["string", "integer", "number", "boolean"],
                "description": "Scalar literal equality predicate."
            },
            "omitted": {
                "type": "boolean",
                "description": "Whether the argument must be omitted."
            },
            "contains": {
                "type": "string",
                "minLength": 1,
                "description": "Substring required in the observed value."
            },
            "output_format": {
                "type": "string",
                "minLength": 1,
                "description": "Output encoding or format constraint."
            },
            "algorithm_mode": {
                "type": "string",
                "minLength": 1,
                "description": "Required cipher mode of operation."
            },
            "same_key": {
                "type": "boolean",
                "description": "Whether two operations share the same key binding."
            },
            "iv_origin_equal": {
                "type": "boolean",
                "description": "Whether two IV/nonce arguments share the same origin."
            },
            "authenticated": {
                "type": "boolean",
                "description": "Whether the algorithm provides authenticated encryption."
            },
            "data_out_reaches_sink": {
                "type": "boolean",
                "description": "Whether output data reaches an external sink."
            },
            "typestate_violated": {
                "type": "boolean",
                "description": "Whether a typestate ordering violation occurred."
            }
        },
        "description": "Structured predicate evaluated before emitting an observation."
    }))
}

/// Generates the unit-interval `[0, 1]` schema for `SinkDef.base_weight`.
#[must_use]
pub(crate) fn unit_interval_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "number",
        "minimum": 0,
        "maximum": 1,
        "description": "Optional base weight in [0.0, 1.0]."
    }))
}

/// Generates the `kb:recipe/...` URI array schema for `PolicyRuleDef.remediation`.
#[must_use]
pub(crate) fn policy_remediation_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "array",
        "items": {
            "type": "string",
            "pattern": "^kb:recipe/[a-z0-9][a-z0-9._-]*$"
        },
        "description": "Linked KB recipe URIs (kb:recipe/...)."
    }))
}

/// Generates an open JSON object schema (`additionalProperties: true`).
#[must_use]
pub(crate) fn open_object_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "object",
        "additionalProperties": true
    }))
}

/// Generates the `$ref` schema pointing to `#/$defs/codeLanguage`.
#[must_use]
pub(crate) fn recipe_code_language_ref_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({ "$ref": "#/$defs/codeLanguage" }))
}

/// Generates the `$ref` schema pointing to `#/$defs/language`.
#[must_use]
pub(crate) fn recipe_language_ref_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({ "$ref": "#/$defs/language" }))
}

/// Generates the `$ref` schema pointing to `#/$defs/selectors`.
#[must_use]
pub(crate) fn recipe_selectors_ref_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({ "$ref": "#/$defs/selectors" }))
}

/// Generates the `$ref` schema pointing to `#/$defs/safetySpec`.
#[must_use]
pub(crate) fn recipe_safety_ref_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({ "$ref": "#/$defs/safetySpec" }))
}

/// Generates the closed `requires` object schema for recipe strategies and stages.
#[must_use]
pub(crate) fn recipe_requires_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "object",
        "properties": {
            "feature": {
                "type": "string",
                "minLength": 1
            }
        },
        "additionalProperties": false
    }))
}

/// Generates the non-nesting `EditSetMember.codemod` schema (`ast-grep` or `span_template`).
#[must_use]
pub(crate) fn edit_set_codemod_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "oneOf": [
            { "$ref": "#/$defs/astGrepPatch" },
            { "$ref": "#/$defs/spanTemplatePatch" }
        ]
    }))
}

/// Generates the closed `RecipeDef.applies_to` match-criteria schema.
#[must_use]
pub(crate) fn recipe_applies_to_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "object",
        "properties": {
            "profile_kinds": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": { "$ref": "#/$defs/profileKind" }
            },
            "algorithm": { "$ref": "#/$defs/choice" },
            "operation": { "$ref": "#/$defs/choice" },
            "primitive": { "$ref": "#/$defs/choice" },
            "quantum_status": { "$ref": "#/$defs/choice" },
            "observation": { "$ref": "#/$defs/choice" },
            "protocol": { "const": "tls" },
            "params": {
                "type": "object",
                "additionalProperties": {
                    "oneOf": [
                        { "type": ["string", "integer", "number", "boolean"] },
                        {
                            "type": "array",
                            "items": { "type": ["string", "integer", "number", "boolean"] }
                        }
                    ]
                }
            },
            "ext": {
                "type": "object",
                "propertyNames": { "pattern": NAMESPACED_EXT_KEY_PATTERN },
                "additionalProperties": true
            }
        },
        "additionalProperties": false
    }))
}

/// Generates the `BundleManifest.schema_version` supported-range schema (`1..=1`).
#[must_use]
pub(crate) fn bundle_schema_version_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "integer",
        "minimum": MIN_SUPPORTED_KB_SCHEMA_VERSION,
        "maximum": SUPPORTED_KB_SCHEMA_VERSION,
        "description": format!("KB manifest and document schema version ({MIN_SUPPORTED_KB_SCHEMA_VERSION}..={SUPPORTED_KB_SCHEMA_VERSION}).")
    }))
}

/// Generates the `BundleManifest.min_schema_version` supported-range schema (`1..=1`).
#[must_use]
pub(crate) fn bundle_min_schema_version_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "integer",
        "minimum": MIN_SUPPORTED_KB_SCHEMA_VERSION,
        "maximum": SUPPORTED_KB_SCHEMA_VERSION,
        "description": format!("Minimum reader schema version required to load this archive ({MIN_SUPPORTED_KB_SCHEMA_VERSION}..={SUPPORTED_KB_SCHEMA_VERSION}).")
    }))
}

/// Generates the RFC 3339 `BundleManifest.created` schema.
#[must_use]
pub(crate) fn bundle_created_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "string",
        "format": "date-time",
        "description": "RFC 3339 build timestamp."
    }))
}

/// Generates the unique SHA-256 content-digest array schema for `ExtensionManifest.dependencies`.
#[must_use]
pub(crate) fn digest_array_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "type": "array",
        "uniqueItems": true,
        "items": {
            "type": "string",
            "pattern": DIGEST_URI_PATTERN
        },
        "description": "Earlier KB extension content digests in application order."
    }))
}

/// Generates the closed 3-variant `ExtensionTarget.kind` enum schema.
#[must_use]
pub(crate) fn extensible_kind_schema(_gen: &mut schemars::SchemaGenerator) -> Schema {
    schema_from_value(json!({
        "enum": EXTENSIBLE_KB_KINDS,
        "description": "Namespaced document kind allowing extensions."
    }))
}

/// Generates the non-null `ExtensionManifest` object schema for `BundleManifest.extension`.
#[must_use]
pub(crate) fn extension_manifest_schema(gen: &mut schemars::SchemaGenerator) -> Schema {
    let mut val = gen
        .subschema_for::<crate::extension::ExtensionManifest>()
        .to_value();
    strip_optional_nulls(&mut val, &[]);
    strip_rust_numeric_formats(&mut val);
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "description".to_owned(),
            json!("Dependencies and typed extension targets for a KB extension archive."),
        );
    }
    schema_from_value(val)
}

/// Removes `null` branches generated for `Option<T>` fields while leaving named entries in
/// `skip_defs` untouched.
fn strip_optional_nulls(node: &mut Value, skip_defs: &[&str]) {
    let Some(obj) = node.as_object_mut() else {
        if let Some(arr) = node.as_array_mut() {
            for item in arr {
                strip_optional_nulls(item, skip_defs);
            }
        }
        return;
    };

    if let Some(Value::Array(types)) = obj.get_mut("type") {
        types.retain(|t| t.as_str() != Some("null"));
        if types.len() == 1 {
            if let Some(single) = types.pop() {
                obj.insert("type".to_owned(), single);
            }
        }
    }

    if let Some(Value::Array(variants)) = obj.get_mut("enum") {
        if variants.iter().any(|v| !v.is_null()) {
            variants.retain(|v| !v.is_null());
        }
    }

    let simplified = obj.get_mut("anyOf").and_then(|any_of| {
        let Value::Array(branches) = any_of else {
            return None;
        };
        if branches.len() == 2 && branches.iter().any(is_null_schema) {
            branches.retain(|b| !is_null_schema(b));
            return branches.pop();
        }
        None
    });
    if let Some(Value::Object(inner)) = simplified {
        obj.remove("anyOf");
        for (k, v) in inner {
            obj.entry(k).or_insert(v);
        }
    }

    for (k, v) in obj.iter_mut() {
        if k == "$defs" {
            if let Some(defs) = v.as_object_mut() {
                for (def_name, def_schema) in defs.iter_mut() {
                    if !skip_defs.contains(&def_name.as_str()) {
                        strip_optional_nulls(def_schema, skip_defs);
                    }
                }
            }
        } else {
            strip_optional_nulls(v, skip_defs);
        }
    }
}

/// Returns `true` when `schema` is strictly `{"type": "null"}`.
fn is_null_schema(schema: &Value) -> bool {
    schema
        .as_object()
        .is_some_and(|map| map.len() == 1 && map.get("type") == Some(&json!("null")))
}

/// Collapses `schemars`-generated unit string enum `oneOf`/`anyOf` unions of
/// `{"const": "...", "type": "string", "description"?: "..."}` objects into compact
/// `"enum": [...]` arrays while leaving `$defs/cyclonedxAlgorithmProperties` verbatim.
fn collapse_string_const_unions(node: &mut Value) {
    let Some(obj) = node.as_object_mut() else {
        if let Some(arr) = node.as_array_mut() {
            for item in arr {
                collapse_string_const_unions(item);
            }
        }
        return;
    };

    for keyword in ["oneOf", "anyOf"] {
        let collapsed = obj.get(keyword).and_then(Value::as_array).and_then(|arr| {
            if arr.is_empty() {
                return None;
            }
            let mut values = Vec::with_capacity(arr.len());
            for branch in arr {
                let b = branch.as_object()?;
                if b.get("type").and_then(Value::as_str) != Some("string") {
                    return None;
                }
                let val = b.get("const")?.as_str()?;
                if !b
                    .keys()
                    .all(|k| matches!(k.as_str(), "type" | "const" | "description"))
                {
                    return None;
                }
                values.push(Value::String(val.to_owned()));
            }
            Some(values)
        });
        if let Some(values) = collapsed {
            obj.remove(keyword);
            obj.insert("enum".to_owned(), Value::Array(values));
            break;
        }
    }

    for (k, v) in obj.iter_mut() {
        if k == "$defs" {
            if let Some(defs) = v.as_object_mut() {
                for (def_name, def_schema) in defs.iter_mut() {
                    if def_name != "cyclonedxAlgorithmProperties" {
                        collapse_string_const_unions(def_schema);
                    }
                }
            }
        } else {
            collapse_string_const_unions(v);
        }
    }
}

/// Drops Rust-width numeric `format` annotations (`uint16`, `int64`, `double`, ...) while keeping
/// standard JSON Schema formats such as `date-time`.
fn strip_rust_numeric_formats(node: &mut Value) {
    match node {
        Value::Object(map) => {
            if let Some(fmt) = map.get("format").and_then(Value::as_str) {
                if matches!(
                    fmt,
                    "uint"
                        | "uint8"
                        | "uint16"
                        | "uint32"
                        | "uint64"
                        | "int"
                        | "int8"
                        | "int16"
                        | "int32"
                        | "int64"
                        | "float"
                        | "double"
                ) {
                    map.remove("format");
                }
            }
            for value in map.values_mut() {
                strip_rust_numeric_formats(value);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_rust_numeric_formats(item);
            }
        }
        _ => {}
    }
}

/// Renames keys inside `$defs` and rewrites all matching `#/$defs/<old>` `$ref` pointers.
fn rename_defs(root: &mut Value, renames: &[(&str, &str)]) {
    let mapping: BTreeMap<&str, &str> = renames.iter().copied().collect();
    if let Some(defs) = root.get_mut("$defs").and_then(Value::as_object_mut) {
        let old_defs = std::mem::take(defs);
        for (name, schema) in old_defs {
            let next = mapping.get(name.as_str()).copied().unwrap_or(name.as_str());
            defs.insert(next.to_owned(), schema);
        }
    }
    rewrite_refs(root, &mapping);
}

/// Recursively rewrites `#/$defs/<old>` references according to `mapping`.
fn rewrite_refs(node: &mut Value, mapping: &BTreeMap<&str, &str>) {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get_mut("$ref") {
                if let Some(name) = reference.strip_prefix("#/$defs/") {
                    if let Some(next) = mapping.get(name) {
                        *reference = format!("#/$defs/{next}");
                    }
                }
            }
            for value in map.values_mut() {
                rewrite_refs(value, mapping);
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_refs(item, mapping);
            }
        }
        _ => {}
    }
}

/// Sets a constraint key at a JSON pointer object path when that object exists.
fn set_at(root: &mut Value, pointer: &str, key: &str, value: Value) {
    if let Some(obj) = root.pointer_mut(pointer).and_then(Value::as_object_mut) {
        obj.insert(key.to_owned(), value);
    }
}

/// Sets `minLength: 1` on a string property schema (or string array items).
fn require_nonempty_str(root: &mut Value, pointer: &str) {
    set_at(root, pointer, "minLength", json!(1));
}

/// Sets `minItems: 1` on an array property schema.
fn require_nonempty_array(root: &mut Value, pointer: &str) {
    set_at(root, pointer, "minItems", json!(1));
}

/// Normalizes `schemars` `oneOf` scalar union `YamlScalar` into compact Draft 2020-12 `type` array.
fn compact_yaml_scalar_unions(node: &mut Value) {
    match node {
        Value::Object(map) => {
            let is_yaml_scalar_union =
                map.get("anyOf")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.len() == 3
                            && arr.iter().any(|v| v == &json!({"type": "boolean"}))
                            && arr.iter().any(|v| v == &json!({"type": "integer"}))
                            && arr.iter().any(|v| v == &json!({"type": "string"}))
                    });
            if is_yaml_scalar_union {
                map.remove("anyOf");
                map.insert("type".to_owned(), json!(["string", "integer", "boolean"]));
            }
            for value in map.values_mut() {
                compact_yaml_scalar_unions(value);
            }
        }
        Value::Array(items) => {
            for item in items {
                compact_yaml_scalar_unions(item);
            }
        }
        _ => {}
    }
}

/// Generates `algorithm-registry.schema.json` with verbatim `$defs/cyclonedxAlgorithmProperties`.
fn generate_algorithm_registry() -> Value {
    let mut root = new_generator(true)
        .into_root_schema_for::<Vec<AlgorithmDef>>()
        .to_value();
    strip_optional_nulls(&mut root, &[]);
    strip_rust_numeric_formats(&mut root);
    compact_yaml_scalar_unions(&mut root);

    let existing: Value = serde_json::from_str(EXISTING_ALGORITHM_REGISTRY_SCHEMA)
        .expect("embedded algorithm-registry.schema.json parses cleanly");
    let cdx_def = existing
        .pointer("/$defs/cyclonedxAlgorithmProperties")
        .cloned()
        .expect("embedded algorithm-registry.schema.json defines cyclonedxAlgorithmProperties");

    let map = root.as_object_mut().expect("root schema is an object");
    stamp_header(
        map,
        "algorithm-registry.schema.json",
        "QLens KB Algorithm Registry",
    );
    map.insert("minItems".to_owned(), json!(1));
    map.insert(
        "$defs".to_owned(),
        json!({ "cyclonedxAlgorithmProperties": cdx_def }),
    );

    // Inline Primitive enum directly so consumers reading items.properties.primitive.enum match.
    let primitives: Vec<&str> = Primitive::ALL.iter().map(|p| p.as_str()).collect();
    set_at(
        &mut root,
        "/items/properties/primitive",
        "enum",
        json!(primitives),
    );
    if let Some(prim) = root
        .pointer_mut("/items/properties/primitive")
        .and_then(Value::as_object_mut)
    {
        prim.remove("type");
    }

    set_at(
        &mut root,
        "/items/properties/id",
        "pattern",
        json!(ALG_ID_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/block_bits",
        "minimum",
        json!(1),
    );
    set_at(
        &mut root,
        "/items/properties/block_bits",
        "maximum",
        json!(65535),
    );
    set_at(&mut root, "/items/properties/iv_bits", "minimum", json!(1));
    set_at(
        &mut root,
        "/items/properties/iv_bits",
        "maximum",
        json!(65535),
    );
    set_at(
        &mut root,
        "/items/properties/provider_default_curves",
        "propertyNames",
        json!({ "minLength": 1 }),
    );
    set_at(
        &mut root,
        "/items/properties/provider_default_curves/additionalProperties",
        "pattern",
        json!(KB_ID_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/mode_properties",
        "propertyNames",
        json!({ "type": "string", "pattern": ECOSYSTEM_PATTERN }),
    );
    for prop in ["requires_block_iv", "authenticated", "padded_block"] {
        set_at(
            &mut root,
            &format!("/items/properties/mode_properties/additionalProperties/properties/{prop}"),
            "default",
            json!(false),
        );
    }
    require_nonempty_str(&mut root, "/items/properties/family");
    require_nonempty_str(&mut root, "/items/properties/components/items");
    set_at(
        &mut root,
        "/items/properties/parameter_sets/additionalProperties/properties/oid",
        "pattern",
        json!(OID_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/oids/items",
        "pattern",
        json!(OID_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/primary_oid",
        "pattern",
        json!(OID_PATTERN),
    );
    require_nonempty_array(&mut root, "/items/properties/oid_by_params");
    set_at(
        &mut root,
        "/items/properties/oid_by_params/items/properties/when",
        "minProperties",
        json!(1),
    );
    set_at(
        &mut root,
        "/items/properties/oid_by_params/items/properties/oid",
        "pattern",
        json!(OID_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/spki/properties/raw_key_bytes",
        "minimum",
        json!(1),
    );
    set_at(
        &mut root,
        "/items/properties/spki/properties/raw_key_bytes",
        "maximum",
        json!(65535),
    );
    require_nonempty_array(&mut root, "/items/properties/refs");
    require_nonempty_str(&mut root, "/items/properties/refs/items");
    require_nonempty_str(&mut root, "/items/properties/aliases/items");

    root
}

/// Generates `curves.schema.json`.
fn generate_curves() -> Value {
    let mut root = new_generator(true)
        .into_root_schema_for::<Vec<CurveDef>>()
        .to_value();
    strip_optional_nulls(&mut root, &[]);
    strip_rust_numeric_formats(&mut root);

    let map = root.as_object_mut().expect("root schema is an object");
    stamp_header(map, "curves.schema.json", "QLens KB Elliptic Curves");
    map.insert("minItems".to_owned(), json!(1));

    set_at(
        &mut root,
        "/items/properties/id",
        "pattern",
        json!(KB_ID_PATTERN),
    );
    require_nonempty_str(&mut root, "/items/properties/family");
    set_at(
        &mut root,
        "/items/properties/algorithm",
        "pattern",
        json!(ALG_ID_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/field_bits",
        "minimum",
        json!(1),
    );
    set_at(&mut root, "/items/properties/key_bits", "minimum", json!(1));
    set_at(
        &mut root,
        "/items/properties/oids/items",
        "pattern",
        json!(OID_PATTERN),
    );
    require_nonempty_str(&mut root, "/items/properties/aliases/items");
    require_nonempty_array(&mut root, "/items/properties/refs");
    require_nonempty_str(&mut root, "/items/properties/refs/items");

    root
}

/// Generates `ecosystems.schema.json`.
fn generate_ecosystems() -> Value {
    let mut root = new_generator(true)
        .into_root_schema_for::<EcosystemsDef>()
        .to_value();
    strip_optional_nulls(&mut root, &[]);
    strip_rust_numeric_formats(&mut root);

    let map = root.as_object_mut().expect("root schema is an object");
    stamp_header(
        map,
        "ecosystems.schema.json",
        "QLens KB Ecosystem Resolution Rules",
    );

    set_at(
        &mut root,
        "/properties/ecosystems",
        "uniqueItems",
        json!(true),
    );
    set_at(
        &mut root,
        "/properties/protocol_aliases",
        "propertyNames",
        json!({ "type": "string", "pattern": ECOSYSTEM_PATTERN }),
    );
    set_at(
        &mut root,
        "/properties/protocol_aliases/additionalProperties",
        "minItems",
        json!(1),
    );
    set_at(
        &mut root,
        "/properties/protocol_aliases/additionalProperties",
        "uniqueItems",
        json!(true),
    );
    set_at(
        &mut root,
        "/properties/protocol_aliases/additionalProperties/items",
        "pattern",
        json!(ECOSYSTEM_PATTERN),
    );
    set_at(
        &mut root,
        "/properties/pq_assumptions",
        "propertyNames",
        json!({ "type": "string", "pattern": qlens_core::PqAssumption::PATTERN }),
    );
    set_at(
        &mut root,
        "/properties/pq_assumptions/additionalProperties",
        "minItems",
        json!(1),
    );
    set_at(
        &mut root,
        "/properties/pq_assumptions/additionalProperties",
        "uniqueItems",
        json!(true),
    );
    set_at(
        &mut root,
        "/properties/pq_assumptions/additionalProperties/items",
        "pattern",
        json!(r"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)*$"),
    );

    root
}

/// Generates `alias-table.schema.json`.
fn generate_alias_table() -> Value {
    let mut root = new_generator(true)
        .into_root_schema_for::<AliasTable>()
        .to_value();
    strip_optional_nulls(&mut root, &[]);
    strip_rust_numeric_formats(&mut root);
    compact_yaml_scalar_unions(&mut root);

    let map = root.as_object_mut().expect("root schema is an object");
    stamp_header(map, "alias-table.schema.json", "QLens KB Alias Table");

    require_nonempty_array(&mut root, "/properties/entries");
    set_at(
        &mut root,
        "/properties/entries/items/properties/match",
        "description",
        json!("Matcher predicate specifying how raw spellings are recognized."),
    );
    // Ensure externally-tagged AliasMatch branch properties carry explicit descriptions and constraints.
    if let Some(branches) = root
        .pointer_mut("/properties/entries/items/properties/match/oneOf")
        .and_then(Value::as_array_mut)
    {
        for branch in branches {
            let desc = branch
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Alias match predicate value.")
                .to_owned();
            if let Some(props) = branch.get_mut("properties").and_then(Value::as_object_mut) {
                for (name, spec) in props.iter_mut() {
                    if let Some(spec_obj) = spec.as_object_mut() {
                        spec_obj
                            .entry("description".to_owned())
                            .or_insert_with(|| json!(desc));
                        if name == "oid" {
                            spec_obj.insert("pattern".to_owned(), json!(OID_PATTERN));
                        } else {
                            spec_obj.insert("minLength".to_owned(), json!(1));
                        }
                    }
                }
            }
        }
    }

    set_at(
        &mut root,
        "/properties/entries/items/properties/to/properties/algorithm",
        "pattern",
        json!(ALG_ID_PATTERN),
    );
    require_nonempty_str(
        &mut root,
        "/properties/entries/items/properties/to/properties/parameter_set",
    );
    for ptr in [
        "/properties/entries/items/properties/services/items",
        "/properties/entries/items/properties/service_algorithms/additionalProperties",
        "/properties/entries/items/properties/default_provider",
        "/properties/entries/items/properties/default_service",
        "/properties/entries/items/properties/generic_algorithm",
        "/properties/entries/items/properties/refs/items",
    ] {
        require_nonempty_str(&mut root, ptr);
    }

    root
}

/// Generates `api-model.schema.json` with shared `$defs` and cross-field method/function guards.
fn generate_api_model() -> Value {
    let mut generated = new_generator(false)
        .into_root_schema_for::<ApiModel>()
        .to_value();
    strip_optional_nulls(&mut generated, &["whenArgScalar"]);
    strip_rust_numeric_formats(&mut generated);
    compact_yaml_scalar_unions(&mut generated);

    let mut root_obj = match generated {
        Value::Object(map) => map,
        other => panic!("expected root object schema, got {other}"),
    };
    let defs = match root_obj.remove("$defs") {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    root_obj.remove("$schema");
    root_obj.remove("$id");
    root_obj.remove("title");

    let mut all_defs = defs;
    all_defs.insert("apiModel".to_owned(), Value::Object(root_obj));
    let mut root = json!({
        "$schema": DRAFT_2020_12_URI,
        "$id": schema_id("api-model.schema.json"),
        "title": "QLens KB API Model",
        "oneOf": [
            { "$ref": "#/$defs/apiModel" },
            {
                "type": "array",
                "minItems": 1,
                "items": { "$ref": "#/$defs/apiModel" }
            }
        ],
        "$defs": Value::Object(all_defs)
    });

    rename_defs(
        &mut root,
        &[
            ("Operation", "operation"),
            ("CallLifecycle", "callLifecycle"),
            ("ParamMeaning", "paramMeaning"),
            ("ClearField", "clearField"),
            ("ConsolidateKind", "consolidateKind"),
            ("ModelParamSpec", "paramSpec"),
            ("ParamFieldBinding", "paramFieldBinding"),
            ("SelectorSpec", "selectorSpec"),
            ("FieldSpec", "fieldSpec"),
            ("ObservationRule", "observationRule"),
            ("ReturnSpec", "returnSpec"),
            ("WhenArgRule", "whenArgRule"),
            ("TypeParamSpec", "typeParamSpec"),
            ("CompanionOperationSpec", "companionOperationSpec"),
            ("MethodModel", "methodSpec"),
        ],
    );

    // Ensure `whenArgScalar` stays explicitly nullable.
    set_at(
        &mut root,
        "/$defs/whenArgScalar",
        "type",
        json!(["string", "integer", "number", "boolean", "null"]),
    );

    apply_api_model_param_and_rule_constraints(&mut root);
    apply_api_model_method_constraints(&mut root);
    apply_api_model_type_and_root_constraints(&mut root);

    root
}

/// Preserves parameter, selector, return-spec, `when_arg`, and companion-operation constraints.
fn apply_api_model_param_and_rule_constraints(root: &mut Value) {
    set_at(
        root,
        "/$defs/paramSpec",
        "anyOf",
        json!([
            { "required": ["index", "meaning"] },
            { "required": ["keyword", "meaning"] }
        ]),
    );
    require_nonempty_array(root, "/$defs/paramSpec/properties/fields");
    require_nonempty_str(root, "/$defs/paramSpec/properties/type");
    require_nonempty_str(root, "/$defs/paramFieldBinding/properties/path");
    set_at(
        root,
        "/$defs/selectorSpec",
        "anyOf",
        json!([
            { "required": ["argument"] },
            { "required": ["member_name"] }
        ]),
    );
    require_nonempty_str(root, "/$defs/fieldSpec/properties/type");

    // Tighten TypeReturnSpec, DynamicReturnSpec, and MergeReturnSpec.
    require_nonempty_str(root, "/$defs/TypeReturnSpec/properties/type");
    set_at(
        root,
        "/$defs/DynamicReturnSpec",
        "anyOf",
        json!([
            { "required": ["map"] },
            { "required": ["fallback"] }
        ]),
    );
    require_nonempty_str(
        root,
        "/$defs/DynamicReturnSpec/properties/map/additionalProperties",
    );
    require_nonempty_str(root, "/$defs/DynamicReturnSpec/properties/fallback");
    require_nonempty_array(root, "/$defs/MergeReturnSpec/properties/merge_of");

    set_at(
        root,
        "/$defs/whenArgRule",
        "anyOf",
        json!([
            { "required": ["index"] },
            { "required": ["keyword"] }
        ]),
    );
    set_at(
        root,
        "/$defs/whenArgRule",
        "allOf",
        json!([{
            "anyOf": [
                { "required": ["equals"] },
                { "required": ["in"] },
                { "required": ["contains_any"] },
                { "required": ["starts_with_any"] },
                { "required": ["arg_type_in"] },
                { "required": ["omitted"] },
                { "required": ["field_equals"] }
            ]
        }]),
    );
    require_nonempty_str(root, "/$defs/whenArgRule/properties/keyword");
    for ptr in [
        "/$defs/whenArgRule/properties/in",
        "/$defs/whenArgRule/properties/contains_any",
        "/$defs/whenArgRule/properties/starts_with_any",
        "/$defs/whenArgRule/properties/arg_type_in",
    ] {
        require_nonempty_array(root, ptr);
    }
    for ptr in [
        "/$defs/whenArgRule/properties/contains_any/items",
        "/$defs/whenArgRule/properties/starts_with_any/items",
        "/$defs/whenArgRule/properties/arg_type_in/items",
        "/$defs/WhenArgFieldEquals/properties/field",
    ] {
        require_nonempty_str(root, ptr);
    }
    set_at(
        root,
        "/$defs/WhenArgFieldEquals/properties/match_scalar",
        "default",
        json!(false),
    );
    set_at(root, "/$defs/WhenArgThen", "minProperties", json!(1));
    require_nonempty_array(root, "/$defs/WhenArgThen/properties/implies_any");
    require_nonempty_array(root, "/$defs/WhenArgThen/properties/clear");
    set_at(
        root,
        "/$defs/WhenArgThen/properties/clear",
        "uniqueItems",
        json!(true),
    );

    set_at(
        root,
        "/$defs/companionOperationSpec",
        "anyOf",
        json!([
            { "required": ["operation"] },
            { "required": ["when_arg"] }
        ]),
    );
    require_nonempty_array(root, "/$defs/companionOperationSpec/properties/when_arg");
}

/// Preserves `methodSpec`, `EmissionPrerequisites`, `CombinerHints`, and `MethodHints` constraints and defaults.
fn apply_api_model_method_constraints(root: &mut Value) {
    require_nonempty_array(root, "/$defs/methodSpec/properties/symbols");
    require_nonempty_str(root, "/$defs/methodSpec/properties/symbols/items");
    require_nonempty_array(root, "/$defs/EmissionPrerequisites/properties/all_calls");
    set_at(
        root,
        "/$defs/EmissionPrerequisites/properties/all_calls",
        "uniqueItems",
        json!(true),
    );
    require_nonempty_str(
        root,
        "/$defs/EmissionPrerequisites/properties/all_calls/items",
    );
    set_at(
        root,
        "/$defs/EmissionPrerequisites/properties/no_calls",
        "uniqueItems",
        json!(true),
    );
    require_nonempty_str(
        root,
        "/$defs/EmissionPrerequisites/properties/no_calls/items",
    );
    set_at(
        root,
        "/$defs/methodSpec/properties/return_consumers",
        "minProperties",
        json!(1),
    );
    set_at(
        root,
        "/$defs/methodSpec/properties/return_consumers",
        "propertyNames",
        json!({ "pattern": r"^.+[.][A-Za-z_][A-Za-z_0-9]*$" }),
    );
    require_nonempty_str(root, "/$defs/methodSpec/properties/returns_key_field");
    require_nonempty_array(root, "/$defs/methodSpec/properties/allowed_opmodes");
    set_at(
        root,
        "/$defs/methodSpec/properties/allowed_opmodes",
        "uniqueItems",
        json!(true),
    );
    require_nonempty_array(root, "/$defs/methodSpec/properties/when_arg");
    require_nonempty_array(root, "/$defs/methodSpec/properties/companion_operations");
    require_nonempty_str(root, "/$defs/CombinerHints/properties/key_field");
    set_at(
        root,
        "/$defs/CombinerHints/properties/offset_len_args",
        "prefixItems",
        json!([
            { "type": "integer", "minimum": 0 },
            { "type": "integer", "minimum": 0 }
        ]),
    );
    set_at(
        root,
        "/$defs/CombinerHints/properties/offset_len_args",
        "items",
        json!(false),
    );
    for prop in ["clears_dest", "reads_receiver_key"] {
        set_at(
            root,
            &format!("/$defs/CombinerHints/properties/{prop}"),
            "default",
            json!(false),
        );
    }
    for prop in [
        "reinitializes",
        "inherit_factory_operation",
        "registration_callback",
        "keyset_mutator",
        "spawns_child_handle",
        "inherits_receiver_algorithm",
        "config_consumer",
    ] {
        set_at(
            root,
            &format!("/$defs/methodSpec/properties/{prop}"),
            "default",
            json!(false),
        );
    }
    for prop in [
        "chainable_builder_step",
        "suppress_receiver_origin",
        "consolidate_first_arg_span",
    ] {
        set_at(
            root,
            &format!("/$defs/MethodHints/properties/{prop}"),
            "default",
            json!(false),
        );
    }
    set_at(
        root,
        "/$defs/MethodHints/properties/call_inventory",
        "default",
        json!(true),
    );
}

/// Applies cross-field guards and tightened constraints on `LibrarySelector`, `FactoryEntry`,
/// `TypeModel`, `TypestateSpec`, `ParserSpec`, `TypeHints`, and `apiModel`.
fn apply_api_model_type_and_root_constraints(root: &mut Value) {
    set_at(
        root,
        "/$defs/TypeModel/properties/methods",
        "additionalProperties",
        json!({
            "$ref": "#/$defs/methodSpec",
            "not": { "required": ["return_consumers"] }
        }),
    );
    set_at(
        root,
        "/$defs/apiModel/properties/functions",
        "additionalProperties",
        json!({
            "$ref": "#/$defs/methodSpec",
            "not": {
                "anyOf": [
                    { "required": ["returns_key_field"] },
                    { "required": ["emits_when"] }
                ]
            }
        }),
    );

    set_at(
        root,
        "/$defs/LibrarySelector/properties/purl",
        "pattern",
        json!(r"^pkg:"),
    );
    require_nonempty_str(
        root,
        "/$defs/LibrarySelector/properties/internal_packages/items",
    );
    for ptr in [
        "/$defs/apiModel/properties/required_module",
        "/$defs/apiModel/properties/module_root",
        "/$defs/apiModel/properties/module_aliases/additionalProperties",
        "/$defs/apiModel/properties/exclude_unimported_short_aliases/items",
        "/$defs/apiModel/properties/refs/items",
        "/$defs/FactoryEntry/properties/symbol",
        "/$defs/TypeModel/properties/element_type",
        "/$defs/TypeModel/properties/extends/items",
        "/$defs/TypestateSpec/properties/states/items",
        "/$defs/ParserSpec/properties/segment_aliases/additionalProperties/additionalProperties",
        "/$defs/ParserSpec/properties/size_suffix_separator",
        "/$defs/ParserSpec/properties/wildcard_token",
        "/$defs/ParserSpec/properties/ignore_values/additionalProperties/items",
    ] {
        require_nonempty_str(root, ptr);
    }
    require_nonempty_array(root, "/$defs/FactoryEntry/properties/when_arg");
    set_at(
        root,
        "/$defs/apiModel/properties/exclude_unimported_short_aliases",
        "uniqueItems",
        json!(true),
    );
    set_at(
        root,
        "/$defs/apiModel/properties/seed_unimported_shorts",
        "default",
        json!(true),
    );
    for prop in ["virtual_wrapper", "key_object", "config_consumer"] {
        set_at(
            root,
            &format!("/$defs/TypeModel/properties/{prop}"),
            "default",
            json!(false),
        );
    }
    set_at(
        root,
        "/$defs/TypeHints/properties/single_op_consolidatable",
        "default",
        json!(false),
    );
}

/// Generates `sink-model.schema.json`.
fn generate_sink_model() -> Value {
    let mut root = new_generator(true)
        .into_root_schema_for::<Vec<SinkDef>>()
        .to_value();
    strip_optional_nulls(&mut root, &[]);
    strip_rust_numeric_formats(&mut root);

    let map = root.as_object_mut().expect("root schema is an object");
    stamp_header(
        map,
        "sink-model.schema.json",
        "QLens KB Source and Sink Models",
    );
    map.insert("minItems".to_owned(), json!(1));

    for ptr in [
        "/items/properties/symbols/items",
        "/items/properties/receiver_origin/items",
        "/items/properties/refs/items",
    ] {
        require_nonempty_str(&mut root, ptr);
    }
    set_at(
        &mut root,
        "/items/properties/tests/items/properties/repo",
        "pattern",
        json!(GITHUB_REPO_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/tests/items/properties/commit",
        "pattern",
        json!(COMMIT_SHA_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/tests/items/properties/span",
        "pattern",
        json!(LINE_SPAN_PATTERN),
    );
    set_at(
        &mut root,
        "/items/properties/tests/items/properties/source_sha256",
        "pattern",
        json!(DIGEST_URI_PATTERN),
    );

    root
}

/// Generates `recipe.schema.json` with exact `$defs`, `if/then`, `dependentRequired`, and non-nesting edit sets.
fn generate_recipe() -> Value {
    let mut root = new_generator(false)
        .into_root_schema_for::<Vec<RecipeDef>>()
        .to_value();
    strip_optional_nulls(&mut root, &[]);
    strip_rust_numeric_formats(&mut root);

    let map = root.as_object_mut().expect("root schema is an object");
    stamp_header(map, "recipe.schema.json", "QLens KB Remediation Recipes");
    map.insert("minItems".to_owned(), json!(1));

    rename_defs(
        &mut root,
        &[
            ("StageKind", "stageKind"),
            ("BehaviorTestKind", "behaviorTestKind"),
            ("BehaviorTestFramework", "behaviorTestFramework"),
            ("ManifestKind", "manifestKind"),
            ("EditSetTarget", "editSetTarget"),
            ("EnsureImport", "ensureImport"),
            ("DependencySpec", "dependencySpec"),
            ("BehaviorTestSpec", "behaviorTest"),
            ("EditSetMember", "editSetMember"),
            ("RecipeTestEdit", "testEdit"),
            ("RecipeTest", "testCase"),
        ],
    );

    // Inject shared closed selector and patch definitions referenced by `schema_with` helpers.
    if let Some(defs) = root.get_mut("$defs").and_then(Value::as_object_mut) {
        insert_recipe_base_defs(defs);
        defs.insert(
            "selectors".to_owned(),
            json!({
                "type": "object",
                "additionalProperties": false,
                "dependentRequired": {
                    "provider_version": ["provider"]
                },
                "properties": {
                    "algorithm": { "$ref": "#/$defs/choice" },
                    "operation": { "$ref": "#/$defs/choice" },
                    "primitive": { "$ref": "#/$defs/choice" },
                    "purpose": { "$ref": "#/$defs/choice" },
                    "protocol": { "const": "tls" },
                    "provider": { "type": "string", "pattern": "^pkg:" },
                    "provider_version": { "type": "string", "minLength": 1 },
                    "feature": { "type": "string", "minLength": 1 },
                    "language": {
                        "oneOf": [
                            { "$ref": "#/$defs/language" },
                            { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/language" } }
                        ]
                    },
                    "dialect": { "enum": ["nginx", "openssl", "haproxy"] },
                    "params": { "$ref": "#/$defs/RecipeDef/properties/applies_to/properties/params" },
                    "ext": {
                        "type": "object",
                        "propertyNames": { "pattern": NAMESPACED_EXT_KEY_PATTERN },
                        "additionalProperties": true
                    }
                }
            }),
        );
        split_recipe_patch_defs(defs);
    }
    rewrite_refs(&mut root, &BTreeMap::from([("RecipePatch", "patchSpec")]));
    apply_recipe_constraints(&mut root);

    root
}

/// Inserts shared closed enum, choice, and safety definitions used by `recipe.schema.json`.
fn insert_recipe_base_defs(defs: &mut Map<String, Value>) {
    defs.insert(
        "codeLanguage".to_owned(),
        json!({
            "enum": [
                "java", "kotlin", "python", "go", "javascript",
                "typescript", "c", "cpp", "csharp", "rust"
            ]
        }),
    );
    defs.insert(
        "language".to_owned(),
        json!({
            "enum": [
                "java", "kotlin", "python", "go", "javascript",
                "typescript", "c", "cpp", "csharp", "rust", "config"
            ]
        }),
    );
    defs.insert(
        "profileKind".to_owned(),
        json!({
            "enum": [
                "tls_minimum", "jwt_issuer_policy", "stored_envelope",
                "hybrid_key_exchange", "kem_migration", "signature_migration"
            ]
        }),
    );
    defs.insert(
        "choice".to_owned(),
        json!({
            "oneOf": [
                { "type": "string", "minLength": 1 },
                { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1 } }
            ]
        }),
    );
    defs.insert(
        "safetySpec".to_owned(),
        json!({
            "oneOf": [
                { "enum": ["drop_in", "interop_change", "data_migration"] },
                {
                    "type": "object",
                    "required": ["class", "requires_facts", "otherwise"],
                    "additionalProperties": false,
                    "properties": {
                        "class": { "enum": ["drop_in", "interop_change", "data_migration"] },
                        "requires_facts": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                        "otherwise": { "enum": ["drop_in", "interop_change", "data_migration"] }
                    }
                }
            ]
        }),
    );
}

/// Splits derived `RecipePatch` variants into named `$defs` so `editSetMember.codemod` cannot nest.
fn split_recipe_patch_defs(defs: &mut Map<String, Value>) {
    let Some(patch_def) = defs.remove("RecipePatch") else {
        return;
    };
    let mut ast_grep = None;
    let mut span_template = None;
    let mut edit_set = None;
    if let Some(variants) = patch_def.get("oneOf").and_then(Value::as_array) {
        for variant in variants {
            let tag = variant
                .pointer("/properties/engine/const")
                .and_then(Value::as_str)
                .or_else(|| {
                    variant
                        .pointer("/properties/engine/enum/0")
                        .and_then(Value::as_str)
                });
            match tag {
                Some("ast-grep") => ast_grep = Some(variant.clone()),
                Some("span_template") => span_template = Some(variant.clone()),
                Some("edit_set") => edit_set = Some(variant.clone()),
                _ => {}
            }
        }
    }
    if let Some(v) = ast_grep {
        defs.insert("astGrepPatch".to_owned(), v);
    }
    if let Some(v) = span_template {
        defs.insert("spanTemplatePatch".to_owned(), v);
    }
    if let Some(v) = edit_set {
        defs.insert("editSetPatch".to_owned(), v);
    }
    defs.insert(
        "patchSpec".to_owned(),
        json!({
            "oneOf": [
                { "$ref": "#/$defs/astGrepPatch" },
                { "$ref": "#/$defs/spanTemplatePatch" },
                { "$ref": "#/$defs/editSetPatch" }
            ]
        }),
    );
}

/// Applies strategy, snippet, stage, and root string constraints on `recipe.schema.json`.
fn apply_recipe_constraints(root: &mut Value) {
    set_at(
        root,
        "/$defs/RecipeStrategy",
        "if",
        json!({ "required": ["profile_edit"] }),
    );
    set_at(
        root,
        "/$defs/RecipeStrategy",
        "then",
        json!({
            "properties": { "safety": { "const": "interop_change" } },
            "not": { "required": ["patch"] }
        }),
    );
    set_at(
        root,
        "/$defs/RecipeStrategy",
        "allOf",
        json!([{
            "if": { "required": ["profile_provider"] },
            "then": { "required": ["profile_edit"] }
        }]),
    );
    set_at(
        root,
        "/$defs/RecipeStrategy",
        "dependentRequired",
        json!({
            "patch": ["tests"],
            "tests": ["patch"]
        }),
    );
    set_at(
        root,
        "/$defs/RecipeStrategy",
        "not",
        json!({
            "allOf": [
                { "required": ["patch"] },
                { "required": ["stages"] }
            ]
        }),
    );
    set_at(
        root,
        "/$defs/RecipeSnippet",
        "if",
        json!({ "properties": { "language": { "const": "config" } } }),
    );
    set_at(
        root,
        "/$defs/RecipeSnippet",
        "then",
        json!({ "properties": { "when": { "required": ["dialect"] } } }),
    );
    set_at(
        root,
        "/$defs/RecipeStageSpec",
        "dependentRequired",
        json!({
            "patch": ["tests"],
            "tests": ["patch"]
        }),
    );
    require_nonempty_str(root, "/$defs/RecipeStrategy/properties/steps/items");
    require_nonempty_str(root, "/$defs/RecipeStageSpec/properties/steps/items");
    require_nonempty_str(root, "/$defs/RecipeDef/properties/refs/items");
}

/// Generates `policy-pack.schema.json`.
fn generate_policy_pack() -> Value {
    let mut root = new_generator(true)
        .into_root_schema_for::<PolicyPackDef>()
        .to_value();
    strip_optional_nulls(&mut root, &[]);
    strip_rust_numeric_formats(&mut root);

    let map = root.as_object_mut().expect("root schema is an object");
    stamp_header(map, "policy-pack.schema.json", "QLens KB Policy Pack");

    require_nonempty_str(&mut root, "/properties/refs/items");
    require_nonempty_str(&mut root, "/properties/extends/items");
    root
}

/// Generates `manifest.schema.json` with non-null `extension` and inline entries.
fn generate_manifest() -> Value {
    let mut root = new_generator(true)
        .into_root_schema_for::<BundleManifest>()
        .to_value();
    strip_optional_nulls(&mut root, &[]);
    strip_rust_numeric_formats(&mut root);

    let map = root.as_object_mut().expect("root schema is an object");
    stamp_header(map, "manifest.schema.json", "QLens KB Bundle Manifest");
    root
}
