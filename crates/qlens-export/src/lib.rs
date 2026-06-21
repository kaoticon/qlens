// Breadcrumb: crates/qlens-export/src/lib.rs — Interoperability formats.
//! Schema-validated interoperability exports for QLG reports.

#![deny(missing_docs)]

pub mod cbom;
pub mod loss;
/// Shared asset, site and usage joins.
pub mod occurrences;
pub mod sarif;

pub use cbom::{to_cbom, validate_cbom, CbomOptions, CbomSpec};
pub use loss::{LossEntry, LossReport};
pub use sarif::{to_sarif, validate_sarif, SarifOptions, SarifPolicyScope, SARIF_SCHEMA_URI};

use thiserror::Error;

/// Validation errors returned when an exported document violates its target schema.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("schema validation failed ({} errors): {}", .errors.len(), .errors.join("; "))]
pub struct SchemaValidationError {
    /// Human-readable schema validation error messages.
    pub errors: Vec<String>,
}

impl SchemaValidationError {
    /// Wraps schema validation messages in a typed error source.
    #[must_use]
    pub fn new(errors: Vec<String>) -> Self {
        Self { errors }
    }
}

/// Errors returned while exporting or validating an interoperability output document.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ExportError {
    /// Failed to serialize or deserialize JSON payload.
    #[error("JSON serialization/parsing error: {0}")]
    Json(#[from] serde_json::Error),

    /// Emitted output failed validation against the target format's schema.
    #[error("{0}")]
    SchemaValidation(#[from] SchemaValidationError),

    /// Document timestamp could not be parsed as a calendar date.
    #[error("invalid document timestamp: {0}")]
    InvalidTimestamp(#[from] qlens_qlg::ModelError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_requires_a_driver_name() {
        assert!(validate_sarif(
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scanner"}}}]}"#
        )
        .is_ok());
        let err =
            validate_sarif(r#"{"version":"2.1.0","runs":[{"tool":{"driver":{}}}]}"#).unwrap_err();
        assert!(std::error::Error::source(&err)
            .and_then(|src| src.downcast_ref::<SchemaValidationError>())
            .is_some());
    }

    #[test]
    fn sarif_fixes_group_edits_by_artifact_and_keep_source_ranges() {
        use qlens_core::{Position, Range, RepoPath};
        use qlens_qlg::TextEdit;

        let edit = |file: &str, line, replacement: &str| TextEdit {
            file: RepoPath::new(file).unwrap(),
            range: Range::new(
                Position::new(line, 2).unwrap(),
                Position::new(line, 5).unwrap(),
            )
            .unwrap(),
            replacement: replacement.to_owned(),
        };
        let edits = [
            edit("b.rs", 4, "first"),
            edit("a.rs", 2, "other"),
            edit("b.rs", 9, "second"),
        ];
        assert!(sarif::SarifFix::from_edits(String::new(), &[]).is_none());
        let fix = sarif::SarifFix::from_edits("Update calls".to_owned(), &edits).unwrap();
        let json = serde_json::to_value(fix).unwrap();
        let changes = json["artifactChanges"].as_array().unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0]["artifactLocation"]["uri"], "a.rs");
        assert_eq!(changes[1]["artifactLocation"]["uri"], "b.rs");
        let replacements = changes[1]["replacements"].as_array().unwrap();
        assert_eq!(replacements.len(), 2);
        assert_eq!(replacements[0]["insertedContent"]["text"], "first");
        assert_eq!(replacements[1]["insertedContent"]["text"], "second");
        assert_eq!(
            replacements[1]["deletedRegion"],
            serde_json::json!({"startLine":9, "startColumn":2, "endLine":9, "endColumn":5})
        );
    }

    #[test]
    fn cbom_refuses_invalid_format_in_both_schema_versions() {
        for spec in [CbomSpec::V1_6, CbomSpec::V1_7] {
            let mut value = serde_json::json!({
                "specVersion": spec.as_str(),
                "bomFormat": "CycloneDX",
                "version": 1,
            });
            validate_cbom(&value.to_string(), spec).unwrap();
            value["bomFormat"] = serde_json::json!("unknown");
            assert!(validate_cbom(&value.to_string(), spec).is_err());
        }
    }

    /// Creates an [`qlens_core::IdInput`] seeded with a single tag string.
    fn id_input(tag: &str) -> qlens_core::IdInput {
        let mut input = qlens_core::IdInput::new();
        input.with_field_str(tag);
        input
    }

    /// Builds a minimal QLG [`qlens_qlg::Document`] for exporter schema and suppression tests.
    pub(crate) fn test_document(
        created: &str,
        cyclonedx: Option<serde_json::Value>,
        annotations: Vec<qlens_qlg::Annotation>,
    ) -> qlens_qlg::Document {
        use qlens_core::{AssessmentId, ComponentId, Digest, EvidenceId, SiteId, UsageId};
        let digest = Digest::sha256_of(b"export-test");
        let comp_id = ComponentId::derive(&id_input("comp"));
        let site_id = SiteId::derive(&id_input("site"));
        let ev_id = EvidenceId::derive(&id_input("evidence"));
        let usage_id = UsageId::derive(&id_input("usage"));
        let assess_id = AssessmentId::derive(&id_input("assess"));
        let mut asset = serde_json::json!({
            "kind": "algorithm",
            "id": "calg:aes",
            "family": "AES",
            "primitive": "ae",
            "params": { "mode": "gcm" },
            "quantum": { "status": "grover_reduced" },
            "sites": [site_id.to_string()],
        });
        if let Some(cdx) = cyclonedx {
            asset["cyclonedx"] = cdx;
        }
        let doc_json = serde_json::json!({
            "qlg": "1.0",
            "type": "scan",
            "id": "urn:qlg:scan:01HTEST0000000000000000001",
            "created": created,
            "tool": {
                "name": "qlens",
                "version": "0.1.0",
                "kb": { "version": "0.1.0", "digest": digest.to_string() },
                "policies": [{ "id": "baseline", "version": "1.0.0", "digest": digest.to_string() }]
            },
            "subject": {
                "kind": "directory",
                "name": "sample",
                "root_digest": digest.to_string()
            },
            "scope": { "languages": ["go"], "tiers_used": [1] },
            "components": [{
                "id": comp_id.to_string(),
                "role": "application",
                "name": "sample"
            }],
            "assets": [asset],
            "sites": [{
                "id": site_id.to_string(),
                "component": comp_id.to_string(),
                "file": "main.go",
                "range": { "start": { "line": 1, "column": 1 }, "end": { "line": 1, "column": 10 } },
                "origin": "first_party"
            }],
            "evidence": [{
                "id": ev_id.to_string(),
                "kind": "api_match",
                "site": site_id.to_string(),
                "confidence": 0.9,
                "tier": 1
            }],
            "usages": [{
                "id": usage_id.to_string(),
                "operation": "encrypt",
                "algorithm": { "state": "resolved", "value": "calg:aes" },
                "params": { "mode": { "state": "resolved", "value": "gcm" } },
                "purpose": { "value": "unknown", "confidence": 0.5 },
                "quantum": { "status": "grover_reduced" },
                "exposure": "not_exposed",
                "agility": { "binding": "literal", "blast_radius": 1 },
                "reachability": "reachable",
                "origin": "first_party",
                "implementation": "library",
                "site": site_id.to_string(),
                "tier": 1,
                "confidence": 0.9,
                "derivation": [{ "kind": "rule", "ref": "test" }],
                "evidence": [ev_id.to_string()]
            }],
            "assessments": [{
                "id": assess_id.to_string(),
                "subject": usage_id.to_string(),
                "policy": { "id": "baseline", "version": "1.0.0", "digest": digest.to_string() },
                "rule": "legacy-mode",
                "verdict": "deprecated"
            }]
        });
        let mut doc: qlens_qlg::Document =
            serde_json::from_value(doc_json).expect("valid test QLG document");
        doc.annotations = annotations;
        doc
    }

    /// Constructs a suppression annotation targeting the single usage in [`test_document`].
    pub(crate) fn test_suppression(
        tag: &str,
        rule: Option<&str>,
        expires: Option<&str>,
        body: &str,
    ) -> qlens_qlg::Annotation {
        use qlens_core::{AnnotationId, UsageId};
        let ann_id = AnnotationId::derive(&id_input(tag));
        let usage_id = UsageId::derive(&id_input("usage"));
        serde_json::from_value(serde_json::json!({
            "id": ann_id.to_string(),
            "subject": usage_id.to_string(),
            "kind": "suppression",
            "author": { "type": "human", "name": "reviewer" },
            "body": body,
            "created": "2026-01-01T00:00:00Z",
            "expires": expires,
            "rule": rule
        }))
        .expect("valid suppression annotation")
    }
}
