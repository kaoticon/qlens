// Breadcrumb: crates/qlens-qlg/src/attest.rs — in-toto Statement v1 and DSSE envelope helpers for QLG attestations.
//! in-toto Statement v1 construction, subject verification, and DSSE Pre-Authentication Encoding
//! (PAE) helpers for QLG documents.

use data_encoding::{BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use thiserror::Error;

use crate::digest::canonical_digest;
use crate::model::Document;

/// Canonical in-toto Statement v1 `_type` URI.
pub const INTOTO_STATEMENT_V1_TYPE: &str = "https://in-toto.io/Statement/v1";

/// Canonical QLG v1 in-toto `predicateType` URI.
pub const QLG_PREDICATE_TYPE_V1: &str = "https://qlens.kaoticon.com/qlg/1";

/// Standard DSSE payload media type for in-toto statements.
pub const DSSE_INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Errors returned when constructing, decoding, or verifying QLG in-toto attestations and DSSE envelopes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AttestError {
    /// DSSE envelope `payloadType` was not `application/vnd.in-toto+json`.
    #[error("unsupported DSSE payloadType `{0}`: expected `application/vnd.in-toto+json`")]
    InvalidPayloadType(String),

    /// Base64 decoding failed for DSSE payload or signature.
    #[error("invalid base64 in DSSE envelope: {0}")]
    InvalidBase64(String),

    /// JSON serialization or deserialization failed.
    #[error("invalid attestation JSON: {0}")]
    InvalidJson(String),

    /// in-toto Statement `_type` was not `https://in-toto.io/Statement/v1`.
    #[error("invalid in-toto statement `_type` `{0}`: expected `https://in-toto.io/Statement/v1`")]
    InvalidStatementType(String),

    /// in-toto Statement `predicateType` was not `https://qlens.kaoticon.com/qlg/1`.
    #[error("invalid in-toto `predicateType` `{0}`: expected `https://qlens.kaoticon.com/qlg/1`")]
    InvalidPredicateType(String),

    /// in-toto Statement `subject` was missing or malformed.
    #[error("invalid or missing in-toto `subject`: {0}")]
    InvalidSubject(String),

    /// Attestation subject digest did not match the QLG document's subject.
    #[error("attestation subject digest mismatch: expected `{expected}`, got `{actual}`")]
    SubjectMismatch {
        /// Expected subject revision or root digest.
        expected: String,
        /// Actual subject digest recorded in the statement.
        actual: String,
    },

    /// Attestation predicate `canonical_digest` was missing or did not match `canonical_digest(doc)`.
    #[error("attestation canonical_digest mismatch: expected `{expected}`, got `{actual}`")]
    CanonicalDigestMismatch {
        /// Expected canonical JCS SHA-256 digest of the QLG document.
        expected: String,
        /// Actual canonical digest recorded in the statement predicate.
        actual: String,
    },
}

/// Single signature entry inside a [`DsseEnvelope`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Signer key identifier (empty string for keyless signatures).
    #[serde(default)]
    pub keyid: String,
    /// Base64-encoded signature (or base64-encoded Sigstore bundle).
    pub sig: String,
}

/// Dead Simple Signing Envelope (DSSE) wrapping an in-toto Statement (`*.qlg.intoto.jsonl`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    /// MIME type of the encoded payload (`application/vnd.in-toto+json`).
    #[serde(rename = "payloadType", alias = "payload_type")]
    pub payload_type: String,
    /// Base64-encoded payload bytes.
    pub payload: String,
    /// Attached signatures over the DSSEv1 Pre-Authentication Encoding (PAE).
    #[serde(default)]
    pub signatures: Vec<DsseSignature>,
}

impl DsseEnvelope {
    /// Creates an unsigned [`DsseEnvelope`] with `payloadType = "application/vnd.in-toto+json"`
    /// from an in-toto Statement JSON value.
    ///
    /// # Errors
    ///
    /// Returns [`AttestError::InvalidJson`] if `statement` cannot be serialized to JSON.
    pub fn from_statement(statement: &JsonValue) -> Result<Self, AttestError> {
        let payload_bytes =
            serde_jcs::to_vec(statement).map_err(|e| AttestError::InvalidJson(e.to_string()))?;
        Ok(Self::from_payload_bytes(
            DSSE_INTOTO_PAYLOAD_TYPE,
            &payload_bytes,
        ))
    }

    /// Creates an unsigned [`DsseEnvelope`] for `doc` by building [`attestation_statement(doc)`]
    /// and base64-encoding the resulting JSON statement.
    ///
    /// # Errors
    ///
    /// Returns [`AttestError::InvalidJson`] if the statement cannot be serialized.
    pub fn from_document(doc: &Document) -> Result<Self, AttestError> {
        let stmt = attestation_statement(doc)?;
        Self::from_statement(&stmt)
    }

    /// Creates an unsigned [`DsseEnvelope`] from raw `payload_type` and `payload_bytes`.
    #[must_use]
    pub fn from_payload_bytes(payload_type: impl Into<String>, payload_bytes: &[u8]) -> Self {
        Self {
            payload_type: payload_type.into(),
            payload: BASE64.encode(payload_bytes),
            signatures: Vec::new(),
        }
    }

    /// Decodes the base64 `payload` field into raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AttestError::InvalidBase64`] if `self.payload` is not valid base64.
    pub fn decode_payload(&self) -> Result<Vec<u8>, AttestError> {
        BASE64
            .decode(self.payload.trim().as_bytes())
            .map_err(|e| AttestError::InvalidBase64(e.to_string()))
    }

    /// Verifies `self.payload_type == "application/vnd.in-toto+json"`, decodes the base64 payload,
    /// and parses the in-toto Statement JSON value.
    ///
    /// # Errors
    ///
    /// Returns [`AttestError::InvalidPayloadType`], [`AttestError::InvalidBase64`], or
    /// [`AttestError::InvalidJson`] on failure.
    pub fn decode_statement(&self) -> Result<JsonValue, AttestError> {
        if self.payload_type != DSSE_INTOTO_PAYLOAD_TYPE {
            return Err(AttestError::InvalidPayloadType(self.payload_type.clone()));
        }
        let bytes = self.decode_payload()?;
        serde_json::from_slice(&bytes).map_err(|e| AttestError::InvalidJson(e.to_string()))
    }

    /// Computes the DSSEv1 Pre-Authentication Encoding (`"DSSEv1 <len> <type> <len> <body>"`)
    /// over `self.payload_type` and the decoded `self.payload` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AttestError::InvalidBase64`] if `self.payload` is not valid base64.
    pub fn pae(&self) -> Result<Vec<u8>, AttestError> {
        let payload_bytes = self.decode_payload()?;
        Ok(dsse_pae(&self.payload_type, &payload_bytes))
    }

    /// Appends a signature (base64-encoding `sig_bytes`) to `self.signatures`.
    pub fn add_signature(&mut self, keyid: impl Into<String>, sig_bytes: &[u8]) {
        self.signatures.push(DsseSignature {
            keyid: keyid.into(),
            sig: BASE64.encode(sig_bytes),
        });
    }

    /// Decodes the base64 `sig` bytes of the signature at `index`.
    ///
    /// # Errors
    ///
    /// Returns [`AttestError::InvalidBase64`] if `index` is out of bounds or the signature is not valid base64.
    pub fn decode_signature(&self, index: usize) -> Result<Vec<u8>, AttestError> {
        let entry = self.signatures.get(index).ok_or_else(|| {
            AttestError::InvalidBase64(format!("missing DSSE signature at index {index}"))
        })?;
        BASE64
            .decode(entry.sig.trim().as_bytes())
            .map_err(|e| AttestError::InvalidBase64(e.to_string()))
    }
}

/// Computes the DSSEv1 Pre-Authentication Encoding (PAE) byte string:
/// `"DSSEv1 <len(type)> <type> <len(body)> <body>"`.
#[must_use]
pub fn dsse_pae(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload_bytes.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

/// Builds the in-toto Statement v1 JSON object for `doc`.
///
/// The statement has:
/// - `_type`: `"https://in-toto.io/Statement/v1"`
/// - `subject`: `[{"name": "<vcs url or subject name>", "digest": {"gitCommit": "<revision>"}}]` when VCS
///   metadata is present, or `[{"name": "<image ref or subject name>", "digest": {"sha256": "<hex>"}}]` otherwise
/// - `predicateType`: `"https://qlens.kaoticon.com/qlg/1"`
/// - `predicate`: `{ "canonical_digest", "qlg", "subject", "tool": { "name", "version", "kb", "policies", "config_digest" } }`
///
/// # Errors
///
/// Returns [`AttestError::InvalidJson`] if computing the canonical digest fails.
pub fn attestation_statement(doc: &Document) -> Result<JsonValue, AttestError> {
    let can_digest = canonical_digest(doc)
        .map_err(|e| AttestError::InvalidJson(e.to_string()))?
        .to_string();
    let subject_entry = build_intoto_subject(doc);

    let mut tool_obj = serde_json::Map::new();
    tool_obj.insert("name".to_owned(), json!(doc.header.tool.name));
    tool_obj.insert("version".to_owned(), json!(doc.header.tool.version));
    tool_obj.insert(
        "kb".to_owned(),
        serde_json::to_value(&doc.header.tool.kb).unwrap_or(JsonValue::Null),
    );
    tool_obj.insert(
        "policies".to_owned(),
        serde_json::to_value(&doc.header.tool.policies).unwrap_or_else(|_| json!([])),
    );
    tool_obj.insert(
        "config_digest".to_owned(),
        doc.header
            .tool
            .config_digest
            .as_ref()
            .map_or(JsonValue::Null, |d| json!(d.to_string())),
    );

    Ok(json!({
        "_type": INTOTO_STATEMENT_V1_TYPE,
        "subject": [subject_entry],
        "predicateType": QLG_PREDICATE_TYPE_V1,
        "predicate": {
            "canonical_digest": can_digest,
            "qlg": doc.header.qlg.to_string(),
            "subject": serde_json::to_value(&doc.header.subject).unwrap_or(JsonValue::Null),
            "tool": JsonValue::Object(tool_obj),
        }
    }))
}

/// Checks that `statement` is a valid in-toto Statement v1 with `predicateType: "https://qlens.kaoticon.com/qlg/1"`,
/// a matching subject digest for `doc`, and `predicate.canonical_digest == canonical_digest(doc).to_string()`.
///
/// # Errors
///
/// Returns [`AttestError`] if `_type`, `predicateType`, `subject`, or `predicate.canonical_digest` is invalid or mismatches `doc`.
pub fn check_attestation_subject(doc: &Document, statement: &JsonValue) -> Result<(), AttestError> {
    let stmt_type = statement
        .get("_type")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if stmt_type != INTOTO_STATEMENT_V1_TYPE {
        return Err(AttestError::InvalidStatementType(stmt_type.to_owned()));
    }

    let pred_type = statement
        .get("predicateType")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if pred_type != QLG_PREDICATE_TYPE_V1 {
        return Err(AttestError::InvalidPredicateType(pred_type.to_owned()));
    }

    let subjects = statement
        .get("subject")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            AttestError::InvalidSubject("missing or non-array `subject` field".to_owned())
        })?;
    let first_subj = subjects.first().ok_or_else(|| {
        AttestError::InvalidSubject("in-toto `subject` array must not be empty".to_owned())
    })?;
    let digest_map = first_subj
        .get("digest")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            AttestError::InvalidSubject("missing or non-object `subject[0].digest`".to_owned())
        })?;

    let root_hex = HEXLOWER.encode(&doc.header.subject.root_digest.bytes);
    if let Some(vcs) = doc
        .header
        .subject
        .vcs
        .as_ref()
        .filter(|v| !v.revision.trim().is_empty())
    {
        if let Some(git_commit) = digest_map.get("gitCommit").and_then(JsonValue::as_str) {
            if git_commit != vcs.revision {
                return Err(AttestError::SubjectMismatch {
                    expected: vcs.revision.clone(),
                    actual: git_commit.to_owned(),
                });
            }
        } else if let Some(sha_hex) = digest_map.get("sha256").and_then(JsonValue::as_str) {
            if sha_hex != root_hex {
                return Err(AttestError::SubjectMismatch {
                    expected: root_hex,
                    actual: sha_hex.to_owned(),
                });
            }
        } else {
            return Err(AttestError::InvalidSubject(
                "expected `gitCommit` or `sha256` in `subject[0].digest`".to_owned(),
            ));
        }
    } else {
        let actual_hex = digest_map
            .get("sha256")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                AttestError::InvalidSubject("missing `sha256` in `subject[0].digest`".to_owned())
            })?;
        if actual_hex != root_hex {
            return Err(AttestError::SubjectMismatch {
                expected: root_hex,
                actual: actual_hex.to_owned(),
            });
        }
    }

    let expected_canonical = canonical_digest(doc)
        .map_err(|e| AttestError::InvalidJson(e.to_string()))?
        .to_string();
    let actual_canonical = statement
        .pointer("/predicate/canonical_digest")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if actual_canonical != expected_canonical {
        return Err(AttestError::CanonicalDigestMismatch {
            expected: expected_canonical,
            actual: actual_canonical.to_owned(),
        });
    }

    Ok(())
}

/// Builds the single in-toto `subject` entry from `doc.header.subject`.
fn build_intoto_subject(doc: &Document) -> JsonValue {
    if let Some(vcs) = doc
        .header
        .subject
        .vcs
        .as_ref()
        .filter(|v| !v.revision.trim().is_empty())
    {
        let name = vcs
            .url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or(&doc.header.subject.name);
        json!({
            "name": name,
            "digest": {
                "gitCommit": vcs.revision,
            }
        })
    } else {
        let name = doc
            .header
            .subject
            .image()
            .and_then(|img| img.reference.as_deref())
            .filter(|r| !r.trim().is_empty())
            .map_or_else(|| doc.header.subject.name.clone(), str::to_owned);
        let root_hex = HEXLOWER.encode(&doc.header.subject.root_digest.bytes);
        json!({
            "name": name,
            "digest": {
                "sha256": root_hex,
            }
        })
    }
}
