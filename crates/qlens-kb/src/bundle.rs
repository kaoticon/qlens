// Breadcrumb: crates/qlens-kb/src/bundle.rs — Deterministic KB bundle builder and Sigstore signature verifier.
//! Deterministic KB bundle builder and Sigstore signature verifier.
//!

#[cfg(feature = "verify")]
mod activation;
#[cfg(feature = "verify")]
use crate::extension::encode as encode_extension;
use crate::extension::ExtensionManifest;

use crate::unique::Document;
#[cfg(feature = "verify")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
#[cfg(feature = "verify")]
use std::fs::File;
use std::io;
#[cfg(feature = "verify")]
use std::io::{BufRead, BufReader, Read, Seek, Write};
#[cfg(feature = "verify")]
use std::path::Component as PathComponent;
use std::path::{Path, PathBuf};

#[cfg(feature = "verify")]
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(feature = "verify")]
use base64::Engine as _;
#[cfg(feature = "verify")]
use ecdsa::signature::Signer;
#[cfg(feature = "verify")]
use flate2::read::MultiGzDecoder;
#[cfg(feature = "verify")]
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
#[cfg(feature = "verify")]
use p256::pkcs8::EncodePublicKey as _;
#[cfg(feature = "verify")]
use qlens_trust::{
    load_trusted_root, verify_pinned_key_signature, verify_pq_signature, verify_sigstore_bundle,
    PqSignature, PqTrust, PublisherIdentity, SignerIdentity as TrustSignerIdentity, TrustError,
    CTX_KB_V1,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
#[cfg(feature = "verify")]
use sha2::{Digest as Sha2Digest, Sha256};
#[cfg(feature = "verify")]
use tar::{Archive, Builder, EntryType, Header as TarHeader};
#[cfg(feature = "verify")]
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::schema::{classify_kb_rel_path, validate_kb_value, KbFileKind};
#[cfg(feature = "verify")]
use crate::{DeploymentPolicy, KbTrust};

/// Maximum KB schema version supported for source trees, standalone bundles, and extensions.
pub const SUPPORTED_KB_SCHEMA_VERSION: u32 = 1;

/// Minimum KB schema version supported for source trees, standalone bundles, and extensions.
pub const MIN_SUPPORTED_KB_SCHEMA_VERSION: u32 = 1;

/// Validates that the declared `(schema, minimum)` version range is supported by this binary.
pub(crate) fn check_schema_range(schema: u32, minimum: u32) -> Result<(), BundleError> {
    if minimum < MIN_SUPPORTED_KB_SCHEMA_VERSION
        || schema > SUPPORTED_KB_SCHEMA_VERSION
        || minimum > schema
    {
        return Err(BundleError::IncompatibleSchemaVersion {
            min_required: minimum,
            bundle_version: schema,
            supported: SUPPORTED_KB_SCHEMA_VERSION,
        });
    }
    Ok(())
}

/// Archive-relative path where the Sigstore bundle JSON is stored.
pub const SIGNATURE_ENTRY_PATH: &str = "signatures/bundle.sigstore.json";

/// Archive-relative path where the ML-DSA-87 post-quantum co-signature JSON is stored.
pub const PQ_SIGNATURE_ENTRY_PATH: &str = "signatures/manifest.ml-dsa-87.json";

/// Archive-relative path for the canonical JSON bundle manifest.
pub const MANIFEST_ENTRY_PATH: &str = "manifest.json";

const DEFAULT_CREATED_TIMESTAMP: &str = "2026-05-16T00:00:00Z";
#[cfg(feature = "verify")]
pub(crate) const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
#[cfg(feature = "verify")]
pub(crate) const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Single file entry recorded inside [`BundleManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ManifestFileEntry {
    /// Archive-relative path (forward-slash separated, normalized to `.json`).
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub path: String,
    /// Namespaced document kind identifier.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[a-z][a-z0-9.-]*\.[a-z][a-z0-9-]*$"))
    )]
    pub kind: String,
    /// Lowercase hex SHA-256 digest of the canonical file bytes.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-f]{64}$")))]
    pub sha256: String,
    /// Exact byte length of the archive entry.
    pub size: u64,
}

impl ManifestFileEntry {
    /// Returns the core [`KbFileKind`] when `self.kind` names a built-in schema kind.
    #[must_use]
    pub fn file_kind(&self) -> Option<KbFileKind> {
        KbFileKind::from_id(&self.kind)
    }
}

/// Signed bundle manifest (`manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    /// Release version string of this KB bundle (e.g. `"2026.05.1"`).
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub kb_version: String,
    /// Schema format version of this bundle.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::bundle_schema_version_schema")
    )]
    pub schema_version: u32,
    /// Minimum reader schema version required to load this bundle.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::bundle_min_schema_version_schema")
    )]
    pub min_schema_version: u32,
    /// RFC 3339 build timestamp.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::bundle_created_schema")
    )]
    pub created: String,
    /// SHA-256 of canonical version metadata, file inventory and any extension claims.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^sha256:[0-9a-f]{64}$"))
    )]
    pub content_digest: String,
    /// Lexicographically sorted inventory of content files.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub files: Vec<ManifestFileEntry>,
    /// Signed dependencies and typed extensions, present only on KB extension archives.
    #[serde(
        default,
        deserialize_with = "read_extension",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_gen::extension_manifest_schema")
    )]
    pub extension: Option<ExtensionManifest>,
}

/// Optional source metadata file (`kb/manifest.yaml`) inside a development tree.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevKbMetadata {
    /// KB release version string.
    pub kb_version: String,
    /// Schema format version.
    pub schema_version: u32,
    /// Minimum reader schema version required to load this source tree.
    pub min_schema_version: u32,
    /// Optional RFC 3339 creation timestamp.
    pub created: Option<String>,
    /// Optional explicit inventory of KB files in the development tree.
    #[serde(default)]
    pub files: Vec<String>,
    /// Dependencies and typed extension targets of a dependent source.
    #[serde(default, deserialize_with = "read_extension")]
    pub extension: Option<ExtensionManifest>,
}

// A standalone base omits this field. An explicit null is never an extension.
fn read_extension<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<ExtensionManifest>, D::Error> {
    ExtensionManifest::deserialize(input).map(Some)
}

/// Trusted KB publisher. An absent key is omitted when serialized and accepts `null` on input.
#[cfg(feature = "verify")]
pub type SigstoreIdentity = PublisherIdentity;

/// Verification policy controlling how KB bundles are accepted.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustPolicy {
    /// Trusted publisher identities accepted when verifying bundle signatures.
    pub identities: Vec<SigstoreIdentity>,
    /// Permits loading unsigned bundles (`kb.allow_unsigned = true` in dev/air-gapped flows).
    /// Note: a corrupted or invalid signature is ALWAYS rejected even when `allow_unsigned` is true.
    pub allow_unsigned: bool,
    /// Post-quantum ML-DSA-87 co-signature trust configuration.
    #[serde(default)]
    pub pq_trust: PqTrust,
}

#[cfg(feature = "verify")]
impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            identities: vec![SigstoreIdentity::default_kb_release()],
            allow_unsigned: false,
            pq_trust: PqTrust::strict_default(),
        }
    }
}

#[cfg(feature = "verify")]
impl TrustPolicy {
    /// Strict production trust policy requiring a valid signature from one of `identities` plus a valid ML-DSA-87 co-signature.
    #[must_use]
    pub fn strict(identities: Vec<SigstoreIdentity>) -> Self {
        Self {
            identities,
            allow_unsigned: false,
            pq_trust: PqTrust::strict_default(),
        }
    }

    /// Overrides the [`PqTrust`] configuration on this [`TrustPolicy`].
    #[must_use]
    pub fn with_pq_trust(mut self, pq_trust: PqTrust) -> Self {
        self.pq_trust = pq_trust;
        self
    }

    /// Loads KB publisher trust settings from operator environment variables
    /// (`QLENS_KB_TRUST_ISSUER`, `QLENS_KB_TRUST_SUBJECT`, `QLENS_KB_PQ_TRUSTED_KEYS`).
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::InvalidSignature`] if any configured trust variable is empty or malformed.
    pub fn from_env() -> Result<Self, BundleError> {
        let identity = SigstoreIdentity::kb_from_env()
            .map_err(|e| BundleError::InvalidSignature(e.to_string()))?;
        let pq_trust =
            PqTrust::kb_from_env().map_err(|e| BundleError::InvalidSignature(e.to_string()))?;
        Ok(Self {
            identities: vec![identity],
            allow_unsigned: false,
            pq_trust,
        })
    }

    /// Unsigned development/air-gapped trust policy (`allow_unsigned = true`).
    #[must_use]
    pub fn allow_unsigned_dev() -> Self {
        Self {
            identities: Vec::new(),
            allow_unsigned: true,
            pq_trust: PqTrust::optional(),
        }
    }
}

/// Sigstore bundle message digest object.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstoreMessageDigest {
    /// Hash algorithm (`"SHA2_256"`).
    pub algorithm: String,
    /// Base64-encoded SHA-256 digest bytes.
    pub digest: String,
}

/// Sigstore `messageSignature` payload.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstoreMessageSignature {
    /// Digest of the verified artifact (`manifest.json`).
    pub message_digest: SigstoreMessageDigest,
    /// Base64-encoded DER signature bytes.
    pub signature: String,
}

/// Public key descriptor inside [`SigstoreVerificationMaterial`].
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstorePublicKey {
    /// Optional key hint identifier.
    #[serde(default)]
    pub hint: Option<String>,
    /// Optional base64-encoded DER SubjectPublicKeyInfo bytes.
    #[serde(default)]
    pub raw_bytes: Option<String>,
}

/// Embedded X.509 leaf certificate inside [`SigstoreVerificationMaterial`].
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstoreCertificate {
    /// Base64-encoded DER X.509 certificate.
    pub raw_bytes: String,
}

/// Identity claim metadata stored alongside verification material.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SigstoreIdentityClaim {
    /// OIDC issuer URL.
    pub issuer: String,
    /// OIDC subject / workflow identity URI.
    pub subject: String,
}

/// Sigstore verification material container.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstoreVerificationMaterial {
    /// Embedded Fulcio leaf certificate, if present.
    #[serde(default)]
    pub certificate: Option<SigstoreCertificate>,
    /// Public key metadata/DER SPKI, if present.
    #[serde(default)]
    pub public_key: Option<SigstorePublicKey>,
    /// Claimed signer identity `(issuer, subject)`.
    #[serde(default)]
    pub identity: Option<SigstoreIdentityClaim>,
}

/// Sigstore v0.3 JSON bundle stored at `signatures/bundle.sigstore.json`.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstoreBundle {
    /// Sigstore bundle media type (`application/vnd.dev.sigstore.bundle.v0.3+json`).
    pub media_type: String,
    /// Signing key or Fulcio certificate verification material.
    pub verification_material: SigstoreVerificationMaterial,
    /// Detached signature over canonical `manifest.json`.
    pub message_signature: SigstoreMessageSignature,
}

/// Outcome of verifying a KB bundle (`kb_verify`).
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerification {
    /// Whether a signature was present and cryptographically verified.
    pub signed: bool,
    /// Whether a post-quantum ML-DSA co-signature was verified.
    pub pq_verified: bool,
    /// Matched trusted identity when signed.
    pub verified_identity: Option<SigstoreIdentity>,
    /// Verified bundle manifest.
    pub manifest: BundleManifest,
}

/// Pointer metadata persisted to `<cache_dir>/current.json` by [`kb_import`].
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbCachePointer {
    /// KB release version string.
    pub kb_version: String,
    /// Effective SHA-256 digest for the complete selected set.
    pub content_digest: String,
    /// Exact archive digest, absent only for original single-base caches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_digest: Option<String>,
    /// Ordered archive pins for the remaining members.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supplement_digests: Vec<String>,
    /// Filename of the cached bundle tarball inside `cache_dir`.
    pub bundle_file: String,
    /// Whether the cached bundle was cryptographically signed.
    pub signed: bool,
    /// KB reference (`kb.ref`) that this cached bundle satisfies.
    #[serde(default)]
    pub reference: String,
}

/// Outcome of importing a verified KB bundle into the local cache.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbImportResult {
    /// Destination path inside the cache directory.
    pub cached_bundle_path: PathBuf,
    /// Verification outcome.
    pub verification: BundleVerification,
    /// Complete effective result including authorized dependent layers.
    pub snapshot: crate::KbInfo,
}

/// Options controlling [`build_bundle`].
#[cfg(feature = "verify")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleBuildOptions {
    /// Overrides `kb_version` from `manifest.yaml`.
    pub kb_version: Option<String>,
    /// Overrides `created` RFC 3339 timestamp from `manifest.yaml` (default is `"2026-05-16T00:00:00Z"`).
    pub created: Option<String>,
}

/// Errors returned during bundle building, verification, import, or OCI update.
#[derive(Debug, Error)]
pub enum BundleError {
    /// Underlying I/O error.
    #[error("KB bundle I/O error: {0}")]
    Io(#[from] io::Error),

    /// YAML parse failure when reading development KB sources.
    #[error("YAML parse error in {path}: {source}")]
    Yaml {
        /// Path of the malformed YAML file.
        path: String,
        /// Underlying parser error.
        source: serde_yml::Error,
    },

    /// JSON parse or serialization failure.
    #[error("JSON error in {path}: {source}")]
    Json {
        /// Path or label of the malformed JSON payload.
        path: String,
        /// Underlying JSON error.
        source: serde_json::Error,
    },

    /// JSON Schema validation failed for one or more KB files.
    #[error("KB schema validation failed: {0}")]
    Schema(String),

    /// Archive path traversal, duplicate entry, or oversized payload.
    #[error("invalid KB bundle archive: {0}")]
    InvalidArchive(String),

    /// Missing required `manifest.json` entry.
    #[error("KB bundle is missing manifest.json")]
    MissingManifest,

    /// Declared schema range falls outside the versions supported by this binary.
    #[error("incompatible KB schema version: bundle declares schema_version={bundle_version}, min_schema_version={min_required}; maximum supported is {supported}")]
    IncompatibleSchemaVersion {
        /// Bundle `min_schema_version`.
        min_required: u32,
        /// Bundle `schema_version`.
        bundle_version: u32,
        /// Maximum version supported by this binary.
        supported: u32,
    },

    /// SHA-256 integrity verification failed on content or manifest.
    #[error("KB bundle digest mismatch for `{path}`: expected {expected}, got {actual}")]
    DigestMismatch {
        /// Failing path or `"content_digest"`.
        path: String,
        /// Expected hex digest.
        expected: String,
        /// Observed hex digest.
        actual: String,
    },

    /// Unsigned bundle rejected by `TrustPolicy`.
    #[error("KB bundle is unsigned and trust policy forbids unsigned bundles")]
    UnsignedBundle,

    /// Cryptographic signature verification failed or key material was malformed.
    #[error("KB bundle signature verification failed: {0}")]
    InvalidSignature(String),

    /// Signer identity does not match any identity in `TrustPolicy`.
    #[error("KB bundle signer identity ({issuer}, {subject}) is not trusted")]
    IdentityMismatch {
        /// Observed signer issuer.
        issuer: String,
        /// Observed signer subject.
        subject: String,
    },
}

/// Computes SHA-256 over the original bytes.
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    qlens_core::Digest::sha256_of(data).bytes
}

/// Computes the lowercase SHA-256 hex string used in bundle manifests and key hints.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256_bytes(data))
}

fn hex_lower(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// Reads a KB source file strictly as UTF-8, preserving the file path on invalid UTF-8 errors.
fn read_utf8_file(path: &Path) -> Result<String, BundleError> {
    fs::read_to_string(path).map_err(|err| {
        if err.kind() == io::ErrorKind::InvalidData {
            BundleError::Schema(format!(
                "non-UTF-8 KB source file `{}`: {err}",
                path.display()
            ))
        } else {
            BundleError::Io(err)
        }
    })
}

/// Parses a `.yaml`/`.yml`, `.json`, or `.j2` template file into a [`JsonValue`],
/// rejecting anchors and aliases when `allow_anchors` is `false`.
pub(crate) fn parse_kb_doc_value_strict(
    path: &Path,
    allow_anchors: bool,
) -> Result<JsonValue, BundleError> {
    let content = read_utf8_file(path)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if ext.as_deref() == Some("json") {
        serde_json::from_str::<Document>(&content)
            .map(|v| v.0)
            .map_err(|source| BundleError::Json {
                path: path.display().to_string(),
                source,
            })
    } else if ext.as_deref() == Some("j2") {
        Ok(JsonValue::String(content))
    } else {
        crate::yaml_strict::parse_strict_yaml_json(
            &path.display().to_string(),
            &content,
            allow_anchors,
        )
    }
}

/// Parses a base KB document strictly (disallowing anchors, aliases, tags, and duplicate keys).
pub(crate) fn parse_kb_doc_value(path: &Path) -> Result<JsonValue, BundleError> {
    parse_kb_doc_value_strict(path, false)
}

/// Returns `symlink_metadata(path)` mapped to `None` when the file does not exist.
fn optional_symlink_metadata(path: &Path) -> Result<Option<fs::Metadata>, BundleError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(BundleError::Io(err)),
    }
}

/// Parses and verifies a normalized `manifest.json` file against the bundle manifest schema and
/// content digest, returning equivalent [`DevKbMetadata`].
fn read_json_manifest_metadata(path: &Path, path_str: &str) -> Result<DevKbMetadata, BundleError> {
    let raw = read_utf8_file(path)?;
    let value = serde_json::from_str::<Document>(&raw)
        .map(|doc| doc.0)
        .map_err(|source| BundleError::Json {
            path: path_str.to_owned(),
            source,
        })?;
    if let Err(errs) = validate_kb_value(KbFileKind::Manifest, path_str, &value) {
        let joined = errs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(BundleError::Schema(joined));
    }
    let manifest: BundleManifest =
        serde_json::from_value(value).map_err(|source| BundleError::Json {
            path: path_str.to_owned(),
            source,
        })?;
    let expected_digest = compute_layer_digest(
        &manifest.kb_version,
        manifest.schema_version,
        manifest.min_schema_version,
        &manifest.files,
        manifest.extension.as_ref(),
    )?;
    if expected_digest != manifest.content_digest {
        return Err(BundleError::DigestMismatch {
            path: "content_digest".to_owned(),
            expected: manifest.content_digest,
            actual: expected_digest,
        });
    }
    Ok(DevKbMetadata {
        kb_version: manifest.kb_version,
        schema_version: manifest.schema_version,
        min_schema_version: manifest.min_schema_version,
        created: Some(manifest.created),
        files: manifest.files.into_iter().map(|entry| entry.path).collect(),
        extension: manifest.extension,
    })
}

/// Reads optional `manifest.yaml`, `manifest.yml`, or normalized `manifest.json`, or falls back to
/// development defaults when none is present.
///
/// Rejects symlinks, non-regular files, and directories containing more than one manifest file.
pub(crate) fn read_dev_metadata(kb_dir: &Path) -> Result<DevKbMetadata, BundleError> {
    let candidates = [
        (kb_dir.join("manifest.yaml"), false),
        (kb_dir.join("manifest.yml"), false),
        (kb_dir.join(MANIFEST_ENTRY_PATH), true),
    ];
    let mut chosen: Option<(PathBuf, fs::Metadata, bool)> = None;
    for (path, is_json) in candidates {
        let Some(meta) = optional_symlink_metadata(&path)? else {
            continue;
        };
        if meta.file_type().is_symlink() || chosen.is_some() {
            return Err(BundleError::Schema(
                "expected one regular source manifest".into(),
            ));
        }
        chosen = Some((path, meta, is_json));
    }
    if let Some((path, meta, is_json)) = chosen {
        if !meta.is_file() {
            return Err(BundleError::Schema(format!(
                "expected a regular source manifest at `{}`",
                path.display()
            )));
        }
        let path_str = path.display().to_string();
        if is_json {
            return read_json_manifest_metadata(&path, &path_str);
        }
        let raw = read_utf8_file(&path)?;
        let value = crate::yaml_strict::parse_strict_yaml_json(&path_str, &raw, false)?;
        return serde_json::from_value(value).map_err(|source| BundleError::Json {
            path: path_str,
            source,
        });
    }
    Ok(DevKbMetadata {
        kb_version: "0.0.0-dev".to_owned(),
        schema_version: SUPPORTED_KB_SCHEMA_VERSION,
        min_schema_version: SUPPORTED_KB_SCHEMA_VERSION,
        created: Some(DEFAULT_CREATED_TIMESTAMP.to_owned()),
        files: Vec::new(),
        extension: None,
    })
}

/// Computes `content_digest` over version metadata and sorted manifest file hashes.
///
/// # Errors
///
/// Returns [`BundleError::Json`] if canonical digest serialization fails.
pub fn compute_manifest_content_digest(
    kb_version: &str,
    schema_version: u32,
    min_schema_version: u32,
    files: &[ManifestFileEntry],
) -> Result<String, BundleError> {
    compute_layer_digest(kb_version, schema_version, min_schema_version, files, None)
}

fn compute_layer_digest(
    kb_version: &str,
    schema_version: u32,
    min_schema_version: u32,
    files: &[ManifestFileEntry],
    extension: Option<&ExtensionManifest>,
) -> Result<String, BundleError> {
    let mut payload = json!({
        "kb_version": kb_version,
        "schema_version": schema_version,
        "min_schema_version": min_schema_version,
        "files": files,
    });
    if let Some(layer) = extension {
        payload["extension"] = json!(layer);
    }
    let jcs = serde_jcs::to_vec(&payload).map_err(|source| BundleError::Json {
        path: MANIFEST_ENTRY_PATH.to_owned(),
        source,
    })?;
    Ok(format!("sha256:{}", sha256_hex(&jcs)))
}

// JCS uses binary64. Preserve exact i64/u64 values outside the safe integer
// range with compact, sorted JSON. Manifests and provenance remain JCS.
fn needs_integer_encoding(value: &JsonValue) -> bool {
    match value {
        JsonValue::Array(list) => list.iter().any(needs_integer_encoding),
        JsonValue::Object(map) => map.values().any(needs_integer_encoding),
        JsonValue::Number(n) => {
            n.as_i64()
                .is_some_and(|n| n.unsigned_abs() >= (1u64 << f64::MANTISSA_DIGITS))
                || n.as_u64()
                    .is_some_and(|n| n >= (1u64 << f64::MANTISSA_DIGITS))
        }
        _ => false,
    }
}

pub(crate) fn normalized_bytes(value: &JsonValue) -> Result<Vec<u8>, serde_json::Error> {
    if needs_integer_encoding(value) {
        let mut sorted = value.clone();
        sorted.sort_all_objects();
        serde_json::to_vec(&sorted)
    } else {
        serde_jcs::to_vec(value)
    }
}

/// Collects and validates every KB content file under `kb_dir`, returning canonical normalized
/// `(archive_rel_path, kind, normalized_json_bytes)` sorted by archive path.
pub(crate) fn collect_normalized_kb_files(
    kb_dir: &Path,
) -> Result<Vec<(String, KbFileKind, Vec<u8>)>, BundleError> {
    Ok(normalized_inventory(kb_dir, None, &[], None)?
        .into_iter()
        .filter_map(|(path, kind_id, bytes)| {
            KbFileKind::from_id(&kind_id).map(|kind| (path, kind, bytes))
        })
        .collect())
}

/// Compiled schema validator paired with a custom document kind matcher.
type CustomValidator = (&'static str, fn(&str) -> bool, jsonschema::Validator);

/// Collects, validates, and normalizes every KB content file under `kb_dir`.
fn normalized_inventory(
    kb_dir: &Path,
    inventory: Option<&[String]>,
    custom_kinds: &[crate::ext::RegisteredKind],
    extension_targets: Option<&BTreeSet<&str>>,
) -> Result<Vec<(String, String, Vec<u8>)>, BundleError> {
    let mut raw_paths = Vec::new();
    collect_files_recursive(kb_dir, kb_dir, &mut raw_paths)?;
    let custom_validators = compile_custom_validators(custom_kinds)?;
    let is_extension = extension_targets.is_some();
    if let Some(files) = inventory {
        let mut expected: BTreeSet<&str> = files.iter().map(String::as_str).collect();
        if expected.is_empty() || expected.len() != files.len() {
            return Err(BundleError::Schema(
                "manifest.yaml: files must be nonempty and unique".into(),
            ));
        }
        for (path, full_path) in &raw_paths {
            let name = path.as_str();
            if name == "AGENTS.md" {
                validate_instructions_file(name, full_path)?;
                continue;
            }
            let allowed_meta = matches!(
                name,
                "manifest.yaml"
                    | "manifest.yml"
                    | "LICENSE"
                    | "README.md"
                    | "CHANGELOG.md"
                    | "SECURITY.md"
                    | "CONTRIBUTING.md"
                    | "CODE_OF_CONDUCT.md"
            ) || name.starts_with("tests/")
                || name.starts_with("schema/")
                || (is_extension && (name == "NOTICE" || name.starts_with("scripts/")));
            if allowed_meta {
                continue;
            }
            validate_declared_file(name, full_path, &mut expected, &custom_validators)?;
        }
        if let Some(missing) = expected.first() {
            return Err(BundleError::Schema(format!(
                "missing or excluded source file `{missing}`"
            )));
        }
    }
    raw_paths.sort();

    let mut schema_errors: Vec<String> = Vec::new();
    let mut normalized = Vec::new();

    for (rel, full_path) in raw_paths {
        if rel.starts_with("schema/")
            || rel.starts_with("signatures/")
            || rel == "manifest.yaml"
            || rel == "manifest.yml"
            || rel == MANIFEST_ENTRY_PATH
        {
            continue;
        }
        if let Some(entry) = normalize_inventory_entry(
            rel,
            &full_path,
            extension_targets,
            &custom_validators,
            &mut schema_errors,
        )? {
            normalized.push(entry);
        }
    }

    if !schema_errors.is_empty() {
        return Err(BundleError::Schema(schema_errors.join("; ")));
    }

    normalized.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(pair) = normalized.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(BundleError::Schema(format!(
            "two source files normalize to `{}`",
            pair[0].0
        )));
    }
    Ok(normalized)
}

/// Compiles JSON Schema validators for each registered custom document kind.
fn compile_custom_validators(
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<Vec<CustomValidator>, BundleError> {
    custom_kinds
        .iter()
        .map(|kind| {
            let validator = crate::ext::compile_custom_validator(kind.id, kind.schema)
                .map_err(|e| BundleError::Schema(e.to_string()))?;
            Ok((kind.id, kind.path_matcher, validator))
        })
        .collect()
}

/// Finds the first compiled custom validator whose path matcher accepts `name`.
fn find_custom_validator<'a>(
    custom_validators: &'a [CustomValidator],
    name: &str,
) -> Option<&'a CustomValidator> {
    custom_validators
        .iter()
        .find(|(_, matcher, _)| matcher(name))
}

/// Validates that the repository instructions file is a regular file with a single link.
fn validate_instructions_file(name: &str, full_path: &Path) -> Result<(), BundleError> {
    let meta = fs::symlink_metadata(full_path)?;
    #[cfg(unix)]
    let single_link = std::os::unix::fs::MetadataExt::nlink(&meta) == 1;
    #[cfg(not(unix))]
    let single_link = true;
    if meta.file_type().is_symlink() || !meta.is_file() || !single_link {
        return Err(BundleError::Schema(format!(
            "invalid instructions file `{name}`"
        )));
    }
    Ok(())
}

/// Checks that a non-metadata source file is declared in `expected`, recognized, and non-empty.
fn validate_declared_file(
    name: &str,
    full_path: &Path,
    expected: &mut BTreeSet<&str>,
    custom_validators: &[CustomValidator],
) -> Result<(), BundleError> {
    let valid_core =
        matches!(classify_kb_rel_path(name), Some(kind) if kind != KbFileKind::Manifest);
    let valid_custom = find_custom_validator(custom_validators, name).is_some();
    if !expected.remove(name) || (!valid_core && !valid_custom) {
        return Err(BundleError::Schema(format!(
            "unexpected KB source file `{name}`"
        )));
    }
    if fs::symlink_metadata(full_path)?.len() == 0 {
        return Err(BundleError::Schema(format!(
            "empty KB source file `{name}`"
        )));
    }
    Ok(())
}

/// Parses, schema-checks, and canonically normalizes a single core or custom KB source file.
fn normalize_inventory_entry(
    rel: String,
    full_path: &Path,
    extension_targets: Option<&BTreeSet<&str>>,
    custom_validators: &[CustomValidator],
    schema_errors: &mut Vec<String>,
) -> Result<Option<(String, String, Vec<u8>)>, BundleError> {
    let is_extension = extension_targets.is_some();
    if let Some(kind) = classify_kb_rel_path(&rel) {
        let value = parse_kb_doc_value_strict(full_path, is_extension)?;
        let archive_rel = to_bundle_json_rel_path(&rel);
        #[cfg(feature = "verify")]
        let skip_raw_schema = extension_targets
            .is_some_and(|targets| targets.contains(archive_rel.as_str()))
            && crate::extension::is_author_extension(kind, &value);
        #[cfg(not(feature = "verify"))]
        let skip_raw_schema = false;
        if !skip_raw_schema {
            if let Err(errs) = validate_kb_value(kind, &rel, &value) {
                schema_errors.extend(errs.into_iter().map(|e| e.to_string()));
                return Ok(None);
            }
        }
        if kind == KbFileKind::Recipe && rel.ends_with(".j2") {
            let text = value.as_str().unwrap_or_default().as_bytes().to_vec();
            return Ok(Some((rel, kind.as_str().to_owned(), text)));
        }
        let mut bytes =
            normalized_bytes(&value).map_err(|source| BundleError::Json { path: rel, source })?;
        bytes.push(b'\n');
        return Ok(Some((archive_rel, kind.as_str().to_owned(), bytes)));
    }
    if let Some((kind_id, _, validator)) = find_custom_validator(custom_validators, &rel) {
        let is_j2 = rel.ends_with(".j2");
        let value = if is_j2 {
            JsonValue::String(read_utf8_file(full_path)?)
        } else {
            parse_kb_doc_value_strict(full_path, is_extension)?
        };
        let errs: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| format!("{rel} ({kind_id}) at `{}`: {e}", e.instance_path()))
            .collect();
        if !errs.is_empty() {
            schema_errors.extend(errs);
            return Ok(None);
        }
        let (archive_rel, bytes) = custom_member(&rel, &value)?;
        return Ok(Some((archive_rel, (*kind_id).to_owned(), bytes)));
    }
    Ok(None)
}

pub(crate) fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), BundleError> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        if entry.file_type()?.is_symlink()
            || name.to_str().is_none()
            || name.to_string_lossy().contains('\\')
        {
            return Err(BundleError::Schema(format!(
                "invalid KB path `{}`",
                entry.path().display()
            )));
        }
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if entry.file_type()?.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| BundleError::InvalidArchive(e.to_string()))?;
            let rel_str = rel
                .iter()
                .map(|c| c.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_str, path));
        } else {
            return Err(BundleError::Schema(format!(
                "expected regular KB file at `{}`",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Encode a validated custom document identically for directory and bundle identities.
pub(crate) fn custom_member(
    path: &str,
    value: &JsonValue,
) -> Result<(String, Vec<u8>), BundleError> {
    if path.ends_with(".j2") {
        let text = value
            .as_str()
            .ok_or_else(|| BundleError::Schema(format!("expected template text at `{path}`")))?;
        return Ok((path.to_owned(), text.as_bytes().to_vec()));
    }
    let mut bytes = normalized_bytes(value).map_err(|source| BundleError::Json {
        path: path.to_owned(),
        source,
    })?;
    bytes.push(b'\n');
    Ok((to_bundle_json_rel_path(path), bytes))
}

fn to_bundle_json_rel_path(rel: &str) -> String {
    if let Some(stem) = rel.strip_suffix(".yaml") {
        format!("{stem}.json")
    } else if let Some(stem) = rel.strip_suffix(".yml") {
        format!("{stem}.json")
    } else {
        rel.to_owned()
    }
}

/// Builds a deterministic, reproducible `tar` KB bundle from a validated `kb/` directory.
///
/// Building twice from the same source tree and options produces byte-identical archives.
///
/// # Errors
///
/// Returns [`BundleError`] if reading, schema validation, serialization, or writing fails.
#[cfg(feature = "verify")]
pub fn build_bundle(
    kb_dir: &Path,
    out_path: &Path,
    opts: &BundleBuildOptions,
) -> Result<BundleManifest, BundleError> {
    package(kb_dir, out_path, opts, false, None, &[], false)
}

/// Builds a release archive from the exact inventory in the source manifest.
/// Supply a verified base only for a KB extension layer.
///
/// # Errors
///
/// Fails on undeclared or missing input, invalid schemas, stale claims,
/// unsupported changes or archive I/O.
#[cfg(feature = "verify")]
pub fn build_release_bundle(
    kb_dir: &Path,
    out_path: &Path,
    opts: &BundleBuildOptions,
    base: Option<(&Path, &TrustPolicy)>,
) -> Result<BundleManifest, BundleError> {
    build_release_bundle_with_kinds(kb_dir, out_path, opts, base, &[])
}

/// Builds a release or extension archive including registered custom document kinds.
///
/// # Errors
///
/// Fails on undeclared or missing input, invalid schemas, stale claims,
/// unsupported changes or archive I/O.
#[cfg(feature = "verify")]
pub fn build_release_bundle_with_kinds(
    kb_dir: &Path,
    out_path: &Path,
    opts: &BundleBuildOptions,
    base: Option<(&Path, &TrustPolicy)>,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<BundleManifest, BundleError> {
    build_release_bundle_inner(kb_dir, out_path, opts, base, custom_kinds, false)
}

/// Builds an extension archive strictly from author-facing typed extension documents.
///
/// # Errors
///
/// Fails if the source does not declare an extension, contains full resolved documents
/// for extension targets, fails schema or compatibility validation, or encounters archive I/O errors.
#[cfg(feature = "verify")]
pub fn build_typed_extension_bundle_with_kinds(
    kb_dir: &Path,
    out_path: &Path,
    opts: &BundleBuildOptions,
    base: &Path,
    trust: &TrustPolicy,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<BundleManifest, BundleError> {
    build_release_bundle_inner(
        kb_dir,
        out_path,
        opts,
        Some((base, trust)),
        custom_kinds,
        true,
    )
}

#[cfg(feature = "verify")]
fn build_release_bundle_inner(
    kb_dir: &Path,
    out_path: &Path,
    opts: &BundleBuildOptions,
    base: Option<(&Path, &TrustPolicy)>,
    custom_kinds: &[crate::ext::RegisteredKind],
    typed_only: bool,
) -> Result<BundleManifest, BundleError> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let staged = NamedTempFile::new_in(parent)?;
    let manifest = package(
        kb_dir,
        staged.path(),
        opts,
        true,
        base,
        custom_kinds,
        typed_only,
    )?;
    let dev = TrustPolicy::allow_unsigned_dev();
    if let (Some(layer), Some((source, trust))) = (&manifest.extension, base) {
        let raw_digest = format!("sha256:{}", sha256_hex(&fs::read(staged.path())?));
        let digest = qlens_core::Digest::parse(&raw_digest)
            .map_err(|e| BundleError::InvalidArchive(e.to_string()))?;
        let namespace = crate::ext::ExtensionNamespace::parse(&layer.namespace)
            .map_err(|e| BundleError::Schema(e.to_string()))?;
        let ext = crate::ext::Extension::new(staged.path(), digest, namespace, dev);
        crate::resolve::validate_candidate_with_kinds(source, trust, ext, custom_kinds)
            .map_err(|e| BundleError::Schema(e.to_string()))?;
    } else {
        let custom_specs: Vec<_> = custom_kinds
            .iter()
            .map(|k| (k.type_id, k.id, k.index_fn))
            .collect();
        let (verification, entries_map) = verify_entries(
            extract_tar_entries(staged.path())?,
            &dev,
            None,
            custom_kinds,
        )?;
        crate::Kb::from_verified_base_with_kinds(
            &verification,
            &entries_map,
            custom_kinds,
            &custom_specs,
            &[],
            None,
        )
        .map_err(|e| BundleError::Schema(e.to_string()))?;
    }
    staged
        .persist(out_path)
        .map_err(|e| BundleError::Io(e.error))?;
    Ok(manifest)
}

/// Derive a typed KB extension archive from resolved source and a verified base.
///
/// # Errors
///
/// Rejects stale claims and any change that cannot be expressed as a typed addition.
#[cfg(feature = "verify")]
pub fn build_extension_bundle(
    kb_dir: &Path,
    out_path: &Path,
    opts: &BundleBuildOptions,
    base: &Path,
    trust: &TrustPolicy,
) -> Result<BundleManifest, BundleError> {
    build_release_bundle(kb_dir, out_path, opts, Some((base, trust)))
}

#[cfg(feature = "verify")]
fn package(
    kb_dir: &Path,
    out_path: &Path,
    opts: &BundleBuildOptions,
    release: bool,
    extension_base: Option<(&Path, &TrustPolicy)>,
    custom_kinds: &[crate::ext::RegisteredKind],
    typed_only: bool,
) -> Result<BundleManifest, BundleError> {
    let meta = read_dev_metadata(kb_dir)?;
    if release
        && fs::symlink_metadata(kb_dir.join("manifest.yaml")).is_err()
        && fs::symlink_metadata(kb_dir.join("manifest.yml")).is_err()
    {
        return Err(BundleError::Schema(
            "missing regular source manifest.yaml".into(),
        ));
    }
    check_schema_range(meta.schema_version, meta.min_schema_version)?;

    let kb_version = opts.kb_version.clone().unwrap_or(meta.kb_version);
    let created = opts
        .created
        .clone()
        .or(meta.created)
        .unwrap_or_else(|| DEFAULT_CREATED_TIMESTAMP.to_owned());

    let extension_targets: Option<BTreeSet<&str>> = meta.extension.as_ref().map(|layer| {
        layer
            .extensions
            .iter()
            .map(|target| target.id.as_str())
            .collect()
    });
    if typed_only && meta.extension.is_none() {
        return Err(BundleError::Schema(
            "KB extension source manifest must declare `extension`".into(),
        ));
    }
    let mut files = normalized_inventory(
        kb_dir,
        release.then_some(meta.files.as_slice()),
        custom_kinds,
        extension_targets.as_ref(),
    )?;
    match (&meta.extension, extension_base) {
        (Some(layer), Some((base, trust))) => {
            let mut core_indices = Vec::new();
            let mut core_files = Vec::new();
            for (idx, (path, kind_id, bytes)) in files.iter().enumerate() {
                if let Some(core_kind) = KbFileKind::from_id(kind_id) {
                    core_indices.push(idx);
                    core_files.push((path.clone(), core_kind, bytes.clone()));
                }
            }
            encode_extension(layer, base, trust, &mut core_files, typed_only)?;
            for (idx, (_, _, bytes)) in core_indices.into_iter().zip(core_files) {
                files[idx].2 = bytes;
            }
        }
        (None, None) => {}
        _ => {
            return Err(BundleError::Schema(
                "supply --base exactly when the source declares a KB extension".into(),
            ))
        }
    }
    let mut entries_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut manifest_files = Vec::with_capacity(files.len());

    for (rel_path, kind_id, bytes) in files {
        let sha = sha256_hex(&bytes);
        let size = u64::try_from(bytes.len())
            .map_err(|_| BundleError::InvalidArchive("entry exceeds u64::MAX bytes".to_owned()))?;
        manifest_files.push(ManifestFileEntry {
            path: rel_path.clone(),
            kind: kind_id,
            sha256: sha,
            size,
        });
        entries_map.insert(rel_path, bytes);
    }

    let content_digest = compute_layer_digest(
        &kb_version,
        meta.schema_version,
        meta.min_schema_version,
        &manifest_files,
        meta.extension.as_ref(),
    )?;

    let manifest = BundleManifest {
        kb_version,
        schema_version: meta.schema_version,
        min_schema_version: meta.min_schema_version,
        created,
        content_digest,
        files: manifest_files,
        extension: meta.extension,
    };

    let manifest_bytes = encode_manifest_json(&manifest)?;
    entries_map.insert(MANIFEST_ENTRY_PATH.to_owned(), manifest_bytes);

    write_deterministic_tar(out_path, &entries_map)?;
    Ok(manifest)
}

/// Validates `manifest` against the bundle manifest schema and encodes it as canonical JCS with
/// a trailing newline.
#[cfg(feature = "verify")]
pub(crate) fn encode_manifest_json(manifest: &BundleManifest) -> Result<Vec<u8>, BundleError> {
    let manifest_val = serde_json::to_value(manifest).map_err(|source| BundleError::Json {
        path: MANIFEST_ENTRY_PATH.to_owned(),
        source,
    })?;
    if let Err(errs) = validate_kb_value(KbFileKind::Manifest, MANIFEST_ENTRY_PATH, &manifest_val) {
        let joined = errs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(BundleError::Schema(joined));
    }
    let mut manifest_bytes =
        serde_jcs::to_vec(&manifest_val).map_err(|source| BundleError::Json {
            path: MANIFEST_ENTRY_PATH.to_owned(),
            source,
        })?;
    manifest_bytes.push(b'\n');
    Ok(manifest_bytes)
}

#[cfg(feature = "verify")]
fn write_deterministic_tar(
    out_path: &Path,
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<(), BundleError> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let parent_dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = NamedTempFile::new_in(parent_dir)?;

    {
        let mut builder = Builder::new(tmp.as_file());
        builder.mode(tar::HeaderMode::Deterministic);
        for (path, bytes) in entries {
            let mut header = TarHeader::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(
                u64::try_from(bytes.len())
                    .map_err(|_| BundleError::InvalidArchive("entry too large".to_owned()))?,
            );
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder.append_data(&mut header, path, bytes.as_slice())?;
        }
        builder.finish()?;
        tmp.as_file().sync_all()?;
    }

    tmp.persist(out_path)
        .map_err(|e| BundleError::Io(e.error))?;
    Ok(())
}

/// Signs an arbitrary payload using the same Sigstore message format as KB bundles.
/// The caller is responsible for selecting the correct artifact and signing policy.
///
/// # Errors
///
/// Returns an error when the signing key cannot be encoded.
#[cfg(feature = "verify")]
pub fn sign_sigstore_payload_with_p256(
    payload: &[u8],
    signing_key: &P256SigningKey,
    identity: &PublisherIdentity,
) -> Result<SigstoreBundle, BundleError> {
    let digest_raw = sha256_bytes(payload);
    let signature: P256Signature = signing_key.sign(payload);
    let sig_der = signature.to_der();
    let spki_der = signing_key
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| BundleError::InvalidSignature(e.to_string()))?;

    Ok(SigstoreBundle {
        media_type: "application/vnd.dev.sigstore.bundle.v0.3+json".to_owned(),
        verification_material: SigstoreVerificationMaterial {
            certificate: None,
            public_key: Some(SigstorePublicKey {
                hint: Some(sha256_hex(spki_der.as_bytes())),
                raw_bytes: Some(BASE64.encode(spki_der.as_bytes())),
            }),
            identity: Some(SigstoreIdentityClaim {
                issuer: identity.issuer.clone(),
                subject: identity.subject.clone(),
            }),
        },
        message_signature: SigstoreMessageSignature {
            message_digest: SigstoreMessageDigest {
                algorithm: "SHA2_256".to_owned(),
                digest: BASE64.encode(digest_raw),
            },
            signature: BASE64.encode(sig_der.as_bytes()),
        },
    })
}

/// Signs the `manifest.json` inside `bundle_path` using an ECDSA P-256 key and emits a signed
/// bundle at `out_path` containing `signatures/bundle.sigstore.json`.
///
/// # Errors
///
/// Returns [`BundleError`] if reading, verifying the input bundle, signing, or writing fails.
#[cfg(feature = "verify")]
pub fn sign_bundle_with_p256(
    bundle_path: &Path,
    out_path: &Path,
    signing_key: &P256SigningKey,
    identity: &SigstoreIdentity,
) -> Result<SigstoreBundle, BundleError> {
    sign_bundle_with_p256_with_kinds(bundle_path, out_path, signing_key, identity, &[])
}

/// Signs the `manifest.json` inside `bundle_path` (supporting registered custom document kinds)
/// using an ECDSA P-256 key and emits a signed bundle at `out_path`.
///
/// # Errors
///
/// Returns [`BundleError`] if reading, verifying the input bundle, signing, or writing fails.
#[cfg(feature = "verify")]
pub fn sign_bundle_with_p256_with_kinds(
    bundle_path: &Path,
    out_path: &Path,
    signing_key: &P256SigningKey,
    identity: &SigstoreIdentity,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<SigstoreBundle, BundleError> {
    let mut entries = extract_tar_entries(bundle_path)?;
    let Some(manifest_bytes) = entries.get(MANIFEST_ENTRY_PATH).cloned() else {
        return Err(BundleError::MissingManifest);
    };
    parse_and_check_manifest(&manifest_bytes, &entries, custom_kinds)?;

    let sigstore_bundle = sign_sigstore_payload_with_p256(&manifest_bytes, signing_key, identity)?;

    let mut sig_bytes =
        serde_jcs::to_vec(&sigstore_bundle).map_err(|source| BundleError::Json {
            path: SIGNATURE_ENTRY_PATH.to_owned(),
            source,
        })?;
    sig_bytes.push(b'\n');
    entries.insert(SIGNATURE_ENTRY_PATH.to_owned(), sig_bytes);

    write_deterministic_tar(out_path, &entries)?;
    Ok(sigstore_bundle)
}

/// Attaches a pre-computed [`PqSignature`] (`signatures/manifest.ml-dsa-87.json`) and/or a raw
/// Sigstore bundle JSON (`signatures/bundle.sigstore.json`) into the KB tar bundle at `bundle_path`,
/// writing the deterministic signed tar archive to `out_path`.
///
/// # Errors
///
/// Returns [`BundleError`] if the input archive or manifest is invalid or writing fails.
#[cfg(feature = "verify")]
pub fn attach_signatures_to_bundle(
    bundle_path: &Path,
    out_path: &Path,
    sigstore_bundle_json: Option<&[u8]>,
    pq_signature: Option<&PqSignature>,
) -> Result<(), BundleError> {
    attach_signatures_to_bundle_with_kinds(
        bundle_path,
        out_path,
        sigstore_bundle_json,
        pq_signature,
        &[],
    )
}

/// Attaches a pre-computed [`PqSignature`] and/or raw Sigstore bundle JSON into a KB tar bundle
/// that may contain registered custom document kinds.
///
/// # Errors
///
/// Returns [`BundleError`] if the input archive or manifest is invalid or writing fails.
#[cfg(feature = "verify")]
pub fn attach_signatures_to_bundle_with_kinds(
    bundle_path: &Path,
    out_path: &Path,
    sigstore_bundle_json: Option<&[u8]>,
    pq_signature: Option<&PqSignature>,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<(), BundleError> {
    let mut entries = extract_tar_entries(bundle_path)?;
    let Some(manifest_bytes) = entries.get(MANIFEST_ENTRY_PATH).cloned() else {
        return Err(BundleError::MissingManifest);
    };
    let _ = parse_and_check_manifest(&manifest_bytes, &entries, custom_kinds)?;

    if let Some(sig_json) = sigstore_bundle_json {
        let mut normalized = sig_json.to_vec();
        if !normalized.ends_with(b"\n") {
            normalized.push(b'\n');
        }
        entries.insert(SIGNATURE_ENTRY_PATH.to_owned(), normalized);
    }
    if let Some(pq_sig) = pq_signature {
        let pq_bytes = pq_sig
            .to_json_vec()
            .map_err(|e| BundleError::InvalidSignature(e.to_string()))?;
        entries.insert(PQ_SIGNATURE_ENTRY_PATH.to_owned(), pq_bytes);
    }

    write_deterministic_tar(out_path, &entries)
}

/// Extracts a single archive entry's raw bytes from a KB tar (or `.tar.gz`) bundle.
///
/// # Errors
///
/// Returns [`BundleError`] if reading the archive fails.
#[cfg(feature = "verify")]
pub fn extract_bundle_entry(
    bundle_path: &Path,
    entry_path: &str,
) -> Result<Option<Vec<u8>>, BundleError> {
    let mut entries = extract_tar_entries(bundle_path)?;
    Ok(entries.remove(entry_path))
}

/// Verifies a KB bundle's archive integrity, manifest schema version, per-file SHA-256 hashes,
/// and Sigstore signature against `trust` without loading YAML/JSON indexes.
///
/// # Errors
///
/// Returns [`BundleError`] on archive, manifest, digest, schema-version, or signature errors.
#[cfg(feature = "verify")]
pub fn kb_verify(
    bundle_path: &Path,
    trust: &TrustPolicy,
) -> Result<BundleVerification, BundleError> {
    kb_verify_with_kinds(bundle_path, trust, &[])
}

/// Verifies a KB bundle archive with registered custom document kinds enabled.
///
/// # Errors
///
/// Returns [`BundleError`] on archive, manifest, digest, schema-version, or signature errors.
#[cfg(feature = "verify")]
pub fn kb_verify_with_kinds(
    bundle_path: &Path,
    trust: &TrustPolicy,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<BundleVerification, BundleError> {
    let (verification, _entries) =
        verify_entries(extract_tar_entries(bundle_path)?, trust, None, custom_kinds)?;
    Ok(verification)
}

/// Reads and verifies all entries of a KB bundle tar (or `.tar.gz`) archive.
#[cfg(feature = "verify")]
pub(crate) fn read_and_verify_bundle(
    bundle_path: &Path,
    trust: &TrustPolicy,
) -> Result<(BundleVerification, BTreeMap<String, Vec<u8>>), BundleError> {
    verify_entries(extract_tar_entries(bundle_path)?, trust, None, &[])
}

#[cfg(feature = "verify")]
fn verify_entries(
    entries: BTreeMap<String, Vec<u8>>,
    trust: &TrustPolicy,
    mode: Option<KbTrust>,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<(BundleVerification, BTreeMap<String, Vec<u8>>), BundleError> {
    let Some(manifest_bytes) = entries.get(MANIFEST_ENTRY_PATH) else {
        return Err(BundleError::MissingManifest);
    };
    // Authenticate before interpreting any extension directives.
    let (signed, pq_verified, verified_identity) =
        verify_signature_entry(&entries, manifest_bytes, trust, mode)?;
    let manifest = parse_and_check_manifest(manifest_bytes, &entries, custom_kinds)?;

    Ok((
        BundleVerification {
            signed,
            pq_verified,
            verified_identity,
            manifest,
        },
        entries,
    ))
}

#[cfg(feature = "verify")]
fn extract_tar_entries(bundle_path: &Path) -> Result<BTreeMap<String, Vec<u8>>, BundleError> {
    read_archive(&File::open(bundle_path)?)
}

#[cfg(feature = "verify")]
fn read_archive(file: &File) -> Result<BTreeMap<String, Vec<u8>>, BundleError> {
    let mut reader = BufReader::new(file);
    if reader.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
        read_tar_stream(MultiGzDecoder::new(reader))
    } else {
        read_tar_stream(reader)
    }
}

#[cfg(feature = "verify")]
fn read_tar_stream<R: Read>(stream: R) -> Result<BTreeMap<String, Vec<u8>>, BundleError> {
    let mut archive = Archive::new(stream);
    let mut entries = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for item in archive.entries()? {
        let mut entry = item?;
        if !entry.header().entry_type().is_file() {
            return Err(BundleError::InvalidArchive("non-file archive entry".into()));
        }
        let raw_path = entry.path()?;
        let clean_path = sanitize_archive_path(&raw_path)?;
        if raw_path.to_str() != Some(clean_path.as_str()) || clean_path.contains('\\') {
            return Err(BundleError::InvalidArchive(format!(
                "noncanonical path `{clean_path}`"
            )));
        }
        let size = entry.header().size()?;
        if size > MAX_ENTRY_BYTES {
            return Err(BundleError::InvalidArchive(format!(
                "entry `{clean_path}` exceeds {MAX_ENTRY_BYTES} byte cap"
            )));
        }
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(BundleError::InvalidArchive(format!(
                "bundle uncompressed payload exceeds {MAX_TOTAL_BYTES} byte cap"
            )));
        }

        let cap = usize::try_from(size).map_err(|_| {
            BundleError::InvalidArchive(format!("entry `{clean_path}` size exceeds usize::MAX"))
        })?;
        let mut buf = Vec::with_capacity(cap);
        entry.read_to_end(&mut buf)?;
        if entries.insert(clean_path.clone(), buf).is_some() {
            return Err(BundleError::InvalidArchive(format!(
                "duplicate archive entry `{clean_path}`"
            )));
        }
    }
    // The tar iterator accepts EOF or the first zero block. Require the
    // second end marker and consume any record padding and gzip trailer.
    let mut tail = archive.into_inner();
    let mut block = [0_u8; 512];
    let mut padding = 0_u64;
    loop {
        if tail.read(&mut block[..1])? == 0 {
            break;
        }
        tail.read_exact(&mut block[1..])?;
        padding += block.len() as u64;
        if padding > MAX_TOTAL_BYTES || block.iter().any(|byte| *byte != 0) {
            return Err(BundleError::InvalidArchive(
                "invalid archive padding".into(),
            ));
        }
    }
    if padding == 0 {
        return Err(BundleError::InvalidArchive(
            "missing archive end marker".into(),
        ));
    }
    Ok(entries)
}

#[cfg(feature = "verify")]
fn sanitize_archive_path(path: &Path) -> Result<String, BundleError> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            PathComponent::CurDir => {}
            PathComponent::Normal(seg) => {
                parts.push(seg.to_string_lossy().into_owned());
            }
            PathComponent::ParentDir | PathComponent::RootDir | PathComponent::Prefix(_) => {
                return Err(BundleError::InvalidArchive(format!(
                    "disallowed path traversal in `{}`",
                    path.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(BundleError::InvalidArchive(
            "empty archive entry path".to_owned(),
        ));
    }
    Ok(parts.join("/"))
}

/// Compiles deduplicated JSON Schema validators for registered custom document kinds.
#[cfg(feature = "verify")]
fn build_custom_validators(
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<BTreeMap<&str, jsonschema::Validator>, BundleError> {
    let mut custom_validators: BTreeMap<&str, jsonschema::Validator> = BTreeMap::new();
    for kind in custom_kinds {
        if !custom_validators.contains_key(kind.id) {
            let validator = crate::ext::compile_custom_validator(kind.id, kind.schema)
                .map_err(|err| BundleError::Schema(err.to_string()))?;
            custom_validators.insert(kind.id, validator);
        }
    }
    Ok(custom_validators)
}

/// Verifies presence, size, digest, path classification, and schema compliance for one manifest entry.
#[cfg(feature = "verify")]
fn verify_manifest_entry(
    entry: &ManifestFileEntry,
    entries: &BTreeMap<String, Vec<u8>>,
    extensions: &BTreeSet<&str>,
    custom_validators: &BTreeMap<&str, jsonschema::Validator>,
) -> Result<(), BundleError> {
    let Some(bytes) = entries.get(&entry.path) else {
        return Err(BundleError::InvalidArchive(format!(
            "manifest entry `{}` is missing from bundle archive",
            entry.path
        )));
    };
    let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_size != entry.size {
        return Err(BundleError::InvalidArchive(format!(
            "size mismatch for `{}`: expected {}, got {}",
            entry.path, entry.size, actual_size
        )));
    }
    let actual_sha = sha256_hex(bytes);
    if actual_sha != entry.sha256 {
        return Err(BundleError::DigestMismatch {
            path: entry.path.clone(),
            expected: entry.sha256.clone(),
            actual: actual_sha,
        });
    }
    if let Some(core_kind) = entry.file_kind() {
        if core_kind == KbFileKind::Manifest
            || classify_kb_rel_path(&entry.path) != Some(core_kind)
            || to_bundle_json_rel_path(&entry.path) != entry.path
        {
            return Err(BundleError::InvalidArchive(format!(
                "invalid path or kind for `{}`",
                entry.path
            )));
        }
        let value = serde_json::from_slice::<Document>(bytes)
            .map(|v| v.0)
            .map_err(|source| BundleError::Json {
                path: entry.path.clone(),
                source,
            })?;
        if extensions.contains(entry.path.as_str()) {
            crate::extension::validate_extension(core_kind, value, &entry.path)?;
            return Ok(());
        }
        validate_kb_value(core_kind, &entry.path, &value).map_err(|errors| {
            BundleError::Schema(
                errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        })?;
        return Ok(());
    }
    let Some(validator) = custom_validators.get(entry.kind.as_str()) else {
        return Err(BundleError::InvalidArchive(format!(
            "unknown document kind `{}` for `{}`",
            entry.kind, entry.path
        )));
    };
    if extensions.contains(entry.path.as_str()) {
        return Err(BundleError::InvalidArchive(format!(
            "custom document kind `{}` does not support extension deltas at `{}`",
            entry.kind, entry.path
        )));
    }
    let value = if entry.path.ends_with(".j2") {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            BundleError::Schema(format!("{}: template is not valid UTF-8", entry.path))
        })?;
        JsonValue::String(text.to_owned())
    } else {
        serde_json::from_slice::<Document>(bytes)
            .map(|v| v.0)
            .map_err(|source| BundleError::Json {
                path: entry.path.clone(),
                source,
            })?
    };
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|err| {
            format!(
                "{} ({}) at `{}`: {err}",
                entry.path,
                entry.kind,
                err.instance_path()
            )
        })
        .collect();
    if !errors.is_empty() {
        return Err(BundleError::Schema(errors.join("; ")));
    }
    Ok(())
}

/// Parses `manifest.json`, checks its schema and content digest, and verifies every archived entry.
#[cfg(feature = "verify")]
fn parse_and_check_manifest(
    manifest_bytes: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
    custom_kinds: &[crate::ext::RegisteredKind],
) -> Result<BundleManifest, BundleError> {
    let manifest_val: JsonValue = serde_json::from_slice::<Document>(manifest_bytes)
        .map(|v| v.0)
        .map_err(|source| BundleError::Json {
            path: MANIFEST_ENTRY_PATH.to_owned(),
            source,
        })?;
    let manifest =
        BundleManifest::deserialize(&manifest_val).map_err(|source| BundleError::Json {
            path: MANIFEST_ENTRY_PATH.to_owned(),
            source,
        })?;
    check_schema_range(manifest.schema_version, manifest.min_schema_version)?;
    if let Err(errs) = validate_kb_value(KbFileKind::Manifest, MANIFEST_ENTRY_PATH, &manifest_val) {
        let joined = errs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(BundleError::Schema(joined));
    }

    let recomputed_digest = compute_layer_digest(
        &manifest.kb_version,
        manifest.schema_version,
        manifest.min_schema_version,
        &manifest.files,
        manifest.extension.as_ref(),
    )?;
    if recomputed_digest != manifest.content_digest {
        return Err(BundleError::DigestMismatch {
            path: "content_digest".to_owned(),
            expected: manifest.content_digest,
            actual: recomputed_digest,
        });
    }

    if manifest
        .files
        .windows(2)
        .any(|pair| pair[0].path >= pair[1].path)
    {
        return Err(BundleError::InvalidArchive(
            "expected unique, sorted manifest entries".into(),
        ));
    }
    let extensions = crate::extension::extension_paths(&manifest)?;
    let custom_validators = build_custom_validators(custom_kinds)?;
    for entry in &manifest.files {
        verify_manifest_entry(entry, entries, &extensions, &custom_validators)?;
    }

    let manifested: BTreeMap<&str, ()> = manifest
        .files
        .iter()
        .map(|f| (f.path.as_str(), ()))
        .collect();
    for path in entries.keys() {
        if matches!(
            path.as_str(),
            MANIFEST_ENTRY_PATH | SIGNATURE_ENTRY_PATH | PQ_SIGNATURE_ENTRY_PATH
        ) {
            continue;
        }
        if !manifested.contains_key(path.as_str()) {
            return Err(BundleError::InvalidArchive(format!(
                "unmanifested entry `{path}` present in bundle archive"
            )));
        }
    }

    Ok(manifest)
}

#[cfg(feature = "verify")]
fn verify_signature_entry(
    entries: &BTreeMap<String, Vec<u8>>,
    manifest_bytes: &[u8],
    trust: &TrustPolicy,
    mode: Option<KbTrust>,
) -> Result<(bool, bool, Option<SigstoreIdentity>), BundleError> {
    let Some(sig_bytes) = entries.get(SIGNATURE_ENTRY_PATH) else {
        if entries.contains_key(PQ_SIGNATURE_ENTRY_PATH) {
            return Err(BundleError::UnsignedBundle);
        }
        if mode == Some(KbTrust::Pinned) || (mode.is_none() && trust.allow_unsigned) {
            return Ok((false, false, None));
        }
        return Err(BundleError::UnsignedBundle);
    };

    let verified = verify_sigstore_payload(
        sig_bytes,
        manifest_bytes,
        &trust.identities,
        &trust.pq_trust,
    )?;

    // Enforce post-quantum ML-DSA-87 co-signature over `manifest.json` when configured or present.
    let pq_verified = if let Some(pq_bytes) = entries.get(PQ_SIGNATURE_ENTRY_PATH) {
        let pq_sig = PqSignature::from_json_slice(pq_bytes)
            .map_err(|e| BundleError::InvalidSignature(e.to_string()))?;
        if mode.is_some() && pq_sig.alg != qlens_trust::PqAlgorithm::MlDsa87 {
            return Err(BundleError::InvalidSignature(
                "KB deployment requires an ML-DSA-87 co-signature".into(),
            ));
        }
        verify_pq_signature(&pq_sig, manifest_bytes, CTX_KB_V1, &trust.pq_trust)
            .map_err(|e| BundleError::InvalidSignature(e.to_string()))?;
        true
    } else if trust.pq_trust.require_pq_signature {
        return Err(BundleError::InvalidSignature(
            TrustError::MissingPqSignature.to_string(),
        ));
    } else {
        false
    };

    Ok((true, pq_verified, Some(verified.trusted)))
}

/// Result of checking a detached Sigstore signature. A trusted pattern can
/// match a more specific subject supplied by the signed artifact.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPayload {
    /// Identity accepted by the caller's verification policy.
    pub trusted: PublisherIdentity,
    /// Concrete signer reported by the verifier.
    pub signer: SigstoreIdentityClaim,
}

/// Verifies the Sigstore signature over the exact payload bytes, with keyless
/// verification restricted to identities without a pin. The caller must still
/// enforce its artifact digest and any context-specific co-signature policy.
///
/// # Errors
///
/// Rejects an invalid envelope, digest, signature, signer or pinned key.
#[cfg(feature = "verify")]
pub fn verify_sigstore_payload(
    sig_bytes: &[u8],
    payload: &[u8],
    identities: &[PublisherIdentity],
    pq_trust: &PqTrust,
) -> Result<VerifiedPayload, BundleError> {
    let raw_json: JsonValue =
        serde_json::from_slice(sig_bytes).map_err(|source| BundleError::Json {
            path: SIGNATURE_ENTRY_PATH.to_owned(),
            source,
        })?;

    let has_cert = raw_json.get("verificationMaterial").is_some_and(|vm| {
        vm.get("certificate").is_some_and(|v| !v.is_null())
            || vm.get("x509CertificateChain").is_some_and(|v| !v.is_null())
    });

    if has_cert {
        verify_keyless_sigstore_bundle(sig_bytes, payload, identities)
    } else {
        verify_pinned_key_bundle(sig_bytes, payload, identities, pq_trust)
    }
}

#[cfg(feature = "verify")]
fn verify_keyless_sigstore_bundle(
    sig_bytes: &[u8],
    payload: &[u8],
    identities: &[PublisherIdentity],
) -> Result<VerifiedPayload, BundleError> {
    let keyless_identities: Vec<TrustSignerIdentity> = identities
        .iter()
        .filter(|id| id.public_key_pem.is_none())
        .map(PublisherIdentity::signer)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| BundleError::InvalidSignature(e.to_string()))?;

    if keyless_identities.is_empty() {
        return Err(BundleError::InvalidSignature(
            "no keyless trusted identities configured for Fulcio certificate bundle".to_owned(),
        ));
    }

    let root = load_trusted_root(None).map_err(|e| BundleError::InvalidSignature(e.to_string()))?;
    let verified =
        verify_sigstore_bundle(sig_bytes, payload, &keyless_identities, &root).map_err(|err| {
            match err {
                TrustError::IdentityMismatch { issuer, subject } => {
                    BundleError::IdentityMismatch { issuer, subject }
                }
                other => BundleError::InvalidSignature(other.to_string()),
            }
        })?;

    let signer = SigstoreIdentityClaim {
        issuer: verified.identity.issuer,
        subject: verified.identity.subject.as_pattern_str(),
    };
    Ok(VerifiedPayload {
        trusted: PublisherIdentity::new(signer.issuer.clone(), signer.subject.clone()),
        signer,
    })
}

#[cfg(feature = "verify")]
fn verify_pinned_key_bundle(
    sig_bytes: &[u8],
    payload: &[u8],
    identities: &[PublisherIdentity],
    pq_trust: &PqTrust,
) -> Result<VerifiedPayload, BundleError> {
    let bundle: SigstoreBundle =
        serde_json::from_slice(sig_bytes).map_err(|source| BundleError::Json {
            path: SIGNATURE_ENTRY_PATH.to_owned(),
            source,
        })?;

    if !bundle.media_type.contains("sigstore.bundle") {
        return Err(BundleError::InvalidSignature(format!(
            "unexpected signature mediaType `{}`",
            bundle.media_type
        )));
    }
    if bundle.message_signature.message_digest.algorithm != "SHA2_256" {
        return Err(BundleError::InvalidSignature(format!(
            "unsupported digest algorithm `{}`",
            bundle.message_signature.message_digest.algorithm
        )));
    }

    let expected_digest = BASE64
        .decode(&bundle.message_signature.message_digest.digest)
        .map_err(|e| BundleError::InvalidSignature(format!("invalid base64 digest: {e}")))?;
    let actual_digest = sha256_bytes(payload);
    if expected_digest.as_slice() != actual_digest.as_slice() {
        return Err(BundleError::DigestMismatch {
            path: SIGNATURE_ENTRY_PATH.to_owned(),
            expected: hex_lower(&expected_digest),
            actual: hex_lower(&actual_digest),
        });
    }

    let sig_raw = BASE64
        .decode(&bundle.message_signature.signature)
        .map_err(|e| BundleError::InvalidSignature(format!("invalid base64 signature: {e}")))?;

    let embedded_spki_der = match &bundle.verification_material.public_key {
        Some(pk) => pk
            .raw_bytes
            .as_deref()
            .map(|b64| {
                BASE64.decode(b64).map_err(|e| {
                    BundleError::InvalidSignature(format!("invalid publicKey base64: {e}"))
                })
            })
            .transpose()?,
        None => None,
    };

    let signer = bundle
        .verification_material
        .identity
        .unwrap_or_else(|| SigstoreIdentityClaim {
            issuer: String::new(),
            subject: String::new(),
        });

    let matched_identity = identities
        .iter()
        .find(|id| id.matches(&signer.issuer, &signer.subject))
        .cloned()
        .ok_or_else(|| BundleError::IdentityMismatch {
            issuer: signer.issuer.clone(),
            subject: signer.subject.clone(),
        })?;

    // Keyless/bare `publicKey` bundles with a claimed `identity` cannot be accepted
    // without an explicitly pinned `public_key_pem` under the current trust model.
    let Some(pem) = &matched_identity.public_key_pem else {
        return Err(BundleError::InvalidSignature(
            "bare publicKey bundle rejected without pinned public_key_pem".to_owned(),
        ));
    };

    verify_pinned_key_signature(
        pem,
        embedded_spki_der.as_deref(),
        payload,
        &sig_raw,
        pq_trust,
    )
    .map_err(|e| BundleError::InvalidSignature(e.to_string()))?;

    Ok(VerifiedPayload {
        trusted: matched_identity,
        signer,
    })
}

/// A private copy hashed during creation. Parse via its original descriptor.
#[cfg(feature = "verify")]
pub(crate) struct Snapshot {
    pub(crate) file: NamedTempFile,
    pub(crate) digest: String,
    pinned: bool,
}

#[cfg(feature = "verify")]
impl Snapshot {
    #[cfg(test)]
    pub(crate) fn verify(
        &self,
        trust: &TrustPolicy,
        mode: Option<KbTrust>,
    ) -> Result<(BundleVerification, BTreeMap<String, Vec<u8>>), BundleError> {
        self.verify_with_kinds(trust, mode, &[])
    }

    pub(crate) fn verify_with_kinds(
        &self,
        trust: &TrustPolicy,
        mode: Option<KbTrust>,
        custom_kinds: &[crate::ext::RegisteredKind],
    ) -> Result<(BundleVerification, BTreeMap<String, Vec<u8>>), BundleError> {
        if mode == Some(KbTrust::Pinned) && !self.pinned {
            return Err(BundleError::InvalidArchive("missing KB archive pin".into()));
        }
        verify_entries(
            read_archive(self.file.as_file())?,
            trust,
            mode,
            custom_kinds,
        )
    }
}

#[cfg(feature = "verify")]
pub(crate) fn snapshot(
    path: &Path,
    parent: Option<&Path>,
    expected: Option<&str>,
) -> Result<Snapshot, BundleError> {
    if !path.metadata()?.is_file() {
        return Err(BundleError::InvalidArchive(
            "expected a regular KB archive".into(),
        ));
    }
    let mut temp = match parent {
        Some(dir) => NamedTempFile::new_in(dir)?,
        None => NamedTempFile::new()?,
    };
    let mut src = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let count = src.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        if total > MAX_TOTAL_BYTES * 2 {
            return Err(BundleError::InvalidArchive(
                "archive exceeds input size limit".into(),
            ));
        }
        hasher.update(&buffer[..count]);
        temp.write_all(&buffer[..count])?;
    }
    let digest = format!("sha256:{}", hex_lower(&hasher.finalize()));
    if let Some(pin) = expected {
        if pin != digest {
            return Err(BundleError::DigestMismatch {
                path: "KB archive".into(),
                expected: pin.to_owned(),
                actual: digest,
            });
        }
    }
    if parent.is_some() {
        temp.as_file().sync_all()?;
    }
    temp.rewind()?;
    Ok(Snapshot {
        file: temp,
        digest,
        pinned: expected.is_some(),
    })
}

/// Verifies a KB bundle file against `trust`, imports it into `cache_dir`, and writes
/// `current.json` recording `reference` (the KB ref it satisfies).
///
/// # Errors
///
/// Returns [`BundleError`] if bundle verification or cache file persistence fails.
#[cfg(feature = "verify")]
pub fn kb_import(
    bundle_path: &Path,
    cache_dir: &Path,
    trust: &TrustPolicy,
    reference: &str,
) -> Result<KbImportResult, BundleError> {
    DeploymentPolicy::internal(trust).import_ordered(bundle_path, cache_dir, reference, &[])
}

#[cfg(feature = "verify")]
pub(crate) fn archive_name(digest: &str) -> Result<String, BundleError> {
    let parsed = qlens_core::Digest::parse(digest)
        .ok()
        .filter(|d| d.algorithm == qlens_core::DigestAlgorithm::Sha256)
        .ok_or_else(|| BundleError::InvalidArchive(format!("invalid sha256 digest `{digest}`")))?;
    if parsed.to_canonical_string() != digest {
        return Err(BundleError::InvalidArchive(
            "noncanonical archive digest".into(),
        ));
    }
    Ok(format!("qlens-kb-{}.tar", hex_lower(&parsed.bytes)))
}

#[cfg(feature = "verify")]
impl DeploymentPolicy {
    /// Verify and atomically select a base and its complete ordered KB extensions.
    ///
    /// # Errors
    ///
    /// Rejects any invalid file, claim or index before activation.
    pub fn import_ordered(
        &self,
        bundle_path: &Path,
        cache_dir: &Path,
        reference: &str,
        extensions: &[crate::ext::Extension],
    ) -> Result<KbImportResult, BundleError> {
        self.validate_extensions(extensions)?;
        activation::create_cache(cache_dir)?;
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(cache_dir.join(".import.lock"))?;
        lock.lock()?;
        let resolved = self
            .resolve(bundle_path, extensions, Some(cache_dir), false)
            .and_then(crate::resolve::Resolution::validated)
            .map_err(|e| match e {
                crate::KbError::Bundle(error) => error,
                other => BundleError::Schema(other.to_string()),
            })?;
        let kb = resolved.kb;
        let dest_name = archive_name(&resolved.base.digest)?;
        let dest_path = cache_dir.join(&dest_name);
        let mut copies = resolved.layers;
        let pointer = KbCachePointer {
            kb_version: kb.version().to_owned(),
            content_digest: kb.digest().to_canonical_string(),
            archive_digest: Some(resolved.base.digest.clone()),
            supplement_digests: copies.iter().map(|copy| copy.digest.clone()).collect(),
            // Older clients must not silently open only the base of a layered cache.
            bundle_file: if extensions.is_empty() {
                dest_name
            } else {
                String::new()
            },
            signed: kb.is_signed(),
            reference: reference.to_owned(),
        };
        copies.push(resolved.base);
        let pointer_bytes =
            serde_json::to_vec_pretty(&pointer).map_err(|source| BundleError::Json {
                path: "current.json".to_owned(),
                source,
            })?;
        let ptr_tmp = NamedTempFile::new_in(cache_dir)?;
        {
            let mut f = ptr_tmp.as_file();
            f.write_all(&pointer_bytes)?;
            f.sync_all()?;
        }
        // No archive changes until the complete pointer is ready. Retain the
        // same exclusive lock through any cleanup of this attempt.
        activation::publish(cache_dir, copies, ptr_tmp)?;

        Ok(KbImportResult {
            cached_bundle_path: dest_path,
            verification: resolved.verification,
            snapshot: crate::kb_info(&kb),
        })
    }
}

#[cfg(test)]
mod schema_range_tests {
    use super::{check_schema_range, BundleError};

    #[test]
    fn check_schema_range_enforces_bounds_and_order() {
        assert!(check_schema_range(1, 1).is_ok());
        for (schema, minimum) in [(1, 2), (2, 1), (0, 0), (1, 0), (0, 1), (2, 2)] {
            assert!(
                matches!(
                    check_schema_range(schema, minimum),
                    Err(BundleError::IncompatibleSchemaVersion {
                        min_required,
                        bundle_version,
                        supported: 1,
                    }) if min_required == minimum && bundle_version == schema
                ),
                "expected rejection for schema={schema}, min={minimum}"
            );
        }
    }
}

#[cfg(test)]
mod dev_manifest_tests {
    use super::{
        compute_layer_digest, read_dev_metadata, sha256_hex, BundleError, BundleManifest,
        ManifestFileEntry, MANIFEST_ENTRY_PATH,
    };
    use crate::extension::{ExtensionManifest, ExtensionTarget};
    use crate::KbFileKind;
    use std::fs;
    use tempfile::tempdir;

    fn sample_manifest(extension: Option<ExtensionManifest>) -> BundleManifest {
        let content = br#"{"model":"sample"}"#;
        let files = vec![ManifestFileEntry {
            path: "models/python/sample.json".to_owned(),
            kind: KbFileKind::ApiModel.as_str().to_owned(),
            sha256: sha256_hex(content),
            size: u64::try_from(content.len()).unwrap(),
        }];
        let content_digest =
            compute_layer_digest("2026.06.1", 1, 1, &files, extension.as_ref()).unwrap();
        BundleManifest {
            kb_version: "2026.06.1".to_owned(),
            schema_version: 1,
            min_schema_version: 1,
            created: "2026-06-19T00:00:00Z".to_owned(),
            content_digest,
            files,
            extension,
        }
    }

    #[test]
    fn read_dev_metadata_loads_valid_json_manifest_and_extension_claims() {
        let dir = tempdir().unwrap();
        let base_manifest = sample_manifest(None);
        fs::write(
            dir.path().join(MANIFEST_ENTRY_PATH),
            serde_json::to_vec(&base_manifest).unwrap(),
        )
        .unwrap();
        let meta = read_dev_metadata(dir.path()).unwrap();
        assert_eq!(meta.kb_version, "2026.06.1");
        assert_eq!(meta.schema_version, 1);
        assert_eq!(meta.min_schema_version, 1);
        assert_eq!(meta.created.as_deref(), Some("2026-06-19T00:00:00Z"));
        assert_eq!(meta.files, vec!["models/python/sample.json"]);
        assert!(meta.extension.is_none());

        let ext = ExtensionManifest {
            namespace: "example".to_owned(),
            base_digest: base_manifest.content_digest.clone(),
            dependencies: Vec::new(),
            extensions: vec![ExtensionTarget {
                id: base_manifest.files[0].path.clone(),
                kind: KbFileKind::ApiModel,
                predecessor: format!("sha256:{}", base_manifest.files[0].sha256),
            }],
        };
        let ext_manifest = sample_manifest(Some(ext.clone()));
        fs::write(
            dir.path().join(MANIFEST_ENTRY_PATH),
            serde_json::to_vec(&ext_manifest).unwrap(),
        )
        .unwrap();
        let ext_meta = read_dev_metadata(dir.path()).unwrap();
        assert_eq!(ext_meta.extension, Some(ext));
    }

    #[test]
    fn read_dev_metadata_rejects_bad_multiple_or_tampered_json_manifests() {
        let dir = tempdir().unwrap();
        let manifest = sample_manifest(None);
        let json_path = dir.path().join(MANIFEST_ENTRY_PATH);
        let mut tampered = manifest.clone();
        tampered.kb_version = "2026.06.2".to_owned();
        fs::write(&json_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(matches!(
            read_dev_metadata(dir.path()),
            Err(BundleError::DigestMismatch { ref path, .. }) if path == "content_digest"
        ));

        fs::write(
            &json_path,
            r#"{"kb_version":"1","kb_version":"2","schema_version":1,"min_schema_version":1}"#,
        )
        .unwrap();
        assert!(read_dev_metadata(dir.path()).is_err());

        fs::write(&json_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(
            dir.path().join("manifest.yaml"),
            "kb_version: '1.0'\nschema_version: 1\nmin_schema_version: 1\n",
        )
        .unwrap();
        assert!(read_dev_metadata(dir.path()).is_err());

        #[cfg(unix)]
        {
            let link_dir = tempdir().unwrap();
            let target = dir.path().join(MANIFEST_ENTRY_PATH);
            std::os::unix::fs::symlink(target, link_dir.path().join(MANIFEST_ENTRY_PATH)).unwrap();
            assert!(read_dev_metadata(link_dir.path()).is_err());
        }
    }

    #[cfg(feature = "verify")]
    #[test]
    fn release_packaging_still_requires_yaml_manifest() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(src.join("models/python")).unwrap();
        let model = br#"{"model":"sample","library":{"ecosystem":"python","purl":"pkg:pypi/sample"},"maturity":"stable","functions":{"open":{"symbols":["sample.open"],"operation":"key_load"}}}"#;
        fs::write(src.join("models/python/sample.json"), model).unwrap();
        let files = vec![ManifestFileEntry {
            path: "models/python/sample.json".to_owned(),
            kind: KbFileKind::ApiModel.as_str().to_owned(),
            sha256: sha256_hex(model),
            size: u64::try_from(model.len()).unwrap(),
        }];
        let content_digest = compute_layer_digest("2026.06.1", 1, 1, &files, None).unwrap();
        let manifest = BundleManifest {
            kb_version: "2026.06.1".to_owned(),
            schema_version: 1,
            min_schema_version: 1,
            created: "2026-06-19T00:00:00Z".to_owned(),
            content_digest,
            files,
            extension: None,
        };
        fs::write(
            src.join(MANIFEST_ENTRY_PATH),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        assert_eq!(read_dev_metadata(&src).unwrap().kb_version, "2026.06.1");
        let out = dir.path().join("out.tar");
        let err =
            super::build_release_bundle(&src, &out, &super::BundleBuildOptions::default(), None)
                .unwrap_err();
        assert!(err.to_string().contains("manifest.yaml"));
        assert!(!out.exists());
    }
}

#[cfg(all(test, feature = "verify"))]
mod signature_payload_tests {
    use super::{sign_sigstore_payload_with_p256, verify_sigstore_payload, BundleError};
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::rand_core::OsRng;
    use p256::pkcs8::{EncodePublicKey as _, LineEnding};
    use qlens_trust::{PqTrust, PublisherIdentity};

    #[test]
    fn pinned_payload_keeps_signer_and_matching_policy_distinct() {
        let payload = include_bytes!("../schema/algorithm-registry.schema.json");
        let other = include_bytes!("../schema/alias-table.schema.json");
        let key = SigningKey::random(&mut OsRng);
        let pin = key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let signer = PublisherIdentity::new("issuer", "release/v1");
        let trusted = [PublisherIdentity::new("issuer", "release/*").with_public_key_pem(pin)];
        let bundle = sign_sigstore_payload_with_p256(payload, &key, &signer).unwrap();
        let signed = serde_json::to_vec(&bundle).unwrap();

        let verified =
            verify_sigstore_payload(&signed, payload, &trusted, &PqTrust::optional()).unwrap();
        assert_eq!(verified.trusted, trusted[0]);
        assert_eq!(verified.signer.issuer, signer.issuer);
        assert_eq!(verified.signer.subject, signer.subject);
        assert!(matches!(
            verify_sigstore_payload(&signed, other, &trusted, &PqTrust::optional()),
            Err(BundleError::DigestMismatch { .. })
        ));
        assert!(matches!(
            verify_sigstore_payload(&signed, payload, &trusted, &PqTrust::strict_default()),
            Err(BundleError::InvalidSignature(_))
        ));
    }
}
