// Breadcrumb: crates/qlens-kb-tool/src/main.rs — Knowledge Base and release signing maintenance commands.
//! Standalone knowledge base packaging, validation and signature utilities.

#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::fs;
#[cfg(feature = "signing")]
use std::fs::File;
#[cfg(feature = "signing")]
use std::io::Read;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{self, Command as ProcessCommand};

#[cfg(feature = "signing")]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
#[cfg(feature = "signing")]
use base64::Engine as _;
use clap::{Parser, Subcommand};
use data_encoding::HEXLOWER;
#[cfg(feature = "signing")]
use qlens_kb::{attach_signatures_to_bundle, MANIFEST_ENTRY_PATH};
use qlens_kb::{
    build_release_bundle, build_typed_extension_bundle_with_kinds, kb_info, kb_verify,
    BundleBuildOptions, Kb, TrustPolicy,
};
#[cfg(feature = "signing")]
use qlens_trust::{
    compute_external_mu, compute_pq_key_id, parse_spki_pem_or_der, verify_pq_signature,
    PqAlgorithm, PqSignature, PqTrust, PqTrustedKey,
};
use regex::Regex;
use sha2::{Digest as _, Sha256};
#[cfg(feature = "signing")]
use tar::Archive;

#[derive(Parser)]
#[command(
    name = "xtask",
    about = "QLens Knowledge Base and release signing tasks"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the inventory and source schemas and build a deterministic KB tarball bundle.
    #[command(name = "kb-bundle")]
    Bundle {
        /// Path to the KB source directory.
        #[arg(long, default_value = ".")]
        kb_dir: PathBuf,
        /// Output path for the deterministic tar archive.
        #[arg(long, default_value = "target/qlens-kb.tar")]
        out: PathBuf,
        /// Optional release version override.
        #[arg(long)]
        version: Option<String>,
        /// Optional RFC 3339 timestamp override.
        #[arg(long)]
        created: Option<String>,
        /// Verify this base and encode a dependent layer with typed additions.
        #[arg(long)]
        base: Option<PathBuf>,
        /// Accept an unsigned development base during a local rehearsal.
        #[arg(long, requires = "base")]
        allow_unsigned: bool,
    },
    /// Validate typed extension sources against a base archive and optionally write an extension bundle.
    #[command(name = "kb-extension")]
    Extension {
        /// Path to the typed extension source directory.
        #[arg(long, default_value = ".")]
        kb_dir: PathBuf,
        /// Base KB archive to validate against.
        #[arg(long)]
        base: PathBuf,
        /// Output path for the deterministic extension tar archive.
        #[arg(long, required_unless_present = "check", conflicts_with = "check")]
        out: Option<PathBuf>,
        /// Accept an unsigned development base during a local rehearsal.
        #[arg(long)]
        allow_unsigned: bool,
        /// Validate without writing an output archive.
        #[arg(long)]
        check: bool,
    },
    /// Check a pinned layer for changes to public capabilities.
    #[command(name = "kb-compare")]
    Compare {
        /// Independent base archive.
        #[arg(long)]
        base: PathBuf,
        /// Local KB extension archive.
        #[arg(long)]
        extension: PathBuf,
        /// Approved SHA-256 transport digest of the KB extension.
        #[arg(long)]
        digest: String,
        /// Approved publisher namespace.
        #[arg(long)]
        namespace: String,
        /// Accept unsigned development inputs.
        #[arg(long)]
        allow_unsigned: bool,
        /// Write normalized effective documents into a new output directory.
        #[arg(long)]
        export: Option<PathBuf>,
        /// Include a canonical normalized standalone `manifest.json` in the exported directory.
        #[arg(long, requires = "export")]
        export_manifest: bool,
    },
    /// Verify an unsigned/signed KB bundle archive against schemas, SHA-256 digests, Sigstore, and ML-DSA-87.
    #[command(name = "kb-verify")]
    Verify {
        /// Bundle archive path to verify.
        bundle: PathBuf,
        /// Allow unsigned bundles.
        #[arg(long)]
        allow_unsigned: bool,
    },
    /// Check formatting or write all nine generated Draft 2020-12 KB JSON Schemas.
    #[command(name = "kb-schema")]
    Schema {
        /// Output directory holding `*.schema.json` files (defaults to `crates/qlens-kb/schema`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Check committed schema files without writing; exit non-zero on drift (default).
        #[arg(long, conflicts_with = "write")]
        check: bool,
        /// Overwrite schema files with generated output.
        #[arg(long, conflicts_with = "check")]
        write: bool,
    },
    /// Inspect a KB source directory and print summary counts.
    #[command(name = "kb-info")]
    Info {
        /// Path to the KB source directory.
        #[arg(default_value = ".")]
        kb_dir: PathBuf,
    },
    /// Format or verify canonical layout and key order of KB model YAML files.
    #[command(name = "kb-fmt")]
    Fmt {
        /// Path to the KB source directory containing `models/**/*.yaml`.
        #[arg(long, default_value = ".")]
        kb_dir: PathBuf,
        /// Check formatting without modifying files; exit non-zero on diffs.
        #[arg(long)]
        check: bool,
    },
    /// Validate and pin model `tests[]` citations against a read-only local source cache or git objects.
    #[command(name = "kb-pin")]
    Pin {
        /// Path to the KB source directory containing `models/**/*.yaml`.
        #[arg(long, default_value = ".")]
        kb_dir: PathBuf,
        /// Read-only local source cache directory (falls back to `QLENS_KB_PIN_CACHE`).
        #[arg(long)]
        cache: Option<PathBuf>,
        /// Optional extra local git repository directory searched read-only (repeatable).
        #[arg(long = "repo-dir")]
        repo_dirs: Vec<PathBuf>,
        /// Rewrite verified `source_sha256`, normalized `span`, and legacy digest `notes` in place.
        #[arg(long)]
        write: bool,
    },
    /// Compute the 64-byte FIPS 204 external-µ digest for KMS ML-DSA-87 signing.
    #[cfg(feature = "signing")]
    #[command(name = "pq-compute-mu")]
    PqComputeMu {
        /// Artifact payload file path (or KB `.tar` archive when `--extract-kb-manifest` is passed).
        #[arg(long)]
        payload: PathBuf,
        /// Extract `manifest.json` from `--payload` as a KB tar bundle before computing external-µ.
        #[arg(long)]
        extract_kb_manifest: bool,
        /// Domain-separation context string (`qlens-kb-v1`, `qlens-release-v1`, `qlens-summaries-v1`).
        #[arg(long)]
        context: String,
        /// Path to an SPKI DER or PEM public key file.
        #[arg(long)]
        public_key: PathBuf,
        /// Output file path for the 64-byte raw external-µ bytes.
        #[arg(long)]
        out: PathBuf,
    },
    /// Wrap and verify a KMS external-µ ML-DSA-87 signature into a detached co-signature JSON document (`PqSignature`).
    #[cfg(feature = "signing")]
    #[command(name = "pq-sign")]
    PqSign {
        /// Artifact payload file path (or KB `.tar` archive when `--extract-kb-manifest` is passed).
        #[arg(long)]
        payload: PathBuf,
        /// Extract `manifest.json` from `--payload` as a KB tar bundle before verifying.
        #[arg(long)]
        extract_kb_manifest: bool,
        /// Domain-separation context string (`qlens-kb-v1`, `qlens-release-v1`, `qlens-summaries-v1`).
        #[arg(long)]
        context: String,
        /// Path to raw 4627-byte KMS signature output, verified against `--public-key` before writing.
        #[arg(long)]
        raw_sig: PathBuf,
        /// Path to SPKI DER/PEM public key used with `--raw-sig`.
        #[arg(long)]
        public_key: PathBuf,
        /// Output file path for the detached JSON signature document.
        #[arg(long)]
        out: PathBuf,
    },
    /// Attach `signatures/bundle.sigstore.json` and `signatures/manifest.ml-dsa-87.json` into a KB tar bundle.
    #[cfg(feature = "signing")]
    #[command(name = "kb-attach-signatures")]
    KbAttachSignatures {
        /// Input KB tar bundle path.
        #[arg(long)]
        bundle: PathBuf,
        /// Output signed KB tar bundle path.
        #[arg(long)]
        out: PathBuf,
        /// Optional Sigstore bundle JSON file path (`signatures/bundle.sigstore.json`).
        #[arg(long)]
        sigstore_bundle: Option<PathBuf>,
        /// Optional ML-DSA-87 co-signature JSON file path (`signatures/manifest.ml-dsa-87.json`).
        #[arg(long)]
        pq_sig: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Command::Bundle {
            kb_dir,
            out,
            version,
            created,
            base,
            allow_unsigned,
        } => run_bundle(
            &kb_dir,
            &out,
            version,
            created,
            base.as_deref(),
            allow_unsigned,
        ),
        Command::Extension {
            kb_dir,
            base,
            out,
            allow_unsigned,
            check,
        } => run_extension(&kb_dir, &base, out.as_deref(), allow_unsigned, check),
        Command::Compare {
            base,
            extension,
            digest,
            namespace,
            allow_unsigned,
            export,
            export_manifest,
        } => {
            let trust = if allow_unsigned {
                TrustPolicy::allow_unsigned_dev()
            } else {
                match TrustPolicy::from_env() {
                    Ok(policy) => policy,
                    Err(err) => {
                        eprintln!("xtask error: {err}");
                        process::exit(1);
                    }
                }
            };
            let digest = qlens_core::Digest::parse(&digest).unwrap_or_else(|err| {
                eprintln!("xtask error: invalid digest: {err}");
                process::exit(1);
            });
            let namespace =
                qlens_kb::ext::ExtensionNamespace::parse(&namespace).unwrap_or_else(|err| {
                    eprintln!("xtask error: invalid namespace: {err}");
                    process::exit(1);
                });
            let ext = qlens_kb::ext::Extension::new(extension, digest, namespace, trust);
            run_compare(&base, &ext, export.as_deref(), export_manifest)
        }
        Command::Verify {
            bundle,
            allow_unsigned,
        } => run_verify(&bundle, allow_unsigned),
        Command::Schema {
            out_dir,
            check,
            write,
        } => run_schema(out_dir.as_deref(), check, write),
        Command::Info { kb_dir } => run_info(&kb_dir),
        Command::Fmt { kb_dir, check } => run_fmt(&kb_dir, check),
        Command::Pin {
            kb_dir,
            cache,
            repo_dirs,
            write,
        } => run_pin(&kb_dir, cache.as_deref(), &repo_dirs, write),
        #[cfg(feature = "signing")]
        Command::PqComputeMu {
            payload,
            extract_kb_manifest,
            context,
            public_key,
            out,
        } => run_pq_compute_mu(&payload, extract_kb_manifest, &context, &public_key, &out),
        #[cfg(feature = "signing")]
        Command::PqSign {
            payload,
            extract_kb_manifest,
            context,
            raw_sig,
            public_key,
            out,
        } => run_pq_sign(
            &payload,
            extract_kb_manifest,
            &context,
            &raw_sig,
            &public_key,
            &out,
        ),
        #[cfg(feature = "signing")]
        Command::KbAttachSignatures {
            bundle,
            out,
            sigstore_bundle,
            pq_sig,
        } => run_kb_attach_signatures(&bundle, &out, sigstore_bundle.as_deref(), pq_sig.as_deref()),
    };
    if let Err(err) = res {
        eprintln!("xtask error: {err}");
        process::exit(1);
    }
}

/// Validates typed extension sources against `base` and emits a canonical extension bundle unless `--check` is set.
fn run_extension(
    kb_dir: &Path,
    base: &Path,
    out: Option<&Path>,
    allow_unsigned: bool,
    check: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let opts = BundleBuildOptions::default();
    let trust = if allow_unsigned {
        TrustPolicy::allow_unsigned_dev()
    } else {
        TrustPolicy::from_env()?
    };
    if check {
        let scratch = tempfile::tempdir()?;
        let temp_out = scratch.path().join("extension.tar");
        let manifest =
            build_typed_extension_bundle_with_kinds(kb_dir, &temp_out, &opts, base, &trust, &[])?;
        println!(
            "Checked typed KB extension {} (version={}, files={}, digest={})",
            kb_dir.display(),
            manifest.kb_version,
            manifest.files.len(),
            manifest.content_digest
        );
        return Ok(());
    }
    let out_path = out.ok_or("missing --out path")?;
    let manifest =
        build_typed_extension_bundle_with_kinds(kb_dir, out_path, &opts, base, &trust, &[])?;
    println!(
        "Built typed KB extension {} (version={}, files={}, digest={})",
        out_path.display(),
        manifest.kb_version,
        manifest.files.len(),
        manifest.content_digest
    );
    Ok(())
}

fn run_bundle(
    kb_dir: &Path,
    out: &Path,
    version: Option<String>,
    created: Option<String>,
    base: Option<&Path>,
    allow_unsigned: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let opts = BundleBuildOptions {
        kb_version: version,
        created,
    };
    let trust = if allow_unsigned {
        TrustPolicy::allow_unsigned_dev()
    } else {
        TrustPolicy::from_env()?
    };
    let manifest = build_release_bundle(kb_dir, out, &opts, base.map(|p| (p, &trust)))?;
    println!(
        "Built KB bundle {} (version={}, files={}, digest={})",
        out.display(),
        manifest.kb_version,
        manifest.files.len(),
        manifest.content_digest
    );
    Ok(())
}

fn run_compare(
    base: &Path,
    ext: &qlens_kb::ext::Extension,
    export: Option<&Path>,
    export_manifest: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let layers = std::slice::from_ref(ext);
    let differences = qlens_kb::extension::compat::compare_ordered(base, &ext.trust, layers)?;
    println!("{}", serde_json::to_string(&differences)?);
    if !differences.is_empty() {
        return Err("KB extension fails capability preservation".into());
    }
    if let Some(directory) = export {
        let entries = if export_manifest {
            qlens_kb::extension::compat::export_ordered_with_manifest(base, &ext.trust, layers)?
        } else {
            qlens_kb::extension::compat::export_ordered(base, &ext.trust, layers)?
        };
        let parent = directory
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if directory.try_exists()? || directory.is_symlink() {
            return Err("export requires a new directory".into());
        }
        let stage = tempfile::tempdir_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700))?;
        }
        for (name, bytes) in entries {
            let target = stage.path().join(name);
            fs::create_dir_all(target.parent().ok_or("missing parent")?)?;
            fs::write(target, bytes)?;
        }
        fs::rename(stage.path(), directory)?;
    }
    Ok(())
}

fn run_verify(bundle: &Path, allow_unsigned: bool) -> Result<(), Box<dyn std::error::Error>> {
    let trust = if allow_unsigned {
        TrustPolicy::allow_unsigned_dev()
    } else {
        TrustPolicy::from_env()?
    };
    let verification = kb_verify(bundle, &trust)?;
    println!(
        "Verified KB bundle {} (version={}, signed={}, digest={})",
        bundle.display(),
        verification.manifest.kb_version,
        verification.signed,
        verification.manifest.content_digest
    );
    Ok(())
}

/// Checks or writes all nine generated Draft 2020-12 KB JSON Schemas.
#[cfg(feature = "schema")]
fn run_schema(
    out_dir: Option<&Path>,
    _check: bool,
    write: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let default_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/schema");
    let target_dir = out_dir.unwrap_or(&default_dir);
    let mut drifted = Vec::new();
    for (filename, generated) in qlens_kb::schema_gen::generate_all_schemas() {
        let path = target_dir.join(filename);
        if write {
            fs::create_dir_all(target_dir)?;
            fs::write(&path, &generated)?;
            println!("Wrote {}", path.display());
            continue;
        }
        let committed = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read schema {}: {err}", path.display()))?;
        if committed != generated {
            drifted.push(filename);
        }
    }
    if !drifted.is_empty() {
        return Err(format!(
            "KB schema drift detected in: {}; re-run with --write",
            drifted.join(", ")
        )
        .into());
    }
    if !write {
        println!("All KB schemas in {} are up to date", target_dir.display());
    }
    Ok(())
}

/// Reports a clear error when `kb-schema` is invoked without compiling `--features schema`.
#[cfg(not(feature = "schema"))]
fn run_schema(
    _out_dir: Option<&Path>,
    _check: bool,
    _write: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    Err("kb-schema requires building xtask with `--features schema`".into())
}

fn run_info(kb_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let kb = Kb::load_dir(kb_dir)?;
    let info = kb_info(&kb);
    println!(
        "KB v{} schema={} digest={} algorithms={} curves={} aliases={} models={} oids={} policies={}",
        info.version,
        info.schema_version,
        info.digest.to_canonical_string(),
        info.algorithm_count,
        info.curve_count,
        info.alias_count,
        info.api_model_count,
        info.oid_count,
        info.policy_pack_count
    );
    Ok(())
}

#[cfg(feature = "signing")]
fn load_payload_bytes(
    payload_path: &Path,
    extract_kb_manifest: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !extract_kb_manifest {
        return Ok(fs::read(payload_path)?);
    }
    let file = File::open(payload_path)?;
    let mut archive = Archive::new(file);
    for item in archive.entries()? {
        let mut entry = item?;
        let path = entry.path()?;
        if path.as_ref() == Path::new(MANIFEST_ENTRY_PATH) {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            return Ok(buf);
        }
    }
    Err(format!(
        "KB bundle {} is missing {}",
        payload_path.display(),
        MANIFEST_ENTRY_PATH
    )
    .into())
}

#[cfg(feature = "signing")]
fn load_spki_der(public_key_path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let raw = fs::read(public_key_path)?;
    if let Ok(text) = std::str::from_utf8(&raw) {
        if let Ok(der) = parse_spki_pem_or_der(text) {
            return Ok(der);
        }
    }
    Ok(raw)
}

#[cfg(feature = "signing")]
fn run_pq_compute_mu(
    payload_path: &Path,
    extract_kb_manifest: bool,
    context: &str,
    public_key_path: &Path,
    out_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload = load_payload_bytes(payload_path, extract_kb_manifest)?;
    let spki_der = load_spki_der(public_key_path)?;
    let key_id = compute_pq_key_id(&spki_der);
    let mu = compute_external_mu(&spki_der, context.as_bytes(), &payload)?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out_path, mu)?;
    println!(
        "Computed FIPS 204 external-mu for {} (context={}, key_id={}, mu={})",
        payload_path.display(),
        context,
        key_id,
        HEXLOWER.encode(&mu)
    );
    Ok(())
}

#[cfg(feature = "signing")]
fn run_pq_sign(
    payload_path: &Path,
    extract_kb_manifest: bool,
    context: &str,
    raw_sig_path: &Path,
    public_key_path: &Path,
    out_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload = load_payload_bytes(payload_path, extract_kb_manifest)?;
    let raw_sig_bytes = fs::read(raw_sig_path)?;
    let spki_der = load_spki_der(public_key_path)?;
    let key_id = compute_pq_key_id(&spki_der);
    let pq_sig = PqSignature {
        alg: PqAlgorithm::MlDsa87,
        key_id,
        context: context.to_owned(),
        signature: BASE64_STANDARD.encode(&raw_sig_bytes),
    };
    // Check the KMS output against the same public key before writing it, so a wrong key,
    // context or mu never produces a published signature document.
    let signer_trust = PqTrust {
        trusted_keys: vec![PqTrustedKey::from_spki_der(PqAlgorithm::MlDsa87, spki_der)],
        ..PqTrust::strict_default()
    };
    verify_pq_signature(&pq_sig, &payload, context, &signer_trust)?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json_bytes = pq_sig.to_json_vec()?;
    fs::write(out_path, json_bytes)?;
    println!(
        "Wrote ML-DSA-87 co-signature {} (key_id={}, context={})",
        out_path.display(),
        pq_sig.key_id,
        pq_sig.context
    );
    Ok(())
}

#[cfg(feature = "signing")]
fn run_kb_attach_signatures(
    bundle_path: &Path,
    out_path: &Path,
    sigstore_bundle_path: Option<&Path>,
    pq_sig_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let sigstore_bytes = sigstore_bundle_path.map(fs::read).transpose()?;
    let pq_sig = match pq_sig_path {
        Some(p) => {
            let bytes = fs::read(p)?;
            Some(PqSignature::from_json_slice(&bytes)?)
        }
        None => None,
    };
    attach_signatures_to_bundle(
        bundle_path,
        out_path,
        sigstore_bytes.as_deref(),
        pq_sig.as_ref(),
    )?;
    println!("Attached signatures to KB bundle {}", out_path.display());
    Ok(())
}

/// Summary of a `kb-pin` verification or backfill run.
#[derive(Debug, Default, PartialEq, Eq)]
struct PinReport {
    /// Total `tests[]` entries inspected.
    total: usize,
    /// Entries whose source bytes were resolved and matched all digest checks.
    source_verified: usize,
    /// Entries that passed every check (resolved source, valid digest, valid span, valid metadata).
    fully_valid: usize,
    /// Entries updated in place when `--write` was enabled.
    updated: usize,
    /// Legacy `notes` entries removed after verified `source_sha256` and `span` confirmation.
    notes_removed: usize,
    /// Entries whose source file could not be resolved from the local cache or git objects.
    missing_source: usize,
    /// Resolved entries that have no `span`.
    missing_span: usize,
    /// Resolved entries whose `span` is malformed or outside the file bounds.
    invalid_span: usize,
    /// Entries with an invalid `repo`, `commit`, or `path`.
    invalid_metadata: usize,
    /// Entries whose existing `source_sha256` or embedded `notes` digest disagreed with file bytes.
    digest_mismatch: usize,
    /// Per-entry diagnostic lines emitted for every unresolved or failing citation.
    issues: Vec<String>,
}

impl PinReport {
    /// Returns `true` when any entry failed validation or could not be fully verified.
    fn has_errors(&self) -> bool {
        self.missing_source > 0
            || self.missing_span > 0
            || self.invalid_span > 0
            || self.invalid_metadata > 0
            || self.digest_mismatch > 0
    }
}

/// Parsed citation fields from a single `tests[]` entry inside a model YAML document.
#[derive(Debug, Clone)]
struct PinEntry {
    /// Owning model identifier.
    model: String,
    /// Zero-based index within the model's `tests` sequence.
    index: usize,
    /// Upstream repository URL.
    repo: String,
    /// Commit SHA string.
    commit: String,
    /// Repository-relative POSIX path.
    path: String,
    /// Optional line span string.
    span: Option<String>,
    /// Optional pinned `source_sha256` digest string.
    source_sha256: Option<String>,
    /// Optional legacy `notes` text.
    notes: Option<String>,
}

/// Minimal text mutation planned for one verified `tests[]` entry.
#[derive(Debug, Clone)]
struct TestEdit {
    /// Expected model identifier for cross-checking before editing.
    model: String,
    /// Expected zero-based test index inside `model`.
    index: usize,
    /// Expected repository URL for cross-checking before editing.
    repo: String,
    /// Expected commit SHA for cross-checking before editing.
    commit: String,
    /// Expected repository-relative path for cross-checking before editing.
    path: String,
    /// Verified `sha256:<64-hex>` digest to insert or retain.
    source_sha256: String,
    /// Normalized `L<start>-L<end>` span when the entry already had a valid span.
    normalized_span: Option<String>,
    /// Whether to remove a legacy `notes` line whose embedded SHA-256 was verified.
    remove_notes: bool,
}

/// Read-only index over a local source cache directory and optional git repositories.
struct PinCache {
    /// Root cache directory path.
    root: PathBuf,
    /// Commit SHA mapped to local checkout directories at `<cache>/<dir>/<commit>`.
    commit_dirs: BTreeMap<String, Vec<PathBuf>>,
    /// Local bare or working git directories searched read-only via `git cat-file`.
    git_dirs: Vec<PathBuf>,
}

impl PinCache {
    /// Builds a read-only index over `cache_dir` and any extra `repo_dirs`.
    fn open(cache_dir: &Path, repo_dirs: &[PathBuf]) -> Result<Self, Box<dyn std::error::Error>> {
        if !cache_dir.is_dir() {
            return Err(format!(
                "source cache directory does not exist: {}",
                cache_dir.display()
            )
            .into());
        }
        let mut commit_dirs: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        let mut git_dirs: Vec<PathBuf> = Vec::new();
        for extra in repo_dirs {
            if !extra.is_dir() {
                return Err(
                    format!("git repository directory not found: {}", extra.display()).into(),
                );
            }
            push_git_dir(&mut git_dirs, extra);
        }

        let mut top_entries: Vec<PathBuf> = fs::read_dir(cache_dir)?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|entry| entry.path())
            .collect();
        top_entries.sort();

        for top in top_entries {
            let meta = fs::symlink_metadata(&top)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if is_git_dir(&top) {
                push_unique_path(&mut git_dirs, top.clone());
            }
            let dot_git = top.join(".git");
            if is_git_dir(&dot_git) {
                push_unique_path(&mut git_dirs, dot_git);
            }
            let history_git = top.join("history.git");
            if is_git_dir(&history_git) {
                push_unique_path(&mut git_dirs, history_git);
            }
            let mut sub_entries: Vec<PathBuf> = fs::read_dir(&top)?
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .map(|entry| entry.path())
                .collect();
            sub_entries.sort();
            for sub in sub_entries {
                let Some(name) = sub.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !validate_commit(name) {
                    continue;
                }
                let sub_meta = fs::symlink_metadata(&sub)?;
                if sub_meta.file_type().is_symlink() || !sub_meta.is_dir() {
                    continue;
                }
                commit_dirs.entry(name.to_owned()).or_default().push(sub);
            }
        }

        Ok(Self {
            root: cache_dir.to_path_buf(),
            commit_dirs,
            git_dirs,
        })
    }

    /// Resolves exact bytes for `(repo_name, commit, rel_path)` without mutating the cache.
    fn resolve_source(
        &self,
        repo_name: &str,
        commit: &str,
        rel_path: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let direct = self.root.join(repo_name).join(commit);
        if direct.is_dir() {
            if let Some(bytes) = read_file_within(&direct, rel_path)? {
                return Ok(Some(bytes));
            }
        }
        if let Some(dirs) = self.commit_dirs.get(commit) {
            for dir in dirs {
                if dir == &direct {
                    continue;
                }
                if let Some(bytes) = read_file_within(dir, rel_path)? {
                    return Ok(Some(bytes));
                }
            }
        }
        let repo_lower = repo_name.to_ascii_lowercase();
        let (preferred, fallback): (Vec<&PathBuf>, Vec<&PathBuf>) =
            self.git_dirs.iter().partition(|path| {
                path.to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(&repo_lower)
            });
        for git_dir in preferred.into_iter().chain(fallback) {
            if let Some(bytes) = read_git_blob(git_dir, commit, rel_path)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }
}

/// Pushes a git directory (or its `.git` subdirectory) if present and not already listed.
fn push_git_dir(out: &mut Vec<PathBuf>, candidate: &Path) {
    if is_git_dir(candidate) {
        push_unique_path(out, candidate.to_path_buf());
    } else {
        let nested = candidate.join(".git");
        if is_git_dir(&nested) {
            push_unique_path(out, nested);
        }
    }
}

/// Inserts `path` into `out` when not already present.
fn push_unique_path(out: &mut Vec<PathBuf>, path: PathBuf) {
    if !out.iter().any(|existing| existing == &path) {
        out.push(path);
    }
}

/// Returns `true` when `dir` looks like a bare or `.git` object directory.
fn is_git_dir(dir: &Path) -> bool {
    dir.is_dir() && dir.join("HEAD").is_file() && dir.join("objects").is_dir()
}

/// Reads `rel_path` inside `commit_dir`, refusing symlinks or paths escaping `commit_dir`.
fn read_file_within(commit_dir: &Path, rel_path: &str) -> Result<Option<Vec<u8>>, String> {
    let candidate = commit_dir.join(rel_path);
    let Ok(meta) = fs::symlink_metadata(&candidate) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    let root_canon = fs::canonicalize(commit_dir)
        .map_err(|err| format!("canonicalize {}: {err}", commit_dir.display()))?;
    let file_canon = fs::canonicalize(&candidate)
        .map_err(|err| format!("canonicalize {}: {err}", candidate.display()))?;
    if !file_canon.starts_with(&root_canon) {
        return Err(format!("path escapes cache directory: {rel_path}"));
    }
    let bytes =
        fs::read(&file_canon).map_err(|err| format!("read {}: {err}", file_canon.display()))?;
    Ok(Some(bytes))
}

/// Reads a blob at `commit:rel_path` from `git_dir` using read-only `git cat-file blob`.
fn read_git_blob(git_dir: &Path, commit: &str, rel_path: &str) -> Result<Option<Vec<u8>>, String> {
    let spec = format!("{commit}:{rel_path}");
    let output = ProcessCommand::new("git")
        .arg("--git-dir")
        .arg(git_dir)
        .arg("cat-file")
        .arg("blob")
        .arg(&spec)
        .output()
        .map_err(|err| format!("invoke git cat-file on {}: {err}", git_dir.display()))?;
    if output.status.success() {
        Ok(Some(output.stdout))
    } else {
        Ok(None)
    }
}

/// Validates a GitHub repository URL and returns its repository name segment.
fn validate_repo_url(repo: &str) -> Option<&str> {
    let rest = repo.strip_prefix("https://github.com/")?;
    let (owner, name) = rest.split_once('/')?;
    if name.contains('/') || !is_github_segment(owner) || !is_github_segment(name) {
        return None;
    }
    Some(name)
}

/// Returns `true` when `segment` matches `[A-Za-z0-9_.-]+`.
fn is_github_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Returns `true` when `commit` is exactly 40 lowercase hexadecimal characters.
fn validate_commit(commit: &str) -> bool {
    commit.len() == 40
        && commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `true` when `rel_path` is a normalized relative POSIX file path.
fn validate_rel_path(rel_path: &str) -> bool {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
        || rel_path.contains("//")
    {
        return false;
    }
    Path::new(rel_path)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
}

/// Computes the canonical `sha256:<64-hex>` digest of `bytes`.
fn compute_sha256_digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    format!("sha256:{}", HEXLOWER.encode(&hash))
}

/// Counts 1-based lines in `bytes`.
fn count_lines(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count();
    newlines + usize::from(!bytes.ends_with(b"\n"))
}

/// Normalizes a line span to `L<start>-L<end>` and checks it against `line_count`.
fn normalize_span(raw: &str, line_count: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if line_count == 0 {
        return Err(format!(
            "source file is empty; cannot validate span {trimmed:?}"
        ));
    }
    let (start_str, end_str) = if let Some((s, e)) = trimmed
        .split_once('-')
        .or_else(|| trimmed.split_once('\u{2013}'))
        .or_else(|| trimmed.split_once(':'))
    {
        (s.trim(), e.trim())
    } else {
        (trimmed, trimmed)
    };
    let start = parse_positive_line_number(start_str)
        .ok_or_else(|| format!("invalid span syntax {trimmed:?}"))?;
    let end = parse_positive_line_number(end_str)
        .ok_or_else(|| format!("invalid span syntax {trimmed:?}"))?;
    if start > end {
        return Err(format!(
            "span start {start} exceeds end {end} in {trimmed:?}"
        ));
    }
    if end > line_count {
        return Err(format!(
            "span {trimmed:?} exceeds file length ({line_count} lines)"
        ));
    }
    Ok(format!("L{start}-L{end}"))
}

/// Parses a positive 1-based line number with an optional leading `L` (no leading zeros).
fn parse_positive_line_number(token: &str) -> Option<usize> {
    let digits = token.strip_prefix('L').unwrap_or(token);
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok().filter(|&n| n >= 1)
}

/// Extracts the first word-bounded 64-hex SHA-256 digest from legacy `notes`, in lowercase.
fn extract_note_sha256(notes: &str, pattern: &Regex) -> Option<String> {
    pattern
        .captures(notes)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_ascii_lowercase())
}

/// Formats or checks canonical list shape and key ordering for KB model YAML files.
fn run_fmt(kb_dir: &Path, check: bool) -> Result<(), Box<dyn std::error::Error>> {
    let files = qlens_kb::kb_fmt::collect_model_yaml_files(kb_dir, true)?;
    let mut unformatted = 0usize;
    let mut updated = 0usize;

    for file in &files {
        let rel = file
            .strip_prefix(kb_dir)
            .unwrap_or(file)
            .to_string_lossy()
            .into_owned();
        let original = fs::read_to_string(file)
            .map_err(|err| format!("failed to read `{rel}` as UTF-8: {err}"))?;
        let result = qlens_kb::kb_fmt::format_model_yaml(&rel, &original)?;
        if !result.is_formatted() {
            if check {
                unformatted += 1;
                eprintln!("{rel}: {}", result.reasons.join("; "));
            } else {
                let parent = file.parent().unwrap_or_else(|| Path::new("."));
                let mut temp = tempfile::NamedTempFile::new_in(parent)?;
                temp.write_all(result.formatted.as_bytes())?;
                temp.flush()?;
                temp.persist(file)?;
                updated += 1;
                println!("Formatted {rel}");
            }
        }
    }

    if check {
        if unformatted > 0 {
            return Err(format!(
                "kb-fmt --check failed: {unformatted} of {} model file(s) not formatted",
                files.len()
            )
            .into());
        }
        println!("kb-fmt --check: {} model file(s) formatted", files.len());
    } else {
        println!(
            "kb-fmt: formatted {updated} of {} model file(s)",
            files.len()
        );
    }
    Ok(())
}

/// Collects regular `*.yaml` files under `<kb_dir>/models` in deterministic sorted order.
fn collect_model_yaml_files(kb_dir: &Path) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    Ok(qlens_kb::kb_fmt::collect_model_yaml_files(kb_dir, false)?)
}

/// Parses all `tests[]` entries from a strict model YAML file (single object or sequence).
fn parse_model_tests(
    path: &str,
    yaml_text: &str,
) -> Result<Vec<PinEntry>, Box<dyn std::error::Error>> {
    let value = qlens_kb::yaml_strict::parse_strict_yaml_json(path, yaml_text, false)?;
    let models: Vec<&serde_json::Map<String, serde_json::Value>> = match &value {
        serde_json::Value::Object(map) => vec![map],
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(serde_json::Value::as_object)
            .collect(),
        _ => return Err("expected a model mapping or sequence of model mappings".into()),
    };
    let mut out = Vec::new();
    for map in models {
        let model_id = map
            .get("model")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<unknown>")
            .to_owned();
        let Some(tests_val) = map.get("tests") else {
            continue;
        };
        let Some(tests) = tests_val.as_array() else {
            return Err(format!("model {model_id}: `tests` must be a sequence").into());
        };
        for (index, item) in tests.iter().enumerate() {
            let Some(test_map) = item.as_object() else {
                return Err(format!("model {model_id}: tests[{index}] must be a mapping").into());
            };
            let field_str = |key: &str| -> Option<String> {
                test_map
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
            };
            out.push(PinEntry {
                model: model_id.clone(),
                index,
                repo: field_str("repo").unwrap_or_default(),
                commit: field_str("commit").unwrap_or_default(),
                path: field_str("path").unwrap_or_default(),
                span: field_str("span"),
                source_sha256: field_str("source_sha256"),
                notes: field_str("notes"),
            });
        }
    }
    Ok(out)
}

/// Counts leading ASCII spaces on `line`.
fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

/// Strips matching surrounding single or double YAML quotes from a scalar token.
fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 {
        if let Some(inner) = trimmed
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
        {
            return inner.replace("''", "'");
        }
        if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return inner.replace("\\\"", "\"").replace("\\\\", "\\");
        }
    }
    trimmed.to_owned()
}

/// Splits a YAML mapping line into `(indent, key, raw_value)` when formatted as `key: value`.
fn parse_mapping_line(line: &str) -> Option<(usize, &str, &str)> {
    let indent = leading_spaces(line);
    let rest = &line[indent..];
    if rest.is_empty() || rest.starts_with('#') || rest.starts_with("- ") {
        return None;
    }
    let (key, after) = rest.split_once(':')?;
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    Some((indent, key.trim(), after.trim()))
}

/// Line-range span of a single `tests[]` item inside a YAML file.
struct LocatedTestItem {
    /// Owning model identifier.
    model: String,
    /// Zero-based test index within `model`.
    index: usize,
    /// Inclusive start line index in the split line vector.
    start: usize,
    /// Exclusive end line index in the split line vector.
    end: usize,
    /// Indentation of child keys inside this item block.
    field_indent: usize,
}

/// Locates every `tests[]` item range inside `lines` without disturbing comments.
fn locate_test_items(lines: &[String]) -> Vec<LocatedTestItem> {
    let model_indent = lines
        .iter()
        .find(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .map_or(0, |line| {
            if line.trim_start().starts_with("- ") {
                2
            } else {
                0
            }
        });

    let mut items = Vec::new();
    let mut current_model = String::from("<unknown>");
    let mut i = 0usize;

    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if model_indent == 2 && indent == 0 {
            if let Some(after_dash) = line.strip_prefix("- ") {
                if let Some(raw_model) = after_dash.strip_prefix("model:") {
                    current_model = unquote_yaml_scalar(raw_model);
                }
            }
        } else if indent == model_indent {
            if let Some((_, key, val)) = parse_mapping_line(line) {
                if key == "model" {
                    current_model = unquote_yaml_scalar(val);
                } else if key == "tests" && val.is_empty() {
                    i += 1;
                    // Advance to the first test item to discover list indentation.
                    while i < lines.len() {
                        let next_trim = lines[i].trim();
                        if !next_trim.is_empty() && !next_trim.starts_with('#') {
                            break;
                        }
                        i += 1;
                    }
                    if i >= lines.len() {
                        break;
                    }
                    let item_indent = leading_spaces(&lines[i]);
                    let item_prefix = format!("{}- ", " ".repeat(item_indent));
                    if !lines[i].starts_with(&item_prefix) || item_indent < model_indent {
                        continue;
                    }
                    let mut test_idx = 0usize;
                    while i < lines.len() {
                        let cur = &lines[i];
                        let cur_trim = cur.trim();
                        if cur_trim.is_empty() || cur_trim.starts_with('#') {
                            i += 1;
                            continue;
                        }
                        let cur_indent = leading_spaces(cur);
                        if cur_indent < item_indent || !cur.starts_with(&item_prefix) {
                            break;
                        }
                        let start = i;
                        let field_indent = item_indent + 2;
                        i += 1;
                        while i < lines.len() {
                            let body = &lines[i];
                            let body_trim = body.trim();
                            if body_trim.is_empty() || body_trim.starts_with('#') {
                                i += 1;
                                continue;
                            }
                            let body_indent = leading_spaces(body);
                            if body_indent < field_indent
                                || (body_indent == item_indent && body.starts_with(&item_prefix))
                            {
                                break;
                            }
                            i += 1;
                        }
                        let mut end = i;
                        while end > start + 1 {
                            let tail_trim = lines[end - 1].trim();
                            if tail_trim.is_empty() || tail_trim.starts_with('#') {
                                end -= 1;
                            } else {
                                break;
                            }
                        }
                        items.push(LocatedTestItem {
                            model: current_model.clone(),
                            index: test_idx,
                            start,
                            end,
                            field_indent,
                        });
                        test_idx += 1;
                    }
                    continue;
                }
            }
        }
        i += 1;
    }

    items
}

/// Extracts `(line_index, value)` for a field inside a located test item block.
fn find_item_field(
    lines: &[String],
    item: &LocatedTestItem,
    name: &str,
) -> Option<(usize, String)> {
    let prefix = format!("{name}:");
    for (offset, line) in lines[item.start..item.end].iter().enumerate() {
        let line_idx = item.start + offset;
        let candidate = if offset == 0 {
            let item_indent = item.field_indent.saturating_sub(2);
            line.get(item_indent + 2..)?
        } else if leading_spaces(line) == item.field_indent {
            &line[item.field_indent..]
        } else {
            continue;
        };
        if let Some(after) = candidate.strip_prefix(&prefix) {
            if after.is_empty() || after.starts_with(' ') {
                return Some((line_idx, unquote_yaml_scalar(after)));
            }
        }
    }
    None
}

/// Applies minimal comment-preserving edits to `tests[]` entries in `yaml_text`.
///
/// Returns `(updated_text, updated_entries, notes_removed)`.
fn apply_test_edits(yaml_text: &str, edits: &[TestEdit]) -> Result<(String, usize, usize), String> {
    if edits.is_empty() {
        return Ok((yaml_text.to_owned(), 0, 0));
    }
    let has_trailing_newline = yaml_text.ends_with('\n');
    let line_ending = if yaml_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut lines: Vec<String> = yaml_text.lines().map(ToOwned::to_owned).collect();
    let mut located = locate_test_items(&lines);
    let mut edit_map: BTreeMap<(&str, usize), &TestEdit> = BTreeMap::new();
    for edit in edits {
        edit_map.insert((edit.model.as_str(), edit.index), edit);
    }

    // Apply edits from the end of the file backward so earlier line indices remain valid.
    located.sort_by_key(|item| std::cmp::Reverse(item.start));
    let mut updated_entries = 0usize;
    let mut notes_removed = 0usize;
    let mut matched = 0usize;

    for item in located {
        let Some(edit) = edit_map.get(&(item.model.as_str(), item.index)).copied() else {
            continue;
        };
        matched += 1;
        let repo_val = find_item_field(&lines, &item, "repo")
            .map(|(_, v)| v)
            .unwrap_or_default();
        let commit_val = find_item_field(&lines, &item, "commit")
            .map(|(_, v)| v)
            .unwrap_or_default();
        let path_val = find_item_field(&lines, &item, "path")
            .map(|(_, v)| v)
            .unwrap_or_default();
        if repo_val != edit.repo || commit_val != edit.commit || path_val != edit.path {
            return Err(format!(
                "YAML location mismatch for {} tests[{}]: expected ({}, {}, {}), found ({repo_val}, {commit_val}, {path_val})",
                edit.model, edit.index, edit.repo, edit.commit, edit.path
            ));
        }

        let indent = " ".repeat(item.field_indent);
        let dash_prefix = format!("{}- ", " ".repeat(item.field_indent.saturating_sub(2)));
        let mut changed = false;

        if let Some(ref norm_span) = edit.normalized_span {
            if let Some((span_idx, cur_span)) = find_item_field(&lines, &item, "span") {
                if cur_span != *norm_span {
                    let prefix = if span_idx == item.start {
                        dash_prefix.as_str()
                    } else {
                        indent.as_str()
                    };
                    lines[span_idx] = format!("{prefix}span: {norm_span}");
                    changed = true;
                }
            }
        }

        let mut end = item.end;
        if let Some((sha_idx, cur_sha)) = find_item_field(&lines, &item, "source_sha256") {
            if cur_sha != edit.source_sha256 {
                let prefix = if sha_idx == item.start {
                    dash_prefix.as_str()
                } else {
                    indent.as_str()
                };
                lines[sha_idx] = format!("{prefix}source_sha256: {}", edit.source_sha256);
                changed = true;
            }
        } else {
            let insert_at = find_item_field(&lines, &item, "span")
                .or_else(|| find_item_field(&lines, &item, "path"))
                .map_or(end, |(idx, _)| idx + 1);
            lines.insert(
                insert_at,
                format!("{indent}source_sha256: {}", edit.source_sha256),
            );
            end += 1;
            changed = true;
        }

        if edit.remove_notes {
            let refreshed = LocatedTestItem {
                model: item.model,
                index: item.index,
                start: item.start,
                end,
                field_indent: item.field_indent,
            };
            if let Some((notes_idx, _)) = find_item_field(&lines, &refreshed, "notes") {
                if notes_idx > refreshed.start {
                    let mut remove_end = notes_idx + 1;
                    while remove_end < refreshed.end {
                        let cont = &lines[remove_end];
                        let cont_trim = cont.trim();
                        if !cont_trim.is_empty() && leading_spaces(cont) <= refreshed.field_indent {
                            break;
                        }
                        if cont_trim.is_empty() {
                            break;
                        }
                        remove_end += 1;
                    }
                    lines.drain(notes_idx..remove_end);
                    notes_removed += 1;
                    changed = true;
                }
            }
        }

        if changed {
            updated_entries += 1;
        }
    }

    if matched != edit_map.len() {
        return Err(format!(
            "matched {matched} of {} planned edits in YAML text",
            edit_map.len()
        ));
    }

    let mut out = lines.join(line_ending);
    if has_trailing_newline {
        out.push_str(line_ending);
    }
    Ok((out, updated_entries, notes_removed))
}

/// Validates and optionally pins all `tests[]` entries under `<kb_dir>/models/**/*.yaml`.
fn run_pin_dir(
    kb_dir: &Path,
    cache_dir: &Path,
    repo_dirs: &[PathBuf],
    write: bool,
) -> Result<PinReport, Box<dyn std::error::Error>> {
    let cache = PinCache::open(cache_dir, repo_dirs)?;
    let files = collect_model_yaml_files(kb_dir)?;
    let note_sha_re = Regex::new(r"(?i)\b(?:sha256:)?([0-9a-f]{64})\b")?;
    let mut report = PinReport::default();

    for file in files {
        let rel_display = file
            .strip_prefix(kb_dir)
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        let original = fs::read_to_string(&file)?;
        let entries = parse_model_tests(&rel_display, &original)?;
        if entries.is_empty() {
            continue;
        }

        let mut edits = Vec::new();
        for entry in entries {
            report.total += 1;
            let label = format!("{rel_display} [{}][{}]", entry.model, entry.index);
            let Some(repo_name) = validate_repo_url(&entry.repo) else {
                report.invalid_metadata += 1;
                report
                    .issues
                    .push(format!("{label}: invalid repo URL {:?}", entry.repo));
                continue;
            };
            if !validate_commit(&entry.commit) {
                report.invalid_metadata += 1;
                report
                    .issues
                    .push(format!("{label}: invalid commit SHA {:?}", entry.commit));
                continue;
            }
            if !validate_rel_path(&entry.path) {
                report.invalid_metadata += 1;
                report
                    .issues
                    .push(format!("{label}: invalid source path {:?}", entry.path));
                continue;
            }

            let bytes = match cache.resolve_source(repo_name, &entry.commit, &entry.path) {
                Ok(Some(data)) => data,
                Ok(None) => {
                    report.missing_source += 1;
                    report.issues.push(format!(
                        "{label}: missing source {} @ {} : {}",
                        entry.repo, entry.commit, entry.path
                    ));
                    continue;
                }
                Err(err) => {
                    report.invalid_metadata += 1;
                    report.issues.push(format!("{label}: {err}"));
                    continue;
                }
            };

            let actual_sha = compute_sha256_digest(&bytes);
            let actual_hex = actual_sha.strip_prefix("sha256:").unwrap_or(&actual_sha);
            let mut mismatch = false;
            if let Some(ref existing) = entry.source_sha256 {
                if existing != &actual_sha {
                    report.digest_mismatch += 1;
                    report.issues.push(format!(
                        "{label}: source_sha256 mismatch (recorded {existing}, computed {actual_sha})"
                    ));
                    mismatch = true;
                }
            }
            let note_hex = entry
                .notes
                .as_deref()
                .and_then(|notes| extract_note_sha256(notes, &note_sha_re));
            if let Some(ref recorded_hex) = note_hex {
                if recorded_hex != actual_hex {
                    report.digest_mismatch += 1;
                    report.issues.push(format!(
                        "{label}: notes SHA-256 mismatch (recorded {recorded_hex}, computed {actual_hex})"
                    ));
                    mismatch = true;
                }
            }
            if mismatch {
                continue;
            }

            report.source_verified += 1;
            let line_count = count_lines(&bytes);
            let normalized_span = match entry.span.as_deref() {
                None => {
                    report.missing_span += 1;
                    report.issues.push(format!("{label}: missing span"));
                    None
                }
                Some(raw_span) => match normalize_span(raw_span, line_count) {
                    Ok(norm) => Some(norm),
                    Err(err) => {
                        report.invalid_span += 1;
                        report.issues.push(format!("{label}: {err}"));
                        None
                    }
                },
            };

            let remove_notes = note_hex.is_some() && normalized_span.is_some();
            if normalized_span.is_some() {
                report.fully_valid += 1;
            }
            edits.push(TestEdit {
                model: entry.model,
                index: entry.index,
                repo: entry.repo,
                commit: entry.commit,
                path: entry.path,
                source_sha256: actual_sha,
                normalized_span,
                remove_notes,
            });
        }

        if write && !edits.is_empty() {
            let (updated, changed_count, removed_notes) = apply_test_edits(&original, &edits)
                .map_err(|err| format!("{rel_display}: {err}"))?;
            if updated != original {
                let parent = file.parent().unwrap_or_else(|| Path::new("."));
                let mut temp = tempfile::NamedTempFile::new_in(parent)?;
                temp.write_all(updated.as_bytes())?;
                temp.flush()?;
                temp.persist(&file)?;
                report.updated += changed_count;
                report.notes_removed += removed_notes;
            }
        }
    }

    Ok(report)
}

/// CLI handler for `xtask kb-pin`.
fn run_pin(
    kb_dir: &Path,
    cache_arg: Option<&Path>,
    repo_dirs: &[PathBuf],
    write: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let env_cache = std::env::var_os("QLENS_KB_PIN_CACHE").map(PathBuf::from);
    let cache_dir = cache_arg
        .map(Path::to_path_buf)
        .or(env_cache)
        .ok_or("provide --cache <DIR> or set QLENS_KB_PIN_CACHE")?;
    let report = run_pin_dir(kb_dir, &cache_dir, repo_dirs, write)?;
    println!(
        "kb-pin: total={} source_verified={} fully_valid={} updated={} notes_removed={} missing_source={} missing_span={} invalid_span={} invalid_metadata={} digest_mismatch={}",
        report.total,
        report.source_verified,
        report.fully_valid,
        report.updated,
        report.notes_removed,
        report.missing_source,
        report.missing_span,
        report.invalid_span,
        report.invalid_metadata,
        report.digest_mismatch
    );
    for issue in &report.issues {
        eprintln!("  {issue}");
    }
    if report.has_errors() {
        return Err(format!("kb-pin reported {} issue(s)", report.issues.len()).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_repo_commit_and_path() {
        assert_eq!(
            validate_repo_url("https://github.com/example-org/sample.repo"),
            Some("sample.repo")
        );
        assert_eq!(validate_repo_url("http://github.com/org/repo"), None);
        assert_eq!(validate_repo_url("https://github.com/org/repo/extra"), None);
        assert_eq!(validate_repo_url("https://gitlab.com/org/repo"), None);

        assert!(validate_commit("0123456789abcdef0123456789abcdef01234567"));
        assert!(!validate_commit("0123456789ABCDEF0123456789abcdef01234567"));
        assert!(!validate_commit("0123456789abcdef"));

        assert!(validate_rel_path("src/lib.rs"));
        assert!(!validate_rel_path("/src/lib.rs"));
        assert!(!validate_rel_path("src/../lib.rs"));
        assert!(!validate_rel_path("src\\lib.rs"));
        assert!(!validate_rel_path("src//lib.rs"));
    }

    #[test]
    fn normalizes_and_bounds_checks_spans() {
        assert_eq!(normalize_span("L12-L15", 20).unwrap(), "L12-L15");
        assert_eq!(normalize_span("L7", 20).unwrap(), "L7-L7");
        assert_eq!(normalize_span("7", 20).unwrap(), "L7-L7");
        assert_eq!(normalize_span("L4-8", 20).unwrap(), "L4-L8");
        assert_eq!(normalize_span("4:8", 20).unwrap(), "L4-L8");
        assert_eq!(normalize_span("L4\u{2013}L8", 20).unwrap(), "L4-L8");

        assert!(normalize_span("L0-L1", 20).is_err());
        assert!(normalize_span("L9-L3", 20).is_err());
        assert!(normalize_span("L1-L21", 20).is_err());
        assert!(normalize_span("L1-L1", 0).is_err());
    }

    #[test]
    fn pins_real_file_from_cache_and_rejects_anchors() {
        let workspace_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let real_bytes = fs::read(&workspace_file).unwrap();
        let real_sha = compute_sha256_digest(&real_bytes);
        let real_hex = real_sha.strip_prefix("sha256:").unwrap();

        let temp = tempfile::tempdir().unwrap();
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let cached = temp
            .path()
            .join("cache/alt-dir")
            .join(commit)
            .join("Cargo.toml");
        fs::create_dir_all(cached.parent().unwrap()).unwrap();
        fs::write(&cached, &real_bytes).unwrap();

        let kb_dir = temp.path().join("kb");
        fs::create_dir_all(kb_dir.join("models/rust")).unwrap();
        let model_yaml = format!(
            "# Preserve this comment\n\
             model: rust.example\n\
             functions:\n\
             \x20\x20shared:\n\
             \x20\x20\x20\x20operation: hash\n\
             tests:\n\
             - repo: https://github.com/kaoticon/qlens\n\
             \x20\x20commit: {commit}\n\
             \x20\x20path: Cargo.toml\n\
             \x20\x20span: L1\n\
             \x20\x20notes: Source SHA-256 {real_hex}\n\
             \x20\x20symbol: example\n\
             \x20\x20expected_operation: hash\n\
             - repo: https://github.com/kaoticon/qlens\n\
             \x20\x20commit: {commit}\n\
             \x20\x20path: Cargo.toml\n\
             \x20\x20notes: Architectural rationale without digest.\n\
             \x20\x20symbol: example\n\
             \x20\x20expected_operation: hash\n"
        );
        let model_path = kb_dir.join("models/rust/example.yaml");
        fs::write(&model_path, model_yaml).unwrap();

        let report = run_pin_dir(&kb_dir, &temp.path().join("cache"), &[], true).unwrap();
        assert_eq!(report.total, 2);
        assert_eq!(report.source_verified, 2);
        assert_eq!(report.fully_valid, 1);
        assert_eq!(report.updated, 2);
        assert_eq!(report.notes_removed, 1);
        assert_eq!(report.missing_span, 1);

        let after = fs::read_to_string(&model_path).unwrap();
        assert!(after.contains("# Preserve this comment"));
        assert!(after.contains("span: L1-L1"));
        assert!(after.contains(&format!("source_sha256: {real_sha}")));
        assert!(!after.contains(&format!("notes: Source SHA-256 {real_hex}")));
        assert!(after.contains("notes: Architectural rationale without digest."));

        let anchored = after.replace("shared:\n", "shared: &shared_fn\n");
        fs::write(&model_path, anchored).unwrap();
        let err = run_pin_dir(&kb_dir, &temp.path().join("cache"), &[], false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("models/rust/example.yaml:4:"),
            "unexpected error: {err}"
        );
        assert!(err.contains("anchor"), "unexpected error: {err}");
    }

    #[test]
    fn resolves_real_git_blob_read_only_and_rejects_mismatch() {
        let workspace_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let real_bytes = fs::read(&workspace_file).unwrap();
        let expected_sha = compute_sha256_digest(&real_bytes);

        let temp = tempfile::tempdir().unwrap();
        let git_repo = temp.path().join("upstream-repo");
        fs::create_dir_all(&git_repo).unwrap();
        fs::write(git_repo.join("Cargo.toml"), &real_bytes).unwrap();
        let run_git = |args: &[&str]| {
            let output = ProcessCommand::new("git")
                .arg("-C")
                .arg(&git_repo)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            output
        };
        run_git(&["init", "-q"]);
        run_git(&["add", "Cargo.toml"]);
        run_git(&[
            "-c",
            "user.name=QLens Test",
            "-c",
            "user.email=test@kaoticon.com",
            "commit",
            "-q",
            "-m",
            "Add Cargo.toml",
        ]);
        let commit = String::from_utf8(run_git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_owned();

        let cache = temp.path().join("empty-cache");
        fs::create_dir_all(&cache).unwrap();
        let kb_dir = temp.path().join("kb");
        fs::create_dir_all(kb_dir.join("models")).unwrap();
        let bad_sha = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let yaml = format!(
            "model: rust.gitcheck\n\
             tests:\n\
             - repo: https://github.com/kaoticon/qlens\n\
             \x20\x20commit: {commit}\n\
             \x20\x20path: Cargo.toml\n\
             \x20\x20span: L1-L1\n\
             \x20\x20source_sha256: {bad_sha}\n\
             \x20\x20symbol: example\n\
             \x20\x20expected_operation: hash\n\
             - repo: https://github.com/kaoticon/qlens\n\
             \x20\x20commit: {commit}\n\
             \x20\x20path: Cargo.toml\n\
             \x20\x20span: L1-L1\n\
             \x20\x20symbol: example\n\
             \x20\x20expected_operation: hash\n"
        );
        let model_path = kb_dir.join("models/gitcheck.yaml");
        fs::write(&model_path, yaml).unwrap();

        let report = run_pin_dir(&kb_dir, &cache, &[git_repo], true).unwrap();
        assert_eq!(report.total, 2);
        assert_eq!(report.digest_mismatch, 1);
        assert_eq!(report.source_verified, 1);
        assert_eq!(report.fully_valid, 1);
        assert_eq!(report.updated, 1);

        let after = fs::read_to_string(&model_path).unwrap();
        assert!(after.contains(&format!("source_sha256: {bad_sha}")));
        assert!(after.contains(&format!("source_sha256: {expected_sha}")));
    }
}
