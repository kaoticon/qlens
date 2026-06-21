// Breadcrumb: crates/qlens-verify-release/src/main.rs — Fail-closed release-archive verifier built from the trust adapter, not from the archive.
//! Consumer verifier for one qlens release archive.
//!
//! Built from this repository's trust adapter. It is not the `qlens` binary inside
//! the archive. Installation requires a successful exit status. The ML-DSA context string is fixed at `qlens-release-v1`.

#![deny(missing_docs)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::Parser;
use qlens_trust::{
    load_trusted_root, sha256_from_checksums, verify_release_archive, ArtifactTrust, PqTrust,
    PqTrustedKey, ReleaseSignatureMaterial, SignerIdentity, SubjectPattern, CTX_RELEASE_V1,
    ENV_RELEASE_PQ_TRUSTED_KEYS, ENV_RELEASE_TRUST_ISSUER, ENV_RELEASE_TRUST_SUBJECT,
    ENV_SIGSTORE_TRUSTED_ROOT,
};

/// Command-line arguments for `qlens-verify-release`.
#[derive(Parser)]
#[command(
    name = "qlens-verify-release",
    about = "Verify a QLens release archive digest, Sigstore identity, and optional ML-DSA co-signature without installing",
    after_help = format_after_help()
)]
struct Cli {
    /// Release archive file to verify.
    #[arg(long)]
    archive: PathBuf,
    /// Sigstore bundle JSON file covering the release archive.
    #[arg(long)]
    sigstore: PathBuf,
    /// Optional ML-DSA co-signature JSON file covering the release archive.
    #[arg(long)]
    pq: Option<PathBuf>,
    /// Checksum file (`SHA256SUMS`) containing the expected SHA-256 digest for the archive.
    #[arg(long, required_unless_present = "sha256")]
    checksums: Option<PathBuf>,
    /// Expected SHA-256 digest (optional `sha256:` prefix) of the release archive.
    #[arg(long, required_unless_present = "checksums")]
    sha256: Option<String>,
    /// Expected Sigstore OIDC issuer URL (defaults to `QLENS_RELEASE_TRUST_ISSUER`).
    #[arg(long)]
    issuer: Option<String>,
    /// Expected Sigstore SAN subject or trailing-wildcard pattern (defaults to `QLENS_RELEASE_TRUST_SUBJECT`).
    #[arg(long)]
    identity: Option<String>,
    /// Revoked ML-DSA key SHA-256 identifier (repeatable).
    #[arg(long = "revoked-key-id")]
    revoked_key_ids: Vec<String>,
    /// Trusted ML-DSA SPKI PEM file path (repeatable; overrides `QLENS_RELEASE_PQ_TRUSTED_KEYS`).
    #[arg(long = "trusted-spki-pem")]
    trusted_spki_pems: Vec<PathBuf>,
}

struct Inputs {
    archive: PathBuf,
    sigstore: PathBuf,
    pq: Option<PathBuf>,
    expected_sha256: String,
    identity: SignerIdentity,
    revoked_key_ids: Vec<String>,
    trusted_spki_pems: Vec<PathBuf>,
}

fn format_after_help() -> String {
    format!(
        "Context: {CTX_RELEASE_V1}. Defaults come from {ENV_RELEASE_TRUST_ISSUER}, \
{ENV_RELEASE_TRUST_SUBJECT}, {ENV_RELEASE_PQ_TRUSTED_KEYS}, and {ENV_SIGSTORE_TRUSTED_ROOT}; \
explicit flags take precedence."
    )
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
        }
    };
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("qlens-verify-release: ERROR: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let inputs = resolve_inputs(cli)?;
    refuse_if_verifier_is_archive(&inputs.archive)?;

    let archive = fs::read(&inputs.archive)
        .map_err(|err| format!("cannot read archive {}: {err}", inputs.archive.display()))?;
    let sigstore = read_required(&inputs.sigstore, "Sigstore bundle")?;
    if sigstore.is_empty() {
        return Err("missing Sigstore bundle; refusing to install".to_owned());
    }

    let pq = match &inputs.pq {
        Some(path) => {
            let bytes = read_required(path, "ML-DSA signature")?;
            if bytes.is_empty() {
                return Err("empty ML-DSA signature; refusing to install".to_owned());
            }
            Some(bytes)
        }
        None => None,
    };

    let mut pq_trust = if inputs.trusted_spki_pems.is_empty() {
        PqTrust::release_from_env().map_err(|err| format!("{err}; refusing to install"))?
    } else {
        let mut trust = PqTrust::strict_default();
        for pem_path in &inputs.trusted_spki_pems {
            let pem = fs::read_to_string(pem_path)
                .map_err(|err| format!("cannot read trusted key {}: {err}", pem_path.display()))?;
            let key = PqTrustedKey::from_spki_pem_auto(&pem)
                .map_err(|err| format!("unusable trusted key {}: {err}", pem_path.display()))?;
            if !trust.trusted_keys.iter().any(|k| k.key_id == key.key_id) {
                trust.trusted_keys.push(key);
            }
        }
        trust
    };
    pq_trust
        .revoked_key_ids
        .extend(inputs.revoked_key_ids.iter().cloned());

    let policy = ArtifactTrust::new(
        vec![inputs.identity],
        load_trusted_root(None).map_err(|err| err.to_string())?,
        pq_trust,
        CTX_RELEASE_V1,
    );
    let material = ReleaseSignatureMaterial {
        expected_sha256: &inputs.expected_sha256,
        sigstore_bundle: Some(sigstore.as_slice()),
        pq_signature: pq.as_deref(),
    };
    let verified = verify_release_archive(&archive, &material, &policy)
        .map_err(|err| format!("{err}; refusing to install"))?;
    let pq_status = verified.pq_key_id.as_deref().unwrap_or("not_configured");
    println!(
        "verified issuer={} subject={} pq_key_id={pq_status} context={CTX_RELEASE_V1}",
        verified.sigstore.identity.issuer,
        verified.sigstore.identity.subject.as_pattern_str(),
    );
    Ok(())
}

fn read_required(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    if !path.is_file() {
        return Err(format!(
            "missing {label} ({}); refusing to install",
            path.display()
        ));
    }
    fs::read(path).map_err(|err| format!("cannot read {label} {}: {err}", path.display()))
}

fn refuse_if_verifier_is_archive(archive: &Path) -> Result<(), String> {
    let Ok(exe) = env::current_exe() else {
        return Ok(());
    };
    let Ok(exe) = exe.canonicalize() else {
        return Ok(());
    };
    let Ok(archive) = archive.canonicalize() else {
        return Ok(());
    };
    if exe == archive {
        return Err("refusing to verify the verifier executable as the release archive".to_owned());
    }
    Ok(())
}

fn ensure_non_empty_path(path: &Path, flag: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("missing value for {flag}"));
    }
    Ok(())
}

fn ensure_non_empty_str(value: &str, flag: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("missing value for {flag}"));
    }
    Ok(())
}

fn resolve_inputs(cli: Cli) -> Result<Inputs, String> {
    ensure_non_empty_path(&cli.archive, "--archive")?;
    ensure_non_empty_path(&cli.sigstore, "--sigstore")?;
    if let Some(pq) = &cli.pq {
        ensure_non_empty_path(pq, "--pq")?;
    }
    if let Some(checksums) = &cli.checksums {
        ensure_non_empty_path(checksums, "--checksums")?;
    }
    if let Some(sha256) = &cli.sha256 {
        ensure_non_empty_str(sha256, "--sha256")?;
    }
    if let Some(issuer) = &cli.issuer {
        ensure_non_empty_str(issuer, "--issuer")?;
    }
    if let Some(identity) = &cli.identity {
        ensure_non_empty_str(identity, "--identity")?;
    }
    for revoked in &cli.revoked_key_ids {
        ensure_non_empty_str(revoked, "--revoked-key-id")?;
    }
    for pem in &cli.trusted_spki_pems {
        ensure_non_empty_path(pem, "--trusted-spki-pem")?;
    }

    let from_file = match &cli.checksums {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|err| format!("cannot read checksums {}: {err}", path.display()))?;
            let name = cli
                .archive
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    format!("archive path `{}` has no file name", cli.archive.display())
                })?;
            Some(sha256_from_checksums(&text, name).map_err(|err| err.to_string())?)
        }
        None => None,
    };
    let expected_sha256 = match (from_file, cli.sha256) {
        (Some(from_file), Some(explicit)) if !same_digest(&from_file, &explicit) => {
            return Err(format!(
                "checksum file digest {from_file} does not match --sha256 {explicit}"
            ));
        }
        (Some(from_file), _) => from_file,
        (None, Some(explicit)) => explicit,
        (None, None) => {
            return Err("missing --checksums or --sha256; refusing to install".to_owned());
        }
    };

    let env_identity =
        SignerIdentity::release_from_env().map_err(|err| format!("{err}; refusing to install"))?;
    let resolved_issuer = cli.issuer.unwrap_or(env_identity.issuer);
    let resolved_subject = match cli.identity {
        Some(raw) => {
            SubjectPattern::parse(&raw).map_err(|err| format!("{err}; refusing to install"))?
        }
        None => env_identity.subject,
    };

    Ok(Inputs {
        archive: cli.archive,
        sigstore: cli.sigstore,
        pq: cli.pq,
        expected_sha256,
        identity: SignerIdentity::new(resolved_issuer, resolved_subject),
        revoked_key_ids: cli.revoked_key_ids,
        trusted_spki_pems: cli.trusted_spki_pems,
    })
}

fn same_digest(left: &str, right: &str) -> bool {
    let norm = |value: &str| {
        value
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(value.trim())
            .to_ascii_lowercase()
    };
    norm(left) == norm(right)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_parser_requires_archive_sigstore_and_digest_source() {
        assert!(Cli::try_parse_from(["qlens-verify-release"]).is_err());
        assert!(Cli::try_parse_from([
            "qlens-verify-release",
            "--archive",
            "a.tar.gz",
            "--sigstore",
            "a.sigstore.json",
        ])
        .is_err());
        let parsed = Cli::try_parse_from([
            "qlens-verify-release",
            "--archive",
            "a.tar.gz",
            "--sigstore",
            "a.sigstore.json",
            "--sha256",
            "deadbeef",
            "--revoked-key-id",
            "k1",
            "--trusted-spki-pem",
            "key.pem",
        ])
        .unwrap();
        assert_eq!(parsed.revoked_key_ids, ["k1"]);
        assert_eq!(parsed.trusted_spki_pems, [PathBuf::from("key.pem")]);
    }
}
