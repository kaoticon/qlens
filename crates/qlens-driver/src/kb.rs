// Breadcrumb: crates/qlens-driver/src/kb.rs
//! Knowledge base selection, verification policy, extension loading and discovery limits.

use std::collections::BTreeMap;
use std::env as process_env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};
use qlens_core::{Digest, DigestAlgorithm};
use qlens_kb::ext::{BaseTrust, Extension, ExtensionNamespace};
use qlens_kb::{DeploymentPolicy, Kb, KbTrust, TrustPolicy};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::env;
use crate::CliError;

const SHIPPED_SCAN_ENV: &str = include_str!("../scan.env");

/// Typed errors produced while resolving KB settings or discovery limits.
#[derive(Debug, Error)]
pub enum KbError {
    /// Invalid or conflicting operator configuration.
    #[error("{0}")]
    Usage(String),
    /// Missing, unreadable or untrusted KB archive or source directory.
    #[error(transparent)]
    Load(#[from] anyhow::Error),
}

impl From<KbError> for CliError {
    fn from(err: KbError) -> Self {
        match err {
            KbError::Usage(msg) => Self::Usage(msg),
            KbError::Load(inner) => Self::Failure(inner),
        }
    }
}

/// A reviewed local checkout, verified archive, or installed package selection.
///
/// Installed package settings apply only when the operator supplies no KB input or policy.
#[derive(Debug, Clone, Default)]
pub struct KnowledgeSpec {
    /// Local KB archive path. Also accepts `QLENS_KB`.
    pub kb: Option<PathBuf>,
    /// Archive verification requirements.
    pub archive: ArchiveSpec,
    /// Explicitly trusted local development source directory.
    pub kb_source: Option<PathBuf>,
    /// Ordered KB extension archive specs as `<namespace>:sha256:<64-hex>:<path>`.
    pub kb_extensions: Vec<String>,
}

/// Operator verification requirements shared by all commands that open a KB archive.
#[derive(Debug, Clone, Default)]
pub struct ArchiveSpec {
    /// Approved SHA-256 of the entire archive, as `sha256:` plus 64 lowercase hex digits.
    pub kb_sha256: Option<String>,
    /// Require signatures (`signed`) or a full archive SHA-256 (`pinned`, default).
    pub kb_trust: Option<KbTrust>,
}

fn setting<T: Clone + PartialEq>(
    name: &str,
    cli: &Option<T>,
    configured: Option<T>,
) -> Result<Option<T>, KbError> {
    if let (Some(value), Some(existing)) = (cli, &configured) {
        if value != existing {
            return Err(KbError::Usage(format!(
                "command line conflicts with {name}"
            )));
        }
    }
    Ok(configured.or_else(|| cli.clone()))
}

fn operator_text(name: &str) -> Result<Option<String>, KbError> {
    env::operator_text(name).map_err(|err| KbError::Usage(err.to_string()))
}

impl ArchiveSpec {
    fn operator(&self) -> Result<Self, KbError> {
        let trust = operator_text(env::KB_TRUST)?
            .map(|value| value.parse())
            .transpose()
            .map_err(|err| KbError::Usage(format!("invalid {}: {err}", env::KB_TRUST)))?;
        Ok(Self {
            kb_trust: setting(env::KB_TRUST, &self.kb_trust, trust)?,
            kb_sha256: setting(
                env::KB_SHA256,
                &self.kb_sha256,
                operator_text(env::KB_SHA256)?,
            )?,
        })
    }

    fn policy(&self, file: &Path) -> Result<DeploymentPolicy, KbError> {
        let trust = TrustPolicy::from_env().map_err(|err| KbError::Usage(err.to_string()))?;
        let policy = DeploymentPolicy::new(
            self.kb_trust.unwrap_or_default(),
            self.kb_sha256.as_deref(),
            trust,
        )
        .map_err(|err| KbError::Usage(err.to_string()))?;
        if !file.is_file() {
            return Err(KbError::Load(anyhow!("expected a regular KB archive")));
        }
        Ok(policy)
    }

    /// Resolve operator environment settings and construct a policy for an explicit archive file.
    ///
    /// A named file never inherits approval from an installed package.
    ///
    /// # Errors
    /// Returns [`KbError::Usage`] on conflicting or invalid settings, or [`KbError::Load`]
    /// if `file` is not a regular file.
    pub fn for_file(&self, file: &Path) -> Result<DeploymentPolicy, KbError> {
        self.operator()?.policy(file)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionSpec {
    path: PathBuf,
    digest: String,
    namespace: String,
}

fn validate_extension_spec(
    namespace: &str,
    digest: &str,
    path: PathBuf,
) -> Result<(ExtensionNamespace, Digest, PathBuf), KbError> {
    if path.as_os_str().is_empty() {
        return Err(KbError::Usage(
            "invalid KB extension: path must not be empty".into(),
        ));
    }
    let ns = ExtensionNamespace::parse(namespace)
        .map_err(|err| KbError::Usage(format!("invalid KB extension namespace: {err}")))?;
    let parsed_digest = Digest::parse(digest)
        .map_err(|err| KbError::Usage(format!("invalid KB extension digest: {err}")))?;
    if parsed_digest.algorithm != DigestAlgorithm::Sha256 {
        return Err(KbError::Usage(
            "invalid KB extension digest: expected sha256:<64 lowercase hex digits>".into(),
        ));
    }
    Ok((ns, parsed_digest, path))
}

fn parse_extension_arg(raw: &str) -> Result<(ExtensionNamespace, Digest, PathBuf), KbError> {
    let usage = || {
        KbError::Usage("invalid --kb-extension: expected <namespace>:sha256:<hex>:<path>".into())
    };
    let (namespace, rest) = raw.split_once(':').ok_or_else(usage)?;
    let (alg, rest) = rest.split_once(':').ok_or_else(usage)?;
    let (hex, path) = rest.split_once(':').ok_or_else(usage)?;
    validate_extension_spec(namespace, &format!("{alg}:{hex}"), PathBuf::from(path))
}

fn resolve_extensions(cli: &[String]) -> Result<Vec<Extension>, KbError> {
    let cli_specs: Vec<_> = cli
        .iter()
        .map(|raw| parse_extension_arg(raw))
        .collect::<Result<_, _>>()?;
    let env_specs = match operator_text(env::KB_EXTENSIONS)? {
        Some(raw) => {
            let parsed: Vec<ExtensionSpec> = serde_json::from_str(&raw)
                .map_err(|err| KbError::Usage(format!("invalid {}: {err}", env::KB_EXTENSIONS)))?;
            Some(
                parsed
                    .into_iter()
                    .map(|spec| validate_extension_spec(&spec.namespace, &spec.digest, spec.path))
                    .collect::<Result<Vec<_>, _>>()?,
            )
        }
        None => None,
    };
    let chosen = match (cli_specs.is_empty(), env_specs) {
        (false, Some(env_list)) => {
            if cli_specs != env_list {
                return Err(KbError::Usage(format!(
                    "command line conflicts with {}",
                    env::KB_EXTENSIONS
                )));
            }
            cli_specs
        }
        (true, Some(env_list)) => env_list,
        (_, None) => cli_specs,
    };
    if chosen.is_empty() {
        return Ok(Vec::new());
    }
    let trust = TrustPolicy::from_env().map_err(|err| KbError::Usage(err.to_string()))?;
    Ok(chosen
        .into_iter()
        .map(|(namespace, digest, path)| Extension::new(path, digest, namespace, trust.clone()))
        .collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    filename: String,
    sha256: String,
    trust: String,
}

fn packaged(path: &Path) -> Result<Kb, KbError> {
    if !path.is_absolute() {
        return Err(KbError::Usage(format!(
            "{} must be absolute",
            env::KB_PACKAGE
        )));
    }
    load_packaged(path).map_err(|err| {
        KbError::Load(err.context(
            "cannot load the installed KB. Restore the approved KB package or supply an explicit KB",
        ))
    })
}

fn load_packaged(path: &Path) -> Result<Kb> {
    // Resolve the installation symlink once so a concurrent upgrade never pairs
    // one installation's approval with another installation's archive.
    let directory = parent_dir(path).canonicalize()?;
    let settings = directory.join(path.file_name().context("missing KB settings filename")?);
    ensure!(
        settings.symlink_metadata()?.is_file(),
        "expected a regular KB settings file"
    );
    let data = fs::read_to_string(settings)?;
    ensure!(data.trim_start().starts_with('{'), "expected a JSON object");
    let package: Package = serde_json::from_str(&data)?;
    let name = &package.filename;
    ensure!(
        Path::new(name).file_name() == Some(OsStr::new(name)) && !name.contains(['\\', ':']),
        "expected a single packaged KB filename"
    );
    let file = directory.join(name);
    ensure!(
        file.symlink_metadata()?.is_file(),
        "expected a regular packaged KB archive"
    );
    let policy = DeploymentPolicy::new(
        package.trust.parse()?,
        Some(&package.sha256),
        TrustPolicy::from_env()?,
    )?;
    Ok(policy.load(&file, &[])?)
}

impl KnowledgeSpec {
    /// Open a KB using the operator's trust constraints.
    ///
    /// Resolve explicit options against the process environment. With neither an explicit KB
    /// nor trust settings, use the package settings named by `QLENS_KB_PACKAGE`, if present.
    ///
    /// # Errors
    /// Returns [`KbError::Usage`] for missing, conflicting or malformed settings and
    /// [`KbError::Load`] for unreadable, untrusted or incompatible inputs.
    pub fn load(&self) -> Result<Kb, KbError> {
        let archive = self.archive.operator()?;
        let extensions = resolve_extensions(&self.kb_extensions)?;
        let path = setting(
            env::KB,
            &self.kb,
            process_env::var_os(env::KB).map(PathBuf::from),
        )?;
        let explicit_policy = archive.kb_sha256.is_some() || archive.kb_trust.is_some();
        if let Some(dir) = &self.kb_source {
            if path.is_some() || explicit_policy || !extensions.is_empty() {
                return Err(KbError::Usage(
                    "cannot combine a KB archive, extensions or trust settings with a source directory"
                        .into(),
                ));
            }
            if !dir.is_dir() {
                return Err(KbError::Load(anyhow!(
                    "expected a trusted local KB source directory"
                )));
            }
            return Kb::builder()
                .trust(BaseTrust::Development)
                .base(dir)
                .load()
                .map_err(|err| KbError::Load(err.into()));
        }
        if let Some(file) = path {
            if !file.is_file() {
                return Err(KbError::Load(anyhow!("expected a regular KB archive")));
            }
            // Use Kb::builder() for signed deployments when unpinned; keep DeploymentPolicy
            // when a pin is supplied so operator TrustPolicy settings still apply to signatures.
            if archive.kb_trust == Some(KbTrust::Signed) && archive.kb_sha256.is_none() {
                let trust =
                    TrustPolicy::from_env().map_err(|err| KbError::Usage(err.to_string()))?;
                return Kb::builder()
                    .trust(BaseTrust::Signed(trust))
                    .base(file)
                    .extensions(extensions)
                    .load()
                    .map_err(|err| KbError::Load(err.into()));
            }
            return archive
                .policy(&file)?
                .load(&file, &extensions)
                .map_err(|err| KbError::Load(err.into()));
        }
        if explicit_policy || !extensions.is_empty() {
            return Err(KbError::Usage(format!(
                "KB trust settings and extensions require --kb FILE or {}",
                env::KB
            )));
        }
        let package = process_env::var_os(env::KB_PACKAGE).ok_or_else(|| {
            KbError::Usage(format!(
                "provide --kb-source DIRECTORY, --kb FILE or {}",
                env::KB
            ))
        })?;
        packaged(Path::new(&package))
    }
}

/// Import a signed archive into a new local file without replacing existing data.
///
/// Always requires signatures; an optional pin adds a full-file digest check.
/// For an explicitly pinned deployment, use [`DeploymentPolicy::import_new`].
///
/// # Errors
/// Rejects conflicting environment settings (including `QLENS_KB_TRUST=pinned`),
/// verification failures, occupied destinations and I/O failures.
pub fn import(input: &Path, out: &Path, pin: Option<&str>) -> Result<Kb> {
    let options = ArchiveSpec {
        kb_sha256: pin.map(str::to_owned),
        kb_trust: Some(KbTrust::Signed),
    };
    Ok(options.for_file(input)?.import_new(input, out)?)
}

/// Return the parent directory of `path`, defaulting to `.` when empty or absent.
pub(crate) fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Bounded source discovery settings loaded from `scan.env` and operator overrides.
#[derive(Debug, Serialize)]
pub struct Limits {
    pub(crate) max_file_bytes: u64,
    pub(crate) max_total_bytes: u64,
    pub(crate) max_files: usize,
    pub(crate) excluded_dirs: Vec<String>,
}

impl Limits {
    /// Resolve process environment overrides against the shipped settings.
    ///
    /// # Errors
    /// Missing, invalid or zero bounds are rejected before source discovery.
    pub fn load() -> Result<Self, KbError> {
        Self::resolve(operator_text)
    }

    /// Load the embedded discovery limits without process environment overrides.
    ///
    /// # Errors
    /// Returns an error if the embedded limits are invalid or missing.
    pub fn shipped() -> Result<Self, KbError> {
        Self::resolve(|_| Ok(None))
    }

    /// Return the ordered environment variable keys defined in the shipped `scan.env`.
    ///
    /// # Errors
    /// Returns [`KbError::Usage`] if the embedded `scan.env` fails dotenv parsing.
    pub fn shipped_env_keys() -> Result<Vec<String>, KbError> {
        env::parse_dotenv_lines(SHIPPED_SCAN_ENV)
            .map(|pairs| pairs.into_iter().map(|(key, _)| key).collect())
            .map_err(|err| KbError::Usage(format!("invalid embedded scan.env: {err}")))
    }

    /// Maximum bytes to read from a single source file.
    #[must_use]
    pub const fn max_file_bytes(&self) -> u64 {
        self.max_file_bytes
    }

    fn resolve(lookup: impl Fn(&str) -> Result<Option<String>, KbError>) -> Result<Self, KbError> {
        let mut values = BTreeMap::new();
        let pairs = env::parse_dotenv_lines(SHIPPED_SCAN_ENV)
            .map_err(|err| KbError::Usage(format!("invalid embedded scan.env: {err}")))?;
        for (name, default) in pairs {
            let value = lookup(&name)?.unwrap_or(default);
            values.insert(name, value);
        }
        let value = |name: &str| {
            values
                .get(name)
                .ok_or_else(|| KbError::Usage(format!("missing {name}")))
        };
        let bound = |name: &str| -> Result<u64, KbError> {
            let bytes = value(name)?
                .parse()
                .map_err(|err| KbError::Usage(format!("invalid {name}: {err}")))?;
            if !(bytes > 0 && bytes < u64::MAX) {
                return Err(KbError::Usage(format!(
                    "{name} must be positive and below u64::MAX"
                )));
            }
            Ok(bytes)
        };
        Ok(Self {
            max_file_bytes: bound(env::MAX_FILE_BYTES)?,
            max_total_bytes: bound(env::MAX_TOTAL_BYTES)?,
            max_files: bound(env::MAX_FILES)?
                .try_into()
                .map_err(|err| KbError::Usage(format!("invalid {}: {err}", env::MAX_FILES)))?,
            excluded_dirs: env::comma_separated(value(env::EXCLUDED_DIRS)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_trust_cannot_override_a_conflicting_requirement() {
        let signed = Some(KbTrust::Signed);
        let pinned = Some(KbTrust::Pinned);
        let resolve = |cli, configured| setting(env::KB_TRUST, &cli, configured);
        assert!(resolve(signed, pinned).is_err());
        assert!(resolve(pinned, signed).is_err());
        assert_eq!(resolve(pinned, pinned).unwrap(), pinned);
        assert_eq!(resolve(None, signed).unwrap(), signed);
        assert_eq!(resolve(signed, None).unwrap(), signed);
        assert_eq!(resolve(None, None).unwrap(), None);
    }

    #[test]
    fn operator_bounds_are_validated_without_changing_embedded_defaults() {
        let initial = Limits::shipped().unwrap();
        let resolve = |raw: &str| {
            Limits::resolve(|name| Ok((name == env::MAX_FILE_BYTES).then(|| raw.to_owned())))
        };
        assert_eq!(resolve("73").unwrap().max_file_bytes(), 73);
        assert!(resolve("0").is_err());
        assert!(resolve(&u64::MAX.to_string()).is_err());
        assert!(resolve("invalid").is_err());
        assert_eq!(
            initial.max_file_bytes(),
            Limits::shipped().unwrap().max_file_bytes()
        );
    }
}
