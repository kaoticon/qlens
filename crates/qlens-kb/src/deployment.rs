// Breadcrumb: crates/qlens-kb/src/deployment.rs — Operator-approved KB archive selection and evidence records.
//! QLens › Knowledge base › Operator-approved archive selection and evidence.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::bundle::archive_name;
use crate::ext::Extension;
use crate::{BundleError, Kb, TrustPolicy};

/// Operator requirement for every archive in a selection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KbTrust {
    /// Require a Sigstore publisher signature (and ML-DSA-87 co-signature when trusted PQ keys are configured), plus any archive digest.
    Signed,
    /// Require a reviewed file digest. Verify any signatures present.
    #[default]
    Pinned,
}

impl FromStr for KbTrust {
    type Err = BundleError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "signed" => Ok(Self::Signed),
            "pinned" => Ok(Self::Pinned),
            _ => Err(BundleError::InvalidArchive(
                "KB trust must be signed or pinned".into(),
            )),
        }
    }
}

impl fmt::Display for KbTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Signed => "signed",
            Self::Pinned => "pinned",
        })
    }
}

/// Transport checks for one archive, independent of its logical content digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArchiveEvidence {
    /// Operator pin, optional only for a signed base.
    pub expected_sha256: Option<String>,
    /// Full digest of the bytes used to build the index.
    pub actual_sha256: String,
    /// Whether both publisher signatures were verified.
    pub signed: bool,
    /// Approved KB extension namespace, absent for the base.
    pub namespace: Option<String>,
}

/// Redacted evidence for verification and installation reports.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeploymentEvidence {
    /// Requested verification mode.
    pub trust: KbTrust,
    /// Base first, then KB extensions in application order.
    pub archives: Vec<ArchiveEvidence>,
}

/// Verification requirements from an independent operator configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeploymentPolicy {
    // Internal packager/cache paths retain their verification settings and never
    // produce deployment evidence.
    pub(crate) mode: Option<KbTrust>,
    pub(crate) pin: Option<String>,
    pub(crate) trust: TrustPolicy,
}

// Only retained in memory. Serialized evidence can never authorize a load.
#[derive(Debug)]
pub(crate) struct VerifiedDeployment {
    policy: DeploymentPolicy,
    publishers: Vec<TrustPolicy>,
    pub(crate) digest: qlens_core::Digest,
    pub(crate) evidence: DeploymentEvidence,
    pub(crate) pq_verified: bool,
}

fn require_strict(trust: &TrustPolicy) -> Result<(), BundleError> {
    if trust.allow_unsigned
        || (!trust.pq_trust.trusted_keys.is_empty() && !trust.pq_trust.require_pq_signature)
    {
        return Err(BundleError::InvalidSignature(
            "KB deployment cannot use development signature overrides".into(),
        ));
    }
    Ok(())
}

impl DeploymentPolicy {
    /// Validate the mode, full base archive digest and publisher requirements.
    ///
    /// # Errors
    ///
    /// Rejects missing required pins, noncanonical digests and development overrides.
    pub fn new(mode: KbTrust, pin: Option<&str>, trust: TrustPolicy) -> Result<Self, BundleError> {
        require_strict(&trust)?;
        if let Some(pin) = pin {
            archive_name(pin)?;
        } else if mode == KbTrust::Pinned {
            return Err(BundleError::InvalidArchive(
                "pinned KB trust requires a sha256: archive pin".into(),
            ));
        }
        Ok(Self {
            mode: Some(mode),
            pin: pin.map(str::to_owned),
            trust,
        })
    }

    pub(crate) fn internal(trust: &TrustPolicy) -> Self {
        Self {
            mode: None,
            pin: None,
            trust: trust.clone(),
        }
    }

    pub(crate) fn validate_extensions(&self, extensions: &[Extension]) -> Result<(), BundleError> {
        for ext in extensions {
            let digest = ext.digest.to_canonical_string();
            archive_name(&digest)?;
            if self.mode.is_some() {
                require_strict(&ext.trust)?;
            }
        }
        Ok(())
    }

    /// Check an already loaded, unmodified selection against the current
    /// requirements, including publisher keys, revocations and ordered extensions.
    /// File locations are immaterial. An unpinned signed base can satisfy the
    /// same requirements at different releases.
    #[must_use]
    pub fn matches(&self, kb: &Kb, extensions: &[Extension]) -> bool {
        if kb.deployment().is_none() {
            return false;
        }
        let Some(loaded) = &kb.deployment else {
            return false;
        };
        loaded.policy == *self
            && loaded
                .publishers
                .iter()
                .eq(extensions.iter().map(|ext| &ext.trust))
            && loaded
                .evidence
                .archives
                .iter()
                .skip(1)
                .zip(extensions)
                .all(|(archive, ext)| {
                    archive.namespace.as_deref() == Some(ext.namespace.as_str())
                        && archive.actual_sha256 == ext.digest.to_canonical_string()
                })
    }

    pub(crate) fn record(
        &self,
        kb: &mut Kb,
        extensions: &[Extension],
        archives: Vec<ArchiveEvidence>,
        pq_verified: bool,
    ) {
        if let Some(trust) = self.mode {
            kb.record_deployment(VerifiedDeployment {
                policy: self.clone(),
                publishers: extensions.iter().map(|ext| ext.trust.clone()).collect(),
                digest: kb.digest(),
                evidence: DeploymentEvidence { trust, archives },
                pq_verified,
            });
        }
    }
}
