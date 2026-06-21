// Breadcrumb: crates/qlens-core/src/remediation.rs — Closed vocabularies for remediation recipes, staged patch series, behavior tests, and migration profiles.
//! Closed vocabularies shared across the KB loader, QLG schema, remediation planner,
//! patch generator, and CLI.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when parsing a closed remediation vocabulary variant from a wire string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid {kind} `{value}`")]
pub struct VocabularyParseError {
    /// Vocabulary name being parsed.
    pub kind: &'static str,
    /// Unrecognized raw wire value.
    pub value: String,
}

macro_rules! closed_str_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident, kind = $kind_name:literal {
            $(
                $(#[$vmeta:meta])*
                $variant:ident => $wire:literal
            ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        $vis enum $name {
            $(
                $(#[$vmeta])*
                #[serde(rename = $wire)]
                $variant,
            )+
        }

        impl $name {
            /// All variants in schema declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Canonical wire identifier.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = VocabularyParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(VocabularyParseError {
                        kind: $kind_name,
                        value: s.to_owned(),
                    }),
                }
            }
        }
    };
}

closed_str_enum!(
    /// Ordered stage kind in a staged data-migration patch series.
    pub enum StageKind, kind = "stage kind" {
        /// Stage 1: readers accept both legacy and new versioned formats.
        DualRead => "dual_read",
        /// Stage 2: writers emit the new format with a version marker.
        VersionedWrite => "versioned_write",
        /// Stage 3: planned backfill of legacy records (`steps[]` and `affected_sinks[]`).
        Backfill => "backfill",
        /// Stage 4: readers retire legacy format support.
        RetireLegacyRead => "retire_legacy_read",
    }
);

impl StageKind {
    /// Canonical 1-based sequence number enforcing the fixed migration stage order.
    #[must_use]
    pub const fn stage_number(self) -> u32 {
        match self {
            Self::DualRead => 1,
            Self::VersionedWrite => 2,
            Self::Backfill => 3,
            Self::RetireLegacyRead => 4,
        }
    }
}

closed_str_enum!(
    /// Closed deployment evidence identifiers for staged data-migration gates.
    pub enum SeriesEvidence, kind = "series evidence" {
        /// Dual-read readers are deployed across all consumers.
        DeployedReader => "deployed_reader",
        /// Versioned writers are deployed across all producers.
        DeployedWriter => "deployed_writer",
        /// Timestamp (`RFC 3339`) after which no legacy writer can write records.
        NoLegacyWritesSince => "no_legacy_writes_since",
        /// Stored record backfill has completed.
        BackfillComplete => "backfill_complete",
        /// Configured retention window has elapsed cleanly.
        RetentionElapsed => "retention_elapsed",
    }
);

closed_str_enum!(
    /// Current lifecycle state of a stage inside `Remediation.series`.
    pub enum SeriesStageStatus, kind = "series stage status" {
        /// Planned stage with unmet prerequisites or manual execution only (such as `backfill`).
        Planned => "planned",
        /// Blocked awaiting base-revision stage presence or operator attestation.
        Blocked => "blocked",
        /// Stage patch was generated in the current preview.
        Generated => "generated",
        /// Stage patch edits are already present in the base revision.
        Present => "present",
    }
);

closed_str_enum!(
    /// Behavior-test category in KB recipes and QLG verification records.
    pub enum BehaviorTestKind, kind = "behavior test kind" {
        /// Round-trip operation test (encapsulate/decapsulate, encrypt/decrypt, sign/verify).
        RoundTrip => "round_trip",
        /// Negative rejection test (tampered ciphertext/signature, wrong key, wrong version).
        Negative => "negative",
        /// Peer negotiation and classical fallback compatibility check.
        NegotiationFallback => "negotiation_fallback",
        /// Legacy record read check generated against unpatched base revision output.
        LegacyRead => "legacy_read",
    }
);

closed_str_enum!(
    /// Supported behavior-test runner frameworks.
    pub enum BehaviorTestFramework, kind = "behavior test framework" {
        /// Go standard `testing` package (`go test`).
        GoTesting => "go_testing",
        /// JVM JUnit (`mvn test` / `gradle test`).
        Junit => "junit",
        /// Python `pytest`.
        Pytest => "pytest",
        /// Node.js built-in `node:test` runner.
        NodeTest => "node_test",
        /// Rust `#[test]` cargo harness.
        RustTest => "rust_test",
        /// .NET xUnit runner (`dotnet test`).
        Xunit => "xunit",
        /// .NET NUnit runner (`dotnet test`).
        Nunit => "nunit",
        /// C/C++ executable built and executed via repository build tooling.
        CBinary => "c_binary",
    }
);

closed_str_enum!(
    /// Per-test execution outcome recorded in `PatchVerification::behavior_tests`.
    pub enum BehaviorTestOutcome, kind = "behavior test outcome" {
        /// Test passed inside the isolated worktree.
        Passed => "passed",
        /// Test ran and failed assertions or exited non-zero.
        Failed => "failed",
        /// Test exceeded the configured verification timeout.
        TimedOut => "timed_out",
        /// Test was skipped due to missing prerequisite or environment constraint.
        Skipped => "skipped",
        /// Test was not executed (for example `--verify` not supplied).
        NotRun => "not_run",
    }
);

closed_str_enum!(
    /// Supported package manifest editors in KB recipe `dependency` clauses.
    pub enum ManifestKind, kind = "manifest kind" {
        /// Go `go.mod` module manifest.
        GoMod => "go_mod",
        /// Go toolchain / `go` directive.
        GoToolchain => "go_toolchain",
        /// Rust `Cargo.toml`.
        Cargo => "cargo",
        /// Maven `pom.xml`.
        Maven => "maven",
        /// Gradle `build.gradle` / `build.gradle.kts` / version catalog.
        Gradle => "gradle",
        /// Node `package.json`.
        Npm => "npm",
        /// Python `pyproject.toml`.
        Pyproject => "pyproject",
        /// Python `requirements*.txt`.
        Requirements => "requirements",
        /// .NET MSBuild `*.csproj`.
        Csproj => "csproj",
    }
);

closed_str_enum!(
    /// Fact-relative member target role in an `edit_set` recipe.
    pub enum EditSetTarget, kind = "edit_set target" {
        /// Remediation's own migration edit target.
        Target => "target",
        /// Remote protocol peer endpoint linked via flow or `usage_links`.
        Peer => "peer",
        /// Producer site at the origin of a `data_in` flow.
        Producer => "producer",
        /// Consumer site at the destination of a `data_out` flow.
        Consumer => "consumer",
    }
);

closed_str_enum!(
    /// Migration profile target kind values selectable in `applies_to.profile_kinds`.
    pub enum ProfileTargetKind, kind = "profile target kind" {
        /// Restrict minimum TLS version on a listener.
        TlsMinimum => "tls_minimum",
        /// Pin accepted JWT verification algorithms to a trusted issuer policy.
        JwtIssuerPolicy => "jwt_issuer_policy",
        /// Migrate persisted stored envelopes with optional dual-read staging.
        StoredEnvelope => "stored_envelope",
        /// Enable hybrid post-quantum key exchange with classical compatibility.
        HybridKeyExchange => "hybrid_key_exchange",
        /// Migrate public-key encryption or KEM to a target parameter set.
        KemMigration => "kem_migration",
        /// Migrate digital signatures to dual, composite, or pure PQ schemes.
        SignatureMigration => "signature_migration",
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_vocabularies_roundtrip_wire_names() {
        for &stage in StageKind::ALL {
            assert_eq!(StageKind::from_str(stage.as_str()).unwrap(), stage);
        }
        assert!(
            StageKind::DualRead < StageKind::VersionedWrite
                && StageKind::VersionedWrite < StageKind::Backfill
                && StageKind::Backfill < StageKind::RetireLegacyRead
        );
        for &ev in SeriesEvidence::ALL {
            assert_eq!(SeriesEvidence::from_str(ev.as_str()).unwrap(), ev);
        }
        for &st in SeriesStageStatus::ALL {
            assert_eq!(SeriesStageStatus::from_str(st.as_str()).unwrap(), st);
        }
        for &k in BehaviorTestKind::ALL {
            assert_eq!(BehaviorTestKind::from_str(k.as_str()).unwrap(), k);
        }
        for &fw in BehaviorTestFramework::ALL {
            assert_eq!(BehaviorTestFramework::from_str(fw.as_str()).unwrap(), fw);
        }
        for &out in BehaviorTestOutcome::ALL {
            assert_eq!(BehaviorTestOutcome::from_str(out.as_str()).unwrap(), out);
        }
        for &mk in ManifestKind::ALL {
            assert_eq!(ManifestKind::from_str(mk.as_str()).unwrap(), mk);
        }
        for &tgt in EditSetTarget::ALL {
            assert_eq!(EditSetTarget::from_str(tgt.as_str()).unwrap(), tgt);
        }
        for &pk in ProfileTargetKind::ALL {
            assert_eq!(ProfileTargetKind::from_str(pk.as_str()).unwrap(), pk);
        }
    }
}
