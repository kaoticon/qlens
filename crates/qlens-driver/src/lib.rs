// Breadcrumb: crates/qlens-driver/src/lib.rs
//! Shared source discovery, KB loading, scan orchestration, gating, export and explanation driver.
//!
//! # Exit codes
//!
//! | Code | Meaning | Produced by |
//! | --- | --- | --- |
//! | `0` | Success, or the gate passed | every command |
//! | `1` | Policy violation at or above the threshold (or unknown with `--fail-on-unknown`) | `gate`, `scan --fail-on`, policy gate presets |
//! | `2` | Gate could not decide: unresolved evidence or incomplete coverage | `gate`, `scan --fail-on` |
//! | `3` | Runtime error: I/O, invalid input file, failed verification or internal error | every command |
//! | `64` | Usage error: invalid arguments or conflicting settings (`EX_USAGE`) | argument parsing and configuration checks |

pub mod discover;
pub mod env;
pub mod explain;
pub mod export;
pub mod gate;
pub mod kb;
pub mod report;
pub mod scan;

use std::process::ExitCode;

pub use scan::{
    assess, call_counts, scan, scan_config_digest, scan_urn, timestamp_from_unix_seconds,
};

/// Process exit status for every QLens command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Status {
    /// Command succeeded, or the gate passed.
    Success = 0,
    /// Policy violation at or above the threshold (or unknown with `--fail-on-unknown`).
    Violation = 1,
    /// Gate could not decide: unresolved evidence or incomplete coverage.
    Unknown = 2,
    /// Runtime error: I/O, invalid input file, failed verification or internal error.
    Failure = 3,
    /// Usage error: invalid arguments or conflicting settings (`EX_USAGE`).
    Usage = 64,
}

impl From<Status> for ExitCode {
    fn from(status: Status) -> Self {
        Self::from(status as u8)
    }
}

/// Command error carrying its process exit status.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Invalid arguments or conflicting configuration.
    #[error("{0}")]
    Usage(String),
    /// Any other failure.
    #[error(transparent)]
    Failure(#[from] anyhow::Error),
}

impl CliError {
    /// Map this error to its process exit status.
    #[must_use]
    pub const fn status(&self) -> Status {
        match self {
            Self::Usage(_) => Status::Usage,
            Self::Failure(_) => Status::Failure,
        }
    }
}
