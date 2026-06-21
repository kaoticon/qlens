// Breadcrumb: crates/qlens-frontend-common/src/frontend.rs — Language frontend trait, lowering output, and sink lookup contract.
//! Language frontend trait, lowering output, and read-only sink lookup contract.

use qlens_core::{ClassifiedFile, Symbols};
use qlens_ir::{Language, Module};
use thiserror::Error;

/// Errors returned by a language [`Frontend`] while parsing or lowering a source file to `qIR`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FrontendError {
    /// Underlying source text was not valid UTF-8 or the parser failed to initialize.
    #[error("parse error in `{file}`: {reason}")]
    Parse {
        /// Workspace-relative file path.
        file: String,
        /// Explanation of the parse failure.
        reason: String,
    },

    /// Lowering encountered an unrecoverable structural error.
    #[error("lowering error in `{file}`: {reason}")]
    Lowering {
        /// Workspace-relative file path.
        file: String,
        /// Explanation of the lowering error.
        reason: String,
    },

    /// Constructed `qIR` module failed structural SSA validation.
    #[error("invalid qIR produced for `{file}`: {reason}")]
    InvalidIr {
        /// Workspace-relative file path.
        file: String,
        /// Validation error message.
        reason: String,
    },
}

/// Output produced by lowering a single source file into `qIR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lowered {
    /// Base `qIR` module lowered from the file's syntax and base hints.
    pub module: Module,
    /// Optional enriched `qIR` module produced when supplemental hints refine instructions.
    pub enriched: Option<Module>,
    /// Whether the parser recovered from one or more syntax errors.
    pub recovered: bool,
}

impl Lowered {
    /// Wraps a single lowered module without an enriched view.
    #[must_use]
    pub const fn plain(module: Module, recovered: bool) -> Self {
        Self {
            module,
            enriched: None,
            recovered,
        }
    }
}

/// Read-only sink classification lookup shared by frontends that inspect symbol sinks.
///
/// Configured frontends store their base lookup handle (and any optional enrichment hints)
/// directly inside the frontend struct so [`Frontend::lower`] stays uniform across languages.
pub trait SinkLookup: Send + Sync {
    /// Returns the sink kind identifier for a qualified symbol, if the symbol is a known sink.
    fn lookup_sink(&self, qualified_symbol: &str) -> Option<&str>;
}

/// Language frontend contract.
///
/// Frontends lower a single source file into language-neutral `qIR` without performing
/// whole-program analysis. Any base knowledge-base handle or optional enrichment hints are
/// carried on the concrete frontend struct configured at construction time.
pub trait Frontend: Send + Sync {
    /// Primary programming language produced by this frontend.
    fn language(&self) -> Language;

    /// Returns `true` when `file` should be lowered by this frontend.
    fn accepts(&self, file: &ClassifiedFile) -> bool;

    /// Parses and lowers `src` into a validated [`Lowered`] `qIR` result.
    ///
    /// # Errors
    ///
    /// Returns [`FrontendError`] on unreadable encoding, parser failure, or invalid `qIR`.
    fn lower(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<Lowered, FrontendError>;
}
