// Breadcrumb: crates/qlens-core/src/intern.rs — Thread-safe string and symbol interning for analysis hot paths.
//! Thread-safe string and symbol interning for analysis hot paths.
//!
//! Wraps `lasso::ThreadedRodeo` behind [`Symbols`].

use lasso::{Spur, ThreadedRodeo};

/// Compact handle representing an interned string inside [`Symbols`].
pub type Symbol = Spur;

/// Append-only, thread-safe string interner for file paths, symbols, and types.
#[derive(Debug, Default)]
pub struct Symbols {
    rodeo: ThreadedRodeo,
}

impl Symbols {
    /// Creates a new empty interner.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rodeo: ThreadedRodeo::new(),
        }
    }

    /// Interns `s` and returns its compact [`Symbol`] handle.
    #[must_use]
    pub fn intern(&self, s: &str) -> Symbol {
        self.rodeo.get_or_intern(s)
    }

    /// Resolves a previously interned [`Symbol`] back to its string slice.
    #[must_use]
    pub fn resolve(&self, sym: Symbol) -> &str {
        self.rodeo.resolve(&sym)
    }
}
