// Breadcrumb: crates/qlens-core/src/symbol.rs — Canonical symbol path newtype shared across qIR and analysis crates.
//! Canonical symbol path wrapper shared across `qIR`, frontends, and analysis.

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Serialize};

/// Canonical symbol path used for static calls, imports, and globals.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SymbolPath(pub String);

impl SymbolPath {
    /// Wraps a string value as this identifier type.
    #[must_use]
    #[inline]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the underlying string slice.
    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for SymbolPath {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SymbolPath {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SymbolPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for SymbolPath {
    #[inline]
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<String> for SymbolPath {
    #[inline]
    fn from(s: String) -> Self {
        Self(s)
    }
}
