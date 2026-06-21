// Breadcrumb: crates/qlens-core/src/value.rs — Tri-state Value<T> preserving explicit defaults and unresolved values.
//! Tri-state `Value<T>` preserving explicit defaults and unresolved values.
//!

use serde::{Deserialize, Serialize};

use crate::ids::FlowId;

/// Source of a defaulted parameter value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DefaultSource {
    /// Default defined by the cryptographic library itself.
    LibraryDefault,
    /// Default chosen by the underlying crypto provider (e.g., SunJCE).
    ProviderDefault,
    /// Default applied from system configuration (`openssl.cnf`, `java.security`, `GODEBUG`).
    SystemConfig,
}

impl DefaultSource {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::LibraryDefault,
        Self::ProviderDefault,
        Self::SystemConfig,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LibraryDefault => "library_default",
            Self::ProviderDefault => "provider_default",
            Self::SystemConfig => "system_config",
        }
    }
}

/// Reason a parameter or attribute could not be resolved statically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedReason {
    /// Depends on runtime input outside static scope.
    RuntimeInput,
    /// Read from configuration or environment whose value is not in scope.
    ExternalConfig,
    /// Multiple distinct candidate values reach the site without path separation.
    MultipleValues,
    /// Value resolved only to a pattern (for example `AES/*/NoPadding`).
    PartiallyResolved,
    /// Target could not be narrowed past dynamic dispatch.
    DynamicDispatch,
    /// Target or argument passed through reflection with non-constant name.
    Reflection,
    /// Analysis seed hit time or node budget before full resolution.
    BudgetExceeded,
    /// Container (for example PKCS#12) is encrypted without an available password.
    EncryptedContainer,
    /// Language or analysis construct is outside the current engine tier.
    UnsupportedConstruct,
    /// Source code for a called dependency is missing.
    MissingSource,
    /// User-supplied risk context (such as data lifetime) was not provided.
    NotProvided,
}

impl UnresolvedReason {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::RuntimeInput,
        Self::ExternalConfig,
        Self::MultipleValues,
        Self::PartiallyResolved,
        Self::DynamicDispatch,
        Self::Reflection,
        Self::BudgetExceeded,
        Self::EncryptedContainer,
        Self::UnsupportedConstruct,
        Self::MissingSource,
        Self::NotProvided,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuntimeInput => "runtime_input",
            Self::ExternalConfig => "external_config",
            Self::MultipleValues => "multiple_values",
            Self::PartiallyResolved => "partially_resolved",
            Self::DynamicDispatch => "dynamic_dispatch",
            Self::Reflection => "reflection",
            Self::BudgetExceeded => "budget_exceeded",
            Self::EncryptedContainer => "encrypted_container",
            Self::UnsupportedConstruct => "unsupported_construct",
            Self::MissingSource => "missing_source",
            Self::NotProvided => "not_provided",
        }
    }
}

/// Tri-state value representing resolved, defaulted, or explicitly unresolved attributes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "state",
    rename_all = "snake_case",
    bound(deserialize = "T: Deserialize<'de>")
)]
pub enum Value<T> {
    /// Determined statically from code, configuration, or artifacts.
    Resolved {
        /// Resolved value.
        value: T,
        /// Data-flow paths that established this value.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        flows: Vec<FlowId>,
    },
    /// Omitted in code and resolved from a known default.
    Defaulted {
        /// Applied default value.
        value: T,
        /// Origin of the default.
        source: DefaultSource,
    },
    /// Could not be resolved statically.
    Unresolved {
        /// Reason resolution stopped.
        reason: UnresolvedReason,
        /// Narrowed candidate values, if any.
        candidates: Vec<T>,
    },
}

impl<T> Value<T> {
    /// Returns the inner value if this attribute is [`Value::Resolved`] or [`Value::Defaulted`].
    #[must_use]
    pub const fn known(&self) -> Option<&T> {
        match self {
            Self::Resolved { value, .. } | Self::Defaulted { value, .. } => Some(value),
            Self::Unresolved { .. } => None,
        }
    }

    /// Returns `true` when this value is [`Value::Unresolved`].
    #[must_use]
    pub const fn is_unresolved(&self) -> bool {
        matches!(self, Self::Unresolved { .. })
    }

    /// Transforms any inner `T` values (resolved value, defaulted value, or candidates) using `f`.
    #[must_use]
    pub fn map<U>(self, mut f: impl FnMut(T) -> U) -> Value<U> {
        match self {
            Self::Resolved { value, flows } => Value::Resolved {
                value: f(value),
                flows,
            },
            Self::Defaulted { value, source } => Value::Defaulted {
                value: f(value),
                source,
            },
            Self::Unresolved { reason, candidates } => Value::Unresolved {
                reason,
                candidates: candidates.into_iter().map(f).collect(),
            },
        }
    }

    /// Returns any flow IDs referenced by [`Value::Resolved`], or an empty slice otherwise.
    #[must_use]
    pub fn flow_refs(&self) -> &[FlowId] {
        match self {
            Self::Resolved { flows, .. } => flows,
            Self::Defaulted { .. } | Self::Unresolved { .. } => &[],
        }
    }
}
