// Breadcrumb: crates/qlens-core/src/derivation.rs — Provenance records describing how each fact was inferred.
//! Provenance records describing how each fact was inferred.
//!
//! Matches `derivation`.

use serde::{Deserialize, Serialize};

/// Category of inference step in a [`DerivationStep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DerivationKind {
    /// Matched a Knowledge Base API model.
    Model,
    /// Resolved an ecosystem spelling via a KB alias table.
    Alias,
    /// Applied a purpose, exposure, or inference rule.
    Rule,
    /// Depended on another fact in the graph (such as a key-wrap usage).
    Fact,
    /// Cross-domain link between code, configuration, and artifacts.
    Link,
    /// Instantiated an inter-procedural function or dependency summary.
    Summary,
    /// Matched a cryptographic constant signature.
    Constant,
}

impl DerivationKind {
    /// All valid variants in schema order.
    pub const ALL: &'static [Self] = &[
        Self::Model,
        Self::Alias,
        Self::Rule,
        Self::Fact,
        Self::Link,
        Self::Summary,
        Self::Constant,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Alias => "alias",
            Self::Rule => "rule",
            Self::Fact => "fact",
            Self::Link => "link",
            Self::Summary => "summary",
            Self::Constant => "constant",
        }
    }
}

/// Single step in the provenance chain explaining how a fact was produced.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DerivationStep {
    /// Kind of signal or rule.
    pub kind: DerivationKind,
    /// Model ID, alias reference, rule ID, or entity ID.
    #[serde(rename = "ref")]
    pub reference: String,
    /// Optional model or rule version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}
