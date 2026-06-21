// Breadcrumb: crates/qlens-core/src/calg.rs — Canonical algorithm identifier (calg) parsing, validation, and formatting.
//! Canonical algorithm identifier (`calg`) parsing, validation, and formatting.
//!
//! The wire grammar uses the following syntax:
//! `calg:<registry-id>[@<parameter-set>]`.
//!
//! Algorithm parameters live separately from identity (for example in [`AlgorithmWithParams`],
//! `Usage::params`, or `ConfigurationRecord::params`).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Scalar or list value used for algorithm and usage parameters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum ParamValue {
    /// Boolean flag value.
    Bool(bool),
    /// Signed 64-bit integer value (key size, iterations, tag length, etc.).
    Int(i64),
    /// String value (algorithm name, mode, curve, padding, etc.).
    String(String),
    /// Ordered list of string values (for example TLS groups or cipher suites).
    List(Vec<String>),
}

impl fmt::Display for ParamValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int(n) => write!(f, "{n}"),
            Self::String(s) => f.write_str(s),
            Self::List(items) => {
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        f.write_str(",")?;
                    }
                    f.write_str(item)?;
                }
                Ok(())
            }
        }
    }
}

/// Errors returned when constructing or parsing a [`Calg`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CalgError {
    /// Input string did not start with `calg:`.
    #[error("calg URI must start with `calg:`: `{0}`")]
    MissingPrefix(String),

    /// Registry identifier failed validation (`[a-z0-9][a-z0-9-]*`).
    #[error("invalid calg registry identifier `{0}`")]
    InvalidRegistryId(String),

    /// Parameter set failed validation (`[A-Za-z0-9-]+`).
    #[error("invalid calg parameter set `{0}`")]
    InvalidParameterSet(String),

    /// Pure `calg:` identity string unexpectedly carried a `?` query string.
    #[error("calg URI must not contain query parameters: `{0}`")]
    UnexpectedQuery(String),
}

/// Canonical algorithm identifier (`calg:<registry-id>[@<parameter-set>]`).
///
/// Equality, ordering, and hashing compare `(registry_id, parameter_set)` directly without
/// allocating strings. Algorithm parameters belong outside [`Calg`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Calg {
    /// Canonical lowercase registry ID (`aes`, `rsa-oaep`, `ml-kem`, etc.).
    registry_id: String,
    /// Optional named parameter set (`ML-KEM-768`, `ML-DSA-65`, etc.).
    parameter_set: Option<String>,
}

/// Canonical algorithm identity paired with a separate parameter map.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AlgorithmWithParams {
    /// Canonical algorithm identity (`calg:<registry-id>[@<parameter-set>]`).
    pub algorithm: Calg,
    /// Parameters carried alongside, rather than inside, [`Calg`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, ParamValue>,
}

impl Calg {
    /// URI scheme prefix used by canonical algorithm identifiers.
    pub const SCHEME: &'static str = "calg:";

    /// Returns `true` when `s` starts with the canonical `calg:` URI prefix.
    #[must_use]
    pub fn has_scheme(s: &str) -> bool {
        s.starts_with(Self::SCHEME)
    }

    /// Removes a leading `calg:` URI prefix when present.
    #[must_use]
    pub fn strip_scheme(s: &str) -> &str {
        s.strip_prefix(Self::SCHEME).unwrap_or(s)
    }

    /// Returns `id_or_uri` trimmed with a leading `calg:` scheme prefix ensured.
    #[must_use]
    pub fn ensure_uri(id_or_uri: &str) -> String {
        let trimmed = id_or_uri.trim();
        if Self::has_scheme(trimmed) {
            trimmed.to_owned()
        } else {
            format!("{}{trimmed}", Self::SCHEME)
        }
    }

    /// Returns the canonical lowercase registry identifier.
    #[must_use]
    pub fn registry_id(&self) -> &str {
        &self.registry_id
    }

    /// Returns the optional named parameter set identifier.
    #[must_use]
    pub fn parameter_set(&self) -> Option<&str> {
        self.parameter_set.as_deref()
    }

    /// Constructs and validates a bare [`Calg`] from a registry identifier without a parameter set.
    ///
    /// # Errors
    ///
    /// Returns [`CalgError`] if `registry_id` fails grammar validation.
    pub fn from_id(registry_id: impl Into<String>) -> Result<Self, CalgError> {
        Self::new(registry_id, None)
    }

    /// Constructs and validates a [`Calg`] from a registry ID and optional named parameter set.
    ///
    /// # Errors
    ///
    /// Returns [`CalgError`] if `registry_id` or `parameter_set` violates the `calg` grammar in
    /// `schema/qlg-1.0.schema.json`.
    pub fn new(
        registry_id: impl Into<String>,
        parameter_set: Option<String>,
    ) -> Result<Self, CalgError> {
        let registry_id = registry_id.into();
        if !is_valid_registry_id(&registry_id) {
            return Err(CalgError::InvalidRegistryId(registry_id));
        }
        if let Some(ref ps) = parameter_set {
            if !is_valid_parameter_set(ps) {
                return Err(CalgError::InvalidParameterSet(ps.clone()));
            }
        }
        Ok(Self {
            registry_id,
            parameter_set,
        })
    }

    /// Parses a pure `calg:` URI string (`calg:<registry-id>[@<parameter-set>]`).
    ///
    /// # Errors
    ///
    /// Returns [`CalgError`] if the prefix, registry ID, or parameter set is invalid, or if a
    /// query string (`?`) is present.
    pub fn parse(s: &str) -> Result<Self, CalgError> {
        let Some(rest) = s.strip_prefix(Self::SCHEME) else {
            return Err(CalgError::MissingPrefix(s.to_owned()));
        };
        if rest.contains('?') {
            return Err(CalgError::UnexpectedQuery(s.to_owned()));
        }

        let (registry_id, parameter_set) = match rest.split_once('@') {
            Some((reg, ps)) => {
                if !is_valid_parameter_set(ps) {
                    return Err(CalgError::InvalidParameterSet(ps.to_owned()));
                }
                (reg.to_owned(), Some(ps.to_owned()))
            }
            None => (rest.to_owned(), None),
        };

        if !is_valid_registry_id(&registry_id) {
            return Err(CalgError::InvalidRegistryId(registry_id));
        }

        Ok(Self {
            registry_id,
            parameter_set,
        })
    }

    /// Formats this `Calg` into its canonical URI form.
    #[must_use]
    pub fn to_canonical(&self) -> String {
        let mut out = String::from(Self::SCHEME);
        out.push_str(&self.registry_id);
        if let Some(ref ps) = self.parameter_set {
            out.push('@');
            out.push_str(ps);
        }
        out
    }
}

impl fmt::Display for Calg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical())
    }
}

impl FromStr for Calg {
    type Err = CalgError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Calg {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical())
    }
}

impl<'de> Deserialize<'de> for Calg {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Calg {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Calg")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^calg:[a-z0-9][a-z0-9-]*(@[A-Za-z0-9-]+)?$",
        })
    }
}

/// Returns `true` when `s` matches `[a-z0-9][a-z0-9-]*`.
fn is_valid_registry_id(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'0'..=b'9'))
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Returns `true` when `s` matches `[A-Za-z0-9-]+`.
fn is_valid_parameter_set(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-'))
}
