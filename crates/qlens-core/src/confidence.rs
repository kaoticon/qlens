// Breadcrumb: crates/qlens-core/src/confidence.rs — Calibrated confidence scores bounded to [0.0, 1.0].
//! Calibrated confidence scores bounded to `[0.0, 1.0]`.
//!
//! Rounding to 3 decimal places occurs only at emission via [`Confidence::emitted`],
//! preserving full precision during analysis.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Error returned when constructing a [`Confidence`] outside `[0.0, 1.0]` or non-finite.
#[derive(Debug, Error, Clone, PartialEq)]
#[error("invalid confidence score `{0}`: must be finite and in [0.0, 1.0]")]
pub struct ConfidenceError(pub f32);

/// Calibrated confidence score in `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy)]
pub struct Confidence(f32);

impl Confidence {
    /// Minimum calibrated confidence (`0.0`).
    pub const ZERO: Self = Self(0.0);
    /// Maximum calibrated confidence (`1.0`).
    pub const ONE: Self = Self(1.0);

    /// Validates and wraps a finite confidence score in `[0.0, 1.0]`.
    ///
    /// Normalizes `-0.0` to `0.0` so `Eq` and `Hash` remain consistent.
    ///
    /// # Errors
    ///
    /// Returns [`ConfidenceError`] if `value` is `NaN`, infinite, `< 0.0`, or `> 1.0`.
    pub const fn new(value: f32) -> Result<Self, ConfidenceError> {
        if !value.is_finite() || value < 0.0 || value > 1.0 {
            return Err(ConfidenceError(value));
        }
        let normalized = if value == 0.0 { 0.0 } else { value };
        Ok(Self(normalized))
    }

    /// Validates and wraps a compile-time confidence score in `[0.0, 1.0]`, panicking if invalid.
    ///
    /// Prefer evaluating in a `const` context (`const { Confidence::from_const(...) }`) so
    /// out-of-range or non-finite values fail compilation rather than panicking at runtime.
    ///
    /// # Panics
    ///
    /// Panics if `value` is `NaN`, infinite, `< 0.0`, or `> 1.0`.
    #[must_use]
    pub const fn from_const(value: f32) -> Self {
        match Self::new(value) {
            Ok(confidence) => confidence,
            Err(_) => panic!("invalid confidence score: must be finite and in [0.0, 1.0]"),
        }
    }

    /// Returns the underlying raw `f32` score for internal computation.
    #[must_use]
    pub const fn get(self) -> f32 {
        self.0
    }

    /// Returns the score rounded to 3 decimal places for deterministic QLG emission.
    #[must_use]
    pub fn emitted(self) -> f64 {
        let scaled = (f64::from(self.0) * 1000.0).round() / 1000.0;
        if scaled == 0.0 {
            0.0
        } else {
            scaled
        }
    }
}

impl PartialEq for Confidence {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for Confidence {}

impl PartialOrd for Confidence {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Confidence {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl Hash for Confidence {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_bits().hash(state);
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.emitted())
    }
}

impl Serialize for Confidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.emitted())
    }
}

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = f64::deserialize(deserializer)?;
        if !raw.is_finite() || !(0.0..=1.0).contains(&raw) {
            return Err(de::Error::custom(format!(
                "confidence out of [0, 1] range: {raw}"
            )));
        }
        #[allow(
            clippy::cast_possible_truncation,
            reason = "raw is validated finite in [0.0, 1.0], where narrowing f64 to f32 only rounds precision"
        )]
        Self::new(raw as f32).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Confidence {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Confidence")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "number",
            "minimum": 0,
            "maximum": 1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn const_constructors_and_bounds_behave_consistently() {
        const C_ZERO: Confidence = Confidence::ZERO;
        const C_ONE: Confidence = Confidence::ONE;
        const C_MID: Confidence = Confidence::from_const(0.85);
        const C_NEG_ZERO: Confidence = Confidence::from_const(-0.0);
        const RES_OK: Result<Confidence, ConfidenceError> = Confidence::new(0.5);
        const RES_ERR: Result<Confidence, ConfidenceError> = Confidence::new(1.5);

        assert_eq!(C_ZERO.get(), 0.0);
        assert_eq!(C_ONE.get(), 1.0);
        assert_eq!(C_MID.get(), 0.85);
        assert_eq!(C_NEG_ZERO, C_ZERO);
        assert_eq!(C_NEG_ZERO.get().to_bits(), 0);
        assert_eq!(RES_OK, Ok(Confidence::from_const(0.5)));
        assert_eq!(RES_ERR, Err(ConfidenceError(1.5)));

        for invalid in [-0.01_f32, 1.01, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(Confidence::new(invalid).is_err());
        }
    }

    #[test]
    #[should_panic(expected = "invalid confidence score")]
    fn from_const_panics_on_out_of_range_value() {
        let _ = Confidence::from_const(1.1);
    }
}
