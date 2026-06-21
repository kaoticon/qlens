// Breadcrumb: crates/qlens-qlg/src/model/ids.rs — QLG envelope version, URN, date, timestamp, and entity ID types.
//! QLG envelope version, URN, date, timestamp, and entity ID types.

use std::fmt;
use std::str::FromStr;

use super::ModelError;
use qlens_core::{AssetId, ComponentId, ConfigId, SeriesId, SiteId, UsageId};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// Semantic QLG format version encoded on the wire as `"<major>.<minor>"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FormatVersion {
    /// Major format version (`1` for QLG 1.x).
    pub major: u16,
    /// Minor format version (`0` for QLG 1.0).
    pub minor: u16,
}

impl FormatVersion {
    /// Canonical QLG `1.0` format version constant.
    pub const V1_0: Self = Self { major: 1, minor: 0 };

    /// Parses and validates a `"<major>.<minor>"` format version string.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidFormatVersion`] if `raw` is not two canonical decimal components.
    pub fn parse(raw: &str) -> Result<Self, ModelError> {
        let Some((maj_str, min_str)) = raw.split_once('.') else {
            return Err(ModelError::InvalidFormatVersion(raw.to_owned()));
        };
        let is_canon_uint = |s: &str| {
            !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s == "0" || !s.starts_with('0'))
        };
        if !is_canon_uint(maj_str) || !is_canon_uint(min_str) {
            return Err(ModelError::InvalidFormatVersion(raw.to_owned()));
        }
        let major = maj_str
            .parse::<u16>()
            .map_err(|_| ModelError::InvalidFormatVersion(raw.to_owned()))?;
        let minor = min_str
            .parse::<u16>()
            .map_err(|_| ModelError::InvalidFormatVersion(raw.to_owned()))?;
        Ok(Self { major, minor })
    }

    /// Parses and validates a format version string (alias for [`Self::parse`]).
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidFormatVersion`] if `raw` is malformed.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, ModelError> {
        Self::parse(raw.as_ref())
    }

    /// Returns the canonical QLG `1.0` format version.
    #[must_use]
    pub const fn v1_0() -> Self {
        Self::V1_0
    }

    /// Returns `true` when this version matches `supported_major`.
    #[must_use]
    pub const fn is_compatible_with(self, supported_major: u16) -> bool {
        self.major == supported_major
    }
}

impl Default for FormatVersion {
    fn default() -> Self {
        Self::V1_0
    }
}

impl fmt::Display for FormatVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for FormatVersion {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for FormatVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for FormatVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for FormatVersion {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("FormatVersion")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^1\\.[0-9]+$",
        })
    }
}

/// Top-level QLG document kind (`scan`, `assessment`, or `diff`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DocKind {
    /// Full scan document containing facts and optional judgments.
    Scan,
    /// Assessment overlay referencing a prior scan document.
    Assessment,
    /// Difference document comparing two scan documents.
    Diff,
}

define_string_enum_methods!(DocKind, [
    Scan => "scan",
    Assessment => "assessment",
    Diff => "diff",
]);

/// Unique document URN (`urn:qlg:<kind>:<26-char Crockford ULID>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocUrn(pub(super) String);

impl DocUrn {
    /// Parses and validates a QLG document URN.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidDocUrn`] if the URN does not match
    /// `^urn:qlg:(scan|assessment|diff):[0-9A-HJKMNP-TV-Z]{26}$`.
    pub fn new(raw: impl Into<String>) -> Result<Self, ModelError> {
        let s = raw.into();
        let Some(rest) = s.strip_prefix("urn:qlg:") else {
            return Err(ModelError::InvalidDocUrn(s));
        };
        let Some((kind_str, ulid)) = rest.split_once(':') else {
            return Err(ModelError::InvalidDocUrn(s));
        };
        if !matches!(kind_str, "scan" | "assessment" | "diff") || !is_valid_ulid(ulid) {
            return Err(ModelError::InvalidDocUrn(s));
        }
        Ok(Self(s))
    }

    /// Constructs a validated document URN from a [`DocKind`] and 26-character Crockford ULID.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidDocUrn`] if `ulid` is not a valid 26-character Crockford ULID.
    pub fn from_parts(kind: DocKind, ulid: &str) -> Result<Self, ModelError> {
        Self::new(format!("urn:qlg:{kind}:{ulid}"))
    }

    /// Returns the document URN string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the [`DocKind`] encoded inside this URN.
    #[must_use]
    pub fn kind(&self) -> DocKind {
        let rest = self.0.strip_prefix("urn:qlg:").unwrap_or("");
        if rest.starts_with("assessment:") {
            DocKind::Assessment
        } else if rest.starts_with("diff:") {
            DocKind::Diff
        } else {
            DocKind::Scan
        }
    }

    /// Returns the 26-character ULID suffix.
    #[must_use]
    pub fn ulid(&self) -> &str {
        self.0.rsplit_once(':').map_or("", |(_, ulid)| ulid)
    }
}

fn is_valid_ulid(ulid: &str) -> bool {
    ulid.len() == 26
        && ulid.bytes().all(|b| {
            b.is_ascii_digit()
                || matches!(b, b'A'..=b'H' | b'J'..=b'K' | b'M'..=b'N' | b'P'..=b'T' | b'V'..=b'Z')
        })
}

impl fmt::Display for DocUrn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DocUrn {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for DocUrn {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for DocUrn {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for DocUrn {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("DocUrn")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^urn:qlg:(scan|assessment|diff):[0-9A-HJKMNP-TV-Z]{26}$",
        })
    }
}

/// Validated ISO calendar date formatted as `YYYY-MM-DD`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date(pub(super) String);

impl Date {
    /// Parses and validates a `YYYY-MM-DD` date string.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidDate`] if the calendar date is malformed.
    pub fn new(raw: impl Into<String>) -> Result<Self, ModelError> {
        let s = raw.into();
        if !is_valid_date_str(&s) {
            return Err(ModelError::InvalidDate(s));
        }
        Ok(Self(s))
    }

    /// Returns the date string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parses this ISO calendar date into a [`time::Date`].
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidDate`] if the stored date is rejected by `time`.
    pub fn to_time_date(&self) -> Result<time::Date, ModelError> {
        time::Date::parse(
            &self.0,
            &time::format_description::well_known::Iso8601::DATE,
        )
        .map_err(|_| ModelError::InvalidDate(self.0.clone()))
    }
}

fn is_valid_date_str(s: &str) -> bool {
    if s.len() != 10 {
        return false;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let Ok(year) = s[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    if !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max_day
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Date {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for Date {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Date {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Date {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Date")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "format": "date",
        })
    }
}

/// Validated RFC 3339 date-time string.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub(super) String);

impl Timestamp {
    /// Parses and validates an RFC 3339 timestamp string (e.g. `2026-05-16T13:40:00Z`).
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidTimestamp`] if the timestamp does not conform to RFC 3339.
    pub fn new(raw: impl Into<String>) -> Result<Self, ModelError> {
        let s = raw.into();
        if !is_valid_rfc3339(&s) {
            return Err(ModelError::InvalidTimestamp(s));
        }
        Ok(Self(s))
    }

    /// Returns the RFC 3339 timestamp string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parses this RFC 3339 timestamp and returns its UTC calendar date as a [`time::Date`].
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidTimestamp`] if the stored timestamp is rejected by `time`.
    pub fn to_utc_date(&self) -> Result<time::Date, ModelError> {
        time::OffsetDateTime::parse(&self.0, &time::format_description::well_known::Rfc3339)
            .map(|dt| dt.to_offset(time::UtcOffset::UTC).date())
            .map_err(|_| ModelError::InvalidTimestamp(self.0.clone()))
    }
}

fn is_valid_rfc3339(s: &str) -> bool {
    if s.len() < 20 {
        return false;
    }
    let bytes = s.as_bytes();
    if !is_valid_date_str(&s[..10]) || !matches!(bytes[10], b'T' | b't') {
        return false;
    }
    let rest = &s[11..];
    if rest.len() < 9 {
        return false;
    }
    let rb = rest.as_bytes();
    if rb[2] != b':' || rb[5] != b':' {
        return false;
    }
    if !rb[0..2].iter().all(u8::is_ascii_digit)
        || !rb[3..5].iter().all(u8::is_ascii_digit)
        || !rb[6..8].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let (Ok(hour), Ok(min), Ok(sec)) = (
        rest[0..2].parse::<u32>(),
        rest[3..5].parse::<u32>(),
        rest[6..8].parse::<u32>(),
    ) else {
        return false;
    };
    if hour > 23 || min > 59 || sec > 60 {
        return false;
    }
    let mut tail = &rest[8..];
    if let Some(after_dot) = tail.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return false;
        }
        tail = &after_dot[digits..];
    }
    if tail == "Z" || tail == "z" {
        return true;
    }
    if tail.len() == 6 && matches!(tail.as_bytes()[0], b'+' | b'-') && tail.as_bytes()[3] == b':' {
        let tb = tail.as_bytes();
        if tb[1..3].iter().all(u8::is_ascii_digit) && tb[4..6].iter().all(u8::is_ascii_digit) {
            if let (Ok(oh), Ok(om)) = (tail[1..3].parse::<u32>(), tail[4..6].parse::<u32>()) {
                return oh <= 23 && om <= 59;
            }
        }
    }
    false
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Timestamp {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Timestamp {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Timestamp")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "format": "date-time",
        })
    }
}

/// Polymorphic entity identifier (`assetId | componentId | usageId | siteId | configId | seriesId`) for
/// `assessment.subject` and `annotation.subject`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnyEntityId {
    /// Cryptographic asset ID.
    Asset(AssetId),
    /// Software component ID.
    Component(ComponentId),
    /// Cryptographic usage ID.
    Usage(UsageId),
    /// Source or artifact site ID.
    Site(SiteId),
    /// Incomplete configuration record ID (`cfg:<b32>`).
    Config(ConfigId),
    /// Staged data-migration patch series ID (`ps:<b32>`).
    Series(SeriesId),
}

impl AnyEntityId {
    /// Parses a QLG entity identifier into [`AnyEntityId`].
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidEntityId`] if the string is not a valid asset, component,
    /// usage, site, configuration, or series identifier.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        if let Ok(aid) = AssetId::from_str(s) {
            return Ok(Self::Asset(aid));
        }
        if let Ok(cid) = ComponentId::from_str(s) {
            return Ok(Self::Component(cid));
        }
        if let Ok(uid) = UsageId::from_str(s) {
            return Ok(Self::Usage(uid));
        }
        if let Ok(sid) = SiteId::from_str(s) {
            return Ok(Self::Site(sid));
        }
        if let Ok(cfg_id) = ConfigId::from_str(s) {
            return Ok(Self::Config(cfg_id));
        }
        if let Ok(psid) = SeriesId::from_str(s) {
            return Ok(Self::Series(psid));
        }
        Err(ModelError::InvalidEntityId(s.to_owned()))
    }

    /// Returns the canonical wire ID string.
    #[must_use]
    pub fn to_canonical_string(&self) -> String {
        match self {
            Self::Asset(id) => id.to_canonical_string(),
            Self::Component(id) => id.to_canonical_string(),
            Self::Usage(id) => id.to_canonical_string(),
            Self::Site(id) => id.to_canonical_string(),
            Self::Config(id) => id.to_canonical_string(),
            Self::Series(id) => id.to_canonical_string(),
        }
    }
}

impl fmt::Display for AnyEntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl FromStr for AnyEntityId {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl From<AssetId> for AnyEntityId {
    fn from(id: AssetId) -> Self {
        Self::Asset(id)
    }
}

impl From<ComponentId> for AnyEntityId {
    fn from(id: ComponentId) -> Self {
        Self::Component(id)
    }
}

impl From<UsageId> for AnyEntityId {
    fn from(id: UsageId) -> Self {
        Self::Usage(id)
    }
}

impl From<SiteId> for AnyEntityId {
    fn from(id: SiteId) -> Self {
        Self::Site(id)
    }
}

impl From<ConfigId> for AnyEntityId {
    fn from(id: ConfigId) -> Self {
        Self::Config(id)
    }
}

impl From<SeriesId> for AnyEntityId {
    fn from(id: SeriesId) -> Self {
        Self::Series(id)
    }
}

impl Serialize for AnyEntityId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical_string())
    }
}

impl<'de> Deserialize<'de> for AnyEntityId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for AnyEntityId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("AnyEntityId")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                generator.subschema_for::<AssetId>(),
                generator.subschema_for::<ComponentId>(),
                generator.subschema_for::<UsageId>(),
                generator.subschema_for::<SiteId>(),
                generator.subschema_for::<ConfigId>(),
                generator.subschema_for::<SeriesId>(),
            ]
        })
    }
}
