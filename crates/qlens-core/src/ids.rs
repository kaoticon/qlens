// Breadcrumb: crates/qlens-core/src/ids.rs — Typed, deterministic, content-addressed entity and asset identifiers.
//! Typed, deterministic, content-addressed entity and asset identifiers.
//!
//! All base32 identifiers use the first 128 bits of BLAKE3 over a canonical
//! length-prefixed input tuple (`IdInput`), encoded in lowercase unpadded
//! RFC 4648 base32 (26 characters). `Ord` compares the formatted ASCII byte
//! order so `BTreeMap` iteration matches QLG canonical ordering.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::str::FromStr;
use std::sync::LazyLock;

use data_encoding::{Encoding, Specification, HEXLOWER};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Canonical lowercase unpadded RFC 4648 base32 encoding (`a-z`, `2-7`).
static BASE32_LOWER_NOPAD: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.encoding()
        .expect("static lowercase base32 specification must be valid")
});

/// Errors returned when parsing or validating identifiers and digests.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdError {
    /// Missing or mismatched `<prefix>:` header.
    #[error("invalid identifier prefix: expected `{expected}:`, got `{got}`")]
    InvalidPrefix {
        /// Expected prefix before `:`.
        expected: &'static str,
        /// Actual input string.
        got: String,
    },

    /// Payload length did not match the expected byte/character length.
    #[error("invalid identifier length for `{prefix}`: expected {expected} chars, got {actual}")]
    InvalidLength {
        /// Identifier prefix.
        prefix: &'static str,
        /// Expected character count.
        expected: usize,
        /// Actual character count.
        actual: usize,
    },

    /// Payload failed base32 or lowercase hex decoding.
    #[error("malformed identifier payload for `{prefix}`: {reason}")]
    MalformedPayload {
        /// Identifier prefix.
        prefix: &'static str,
        /// Failure reason.
        reason: String,
    },
}

/// Canonical length-prefixed tuple encoder for deriving deterministic IDs.
///
/// Each field is preceded by its little-endian `u32` byte length so adjacent
/// strings cannot collide (`("ab", "c") != ("a", "bc")`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdInput {
    buf: Vec<u8>,
}

impl IdInput {
    /// Creates an empty ID input buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a UTF-8 string field prefixed by its `u32` byte length.
    ///
    /// # Panics
    ///
    /// Panics if `s.len()` exceeds `u32::MAX`.
    pub fn with_field_str(&mut self, s: &str) -> &mut Self {
        self.with_field_bytes(s.as_bytes())
    }

    /// Appends a raw byte slice field prefixed by its `u32` length.
    ///
    /// # Panics
    ///
    /// Panics if `bytes.len()` exceeds `u32::MAX`.
    pub fn with_field_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        let len = u32::try_from(bytes.len()).expect("ID input field exceeds u32::MAX bytes");
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(bytes);
        self
    }

    /// Appends an optional UTF-8 string field prefixed by a `0u8`/`1u8` presence tag.
    pub fn with_field_opt_str(&mut self, s: Option<&str>) -> &mut Self {
        match s {
            Some(v) => {
                self.buf.push(1);
                self.with_field_str(v);
            }
            None => {
                self.buf.push(0);
            }
        }
        self
    }

    /// Appends a `u32` scalar field in little-endian order.
    pub fn with_field_u32(&mut self, n: u32) -> &mut Self {
        self.buf.extend_from_slice(&n.to_le_bytes());
        self
    }

    /// Appends an ordered sequence of string items prefixed by a `u32` item count.
    ///
    /// # Panics
    ///
    /// Panics if item count or any item length exceeds `u32::MAX`.
    pub fn with_field_list<I, S>(&mut self, items: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        I::IntoIter: ExactSizeIterator,
        S: AsRef<str>,
    {
        let iter = items.into_iter();
        let count = u32::try_from(iter.len()).expect("ID input list exceeds u32::MAX items");
        self.buf.extend_from_slice(&count.to_le_bytes());
        for item in iter {
            self.with_field_str(item.as_ref());
        }
        self
    }

    /// Returns the encoded canonical input bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

/// Marker trait identifying a base32 entity ID family and its wire prefix.
pub trait IdKind: Copy + Eq + fmt::Debug + 'static {
    /// Wire prefix preceding `:` (for example `"u"` for `UsageId`).
    const PREFIX: &'static str;
    /// Distinct JSON Schema definition name (for example `"UsageId"`).
    const SCHEMA_NAME: &'static str;
}

/// Marker for [`UsageId`] (`u:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UsageKind;
impl IdKind for UsageKind {
    const PREFIX: &'static str = "u";
    const SCHEMA_NAME: &'static str = "UsageId";
}

/// Marker for [`SiteId`] (`s:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SiteKind;
impl IdKind for SiteKind {
    const PREFIX: &'static str = "s";
    const SCHEMA_NAME: &'static str = "SiteId";
}

/// Marker for [`FlowId`] (`f:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKind;
impl IdKind for FlowKind {
    const PREFIX: &'static str = "f";
    const SCHEMA_NAME: &'static str = "FlowId";
}

/// Marker for [`EvidenceId`] (`e:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvidenceKindId;
impl IdKind for EvidenceKindId {
    const PREFIX: &'static str = "e";
    const SCHEMA_NAME: &'static str = "EvidenceId";
}

/// Marker for [`ComponentId`] (`c:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ComponentKind;
impl IdKind for ComponentKind {
    const PREFIX: &'static str = "c";
    const SCHEMA_NAME: &'static str = "ComponentId";
}

/// Marker for [`LibId`] (`lib:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LibKind;
impl IdKind for LibKind {
    const PREFIX: &'static str = "lib";
    const SCHEMA_NAME: &'static str = "LibId";
}

/// Marker for [`ProtoId`] (`proto:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtoKind;
impl IdKind for ProtoKind {
    const PREFIX: &'static str = "proto";
    const SCHEMA_NAME: &'static str = "ProtoId";
}

/// Marker for [`ConfigId`] (`cfg:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConfigKind;
impl IdKind for ConfigKind {
    const PREFIX: &'static str = "cfg";
    const SCHEMA_NAME: &'static str = "ConfigId";
}

/// Marker for [`AssessmentId`] (`a:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssessmentKind;
impl IdKind for AssessmentKind {
    const PREFIX: &'static str = "a";
    const SCHEMA_NAME: &'static str = "AssessmentId";
}

/// Marker for [`PriorityId`] (`pri:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PriorityKind;
impl IdKind for PriorityKind {
    const PREFIX: &'static str = "pri";
    const SCHEMA_NAME: &'static str = "PriorityId";
}

/// Marker for [`RemediationId`] (`r:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RemediationKind;
impl IdKind for RemediationKind {
    const PREFIX: &'static str = "r";
    const SCHEMA_NAME: &'static str = "RemediationId";
}

/// Marker for [`PatchId`] (`p:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PatchKind;
impl IdKind for PatchKind {
    const PREFIX: &'static str = "p";
    const SCHEMA_NAME: &'static str = "PatchId";
}

/// Marker for [`AnnotationId`] (`n:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AnnotationKindId;
impl IdKind for AnnotationKindId {
    const PREFIX: &'static str = "n";
    const SCHEMA_NAME: &'static str = "AnnotationId";
}

/// Marker for [`SeriesId`] (`ps:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SeriesKind;
impl IdKind for SeriesKind {
    const PREFIX: &'static str = "ps";
    const SCHEMA_NAME: &'static str = "SeriesId";
}

/// Marker for [`QuestionId`] (`q:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuestionKind;
impl IdKind for QuestionKind {
    const PREFIX: &'static str = "q";
    const SCHEMA_NAME: &'static str = "QuestionId";
}

/// Marker for [`LocalKeyId`] (`key:local:<b32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalKeyKind;
impl IdKind for LocalKeyKind {
    const PREFIX: &'static str = "key:local";
    const SCHEMA_NAME: &'static str = "LocalKeyId";
}

/// Content-addressed stable identifier formatted as `<prefix>:<26 lowercase base32 chars>`.
pub struct Id<K: IdKind> {
    bytes: [u8; 16],
    _kind: PhantomData<K>,
}

/// Identifier for a cryptographic usage (`u:<b32>`).
pub type UsageId = Id<UsageKind>;
/// Identifier for a source or artifact site (`s:<b32>`).
pub type SiteId = Id<SiteKind>;

/// Adds site references in stable order, keeping one occurrence of each ID.
pub fn merge_site_ids(dst: &mut Vec<SiteId>, extra: &[SiteId]) {
    for &sid in extra {
        if !dst.contains(&sid) {
            dst.push(sid);
        }
    }
    dst.sort();
    dst.dedup();
}
/// Identifier for a data-flow path (`f:<b32>`).
pub type FlowId = Id<FlowKind>;
/// Identifier for an evidence item (`e:<b32>`).
pub type EvidenceId = Id<EvidenceKindId>;
/// Identifier for a software component (`c:<b32>`).
pub type ComponentId = Id<ComponentKind>;
/// Identifier for an in-house wrapper library asset (`lib:<b32>`).
pub type LibId = Id<LibKind>;
/// Identifier for a protocol configuration asset (`proto:<b32>`).
pub type ProtoId = Id<ProtoKind>;
/// Identifier for an incomplete configuration record (`cfg:<b32>`).
pub type ConfigId = Id<ConfigKind>;
/// Identifier for an assessment (`a:<b32>`).
pub type AssessmentId = Id<AssessmentKind>;
/// Identifier for a finding priority (`pri:<b32>`).
pub type PriorityId = Id<PriorityKind>;
/// Identifier for a remediation (`r:<b32>`).
pub type RemediationId = Id<RemediationKind>;
/// Identifier for a patch (`p:<b32>`).
pub type PatchId = Id<PatchKind>;
/// Identifier for an annotation (`n:<b32>`).
pub type AnnotationId = Id<AnnotationKindId>;
/// Identifier for a staged data-migration patch series (`ps:<b32>`).
pub type SeriesId = Id<SeriesKind>;
/// Identifier for a content-addressed migration guide question (`q:<b32>`).
pub type QuestionId = Id<QuestionKind>;
/// Identifier for a local/salted key (`key:local:<b32>`).
pub type LocalKeyId = Id<LocalKeyKind>;

impl<K: IdKind> Id<K> {
    /// Derives an identifier by hashing `input` with BLAKE3 and taking the first 128 bits.
    #[must_use]
    pub fn derive(input: &IdInput) -> Self {
        let hash = blake3::hash(input.as_bytes());
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&hash.as_bytes()[..16]);
        Self {
            bytes,
            _kind: PhantomData,
        }
    }

    /// Constructs an identifier directly from 16 raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self {
            bytes,
            _kind: PhantomData,
        }
    }

    /// Returns the raw 128-bit digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    /// Encodes the 16-byte digest into its 26-byte lowercase RFC 4648 base32 representation.
    #[inline]
    fn encode_b32(&self) -> [u8; 26] {
        const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        let b = &self.bytes;
        [
            A[(b[0] >> 3) as usize],
            A[(((b[0] & 0x07) << 2) | (b[1] >> 6)) as usize],
            A[((b[1] >> 1) & 0x1f) as usize],
            A[(((b[1] & 0x01) << 4) | (b[2] >> 4)) as usize],
            A[(((b[2] & 0x0f) << 1) | (b[3] >> 7)) as usize],
            A[((b[3] >> 2) & 0x1f) as usize],
            A[(((b[3] & 0x03) << 3) | (b[4] >> 5)) as usize],
            A[(b[4] & 0x1f) as usize],
            A[(b[5] >> 3) as usize],
            A[(((b[5] & 0x07) << 2) | (b[6] >> 6)) as usize],
            A[((b[6] >> 1) & 0x1f) as usize],
            A[(((b[6] & 0x01) << 4) | (b[7] >> 4)) as usize],
            A[(((b[7] & 0x0f) << 1) | (b[8] >> 7)) as usize],
            A[((b[8] >> 2) & 0x1f) as usize],
            A[(((b[8] & 0x03) << 3) | (b[9] >> 5)) as usize],
            A[(b[9] & 0x1f) as usize],
            A[(b[10] >> 3) as usize],
            A[(((b[10] & 0x07) << 2) | (b[11] >> 6)) as usize],
            A[((b[11] >> 1) & 0x1f) as usize],
            A[(((b[11] & 0x01) << 4) | (b[12] >> 4)) as usize],
            A[(((b[12] & 0x0f) << 1) | (b[13] >> 7)) as usize],
            A[((b[13] >> 2) & 0x1f) as usize],
            A[(((b[13] & 0x03) << 3) | (b[14] >> 5)) as usize],
            A[(b[14] & 0x1f) as usize],
            A[(b[15] >> 3) as usize],
            A[((b[15] & 0x07) << 2) as usize],
        ]
    }

    /// Returns the canonical string form `<prefix>:<26 chars>`.
    #[must_use]
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::with_capacity(K::PREFIX.len() + 1 + 26);
        out.push_str(K::PREFIX);
        out.push(':');
        let b32 = self.encode_b32();
        for byte in b32 {
            out.push(char::from(byte));
        }
        out
    }

    /// Parses `<prefix>:<26 lowercase base32 chars>` into a typed `Id<K>`.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if the prefix, length, or base32 payload is invalid.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let Some(rest) = s.strip_prefix(K::PREFIX).and_then(|r| r.strip_prefix(':')) else {
            return Err(IdError::InvalidPrefix {
                expected: K::PREFIX,
                got: s.to_owned(),
            });
        };
        if rest.len() != 26 {
            return Err(IdError::InvalidLength {
                prefix: K::PREFIX,
                expected: 26,
                actual: rest.len(),
            });
        }
        let mut bytes = [0u8; 16];
        BASE32_LOWER_NOPAD
            .decode_mut(rest.as_bytes(), &mut bytes)
            .map_err(|e| IdError::MalformedPayload {
                prefix: K::PREFIX,
                reason: e.error.to_string(),
            })?;
        Ok(Self {
            bytes,
            _kind: PhantomData,
        })
    }
}

impl<K: IdKind> Clone for Id<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K: IdKind> Copy for Id<K> {}

impl<K: IdKind> PartialEq for Id<K> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<K: IdKind> Eq for Id<K> {}

/// Rank of each 5-bit RFC 4648 base32 value (`0..32`) under ASCII byte order of
/// `b"abcdefghijklmnopqrstuvwxyz234567"`: digits `'2'..'7'` (`26..32`, ASCII `50..55`)
/// sort before letters `'a'..'z'` (`0..26`, ASCII `97..122`).
const B32_RANK: [u8; 32] = [
    6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
    31, 0, 1, 2, 3, 4, 5,
];

impl<K: IdKind> Ord for Id<K> {
    /// Compares identifiers by canonical wire-string ASCII order without allocating.
    ///
    /// Wire order differs from raw digest byte order because RFC 4648 base32 digits
    /// `'2'..'7'` (5-bit values `26..31`) sort before letters `'a'..'z'` (`0..25`).
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        let a = u128::from_be_bytes(self.bytes);
        let b = u128::from_be_bytes(other.bytes);
        if a == b {
            return Ordering::Equal;
        }
        let mut shift = 123u32;
        loop {
            let va = ((a >> shift) & 0x1f) as usize;
            let vb = ((b >> shift) & 0x1f) as usize;
            if va != vb {
                return B32_RANK[va].cmp(&B32_RANK[vb]);
            }
            if shift < 5 {
                break;
            }
            shift -= 5;
        }
        let va = (((a & 0x07) << 2) as usize) & 0x1f;
        let vb = (((b & 0x07) << 2) as usize) & 0x1f;
        B32_RANK[va].cmp(&B32_RANK[vb])
    }
}

impl<K: IdKind> PartialOrd for Id<K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: IdKind> Hash for Id<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl<K: IdKind> fmt::Debug for Id<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl<K: IdKind> fmt::Display for Id<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl<K: IdKind> FromStr for Id<K> {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<K: IdKind> Serialize for Id<K> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical_string())
    }
}

impl<'de, K: IdKind> Deserialize<'de> for Id<K> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl<K: IdKind> schemars::JsonSchema for Id<K> {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed(K::SCHEMA_NAME)
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Owned(format!("{}::Id<{}>", module_path!(), K::SCHEMA_NAME))
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": format!("^{}:[a-z2-7]{{26}}$", K::PREFIX),
        })
    }
}

impl ComponentId {
    /// Derives a component ID from its canonical unversioned purl or application root name.
    #[must_use]
    pub fn derive_from_identity(identity: &str) -> Self {
        let mut input = IdInput::new();
        input.with_field_str("component").with_field_str(identity);
        Self::derive(&input)
    }

    /// Derives the root application component ID from `subject_name` by hashing
    /// `("component", "application", subject_name)`.
    #[must_use]
    pub fn derive_root(subject_name: &str) -> Self {
        let mut input = IdInput::new();
        input
            .with_field_str("component")
            .with_field_str("application")
            .with_field_str(subject_name);
        Self::derive(&input)
    }
}

impl SiteId {
    /// Derives a stable site ID from `(component, file, symbol, statement_shape_hash, ordinal)`.
    #[must_use]
    pub fn derive_from_parts(
        component: &ComponentId,
        file: &str,
        symbol: Option<&str>,
        statement_shape_hash: &[u8; 32],
        ordinal: u32,
    ) -> Self {
        let mut input = IdInput::new();
        input
            .with_field_str("site")
            .with_field_bytes(component.as_bytes())
            .with_field_str(file)
            .with_field_opt_str(symbol)
            .with_field_bytes(statement_shape_hash)
            .with_field_u32(ordinal);
        Self::derive(&input)
    }

    /// Derives a stable native binary site ID from `(component, file, symbol_or_sig_id, section_name, ordinal)`
    /// by hashing `(symbol_or_sig_id, section_name)` in place of the statement shape hash.
    #[must_use]
    pub fn derive_native(
        component: &ComponentId,
        file: &str,
        symbol_or_sig_id: &str,
        section_name: &str,
        ordinal: u32,
    ) -> Self {
        derive_native_site_id(component, file, symbol_or_sig_id, section_name, ordinal)
    }
}

/// Computes the 32-byte BLAKE3 shape hash of `(symbol_or_sig_id, section_name)` used for native binary sites.
#[must_use]
pub fn native_site_shape_hash(symbol_or_sig_id: &str, section_name: &str) -> [u8; 32] {
    let mut input = IdInput::new();
    input
        .with_field_str("native_site_shape")
        .with_field_str(symbol_or_sig_id)
        .with_field_str(section_name);
    *blake3::hash(input.as_bytes()).as_bytes()
}

/// Derives a stable native binary [`SiteId`] hashing `(symbol_or_sig_id, section_name)` with `ordinal`
/// in place of the qIR statement shape hash.
#[must_use]
pub fn derive_native_site_id(
    component: &ComponentId,
    file: &str,
    symbol_or_sig_id: &str,
    section_name: &str,
    ordinal: u32,
) -> SiteId {
    let shape_hash = native_site_shape_hash(symbol_or_sig_id, section_name);
    SiteId::derive_from_parts(
        component,
        file,
        Some(symbol_or_sig_id),
        &shape_hash,
        ordinal,
    )
}

impl UsageId {
    /// Derives a stable usage ID from `(site, operation, via, env_profile)`.
    ///
    /// Algorithm identity and parameters are intentionally excluded so that resolving an
    /// argument, refining a key size, or migrating the algorithm at the same call site preserves
    /// the [`UsageId`] across scans. An absent path condition does not change this id; a present
    /// path condition is a separate input (see [`Self::derive_from_parts_with_condition`]).
    /// `env_profile` is only the stored environment profile.
    ///
    /// # Panics
    ///
    /// Panics if `via.len()` exceeds `u32::MAX`.
    #[must_use]
    pub fn derive_from_parts(
        site: &SiteId,
        operation: &str,
        via: &[SiteId],
        env_profile: Option<&str>,
    ) -> Self {
        Self::derive_from_parts_with_condition(site, operation, via, env_profile, None)
    }

    /// Derives a usage ID from the [`Self::derive_from_parts`] inputs plus a path `condition`.
    ///
    /// `env_profile` is the environment profile stored on the fact. A path condition is not
    /// written into that slot. `condition: None` yields the same id as [`Self::derive_from_parts`].
    ///
    /// # Panics
    ///
    /// Panics if `via.len()` exceeds `u32::MAX`.
    #[must_use]
    pub fn derive_from_parts_with_condition(
        site: &SiteId,
        operation: &str,
        via: &[SiteId],
        env_profile: Option<&str>,
        condition: Option<&str>,
    ) -> Self {
        let mut input = IdInput::new();
        input
            .with_field_str("usage")
            .with_field_bytes(site.as_bytes())
            .with_field_str(operation);
        let via_len = u32::try_from(via.len()).expect("via chain exceeds u32::MAX");
        input.with_field_u32(via_len);
        for v in via {
            input.with_field_bytes(v.as_bytes());
        }
        input.with_field_opt_str(env_profile);
        if let Some(condition) = condition {
            input.with_field_str("condition").with_field_str(condition);
        }
        Self::derive(&input)
    }
}

impl ConfigId {
    /// Derives a deterministic configuration identifier (`cfg:<26 lowercase base32 chars>`) from
    /// the owning `anchor_site`, a 0-based `ordinal`, and an optional path `condition`.
    #[must_use]
    pub fn derive_from_parts(anchor_site: &SiteId, ordinal: u32, condition: Option<&str>) -> Self {
        let mut input = IdInput::new();
        input
            .with_field_str("configuration")
            .with_field_bytes(anchor_site.as_bytes())
            .with_field_u32(ordinal)
            .with_field_opt_str(condition);
        Self::derive(&input)
    }
}

impl LibId {
    /// Derives an in-house wrapper library ID from `(component_name, symbol)`.
    #[must_use]
    pub fn derive_from_parts(component_name: &str, symbol: &str) -> Self {
        let mut input = IdInput::new();
        input
            .with_field_str("lib")
            .with_field_str(component_name)
            .with_field_str(symbol);
        Self::derive(&input)
    }
}

/// Cryptographic key identifier: globally linkable SPKI SHA-256 or per-subject salted local key ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyId {
    /// Asymmetric key identified globally by SHA-256 of its DER SubjectPublicKeyInfo (`key:spki-sha256:<hex>`).
    SpkiSha256([u8; 32]),
    /// Symmetric or literal key salted per scanned subject (`key:local:<b32>`).
    Local(LocalKeyId),
}

impl KeyId {
    /// Formats this key ID in its canonical wire representation.
    #[must_use]
    pub fn to_canonical_string(&self) -> String {
        match self {
            Self::SpkiSha256(bytes) => {
                let mut out = String::with_capacity("key:spki-sha256:".len() + 64);
                out.push_str("key:spki-sha256:");
                out.push_str(&HEXLOWER.encode(bytes));
                out
            }
            Self::Local(local) => local.to_canonical_string(),
        }
    }

    /// Parses `key:spki-sha256:<64 hex>` or `key:local:<26 base32>`.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if the prefix, length, or payload is invalid.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        if let Some(hex_part) = s.strip_prefix("key:spki-sha256:") {
            if hex_part.len() != 64 {
                return Err(IdError::InvalidLength {
                    prefix: "key:spki-sha256",
                    expected: 64,
                    actual: hex_part.len(),
                });
            }
            let mut bytes = [0u8; 32];
            HEXLOWER
                .decode_mut(hex_part.as_bytes(), &mut bytes)
                .map_err(|e| IdError::MalformedPayload {
                    prefix: "key:spki-sha256",
                    reason: e.error.to_string(),
                })?;
            return Ok(Self::SpkiSha256(bytes));
        }
        if s.starts_with("key:local:") {
            return Ok(Self::Local(LocalKeyId::parse(s)?));
        }
        Err(IdError::InvalidPrefix {
            expected: "key:spki-sha256|key:local",
            got: s.to_owned(),
        })
    }
}

impl Ord for KeyId {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        // ASCII order: "key:local:" < "key:spki-sha256:" ('l' < 's').
        // Lowercase hex preserves byte order for each nibble ('0'..'9' < 'a'..'f').
        match (self, other) {
            (Self::Local(a), Self::Local(b)) => a.cmp(b),
            (Self::SpkiSha256(a), Self::SpkiSha256(b)) => a.cmp(b),
            (Self::Local(_), Self::SpkiSha256(_)) => Ordering::Less,
            (Self::SpkiSha256(_), Self::Local(_)) => Ordering::Greater,
        }
    }
}

impl PartialOrd for KeyId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl FromStr for KeyId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for KeyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical_string())
    }
}

impl<'de> Deserialize<'de> for KeyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for KeyId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("KeyId")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^key:(spki-sha256:[0-9a-f]{64}|local:[a-z2-7]{26})$",
        })
    }
}

/// Global X.509 certificate identifier derived from SHA-256 of the DER certificate (`cert:sha256:<hex>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertId([u8; 32]);

impl CertId {
    /// Creates a certificate ID from raw SHA-256 bytes of a DER-encoded certificate.
    #[must_use]
    pub const fn from_sha256(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw SHA-256 digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats this certificate ID as `cert:sha256:<64 lowercase hex chars>`.
    #[must_use]
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::with_capacity("cert:sha256:".len() + 64);
        out.push_str("cert:sha256:");
        out.push_str(&HEXLOWER.encode(&self.0));
        out
    }

    /// Parses `cert:sha256:<64 lowercase hex chars>`.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if the prefix, length, or hex payload is invalid.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let Some(hex_part) = s.strip_prefix("cert:sha256:") else {
            return Err(IdError::InvalidPrefix {
                expected: "cert:sha256",
                got: s.to_owned(),
            });
        };
        if hex_part.len() != 64 {
            return Err(IdError::InvalidLength {
                prefix: "cert:sha256",
                expected: 64,
                actual: hex_part.len(),
            });
        }
        let mut bytes = [0u8; 32];
        HEXLOWER
            .decode_mut(hex_part.as_bytes(), &mut bytes)
            .map_err(|e| IdError::MalformedPayload {
                prefix: "cert:sha256",
                reason: e.error.to_string(),
            })?;
        Ok(Self(bytes))
    }
}

impl Ord for CertId {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for CertId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for CertId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl FromStr for CertId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for CertId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical_string())
    }
}

impl<'de> Deserialize<'de> for CertId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for CertId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("CertId")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^cert:sha256:[0-9a-f]{64}$",
        })
    }
}

/// Cryptographic digest algorithm supported by QLG `digest` fields.
///
/// Variant declaration order matches ASCII wire order (`"blake3" < "sha256"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigestAlgorithm {
    /// BLAKE3 (`blake3:<hex>`).
    Blake3,
    /// SHA-256 (`sha256:<hex>`).
    Sha256,
}

impl DigestAlgorithm {
    /// All supported digest algorithms in canonical ASCII order.
    pub const ALL: &'static [Self] = &[Self::Blake3, Self::Sha256];

    /// Canonical lowercase wire prefix for this digest algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Sha256 => "sha256",
        }
    }
}

/// Typed 256-bit digest formatted as `(sha256|blake3):<64 lowercase hex chars>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest {
    /// Digest algorithm.
    pub algorithm: DigestAlgorithm,
    /// Raw 32-byte digest.
    pub bytes: [u8; 32],
}

impl Digest {
    /// Computes a BLAKE3 digest of `data`.
    #[must_use]
    pub fn blake3_of(data: &[u8]) -> Self {
        let hash = blake3::hash(data);
        Self {
            algorithm: DigestAlgorithm::Blake3,
            bytes: *hash.as_bytes(),
        }
    }

    /// Computes a SHA-256 digest of `data`.
    #[must_use]
    pub fn sha256_of(data: &[u8]) -> Self {
        use sha2::{Digest as _, Sha256};
        let bytes: [u8; 32] = Sha256::digest(data).into();
        Self {
            algorithm: DigestAlgorithm::Sha256,
            bytes,
        }
    }

    /// Constructs a SHA-256 digest from raw bytes.
    #[must_use]
    pub const fn from_sha256(bytes: [u8; 32]) -> Self {
        Self {
            algorithm: DigestAlgorithm::Sha256,
            bytes,
        }
    }

    /// Constructs a BLAKE3 digest from raw bytes.
    #[must_use]
    pub const fn from_blake3(bytes: [u8; 32]) -> Self {
        Self {
            algorithm: DigestAlgorithm::Blake3,
            bytes,
        }
    }

    /// Formats the digest as `<algorithm>:<64 lowercase hex chars>`.
    #[must_use]
    pub fn to_canonical_string(&self) -> String {
        let prefix = self.algorithm.as_str();
        let mut out = String::with_capacity(prefix.len() + 1 + 64);
        out.push_str(prefix);
        out.push(':');
        out.push_str(&HEXLOWER.encode(&self.bytes));
        out
    }

    /// Parses `(sha256|blake3):<64 lowercase hex chars>`.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if the prefix, length, or hex payload is invalid.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let (alg_str, hex_part) = s.split_once(':').ok_or_else(|| IdError::InvalidPrefix {
            expected: "sha256|blake3",
            got: s.to_owned(),
        })?;
        let algorithm = DigestAlgorithm::ALL
            .iter()
            .copied()
            .find(|alg| alg.as_str() == alg_str)
            .ok_or_else(|| IdError::InvalidPrefix {
                expected: "sha256|blake3",
                got: s.to_owned(),
            })?;
        let prefix = algorithm.as_str();

        if hex_part.len() != 64 {
            return Err(IdError::InvalidLength {
                prefix,
                expected: 64,
                actual: hex_part.len(),
            });
        }
        let mut bytes = [0u8; 32];
        HEXLOWER
            .decode_mut(hex_part.as_bytes(), &mut bytes)
            .map_err(|e| IdError::MalformedPayload {
                prefix,
                reason: e.error.to_string(),
            })?;
        Ok(Self { algorithm, bytes })
    }
}

impl Ord for Digest {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        // Matches wire order because DigestAlgorithm orders Blake3 < Sha256 and
        // lowercase hex preserves byte order per nibble.
        (self.algorithm, &self.bytes).cmp(&(other.algorithm, &other.bytes))
    }
}

impl PartialOrd for Digest {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl FromStr for Digest {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical_string())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Digest {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Digest")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^(sha256|blake3):[0-9a-f]{64}$",
        })
    }
}
