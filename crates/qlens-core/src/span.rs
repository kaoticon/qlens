// Breadcrumb: crates/qlens-core/src/span.rs — Source paths, line/column ranges, byte spans, and FileKind classification.
//! Source paths, line/column ranges, and byte spans.

use std::fmt;
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::facts::Origin;
use crate::ids::Digest;
use crate::intern::Symbol;

/// Errors returned when validating repository-relative paths or source positions.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathError {
    /// Path was empty.
    #[error("repository path must not be empty")]
    Empty,

    /// Path was absolute rather than repository-relative.
    #[error("repository path must be relative, got `{0}`")]
    Absolute(String),

    /// Path contained a parent-directory (`..`) traversal segment.
    #[error("repository path must not contain `..` segments: `{0}`")]
    ParentTraversal(String),
}

/// Errors returned when constructing 1-based [`Position`] or [`Range`] values.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SpanError {
    /// Line or column number was 0 (QLG positions are 1-based).
    #[error("{field} must be >= 1, got 0")]
    ZeroCoordinate {
        /// Name of the invalid field (`line` or `column`).
        field: &'static str,
    },

    /// End position preceded start position.
    #[error("range end ({end:?}) precedes start ({start:?})")]
    InvertedRange {
        /// Start position.
        start: Position,
        /// End position.
        end: Position,
    },

    /// End byte offset preceded start byte offset.
    #[error("byte span end ({end}) precedes start ({start})")]
    InvertedByteSpan {
        /// Inclusive start byte offset.
        start: u64,
        /// Exclusive end byte offset.
        end: u64,
    },
}

/// 0-based, end-exclusive byte offset range within an addressed binary or archive entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct ByteSpan {
    /// 0-based inclusive start byte offset.
    pub start: u64,
    /// 0-based exclusive end byte offset (`end >= start`).
    pub end: u64,
}

impl ByteSpan {
    /// Creates a validated [`ByteSpan`] ensuring `start <= end`.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::InvertedByteSpan`] if `end < start`.
    pub const fn new(start: u64, end: u64) -> Result<Self, SpanError> {
        if end < start {
            return Err(SpanError::InvertedByteSpan { start, end });
        }
        Ok(Self { start, end })
    }

    /// Returns the length in bytes (`end - start`).
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` when `start == end`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

/// Normalized, workspace-relative file path using `/` separators.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoPath(String);

impl RepoPath {
    /// Validates and normalizes a workspace-relative path.
    ///
    /// Replaces `\` separators with `/`, strips leading `./` segments, and rejects
    /// empty paths, leading `/`, Windows drive prefixes, or `..` segments.
    ///
    /// # Errors
    ///
    /// Returns [`PathError`] if the path is empty, absolute, or escapes the root via `..`.
    pub fn new(raw: impl Into<String>) -> Result<Self, PathError> {
        let s = raw.into().replace('\\', "/");
        if s.is_empty() {
            return Err(PathError::Empty);
        }
        if s.starts_with('/') || (s.len() >= 2 && s.as_bytes()[1] == b':') {
            return Err(PathError::Absolute(s));
        }
        let mut parts = Vec::new();
        for seg in s.split('/') {
            match seg {
                "" | "." => {}
                ".." => return Err(PathError::ParentTraversal(s)),
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            return Err(PathError::Empty);
        }
        Ok(Self(parts.join("/")))
    }

    /// Returns the normalized path slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for RepoPath {
    type Err = PathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for RepoPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RepoPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for RepoPath {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("RepoPath")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
        })
    }
}

/// 1-based line and Unicode-scalar column position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Position {
    /// 1-based line number (`>= 1`).
    pub line: u32,
    /// 1-based Unicode scalar column offset (`>= 1`).
    pub column: u32,
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Position {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Position")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "required": ["line", "column"],
            "properties": {
                "line": { "type": "integer", "minimum": 1 },
                "column": { "type": "integer", "minimum": 1 }
            },
            "additionalProperties": false
        })
    }
}

impl Position {
    /// Creates a validated 1-based position.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::ZeroCoordinate`] if `line == 0` or `column == 0`.
    pub const fn new(line: u32, column: u32) -> Result<Self, SpanError> {
        if line == 0 {
            return Err(SpanError::ZeroCoordinate { field: "line" });
        }
        if column == 0 {
            return Err(SpanError::ZeroCoordinate { field: "column" });
        }
        Ok(Self { line, column })
    }
}

/// 1-based line and Unicode-scalar column source range.
///
/// `end` is exclusive for non-empty ranges and equals `start` for point or
/// artifact anchor sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Range {
    /// Inclusive 1-based start position.
    pub start: Position,
    /// Exclusive end position for non-empty ranges, or equal to `start` for point/artifact anchor sites.
    pub end: Position,
}

impl Range {
    /// Creates a validated [`Range`] ensuring `start <= end`.
    ///
    /// # Errors
    ///
    /// Returns [`SpanError::InvertedRange`] if `end < start`.
    pub const fn new(start: Position, end: Position) -> Result<Self, SpanError> {
        if end.line < start.line || (end.line == start.line && end.column < start.column) {
            return Err(SpanError::InvertedRange { start, end });
        }
        Ok(Self { start, end })
    }
}

/// Compact byte-offset span within an interned file symbol, used inside qIR and analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Span {
    /// Interned file identifier.
    pub file: Symbol,
    /// Inclusive UTF-8 byte start offset.
    pub byte_start: u32,
    /// Exclusive UTF-8 byte end offset.
    pub byte_end: u32,
}

/// Wire encoding format for discovered X.509 certificate artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateFormat {
    /// Textual PEM armour (`-----BEGIN CERTIFICATE-----`).
    Pem,
    /// Raw ASN.1 DER binary certificate encoding.
    Der,
}

impl CertificateFormat {
    /// Canonical lowercase format identifier (`pem` or `der`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pem => "pem",
            Self::Der => "der",
        }
    }
}

/// Archive container format classified by magic bytes and filename/entry inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveKind {
    /// Java Archive (`.jar`).
    Jar,
    /// Web Application Archive (`.war`).
    War,
    /// Enterprise Application Archive (`.ear`).
    Ear,
    /// Python Wheel package (`.whl`).
    Wheel,
    /// NuGet package archive (`.nupkg`).
    Nupkg,
    /// Generic ZIP archive (`.zip`).
    Zip,
}

impl ArchiveKind {
    /// All valid archive kind variants.
    pub const ALL: &'static [Self] = &[
        Self::Jar,
        Self::War,
        Self::Ear,
        Self::Wheel,
        Self::Nupkg,
        Self::Zip,
    ];

    /// Canonical lowercase archive kind identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jar => "jar",
            Self::War => "war",
            Self::Ear => "ear",
            Self::Wheel => "wheel",
            Self::Nupkg => "nupkg",
            Self::Zip => "zip",
        }
    }
}

impl fmt::Display for ArchiveKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Assigned source or artifact kind for a discovered workspace file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// Java source file.
    Java,
    /// Kotlin source file.
    Kotlin,
    /// Python source file.
    Python,
    /// Go source file.
    Go,
    /// JavaScript source file.
    JavaScript,
    /// TypeScript source file.
    TypeScript,
    /// C source or header file.
    C,
    /// C++ source or header file.
    Cpp,
    /// C# source file.
    CSharp,
    /// Rust source file.
    Rust,
    /// HashiCorp Terraform HCL configuration or `.tfvars` file.
    Terraform,
    /// Azure Bicep template file.
    Bicep,
    /// Container build definition (`Dockerfile`, `*.dockerfile`, `Containerfile`).
    Dockerfile,
    /// X.509 certificate artifact.
    Certificate(CertificateFormat),
    /// YAML configuration file.
    Yaml,
    /// Java `.properties` configuration file.
    Properties,
    /// Native ELF binary (`\x7fELF`).
    Elf,
    /// Native PE/COFF binary (`MZ` + `PE\0\0`, without a .NET CLI header).
    Pe,
    /// Native Mach-O binary (32/64-bit little/big-endian or universal fat binary).
    MachO,
    /// Compiled JVM bytecode class file (`CAFEBABE` with major version `>= 45`).
    JvmClass,
    /// Compiled .NET CIL assembly (`MZ` + `PE\0\0` with non-zero CLI/COM descriptor data directory entry 14).
    DotnetAssembly,
    /// ZIP-based archive container (`.jar`, `.war`, `.ear`, `.whl`, `.nupkg`, `.zip`).
    Archive(ArchiveKind),
    /// Explicit `[scan.file_kinds]` override not mapped to a built-in variant.
    Custom(String),
    /// Unclassified or ignored non-target file.
    Other,
}

impl FileKind {
    /// Canonical lowercase identifier string recorded in QLG `scope.languages`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Java => "java",
            Self::Kotlin => "kotlin",
            Self::Python => "python",
            Self::Go => "go",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::CSharp => "csharp",
            Self::Rust => "rust",
            Self::Terraform => "terraform",
            Self::Bicep => "bicep",
            Self::Dockerfile => "dockerfile",
            Self::Certificate(fmt) => fmt.as_str(),
            Self::Yaml => "yaml",
            Self::Properties => "properties",
            Self::Elf => "elf",
            Self::Pe => "pe",
            Self::MachO => "macho",
            Self::JvmClass => "jvm_class",
            Self::DotnetAssembly => "dotnet_assembly",
            Self::Archive(kind) => kind.as_str(),
            Self::Custom(name) => name.as_str(),
            Self::Other => "other",
        }
    }

    /// Classifies a repository-relative path by filename and extension into a [`FileKind`].
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        let filename = path.rsplit('/').next().unwrap_or(path);
        let lower_name = filename.to_ascii_lowercase();
        if lower_name == "dockerfile"
            || lower_name == "containerfile"
            || lower_name.starts_with("dockerfile.")
            || lower_name.ends_with(".dockerfile")
        {
            return Self::Dockerfile;
        }
        let Some((_, ext)) = lower_name.rsplit_once('.') else {
            return Self::Other;
        };
        match ext {
            "java" => Self::Java,
            "kt" | "kts" => Self::Kotlin,
            "py" => Self::Python,
            "go" => Self::Go,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "ts" | "tsx" | "mts" | "cts" => Self::TypeScript,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Self::Cpp,
            "cs" => Self::CSharp,
            "rs" => Self::Rust,
            "tf" | "tfvars" => Self::Terraform,
            "bicep" => Self::Bicep,
            "yaml" | "yml" => Self::Yaml,
            "properties" => Self::Properties,
            "der" => Self::Certificate(CertificateFormat::Der),
            "pem" | "crt" | "cer" => Self::Certificate(CertificateFormat::Pem),
            "class" => Self::JvmClass,
            "jar" => Self::Archive(ArchiveKind::Jar),
            "war" => Self::Archive(ArchiveKind::War),
            "ear" => Self::Archive(ArchiveKind::Ear),
            "whl" => Self::Archive(ArchiveKind::Wheel),
            "nupkg" => Self::Archive(ArchiveKind::Nupkg),
            "zip" => Self::Archive(ArchiveKind::Zip),
            _ => Self::Other,
        }
    }
}

/// Classifies a binary or archive file from its leading bytes.
///
/// Recognizes:
/// - ELF (`\x7fELF`)
/// - Mach-O 32/64-bit (`FEEDFACE`, `FEEDFACF`, `CEFAEDFE`, `CFFAEDFE`), 64-bit fat (`CAFEBABF`),
///   and 32-bit universal fat (`CAFEBABE` disambiguated from JVM class files by `nfat_arch` vs class `major_version >= 45`)
/// - JVM class file (`CAFEBABE` with major version `>= 45`)
/// - PE/COFF (`MZ` + `PE\0\0` at `e_lfanew`) and .NET assembly (`FileKind::DotnetAssembly` when
///   optional header data directory entry 14 [COM descriptor / CLI header] has non-zero RVA and size)
/// - ZIP-based archives (`PK\x03\x04`, `PK\x05\x06`, `PK\x07\x08`) with inner entry sniffing for JAR/WAR/EAR/Wheel/Nupkg/Zip
#[must_use]
pub fn classify_binary(head: &[u8]) -> Option<FileKind> {
    if head.len() < 4 {
        return None;
    }

    // 1. ELF (`\x7fELF`)
    if head.starts_with(b"\x7fELF") {
        return Some(FileKind::Elf);
    }

    // 2. Mach-O single-architecture magic numbers & 64-bit universal fat binary
    match [head[0], head[1], head[2], head[3]] {
        [0xFE, 0xED, 0xFA, 0xCE]
        | [0xFE, 0xED, 0xFA, 0xCF]
        | [0xCE, 0xFA, 0xED, 0xFE]
        | [0xCF, 0xFA, 0xED, 0xFE] => {
            return Some(FileKind::MachO);
        }
        [0xCA, 0xFE, 0xBA, 0xBF] if head.len() >= 8 => {
            let nfat = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
            if (1..=32).contains(&nfat) {
                return Some(FileKind::MachO);
            }
        }
        // 3. `CAFEBABE`: disambiguate Mach-O universal fat binary vs JVM `.class` file
        [0xCA, 0xFE, 0xBA, 0xBE] if head.len() >= 8 => {
            let minor = u16::from_be_bytes([head[4], head[5]]);
            let major = u16::from_be_bytes([head[6], head[7]]);
            let nfat = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
            // JVM class files have major_version >= 45 (Java 1.1..Java 25+) and minor in {0, 3, 65535}.
            // Mach-O fat headers have nfat_arch (u32 BE at offset 4..8) in 1..=32 (so major < 45 and minor == 0).
            if (45..=120).contains(&major) && (minor == 0 || minor == 3 || minor == 0xFFFF) {
                return Some(FileKind::JvmClass);
            }
            if (1..=32).contains(&nfat) {
                return Some(FileKind::MachO);
            }
            if major >= 45 {
                return Some(FileKind::JvmClass);
            }
        }
        _ => {}
    }

    // 4. PE/COFF (`MZ` + `PE\0\0` at `e_lfanew`) and .NET assembly (CLI header at data directory 14)
    if head.len() >= 0x40 && head[0] == b'M' && head[1] == b'Z' {
        let e_lfanew =
            u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
        if let Some(pe_sig_end) = e_lfanew.checked_add(4) {
            if pe_sig_end <= head.len() && &head[e_lfanew..pe_sig_end] == b"PE\0\0" {
                if is_dotnet_pe(head, e_lfanew) {
                    return Some(FileKind::DotnetAssembly);
                }
                return Some(FileKind::Pe);
            }
        }
    }

    // 5. ZIP-based archives (`PK\x03\x04`, `PK\x05\x06`, `PK\x07\x08`)
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        return Some(FileKind::Archive(sniff_zip_archive_kind(head)));
    }

    None
}

/// Checks whether a validated PE header at `e_lfanew` has a non-zero COM descriptor (CLI header)
/// in Optional Header Data Directory entry 14 (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`).
fn is_dotnet_pe(head: &[u8], e_lfanew: usize) -> bool {
    // COFF File Header is 20 bytes immediately after the 4-byte `PE\0\0` signature.
    let Some(opt_offset) = e_lfanew.checked_add(24) else {
        return false;
    };
    let Some(magic_end) = opt_offset.checked_add(2) else {
        return false;
    };
    if magic_end > head.len() {
        return false;
    }
    let opt_magic = u16::from_le_bytes([head[opt_offset], head[opt_offset + 1]]);
    let (num_rva_offset, dd_offset) = match opt_magic {
        // PE32: NumberOfRvaAndSizes at +92, DataDirectory[0] at +96
        0x010b => (opt_offset + 92, opt_offset + 96),
        // PE32+: NumberOfRvaAndSizes at +108, DataDirectory[0] at +112
        0x020b => (opt_offset + 108, opt_offset + 112),
        _ => return false,
    };
    if num_rva_offset + 4 > head.len() {
        return false;
    }
    let num_rva = u32::from_le_bytes([
        head[num_rva_offset],
        head[num_rva_offset + 1],
        head[num_rva_offset + 2],
        head[num_rva_offset + 3],
    ]);
    if num_rva <= 14 {
        return false;
    }
    // Data directory entry 14 (COM Descriptor / CLI Header): 8 bytes (u32 VirtualAddress, u32 Size)
    let cli_dd = dd_offset + 14 * 8;
    if cli_dd + 8 > head.len() {
        return false;
    }
    let cli_rva = u32::from_le_bytes([
        head[cli_dd],
        head[cli_dd + 1],
        head[cli_dd + 2],
        head[cli_dd + 3],
    ]);
    let cli_size = u32::from_le_bytes([
        head[cli_dd + 4],
        head[cli_dd + 5],
        head[cli_dd + 6],
        head[cli_dd + 7],
    ]);
    cli_rva != 0 && cli_size != 0
}

/// Sniffs a ZIP archive's inner entry filenames from its leading bytes when no file extension is available.
fn sniff_zip_archive_kind(bytes: &[u8]) -> ArchiveKind {
    if contains_subslice(bytes, b"WEB-INF/") {
        return ArchiveKind::War;
    }
    if contains_subslice(bytes, b"META-INF/application.xml") {
        return ArchiveKind::Ear;
    }
    if contains_subslice(bytes, b".dist-info/WHEEL") || contains_subslice(bytes, b".dist-info/") {
        return ArchiveKind::Wheel;
    }
    if contains_subslice(bytes, b".nuspec") {
        return ArchiveKind::Nupkg;
    }
    if contains_subslice(bytes, b"META-INF/MANIFEST.MF")
        || contains_subslice(bytes, b"BOOT-INF/")
        || contains_subslice(bytes, b".class")
    {
        return ArchiveKind::Jar;
    }
    ArchiveKind::Zip
}

/// Returns `true` when `haystack` contains `needle` as a contiguous byte subslice.
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Classifies a file by combining magic-byte inspection (`classify_binary`) with path/extension rules.
#[must_use]
pub fn classify_file(path: &str, src: &[u8]) -> FileKind {
    if let Some(bin_kind) = classify_binary(src) {
        if let FileKind::Archive(sniffed) = bin_kind {
            if let FileKind::Archive(from_ext) = FileKind::from_path(path) {
                if from_ext != ArchiveKind::Zip {
                    return FileKind::Archive(from_ext);
                }
            }
            return FileKind::Archive(sniffed);
        }
        return bin_kind;
    }
    FileKind::from_path(path)
}

/// Normalizes a relative path component for C12 site addressing: strips leading `/`, `./`,
/// collapses empty segments, and resolves any `..` segments without ever escaping the root.
fn normalize_c12_segment(raw: &str) -> String {
    let unified = raw.replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "root".to_owned()
    } else {
        stack.join("/")
    }
}

/// Builds the canonical container image site path `image:<manifest digest>/<path>[!/<inner>...]`
/// (`docs/design/qlg.md`).
///
/// Paths are normalized so there is no `..` traversal and no leading `/` after the digest.
#[must_use]
pub fn image_site_path(image: &Digest, path: &str, nested: &[&str]) -> RepoPath {
    let base = normalize_c12_segment(path);
    let mut full = format!("image:{}/{base}", image.to_canonical_string());
    for inner in nested {
        let norm_inner = normalize_c12_segment(inner);
        full.push_str("!/");
        full.push_str(&norm_inner);
    }
    RepoPath(full)
}

/// Builds the canonical archive member site path `<path>[!/<inner>...]`
/// (`docs/design/qlg.md`).
///
/// Paths are normalized so there is no `..` traversal and no leading `/`.
#[must_use]
pub fn archive_site_path(path: &str, nested: &[&str]) -> RepoPath {
    let base = normalize_c12_segment(path);
    let mut full = base;
    for inner in nested {
        let norm_inner = normalize_c12_segment(inner);
        full.push_str("!/");
        full.push_str(&norm_inner);
    }
    RepoPath(full)
}

/// Classified workspace file passed from discovery to `Frontend` and `ArtifactAnalyzer` implementations.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClassifiedFile {
    /// Normalized repository-relative path.
    pub path: RepoPath,
    /// Classified source language or artifact format.
    pub kind: FileKind,
    /// Provenance origin (`first_party`, `vendored`, `generated`, `test`, `artifact`, `config`).
    pub origin: Origin,
    /// BLAKE3 digest over the raw file bytes.
    pub content_hash: Digest,
    /// Byte length of the file.
    pub size: u64,
}

impl ClassifiedFile {
    /// Classifies `src` bytes into a [`ClassifiedFile`], computing `Digest::blake3_of(src)` and byte size.
    #[must_use]
    pub fn new(path: RepoPath, kind: FileKind, origin: Origin, src: &[u8]) -> Self {
        Self {
            path,
            kind,
            origin,
            content_hash: Digest::blake3_of(src),
            size: u64::try_from(src.len()).unwrap_or(u64::MAX),
        }
    }
}
