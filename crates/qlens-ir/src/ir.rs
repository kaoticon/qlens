// Breadcrumb: crates > qlens-ir > src > ir.rs

//! Core data structures for `qIR`, the language-neutral SSA intermediate representation.
//!
//! Implements the instruction set and control-flow graph.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Deref;

pub use index_vec::{index_vec, Idx, IndexSlice, IndexVec};
use qlens_core::{DiagnosticLevel, RepoPath, Span, Tier};
use serde::{Deserialize, Serialize};
use thiserror::Error;

macro_rules! define_ir_index {
    (
        $(#[$meta:meta])*
        pub struct $name:ident(pub u32),
        prefix = $prefix:literal
    ) => {
        $(#[$meta])*
        #[derive(
            Copy,
            Clone,
            Debug,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            Serialize,
            Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub u32);

        impl $name {
            /// Constructs an index from a `usize`.
            ///
            /// # Panics
            ///
            /// Panics if `idx` exceeds `u32::MAX as usize`.
            #[must_use]
            #[inline]
            pub fn new(idx: usize) -> Self {
                Self::from_usize(idx)
            }

            /// Constructs an index directly from a raw `u32`.
            #[must_use]
            #[inline]
            pub const fn from_raw(raw: u32) -> Self {
                Self(raw)
            }

            /// Returns the underlying `u32` index.
            #[must_use]
            #[inline]
            pub const fn raw(self) -> u32 {
                self.0
            }

            /// Returns the index as a `usize`.
            #[must_use]
            #[inline]
            pub const fn index(self) -> usize {
                self.0 as usize
            }
        }

        impl Idx for $name {
            #[inline]
            fn from_usize(idx: usize) -> Self {
                Self(u32::try_from(idx).expect("qIR index overflowed u32"))
            }

            #[inline]
            fn index(self) -> usize {
                self.0 as usize
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}", $prefix, self.0)
            }
        }

        impl From<u32> for $name {
            #[inline]
            fn from(raw: u32) -> Self {
                Self(raw)
            }
        }

        impl From<$name> for u32 {
            #[inline]
            fn from(idx: $name) -> Self {
                idx.0
            }
        }

        impl From<usize> for $name {
            #[inline]
            fn from(idx: usize) -> Self {
                Self::from_usize(idx)
            }
        }

        impl From<$name> for usize {
            #[inline]
            fn from(idx: $name) -> Self {
                idx.index()
            }
        }
    };
}

define_ir_index!(
    /// Dense 32-bit index identifying a [`Function`] inside a [`Module`].
    pub struct FuncIdx(pub u32),
    prefix = "f"
);

define_ir_index!(
    /// Dense 32-bit index identifying a [`Block`] inside a [`Function`].
    pub struct BlockIdx(pub u32),
    prefix = "b"
);

define_ir_index!(
    /// Dense 32-bit index identifying an SSA value inside [`Function::values`].
    pub struct ValueIdx(pub u32),
    prefix = "v"
);

define_ir_index!(
    /// Dense 32-bit index identifying an instruction slot inside [`Function::values`].
    pub struct InstIdx(pub u32),
    prefix = "i"
);

impl ValueIdx {
    /// Converts this SSA value index to its 1-to-1 [`InstIdx`].
    #[must_use]
    #[inline]
    pub const fn to_inst(self) -> InstIdx {
        InstIdx(self.0)
    }
}

impl InstIdx {
    /// Converts this instruction index to its 1-to-1 result [`ValueIdx`].
    #[must_use]
    #[inline]
    pub const fn to_value(self) -> ValueIdx {
        ValueIdx(self.0)
    }
}

impl From<ValueIdx> for InstIdx {
    #[inline]
    fn from(value: ValueIdx) -> Self {
        value.to_inst()
    }
}

impl From<InstIdx> for ValueIdx {
    #[inline]
    fn from(inst: InstIdx) -> Self {
        inst.to_value()
    }
}

macro_rules! define_ir_string {
    (
        $(#[$meta:meta])*
        pub struct $name:ident(pub String);
    ) => {
        $(#[$meta])*
        #[derive(
            Clone,
            Debug,
            Default,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            Serialize,
            Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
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

        impl Deref for $name {
            type Target = str;

            #[inline]
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            #[inline]
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<&str> for $name {
            #[inline]
            fn from(s: &str) -> Self {
                Self(s.to_owned())
            }
        }

        impl From<String> for $name {
            #[inline]
            fn from(s: String) -> Self {
                Self(s)
            }
        }
    };
}

define_ir_string!(
    /// Fully qualified function or method name (e.g. `example.service.Provider#encrypt`).
    pub struct QualifiedName(pub String);
);

pub use qlens_core::SymbolPath;

define_ir_string!(
    /// Resolved or source-level type descriptor.
    pub struct TypeRef(pub String);
);

define_ir_string!(
    /// Field or member name referenced by `Load` and `Store`.
    pub struct FieldName(pub String);
);

/// Function reference captured by a [`Inst::Lambda`] instruction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FuncRef {
    /// Local function within the same [`Module`].
    Func(FuncIdx),
    /// External or symbolic function reference.
    Symbol(SymbolPath),
}

impl From<FuncIdx> for FuncRef {
    #[inline]
    fn from(idx: FuncIdx) -> Self {
        Self::Func(idx)
    }
}

impl From<SymbolPath> for FuncRef {
    #[inline]
    fn from(sym: SymbolPath) -> Self {
        Self::Symbol(sym)
    }
}

impl From<&str> for FuncRef {
    #[inline]
    fn from(sym: &str) -> Self {
        Self::Symbol(SymbolPath::from(sym))
    }
}

impl fmt::Display for FuncRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Func(idx) => write!(f, "{idx}"),
            Self::Symbol(sym) => write!(f, "{sym}"),
        }
    }
}

/// Source programming language lowered into a [`Module`].
///
/// Community frontends emit [`Self::Go`], [`Self::JavaScript`], [`Self::TypeScript`], and
/// [`Self::Python`].
#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Language {
    /// Java.
    Java,
    /// Kotlin.
    Kotlin,
    /// Python.
    Python,
    /// Go.
    Go,
    /// JavaScript.
    JavaScript,
    /// TypeScript.
    TypeScript,
    /// C.
    C,
    /// C++.
    Cpp,
    /// C#.
    CSharp,
    /// Rust.
    Rust,
}

impl Language {
    /// Canonical lowercase identifier string recorded in QLG `scope.languages`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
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
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A method with a lowered body declared on a type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeMethod {
    /// Source method name, the same string a [`CallTarget::Virtual`] `method` carries.
    pub name: String,
    /// The lowered method body in this module.
    pub func: FuncIdx,
}

/// Field declaration recorded directly on a nominal type for cross-file resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeField {
    /// Field name as written on the type.
    pub name: String,
    /// Declared field type name normalized by the frontend.
    pub ty: TypeRef,
    /// Whether this field is declared `private` to its owning type.
    pub is_private: bool,
}

/// A type declared in the file, or given methods in the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeDecl {
    /// Canonical type name, the same form as [`Inst::New`] `ty`.
    pub name: TypeRef,
    /// Direct supertypes in declaration order.
    pub supertypes: Vec<TypeRef>,
    /// False when a written supertype could not be resolved to a canonical name.
    pub supertypes_resolved: bool,
    /// Methods declared here.
    pub methods: Vec<TypeMethod>,
    /// Fields declared directly on this type.
    pub fields: Vec<TypeField>,
    /// Span of the declaration header.
    pub span: Span,
}

/// Explicit JavaScript value export. Type-only exports are excluded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsExport {
    /// Public export name.
    pub name: String,
    /// Local identifier, or original exported name in a named re-export.
    pub local: String,
    /// Written module specifier for a re-export.
    pub source: Option<String>,
    /// Identifier or export specifier establishing this export.
    pub span: Span,
}

/// Binding evidence retained even when a local call cannot match an API model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsCallBinding {
    /// Exact call expression span.
    pub call: Span,
    /// Unqualified source spelling, before catalog lookup.
    pub name: String,
    /// Binding identifier at the head of the written callee.
    pub declaration: Span,
    /// Syntax kind of the enclosing declaration.
    pub kind: String,
    /// Lexical extent of the binding, including its temporal dead zone.
    pub scope: Span,
    /// Initializer expression when present.
    pub initializer: Option<Span>,
    /// Name of the directly invoked local function, including through constant aliases.
    pub function: Option<Span>,
}

/// One actual argument forwarded by a local wrapper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsArgument {
    /// Original argument, including any casts.
    pub expression: Span,
    /// Zero-based formal parameter for a pass-through argument.
    pub parameter: Option<u32>,
    /// Declaration for an identifier argument, including captures and imported bindings.
    pub declaration: Option<Span>,
}

/// Invocation contributing the result of a local function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsForward {
    /// Inner call expression.
    pub call: Span,
    /// Written callee path.
    pub target: String,
    /// Argument origins in invocation order.
    pub arguments: Vec<JsArgument>,
    /// Predicates guarding this invocation.
    pub conditions: Vec<Span>,
    /// Containing return statement or expression body.
    pub returned: Span,
}

/// Member access through a proven local JavaScript helper return.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsReceiver {
    /// Original method invocation.
    pub call: Span,
    /// Declaration identifier of the receiver-producing helper.
    pub declaration: Span,
    /// Unshadowed property path shared by all normal returns.
    pub path: String,
}

/// Evidence from an immutable JavaScript helper declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsSummary {
    /// Identifier at the declaration.
    pub declaration: Span,
    /// Calls directly returned by this helper.
    pub forwarded: Vec<JsForward>,
    /// Common receiver path proven for every normal return, if known.
    pub receiver: Option<String>,
}

/// Lexical export, call-binding, wrapper summary, and receiver evidence for a JavaScript or
/// TypeScript module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsModuleEvidence {
    /// Explicit JavaScript and TypeScript module exports.
    pub exports: Vec<JsExport>,
    /// Lexical evidence for calls to local bindings.
    pub calls: Vec<JsCallBinding>,
    /// Source-linked forwarders and proven receiver identities.
    pub summaries: Vec<JsSummary>,
    /// Member invocations proven through local helper returns.
    pub receivers: Vec<JsReceiver>,
}

/// Optional language-specific module evidence carried alongside the neutral `qIR` graph.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleExtensions {
    /// Optional JavaScript and TypeScript lexical evidence read by direct inventory analysis.
    pub js: Option<JsModuleEvidence>,
    /// Opaque, namespaced binary side tables carried by downstream extensions without naming
    /// external concepts in `qlens-ir`.
    pub custom: BTreeMap<String, Vec<u8>>,
}

/// Translation unit lowered into `qIR` for a single source file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    /// Normalized repository-relative path of the lowered file.
    pub file: RepoPath,
    /// Source language of this translation unit.
    pub language: Language,
    /// Functions lowered from this file.
    pub functions: IndexVec<FuncIdx, Function>,
    /// Module-level declarations and constants.
    pub globals: Vec<Global>,
    /// File import statements recorded for Tier 1 symbol resolution.
    pub imports: Vec<Import>,
    /// Lowering and parse-recovery diagnostics attached to this file.
    pub diagnostics: Vec<IrDiagnostic>,
    /// Inline `qlens:` directives extracted from source comments.
    pub annotations: Vec<SourceAnnotation>,
    /// Type declarations and method bindings lowered from this file.
    pub types: Vec<TypeDecl>,
    /// Package or namespace declared by this translation unit, if any.
    pub package: Option<String>,
    /// Optional language-specific module evidence outside the core graph.
    pub ext: ModuleExtensions,
}

impl Module {
    /// Creates an empty [`Module`] for `file` and `language`.
    #[must_use]
    pub fn new(file: RepoPath, language: Language) -> Self {
        Self {
            file,
            language,
            functions: IndexVec::new(),
            globals: Vec::new(),
            imports: Vec::new(),
            diagnostics: Vec::new(),
            annotations: Vec::new(),
            types: Vec::new(),
            package: None,
            ext: ModuleExtensions::default(),
        }
    }

    /// Appends inline [`SourceAnnotation`] directives extracted from source comments.
    pub fn add_annotations(&mut self, anns: Vec<SourceAnnotation>) {
        self.annotations.extend(anns);
    }
}

/// Parsed `qlens:` directive from a source comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceAnnotationKind {
    /// `qlens:ignore <rule-id|*> -- <justification> [until=YYYY-MM-DD]`
    Ignore {
        /// Target rule ID or `"*"`.
        rule: String,
        /// Mandatory justification (`>= 10` characters).
        justification: String,
        /// Optional expiry date (`YYYY-MM-DD`).
        until: Option<String>,
    },
    /// `qlens:data-lifetime <N>y`
    DataLifetime {
        /// Confidentiality lifetime in years.
        years: u32,
    },
    /// `qlens:purpose <purpose>`
    Purpose {
        /// Canonical `Purpose` wire string.
        purpose: String,
    },
    /// `qlens:wrapper`
    Wrapper,
    /// Malformed or unbound `qlens:` directive recorded so scan assembly emits a diagnostic ([`IrDiagnosticCode::AnnotationInvalid`] or [`IrDiagnosticCode::AnnotationUnbound`]).
    Invalid {
        /// Diagnostic code ([`IrDiagnosticCode::AnnotationInvalid`] or [`IrDiagnosticCode::AnnotationUnbound`]).
        code: IrDiagnosticCode,
        /// Human-readable explanation.
        message: String,
    },
}

impl SourceAnnotationKind {
    /// Canonical body text emitted for [`SourceAnnotationKind::Wrapper`] annotations.
    pub const WRAPPER_DIRECTIVE: &'static str = "qlens:wrapper";
}

/// Inline `qlens:` source comment annotation bound to its target statement or declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAnnotation {
    /// Parsed directive kind.
    pub kind: SourceAnnotationKind,
    /// Source span of the comment containing the directive.
    pub comment: Span,
    /// Source span of the bound target statement or declaration, if any.
    pub target: Option<Span>,
    /// Optional declaration identifier or symbol name when attached to a declaration.
    pub target_symbol: Option<String>,
}

/// Module-level variable or constant declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Global {
    /// Qualified or module-local symbol path.
    pub name: SymbolPath,
    /// Optional declared or inferred type.
    pub ty: Option<TypeRef>,
    /// Constant initializer literal when statically known.
    pub value: Option<Literal>,
    /// Source span of the declaration.
    pub span: Span,
    /// Whether the declaration is immutable (for example Java `static final`).
    pub is_const: bool,
}

/// Import directive extracted for Tier 1 name and type resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    /// Imported package, module, or symbol path.
    pub path: SymbolPath,
    /// Optional local alias bound by the import.
    pub alias: Option<String>,
    /// Whether the import brings an entire namespace into scope (wildcard).
    pub is_wildcard: bool,
    /// Source span of the import statement.
    pub span: Span,
}

/// Stable diagnostic code emitted by a frontend or annotation parser while lowering to `qIR`.
///
/// Serializes and deserializes as its canonical string representation. Unknown codes produced by
/// extension frontends are preserved verbatim in [`Self::Other`].
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum IrDiagnosticCode {
    /// Malformed `qlens:` inline source annotation (`"annotation_invalid"`).
    AnnotationInvalid,
    /// Trailing `qlens:` inline source annotation with no target statement or declaration (`"annotation_unbound"`).
    AnnotationUnbound,
    /// JavaScript receiver summary stopped at recursion or an analysis limit (`"js.receiver.incomplete"`).
    JsReceiverIncomplete,
    /// JavaScript binding resolution left a conditional or relative target unresolved (`"js.binding.incomplete"`).
    JsBindingIncomplete,
    /// Python call target became dynamic after module-name rebinding (`"python.rebound_module_call"`).
    PythonReboundModuleCall,
    /// Frontend recovered from one or more syntax errors while lowering (`"parse.recovered"`).
    ParseRecovered,
    /// Diagnostic code emitted by an external or extension frontend.
    Other(String),
}

impl IrDiagnosticCode {
    /// Parses a canonical wire code into the matching variant, preserving unknown codes in
    /// [`Self::Other`].
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        match code {
            "annotation_invalid" => Self::AnnotationInvalid,
            "annotation_unbound" => Self::AnnotationUnbound,
            "js.receiver.incomplete" => Self::JsReceiverIncomplete,
            "js.binding.incomplete" => Self::JsBindingIncomplete,
            "python.rebound_module_call" => Self::PythonReboundModuleCall,
            "parse.recovered" => Self::ParseRecovered,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Returns the canonical wire string for this diagnostic code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::AnnotationInvalid => "annotation_invalid",
            Self::AnnotationUnbound => "annotation_unbound",
            Self::JsReceiverIncomplete => "js.receiver.incomplete",
            Self::JsBindingIncomplete => "js.binding.incomplete",
            Self::PythonReboundModuleCall => "python.rebound_module_call",
            Self::ParseRecovered => "parse.recovered",
            Self::Other(code) => code.as_str(),
        }
    }
}

impl AsRef<str> for IrDiagnosticCode {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for IrDiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for IrDiagnosticCode {
    type Err = std::convert::Infallible;

    fn from_str(code: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_code(code))
    }
}

impl From<&str> for IrDiagnosticCode {
    fn from(code: &str) -> Self {
        Self::from_code(code)
    }
}

impl From<String> for IrDiagnosticCode {
    fn from(code: String) -> Self {
        match code.as_str() {
            "annotation_invalid" => Self::AnnotationInvalid,
            "annotation_unbound" => Self::AnnotationUnbound,
            "js.receiver.incomplete" => Self::JsReceiverIncomplete,
            "js.binding.incomplete" => Self::JsBindingIncomplete,
            "python.rebound_module_call" => Self::PythonReboundModuleCall,
            "parse.recovered" => Self::ParseRecovered,
            _ => Self::Other(code),
        }
    }
}

impl PartialEq for IrDiagnosticCode {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for IrDiagnosticCode {}

impl PartialOrd for IrDiagnosticCode {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for IrDiagnosticCode {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl std::hash::Hash for IrDiagnosticCode {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl Serialize for IrDiagnosticCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for IrDiagnosticCode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from(raw))
    }
}

/// Diagnostic emitted by a frontend while lowering a file to `qIR`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrDiagnostic {
    /// Diagnostic severity level.
    pub level: DiagnosticLevel,
    /// Stable diagnostic code (for example [`IrDiagnosticCode::ParseRecovered`]).
    pub code: IrDiagnosticCode,
    /// Human-readable description of the condition.
    pub message: String,
    /// Source span where the condition occurred, when applicable.
    pub span: Option<Span>,
}

/// Formal parameter declaration on a [`Function`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    /// Parameter name in source.
    pub name: String,
    /// Optional parameter type annotation.
    pub ty: Option<TypeRef>,
    /// Source span of the parameter declaration.
    pub span: Span,
}

/// Foreign-call mechanism or ABI.
///
/// Community frontends do not currently emit foreign-ABI calls; analysis extensions consume
/// variants produced by additional frontends.
#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ForeignAbi {
    /// C linkage ABI (cffi, cgo, P/Invoke, Rust `extern "C"`, JNA).
    C,
    /// Java Native Interface (`native` / `external` methods implemented in C/C++).
    Jni,
    /// Python/Rust PyO3 extension module bindings (`#[pyfunction]`, `#[pymethods]`, `#[pymodule]`).
    PyO3,
    /// Node-API / node-addon-api C/C++ native addon bindings.
    NodeApi,
}

impl ForeignAbi {
    /// Canonical lowercase identifier string (`"c"`, `"jni"`, `"pyo3"`, `"node_api"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Jni => "jni",
            Self::PyO3 => "pyo3",
            Self::NodeApi => "node_api",
        }
    }
}

impl fmt::Display for ForeignAbi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A function exported to callers in another language, with the canonical symbol they use.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ForeignExport {
    /// Foreign-call mechanism or ABI.
    pub abi: ForeignAbi,
    /// Canonical symbol in the caller's language.
    pub exported_as: SymbolPath,
}

/// Classification of a callable's receiver binding semantics for direct member dispatch.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum CallableMethodKind {
    /// Free function (top-level or nested) or default callable.
    #[default]
    FreeFunction,
    /// Class instance method whose implicit receiver parameter is bound to an instance.
    InstanceMethod,
    /// Class method whose implicit receiver parameter is bound to the declaring type object.
    ClassMethod,
    /// Static method with no implicit receiver or type-object parameter.
    StaticMethod,
}

impl CallableMethodKind {
    /// Returns `true` when this callable kind is [`Self::FreeFunction`].
    #[must_use]
    pub const fn is_free(&self) -> bool {
        matches!(self, Self::FreeFunction)
    }
}

/// Formal parameter binding mode for languages supporting positional-only and keyword-only
/// parameters.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ParamKind {
    /// Bindable strictly by positional slot, never by keyword.
    PositionalOnly,
    /// Bindable by positional slot or by keyword.
    PositionalOrKeyword,
    /// Bindable strictly by keyword.
    KeywordOnly,
}

/// Binding metadata for a single lowered formal parameter on a [`Function`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ParamBindingMeta {
    /// Formal parameter name in source (matching `func.params[idx].name`).
    pub name: String,
    /// Parameter binding mode.
    pub kind: ParamKind,
    /// Zero-based positional slot, or `None` for [`ParamKind::KeywordOnly`].
    pub pos_slot: Option<usize>,
}

/// Attributes describing a lowered [`Function`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuncAttrs {
    /// Whether the function has an implicit `This` receiver.
    pub is_method: bool,
    /// Whether the function is a type constructor.
    pub is_constructor: bool,
    /// Whether the function is asynchronous or coroutine-based.
    pub is_async: bool,
    /// Whether the enclosing symbol is inside test code.
    pub is_test: bool,
    /// Optional declared or inferred return type.
    pub return_ty: Option<TypeRef>,
    /// Highest resolution tier that contributed to this function's signatures.
    pub tier: Tier,
    /// Foreign symbols under which this function is exported to callers in another language.
    pub foreign_exports: Vec<ForeignExport>,
    /// True when lowered directly from a negative failure-assertion callback (e.g. `assertThrows`).
    pub is_negative_test: bool,
    /// Overload-qualified enclosing symbol for source site IDs when the dispatch name is ambiguous.
    pub site_symbol: Option<QualifiedName>,
    /// Ordered formal generic type parameter names declared on this function (e.g. `["Kem", "R"]`).
    pub type_params: Vec<String>,
    /// Value indices whose syntactic [`Inst::Call`] stays visible in `api_calls` while
    /// typestate and operation emission ignore it (e.g. consolidated branch alternatives).
    pub api_call_only_vals: BTreeSet<ValueIdx>,
    /// Explicit callable receiver-binding kind when a language distinguishes class/static methods.
    pub method_kind: Option<CallableMethodKind>,
    /// Optional formal parameter binding metadata aligned with [`Function::params`].
    pub param_bindings: Vec<ParamBindingMeta>,
}

impl Default for FuncAttrs {
    fn default() -> Self {
        Self {
            is_method: false,
            is_constructor: false,
            is_async: false,
            is_test: false,
            return_ty: None,
            tier: Tier::Tier1,
            foreign_exports: Vec::new(),
            is_negative_test: false,
            site_symbol: None,
            type_params: Vec::new(),
            api_call_only_vals: BTreeSet::new(),
            method_kind: None,
            param_bindings: Vec::new(),
        }
    }
}

/// Source-level local variable SSA binding recorded during lowering (`write_var`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalBinding {
    /// Distinct lexical [`crate::VarKey`] raw ID allocated by the frontend.
    pub var: u32,
    /// Source variable identifier (`"c"`, `"alias"`, etc.).
    pub name: String,
    /// Canonical SSA value written to this lexical variable.
    pub value: ValueIdx,
    /// Span of the enclosing lexical block (`{ ... }`) or function declaring `var`.
    pub scope_span: Span,
}

/// Control-flow and SSA representation of a single function or method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    /// Qualified symbol name of the function.
    pub name: QualifiedName,
    /// Ordered formal parameter list (`Inst::Param(i)` indexes into this slice).
    pub params: Vec<Param>,
    /// Basic blocks in the control-flow graph (`BlockIdx(0)` is the entry block).
    pub blocks: IndexVec<BlockIdx, Block>,
    /// Arena storing all instruction payloads indexed 1-to-1 by [`ValueIdx`] / [`InstIdx`].
    ///
    /// Validated functions maintain a strict bijection between slots in `values` and the
    /// instruction indices placed across all [`Block::insts`] lists: every slot appears in
    /// exactly one block, and no block references an out-of-range slot.
    pub values: IndexVec<ValueIdx, ValueData>,
    /// Source span covering the whole function definition.
    pub span: Span,
    /// Function attributes.
    pub attrs: FuncAttrs,
    /// Source-level local variable and parameter SSA bindings recorded during lowering.
    pub local_bindings: Vec<LocalBinding>,
    /// Deduplicated conditional compilation tags indexed by [`InstData::conditional`].
    pub conditionals: Vec<ConditionalTag>,
}

impl Function {
    /// Returns the enclosing symbol used to identify sites independently of dispatch or display names.
    #[must_use]
    pub fn site_symbol(&self) -> &str {
        self.attrs
            .site_symbol
            .as_ref()
            .unwrap_or(&self.name)
            .as_str()
    }

    /// Returns the instruction payload for `idx`, if in bounds.
    #[must_use]
    pub fn inst(&self, idx: InstIdx) -> Option<&InstData> {
        self.values.get(idx.to_value())
    }

    /// Returns a mutable reference to the instruction payload for `idx`, if in bounds.
    pub fn inst_mut(&mut self, idx: InstIdx) -> Option<&mut InstData> {
        self.values.get_mut(idx.to_value())
    }

    /// Resolves the interned [`ConditionalTag`] attached to `data`, if present and in bounds.
    #[must_use]
    pub fn conditional_of(&self, data: &InstData) -> Option<&ConditionalTag> {
        data.conditional
            .and_then(|idx| self.conditionals.get(idx as usize))
    }
}

/// Basic block inside a [`Function`] CFG.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Ordered instructions executed in this block (any `Phi` nodes must come first).
    ///
    /// Together across all blocks in a validated [`Function`], these lists form a 1-to-1
    /// bijection with [`Function::values`] indices.
    pub insts: Vec<InstIdx>,
    /// Exit edge terminating control flow out of this block.
    pub terminator: Terminator,
    /// Predecessor blocks with edges targeting this block.
    pub preds: Vec<BlockIdx>,
}

/// Literal constant representable in `qIR`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Literal {
    /// UTF-8 string literal.
    Str(String),
    /// Signed integer literal (`i128` covers signed and unsigned 64-bit literals cleanly).
    Int(i128),
    /// Raw byte sequence literal.
    Bytes(Vec<u8>),
    /// Boolean literal.
    Bool(bool),
    /// Null / nil / None literal.
    Null,
}

/// Target of a [`Inst::GlobalRef`] instruction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GlobalTarget {
    /// Static field, module constant, or package symbol.
    Symbol(SymbolPath),
    /// Configuration lookup normalized to `config:<key>`, or `None` when the key is dynamic.
    Config(Option<String>),
    /// Environment variable read normalized to `env:<name>`, or `None` when the name is dynamic.
    Env(Option<String>),
}

impl fmt::Display for GlobalTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symbol(sym) => write!(f, "{sym}"),
            Self::Config(Some(key)) => write!(f, "config:{key}"),
            Self::Config(None) => f.write_str("config:*"),
            Self::Env(Some(name)) => write!(f, "env:{name}"),
            Self::Env(None) => f.write_str("env:*"),
        }
    }
}

/// C/C++ conditional compilation branch tag.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ConditionalTag {
    /// Active preprocessor branch under configured defines.
    Active {
        /// Evaluated preprocessor guard expression.
        condition: String,
    },
    /// Inactive preprocessor branch lowered so recall remains visible.
    Inactive {
        /// Preprocessor guard expression that evaluated false.
        condition: String,
    },
}

/// Per-instruction metadata stored in [`Function::values`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstData {
    /// SSA operation performed by this instruction.
    pub inst: Inst,
    /// Source span where this instruction originated.
    pub span: Span,
    /// Interned index into [`Function::conditionals`] when lowered from a preprocessor branch.
    pub conditional: Option<u32>,
}

/// Value record stored in [`Function::values`] (1-to-1 with [`InstData`]).
pub type ValueData = InstData;

/// Typed binary operator carried by [`Inst::BinOp`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BinaryOp {
    /// Addition or concatenation (`+`).
    Add,
    /// Subtraction (`-`).
    Sub,
    /// Multiplication (`*`).
    Mul,
    /// Division (`/`).
    Div,
    /// Floor/integer division (`//`).
    FloorDiv,
    /// Remainder/modulo (`%`).
    Rem,
    /// Exponentiation (`**`).
    Pow,
    /// Bitwise AND (`&`).
    BitAnd,
    /// Bitwise OR (`|`).
    BitOr,
    /// Bitwise XOR (`^`).
    BitXor,
    /// Bit clear (`&^`).
    BitClear,
    /// Left bit shift (`<<`).
    Shl,
    /// Arithmetic/sign-preserving right bit shift (`>>`).
    Shr,
    /// Logical/unsigned right bit shift (`>>>`).
    UShr,
    /// Equality comparison (`==`).
    Eq,
    /// Strict equality comparison (`===`).
    StrictEq,
    /// Inequality comparison (`!=`).
    Ne,
    /// Strict inequality comparison (`!==`).
    StrictNe,
    /// Less-than comparison (`<`).
    Lt,
    /// Less-than-or-equal comparison (`<=`).
    Le,
    /// Greater-than comparison (`>`).
    Gt,
    /// Greater-than-or-equal comparison (`>=`).
    Ge,
    /// Membership test (`in`).
    In,
    /// Negated membership test (`not in`).
    NotIn,
    /// Identity test (`is`).
    Is,
    /// Negated identity test (`is not`).
    IsNot,
    /// Logical conjunction (`&&` / `and`).
    LogicalAnd,
    /// Logical disjunction (`||` / `or`).
    LogicalOr,
    /// Nullish coalescing (`??`).
    NullishCoalesce,
    /// Compound add assignment (`+=`).
    AssignAdd,
    /// Compound subtract assignment (`-=`).
    AssignSub,
    /// Compound multiply assignment (`*=`).
    AssignMul,
    /// Compound divide assignment (`/=`).
    AssignDiv,
    /// Compound floor-divide assignment (`//=`).
    AssignFloorDiv,
    /// Compound remainder assignment (`%=`).
    AssignRem,
    /// Compound exponentiation assignment (`**=`).
    AssignPow,
    /// Compound bitwise-AND assignment (`&=`).
    AssignBitAnd,
    /// Compound bitwise-OR assignment (`|=`).
    AssignBitOr,
    /// Compound bitwise-XOR assignment (`^=`).
    AssignBitXor,
    /// Compound bit-clear assignment (`&^=`).
    AssignBitClear,
    /// Compound left-shift assignment (`<<=`).
    AssignShl,
    /// Compound right-shift assignment (`>>=`).
    AssignShr,
    /// Compound unsigned-right-shift assignment (`>>>=`).
    AssignUShr,
    /// Compound logical-AND assignment (`&&=`).
    AssignLogicalAnd,
    /// Compound logical-OR assignment (`||=`).
    AssignLogicalOr,
    /// Compound nullish-coalescing assignment (`??=`).
    AssignNullishCoalesce,
}

impl BinaryOp {
    /// Returns the canonical operator token string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::FloorDiv => "//",
            Self::Rem => "%",
            Self::Pow => "**",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::BitClear => "&^",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::UShr => ">>>",
            Self::Eq => "==",
            Self::StrictEq => "===",
            Self::Ne => "!=",
            Self::StrictNe => "!==",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::In => "in",
            Self::NotIn => "not in",
            Self::Is => "is",
            Self::IsNot => "is not",
            Self::LogicalAnd => "&&",
            Self::LogicalOr => "||",
            Self::NullishCoalesce => "??",
            Self::AssignAdd => "+=",
            Self::AssignSub => "-=",
            Self::AssignMul => "*=",
            Self::AssignDiv => "/=",
            Self::AssignFloorDiv => "//=",
            Self::AssignRem => "%=",
            Self::AssignPow => "**=",
            Self::AssignBitAnd => "&=",
            Self::AssignBitOr => "|=",
            Self::AssignBitXor => "^=",
            Self::AssignBitClear => "&^=",
            Self::AssignShl => "<<=",
            Self::AssignShr => ">>=",
            Self::AssignUShr => ">>>=",
            Self::AssignLogicalAnd => "&&=",
            Self::AssignLogicalOr => "||=",
            Self::AssignNullishCoalesce => "??=",
        }
    }
}

impl fmt::Display for BinaryOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed unary operator carried by [`Inst::UnOp`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum UnaryOp {
    /// Arithmetic negation (`-x`).
    Neg,
    /// Unary plus (`+x`).
    Pos,
    /// Logical negation (`!x` / `not x`).
    Not,
    /// Bitwise complement (`~x`).
    BitNot,
    /// Address-of (`&x`).
    AddrOf,
    /// Pointer dereference (`*x`).
    Deref,
    /// Prefix increment (`++x`).
    PreInc,
    /// Postfix increment (`x++`).
    PostInc,
    /// Prefix decrement (`--x`).
    PreDec,
    /// Postfix decrement (`x--`).
    PostDec,
    /// Channel receive (`<-x`).
    ChanRecv,
    /// Runtime type-name query (`typeof x`).
    TypeOf,
    /// Void discard operator (`void x`).
    Void,
    /// Property deletion (`delete x`).
    Delete,
}

impl UnaryOp {
    /// Returns the canonical operator token string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Neg => "-",
            Self::Pos => "+",
            Self::Not => "!",
            Self::BitNot => "~",
            Self::AddrOf => "&",
            Self::Deref => "*",
            Self::PreInc => "pre++",
            Self::PostInc => "post++",
            Self::PreDec => "pre--",
            Self::PostDec => "post--",
            Self::ChanRecv => "<-",
            Self::TypeOf => "typeof",
            Self::Void => "void",
            Self::Delete => "delete",
        }
    }
}

impl fmt::Display for UnaryOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed classification of residual constructs carried by [`Inst::Opaque`].
///
/// The accompanying [`Inst::Opaque::label`] is strictly for debugging and printing; analysis
/// passes must dispatch on `OpaqueKind` rather than parsing label text.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OpaqueKind {
    /// Element inside a composite/aggregate literal.
    AggregateElem,
    /// First-class type reference operand.
    TypeRef,
    /// Projected slot of a multi-value return.
    MultiReturnSlot,
    /// Language default zero value.
    ZeroValue,
    /// Channel select arm.
    SelectCase,
    /// Type-switch arm.
    TypeCase,
    /// Closure parameter binding.
    ClosureParam,
    /// Direct invocation of a closure expression.
    ClosureInvoke,
    /// Addressed variable operand.
    AddressOf,
    /// Non-integer numeric literal.
    NumberLiteral,
    /// Regular expression literal.
    RegexLiteral,
    /// Spread operand in an array, call, or object literal.
    Spread,
    /// Interpolated template expression.
    TemplateExpr,
    /// Parameter binding placeholder.
    ParamBinding,
    /// Update expression not lowered to [`UnaryOp`].
    UpdateExpr,
    /// Argument list or dictionary splat.
    Splat,
    /// Key-value pair element.
    KeyValuePair,
    /// Integer literal exceeding direct representation.
    IntLiteral,
    /// Dynamic selector lookup operand.
    DynamicSelector,
    /// Pattern-match arm guard preserving ambiguity across arms.
    MatchArm,
    /// Compile-time size query (`sizeof`).
    SizeOf,
    /// Pointer arithmetic offset.
    PointerOffset,
    /// Indirect write through a pointer or lvalue.
    MemoryWrite,
    /// Assignment to global storage.
    GlobalWrite,
    /// Aggregate initializer expression.
    AggregateInitializer,
    /// Unordered call operand wrapper.
    UnorderedCallOperand,
    /// Computed/indirect jump.
    IndirectGoto,
    /// Candidate target inside a computed/indirect jump.
    IndirectGotoChoice,
    /// Compound assignment not lowered to [`BinaryOp`].
    CompoundAssign,
    /// Assignment whose target address is taken or indirect.
    AddressedAssignment,
    /// Callable whose address escapes.
    AddressExposedCallable,
    /// Function-local static storage slot.
    StaticStorage,
    /// Uninitialized pointer value.
    UninitializedPointer,
    /// Preserved preprocessor guard expression.
    PreprocessorCondition,
    /// Slice whose bounds or step cannot be statically represented by [`Inst::Slice`].
    SliceUnknown,
    /// Indexed access with runtime bounds/wrapper semantics.
    CheckedIndex,
    /// Unwrapped nullable value access.
    NullableValue,
    /// Asynchronous await expression.
    Await,
    /// By-reference operand wrapper.
    ByRef,
    /// Contiguous memory span view.
    MemorySpan,
    /// Nested local callable declaration.
    NestedCallable,
    /// Nested callable parameter.
    NestedParam,
    /// Nested callable parameter representing an element of a sequence operand.
    NestedParamElem,
    /// Constructor-local `this` receiver reference.
    CtorThis,
    /// Unresolved source identifier retained for analysis.
    SourceIdent,
    /// Array literal container.
    ArrayLiteral,
    /// Collection literal expression.
    CollectionExpr,
    /// Initializer block expression.
    InitializerExpr,
    /// Null-conditional member access.
    ConditionalAccess,
    /// Element write into an array container.
    ArrayElementStore,
    /// Invalidation marker for null-initialized receiver fields.
    InvalidateThisNullFields,
    /// Default-value expression (`default(T)`).
    DefaultExpr,
    /// Generator `yield return` value.
    YieldReturn,
    /// Unresolved object-creation expression wrapper.
    ObjectCreation,
    /// Single element wrapper inside a collection expression.
    ExpressionElement,
    /// Collection element wrapper.
    CollectionElement,
    /// Spread element inside a collection expression.
    SpreadElement,
    /// Bracketed index argument list wrapper.
    BracketedArgList,
    /// Null-conditional element binding expression.
    ElementBinding,
    /// Null-conditional member binding expression.
    MemberBinding,
    /// Ternary conditional expression wrapper.
    ConditionalExpr,
    /// Source-level cast expression wrapper.
    CastExpr,
    /// Parenthesized expression wrapper.
    ParenthesizedExpr,
    /// Array creation expression.
    ArrayCreation,
    /// Method reference expression.
    MethodReference,
    /// Array allocation dimension operand.
    ArrayDimension,
    /// Type reference shadowed by a local or non-standard declaration.
    ShadowedType,
    /// Marker for unproven control, exceptional, binding, or capture flow.
    UnprovenFlow,
    /// Exit edge leaving a `finally` handler.
    FinallyExit,
    /// Array length query.
    ArrayLength,
    /// Integer increment instruction (prefer [`Inst::BinOp`] with [`BinaryOp::Add`] when delta is lowered).
    IntIncrement,
    /// Dynamic constant load.
    DynamicConstant,
    /// Dynamic call-site bootstrap invocation.
    InvokeDynamic,
    /// Success predicate on a result wrapper.
    ResultIsSuccess,
    /// Marker indicating a lambda operand may execute.
    LambdaMayExecute,
    /// Receiver-qualified DSL scope guard.
    DslGuardRecv,
    /// Unqualified DSL scope guard.
    DslGuardUnqual,
    /// Result-chain step guard.
    ResultStepGuard,
    /// Value absent under inactive conditional compilation configuration.
    CfgAbsentValue,
    /// Tuple reassigned across loop iterations.
    LoopReassignedTuple,
    /// Tuple construction expression.
    Tuple,
    /// Tuple element projection.
    TupleElem,
    /// Write into a tuple place.
    TuplePlaceWrite,
    /// Uninitialized local binding.
    UninitLet,
    /// Unresolved constant expression.
    UnresolvedConst,
    /// Match-arm condition marker.
    ArmCond,
    /// Macro invocation preserving argument data flow.
    MacroCall,
    /// Generic fallback for unmodeled syntax constructs.
    Unmodeled,
}

impl OpaqueKind {
    /// Returns the canonical lowercase identifier for this opaque construct kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AggregateElem => "aggregate_elem",
            Self::TypeRef => "type_ref",
            Self::MultiReturnSlot => "multi_return_slot",
            Self::ZeroValue => "zero_value",
            Self::SelectCase => "select_case",
            Self::TypeCase => "type_case",
            Self::ClosureParam => "closure_param",
            Self::ClosureInvoke => "closure_invoke",
            Self::AddressOf => "address_of",
            Self::NumberLiteral => "number_literal",
            Self::RegexLiteral => "regex_literal",
            Self::Spread => "spread",
            Self::TemplateExpr => "template_expr",
            Self::ParamBinding => "param_binding",
            Self::UpdateExpr => "update_expr",
            Self::Splat => "splat",
            Self::KeyValuePair => "key_value_pair",
            Self::IntLiteral => "int_literal",
            Self::DynamicSelector => "dynamic_selector",
            Self::MatchArm => "match_arm",
            Self::SizeOf => "size_of",
            Self::PointerOffset => "pointer_offset",
            Self::MemoryWrite => "memory_write",
            Self::GlobalWrite => "global_write",
            Self::AggregateInitializer => "aggregate_initializer",
            Self::UnorderedCallOperand => "unordered_call_operand",
            Self::IndirectGoto => "indirect_goto",
            Self::IndirectGotoChoice => "indirect_goto_choice",
            Self::CompoundAssign => "compound_assign",
            Self::AddressedAssignment => "addressed_assignment",
            Self::AddressExposedCallable => "address_exposed_callable",
            Self::StaticStorage => "static_storage",
            Self::UninitializedPointer => "uninitialized_pointer",
            Self::PreprocessorCondition => "preprocessor_condition",
            Self::SliceUnknown => "slice_unknown",
            Self::CheckedIndex => "checked_index",
            Self::NullableValue => "nullable_value",
            Self::Await => "await",
            Self::ByRef => "by_ref",
            Self::MemorySpan => "memory_span",
            Self::NestedCallable => "nested_callable",
            Self::NestedParam => "nested_param",
            Self::NestedParamElem => "nested_param_elem",
            Self::CtorThis => "ctor_this",
            Self::SourceIdent => "source_ident",
            Self::ArrayLiteral => "array_literal",
            Self::CollectionExpr => "collection_expr",
            Self::InitializerExpr => "initializer_expr",
            Self::ConditionalAccess => "conditional_access",
            Self::ArrayElementStore => "array_element_store",
            Self::InvalidateThisNullFields => "invalidate_this_null_fields",
            Self::DefaultExpr => "default_expr",
            Self::YieldReturn => "yield_return",
            Self::ObjectCreation => "object_creation",
            Self::ExpressionElement => "expression_element",
            Self::CollectionElement => "collection_element",
            Self::SpreadElement => "spread_element",
            Self::BracketedArgList => "bracketed_arg_list",
            Self::ElementBinding => "element_binding",
            Self::MemberBinding => "member_binding",
            Self::ConditionalExpr => "conditional_expr",
            Self::CastExpr => "cast_expr",
            Self::ParenthesizedExpr => "parenthesized_expr",
            Self::ArrayCreation => "array_creation",
            Self::MethodReference => "method_reference",
            Self::ArrayDimension => "array_dimension",
            Self::ShadowedType => "shadowed_type",
            Self::UnprovenFlow => "unproven_flow",
            Self::FinallyExit => "finally_exit",
            Self::ArrayLength => "array_length",
            Self::IntIncrement => "int_increment",
            Self::DynamicConstant => "dynamic_constant",
            Self::InvokeDynamic => "invoke_dynamic",
            Self::ResultIsSuccess => "result_is_success",
            Self::LambdaMayExecute => "lambda_may_execute",
            Self::DslGuardRecv => "dsl_guard_recv",
            Self::DslGuardUnqual => "dsl_guard_unqual",
            Self::ResultStepGuard => "result_step_guard",
            Self::CfgAbsentValue => "cfg_absent_value",
            Self::LoopReassignedTuple => "loop_reassigned_tuple",
            Self::Tuple => "tuple",
            Self::TupleElem => "tuple_elem",
            Self::TuplePlaceWrite => "tuple_place_write",
            Self::UninitLet => "uninit_let",
            Self::UnresolvedConst => "unresolved_const",
            Self::ArmCond => "arm_cond",
            Self::MacroCall => "macro_call",
            Self::Unmodeled => "unmodeled",
        }
    }
}

impl fmt::Display for OpaqueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Language-neutral SSA instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Inst {
    /// Constant literal (`string`, `int`, `bytes`, `bool`, `null`).
    Const(Literal),
    /// Value of formal parameter at 0-based index `i`.
    Param(u32),
    /// Implicit method receiver (`this` / `self`).
    This,
    /// Undefined value emitted on predecessor-free reads or uninitialized SSA paths.
    Undef,
    /// Typed binary operation.
    BinOp {
        /// Binary operator.
        op: BinaryOp,
        /// Left-hand operand.
        lhs: ValueIdx,
        /// Right-hand operand.
        rhs: ValueIdx,
    },
    /// Typed unary operation.
    UnOp {
        /// Unary operator.
        op: UnaryOp,
        /// Operand value.
        value: ValueIdx,
    },
    /// Struct/object field read `base.field`.
    Load {
        /// Base object or struct SSA value.
        base: ValueIdx,
        /// Accessed field name.
        field: FieldName,
    },
    /// Struct/object field write `base.field = value`.
    Store {
        /// Base object or struct SSA value.
        base: ValueIdx,
        /// Written field name.
        field: FieldName,
        /// Assigned SSA value.
        value: ValueIdx,
    },
    /// Indexed element load `base[idx]`.
    Index {
        /// Container or array SSA value.
        base: ValueIdx,
        /// Index or key SSA value.
        idx: ValueIdx,
    },
    /// Indexed element store `base[idx] = value`.
    IndexStore {
        /// Container or array SSA value.
        base: ValueIdx,
        /// Index or key SSA value.
        idx: ValueIdx,
        /// Assigned SSA value.
        value: ValueIdx,
    },
    /// Contiguous sequence slice `base[lo..hi]`.
    Slice {
        /// Container or sequence SSA value.
        base: ValueIdx,
        /// Optional inclusive lower bound.
        lo: Option<ValueIdx>,
        /// Optional exclusive upper bound.
        hi: Option<ValueIdx>,
    },
    /// Iterator advance or element-read step.
    IterNext {
        /// Iterator or iterable SSA value.
        iter: ValueIdx,
    },
    /// String concatenation (covers `+`, templates, f-strings, and builders).
    Concat(Vec<ValueIdx>),
    /// Object construction / allocation.
    New {
        /// Constructed type reference.
        ty: TypeRef,
        /// Positional constructor arguments.
        args: Vec<ValueIdx>,
    },
    /// Function or method invocation.
    Call {
        /// Callee resolution state.
        target: CallTarget,
        /// Optional receiver object for instance calls.
        recv: Option<ValueIdx>,
        /// Positional arguments.
        args: Vec<ValueIdx>,
        /// Keyword arguments as `(name, value)` pairs.
        kwargs: Vec<(String, ValueIdx)>,
    },
    /// SSA join node selecting a value based on incoming predecessor block.
    Phi(Vec<(BlockIdx, ValueIdx)>),
    /// Explicit type cast.
    Cast {
        /// Value being cast.
        value: ValueIdx,
        /// Target type reference.
        ty: TypeRef,
    },
    /// Runtime type check (`instanceof`, `is`, type assertion).
    TypeTest {
        /// Value being tested.
        value: ValueIdx,
        /// Tested type reference.
        ty: TypeRef,
    },
    /// Closure or lambda capture construction.
    Lambda {
        /// Target function reference.
        func: FuncRef,
        /// Captured SSA values.
        captures: Vec<ValueIdx>,
    },
    /// Module constant, configuration key, or environment variable lookup.
    GlobalRef(GlobalTarget),
    /// Exception-dispatch edge guarding entry to a catch/handler block.
    TryEdge {
        /// Handler block entered when an exception is raised.
        handler: BlockIdx,
    },
    /// Runtime check matching an exception value against an optional type.
    CatchMatch {
        /// Exception SSA value being inspected.
        exc: ValueIdx,
        /// Optional matched exception type.
        ty: Option<TypeRef>,
    },
    /// Active caught exception value inside a handler block.
    ExceptionValue,
    /// Rethrow of the active exception.
    Rethrow,
    /// Residual expression preserving data dependencies through its operands.
    Opaque {
        /// Closed construct kind identifier.
        kind: OpaqueKind,
        /// Optional debug label excluded from analysis dispatch and shape hashing.
        label: Option<String>,
        /// Data-flow operand values consumed by this construct.
        args: Vec<ValueIdx>,
    },
}

impl Inst {
    /// Calls `visitor` for each SSA value operand referenced by this instruction.
    pub fn visit_operands_mut(&mut self, mut visitor: impl FnMut(&mut ValueIdx)) {
        match self {
            Self::Const(_)
            | Self::Param(_)
            | Self::This
            | Self::Undef
            | Self::GlobalRef(_)
            | Self::TryEdge { .. }
            | Self::ExceptionValue
            | Self::Rethrow => {}
            Self::UnOp { value: base, .. }
            | Self::Load { base, .. }
            | Self::Cast { value: base, .. }
            | Self::TypeTest { value: base, .. }
            | Self::IterNext { iter: base }
            | Self::CatchMatch { exc: base, .. } => {
                visitor(base);
            }
            Self::BinOp { lhs, rhs, .. } => {
                visitor(lhs);
                visitor(rhs);
            }
            Self::Store { base, value, .. } => {
                visitor(base);
                visitor(value);
            }
            Self::Index { base, idx } => {
                visitor(base);
                visitor(idx);
            }
            Self::IndexStore { base, idx, value } => {
                visitor(base);
                visitor(idx);
                visitor(value);
            }
            Self::Slice { base, lo, hi } => {
                visitor(base);
                if let Some(v) = lo {
                    visitor(v);
                }
                if let Some(v) = hi {
                    visitor(v);
                }
            }
            Self::Concat(vals)
            | Self::New { args: vals, .. }
            | Self::Lambda { captures: vals, .. }
            | Self::Opaque { args: vals, .. } => {
                for v in vals {
                    visitor(v);
                }
            }
            Self::Call {
                target,
                recv,
                args,
                kwargs,
            } => {
                if let CallTarget::Dynamic(callee) = target {
                    visitor(callee);
                }
                if let Some(r) = recv {
                    visitor(r);
                }
                for arg in args {
                    visitor(arg);
                }
                for (_, val) in kwargs {
                    visitor(val);
                }
            }
            Self::Phi(ops) => {
                for (_, val) in ops {
                    visitor(val);
                }
            }
        }
    }

    /// Visits each SSA value operand referenced by this instruction without allocating.
    pub fn visit_operands(&self, mut visitor: impl FnMut(ValueIdx)) {
        match self {
            Self::Const(_)
            | Self::Param(_)
            | Self::This
            | Self::Undef
            | Self::GlobalRef(_)
            | Self::TryEdge { .. }
            | Self::ExceptionValue
            | Self::Rethrow => {}
            Self::UnOp { value: base, .. }
            | Self::Load { base, .. }
            | Self::Cast { value: base, .. }
            | Self::TypeTest { value: base, .. }
            | Self::IterNext { iter: base }
            | Self::CatchMatch { exc: base, .. } => visitor(*base),
            Self::BinOp { lhs, rhs, .. } => {
                visitor(*lhs);
                visitor(*rhs);
            }
            Self::Store { base, value, .. } => {
                visitor(*base);
                visitor(*value);
            }
            Self::Index { base, idx } => {
                visitor(*base);
                visitor(*idx);
            }
            Self::IndexStore { base, idx, value } => {
                visitor(*base);
                visitor(*idx);
                visitor(*value);
            }
            Self::Slice { base, lo, hi } => {
                visitor(*base);
                if let Some(v) = lo {
                    visitor(*v);
                }
                if let Some(v) = hi {
                    visitor(*v);
                }
            }
            Self::Concat(vals)
            | Self::New { args: vals, .. }
            | Self::Lambda { captures: vals, .. }
            | Self::Opaque { args: vals, .. } => {
                for &v in vals {
                    visitor(v);
                }
            }
            Self::Call {
                target,
                recv,
                args,
                kwargs,
            } => {
                if let CallTarget::Dynamic(callee) = target {
                    visitor(*callee);
                }
                if let Some(r) = recv {
                    visitor(*r);
                }
                for &arg in args {
                    visitor(arg);
                }
                for (_, val) in kwargs {
                    visitor(*val);
                }
            }
            Self::Phi(ops) => {
                for (_, val) in ops {
                    visitor(*val);
                }
            }
        }
    }

    /// Returns all SSA value operands referenced by this instruction in operand order.
    #[must_use]
    pub fn operands(&self) -> Vec<ValueIdx> {
        let mut out = Vec::new();
        self.visit_operands(|v| out.push(v));
        out
    }

    /// Replaces all occurrences of `from` with `to` in this instruction's operands.
    pub fn replace_value(&mut self, from: ValueIdx, to: ValueIdx) {
        self.visit_operands_mut(|v| {
            if *v == from {
                *v = to;
            }
        });
    }
}

/// Resolution state of the callee in an [`Inst::Call`] instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallTarget {
    /// Statically known symbol target (for example `example.crypto.Cipher.getInstance`).
    Static(SymbolPath),
    /// Virtual or interface method dispatch by method name on `recv`.
    Virtual {
        /// Called method name.
        method: String,
    },
    /// First-class callable, lambda, or function pointer held in an SSA value.
    Dynamic(ValueIdx),
    /// Multiple statically resolved candidate callable symbols.
    Candidates(Vec<SymbolPath>),
    /// Unresolved callee kept without failing lowering.
    Unknown {
        /// Call expression name as seen in source.
        name: String,
    },
    /// Call into another language or ABI.
    Foreign {
        /// Foreign-call mechanism or ABI.
        abi: ForeignAbi,
        /// Canonical target symbol (`C` linkage name for `ForeignAbi::C`, caller-language symbol otherwise).
        symbol: SymbolPath,
    },
}

/// One arm of a [`Terminator::Switch`] dispatch table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchCase {
    /// Case label values that select this arm.
    pub values: Vec<ValueIdx>,
    /// Target block entered when the scrutinee matches any value in `values`.
    pub target: BlockIdx,
}

/// Terminator ending control flow inside a [`Block`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Terminator {
    /// Unconditional branch to a target block.
    Jump(BlockIdx),
    /// Conditional branch on `cond`.
    Branch {
        /// Condition SSA value.
        cond: ValueIdx,
        /// Optional use-site source span of the branch condition expression.
        cond_span: Option<Span>,
        /// Target block when `cond` is true.
        then: BlockIdx,
        /// Target block when `cond` is false.
        els: BlockIdx,
    },
    /// Multi-way switch dispatch on `scrutinee`.
    Switch {
        /// Scrutinee SSA value being matched against each arm.
        scrutinee: ValueIdx,
        /// Optional use-site source span of the scrutinee expression.
        scrutinee_span: Option<Span>,
        /// Ordered switch arms.
        cases: Vec<SwitchCase>,
        /// Target block when no arm matches.
        default: BlockIdx,
    },
    /// Return from function with an optional value.
    Return(Option<ValueIdx>),
    /// Exception / panic throw exiting to a handler or caller.
    Throw(ValueIdx),
    /// Unreachable path (for example after an exhaustive match or abort).
    Unreachable,
    /// Unterminated sentinel before closing a block; rejected by [`crate::validate()`].
    #[default]
    None,
}

impl Terminator {
    /// Returns the outgoing successor [`BlockIdx`] targets of this terminator.
    #[must_use]
    pub fn successors(&self) -> Vec<BlockIdx> {
        match self {
            Self::Jump(target) => vec![*target],
            Self::Branch { then, els, .. } => vec![*then, *els],
            Self::Switch { cases, default, .. } => {
                let mut succs = Vec::with_capacity(cases.len() + 1);
                for case in cases {
                    succs.push(case.target);
                }
                succs.push(*default);
                succs
            }
            Self::Return(_) | Self::Throw(_) | Self::Unreachable | Self::None => Vec::new(),
        }
    }

    /// Calls `visitor` for each SSA value operand referenced by this terminator.
    pub fn visit_operands_mut(&mut self, mut visitor: impl FnMut(&mut ValueIdx)) {
        match self {
            Self::Branch { cond, .. } | Self::Throw(cond) => visitor(cond),
            Self::Switch {
                scrutinee, cases, ..
            } => {
                visitor(scrutinee);
                for case in cases {
                    for val in &mut case.values {
                        visitor(val);
                    }
                }
            }
            Self::Return(Some(val)) => visitor(val),
            Self::Jump(_) | Self::Return(None) | Self::Unreachable | Self::None => {}
        }
    }

    /// Returns the SSA values read by this terminator.
    #[must_use]
    pub fn operands(&self) -> Vec<ValueIdx> {
        match self {
            Self::Branch { cond, .. } | Self::Throw(cond) => vec![*cond],
            Self::Switch {
                scrutinee, cases, ..
            } => {
                let mut ops = Vec::with_capacity(
                    1 + cases.iter().map(|case| case.values.len()).sum::<usize>(),
                );
                ops.push(*scrutinee);
                for case in cases {
                    ops.extend_from_slice(&case.values);
                }
                ops
            }
            Self::Return(Some(val)) => vec![*val],
            Self::Jump(_) | Self::Return(None) | Self::Unreachable | Self::None => Vec::new(),
        }
    }

    /// Replaces all occurrences of `from` with `to` in this terminator's operands.
    pub fn replace_value(&mut self, from: ValueIdx, to: ValueIdx) {
        self.visit_operands_mut(|v| {
            if *v == from {
                *v = to;
            }
        });
    }
}

/// Errors produced when building or validating `qIR`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum IrError {
    /// Function has zero basic blocks (missing entry block `b0`).
    #[error("function has no basic blocks")]
    EmptyFunction,

    /// Block lacks a valid terminator (`Terminator::None`).
    #[error("block {block} has no terminator")]
    MissingTerminator {
        /// Unterminated block.
        block: BlockIdx,
    },

    /// CFG edge or phi references an out-of-range block index.
    #[error("block {from} references out-of-bounds block {target}")]
    DanglingBlock {
        /// Source block containing the dangling reference.
        from: BlockIdx,
        /// Non-existent target block.
        target: BlockIdx,
    },

    /// Block instruction list references an out-of-range instruction index.
    #[error("block {block} references out-of-bounds instruction {inst}")]
    DanglingInst {
        /// Block holding the invalid instruction reference.
        block: BlockIdx,
        /// Non-existent instruction index.
        inst: InstIdx,
    },

    /// An instruction appears more than once across function blocks.
    #[error("instruction {inst} defined in both {first_block} and {second_block}")]
    DuplicateInst {
        /// Duplicated instruction index.
        inst: InstIdx,
        /// First block defining `inst`.
        first_block: BlockIdx,
        /// Second block also defining `inst`.
        second_block: BlockIdx,
    },

    /// Instruction or terminator operand references an out-of-range value index.
    #[error("dangling value {value} referenced in {user_block}")]
    DanglingValue {
        /// Block containing the invalid operand.
        user_block: BlockIdx,
        /// Instruction containing the operand, or `None` if inside the block terminator.
        user_inst: Option<InstIdx>,
        /// Out-of-bounds value index.
        value: ValueIdx,
    },

    /// Recorded `Block::preds` does not match incoming CFG edges.
    #[error("block {block} predecessor mismatch: expected {expected:?}, got {actual:?}")]
    PredecessorMismatch {
        /// Block whose predecessor list disagrees with CFG edges.
        block: BlockIdx,
        /// Unique incoming blocks derived from terminators.
        expected: Vec<BlockIdx>,
        /// Predecessors recorded on the block.
        actual: Vec<BlockIdx>,
    },

    /// A `Phi` instruction appeared after a non-`Phi` instruction in a block.
    #[error("phi instruction {inst} in {block} is not at block start")]
    PhiNotAtBlockStart {
        /// Block containing the misplaced phi.
        block: BlockIdx,
        /// Misplaced phi instruction index.
        inst: InstIdx,
    },

    /// A `Phi` instruction does not supply exactly one operand per predecessor block.
    #[error(
        "phi {inst} in {block} arity mismatch: expected {expected} predecessor(s), got {actual}"
    )]
    PhiArityMismatch {
        /// Block containing the malformed phi.
        block: BlockIdx,
        /// Malformed phi instruction index.
        inst: InstIdx,
        /// Expected number of incoming predecessor operands.
        expected: usize,
        /// Actual number of operands in the phi node.
        actual: usize,
    },

    /// An SSA value is used without being dominated by its definition.
    #[error("value {value} used in {block} is not dominated by its definition")]
    UseBeforeDef {
        /// Block containing the violating use.
        block: BlockIdx,
        /// Using instruction, or `None` if inside the block terminator.
        user_inst: Option<InstIdx>,
        /// Non-dominated value used as an operand.
        value: ValueIdx,
    },

    /// `Inst::Param(index)` is repeated or is outside the function entry parameter list.
    #[error(
        "param index {index} in {block} ({inst}) is repeated or outside entry constraints (param count {param_count})"
    )]
    InvalidParamIndex {
        /// Block containing the invalid parameter instruction.
        block: BlockIdx,
        /// Instruction index.
        inst: InstIdx,
        /// Repeated or out-of-range parameter index.
        index: u32,
        /// Total parameter count on the function.
        param_count: usize,
    },

    /// Value slot in [`Function::values`] is not placed in any [`Block::insts`] list.
    #[error("value {value} is not placed in any basic block")]
    UnplacedValue {
        /// Unplaced value index.
        value: ValueIdx,
    },

    /// Terminator span is unordered or references a different file than the enclosing function.
    #[error("block {block} has invalid terminator span {span:?}")]
    InvalidTerminatorSpan {
        /// Block carrying the invalid span.
        block: BlockIdx,
        /// Offending span.
        span: Span,
    },

    /// Instruction conditional index is outside [`Function::conditionals`].
    #[error(
        "instruction {inst} in {block} references conditional index {index} outside table of length {count}"
    )]
    InvalidConditionalIndex {
        /// Block containing the instruction.
        block: BlockIdx,
        /// Instruction index.
        inst: InstIdx,
        /// Out-of-bounds conditional table index.
        index: u32,
        /// Number of entries in [`Function::conditionals`].
        count: usize,
    },

    /// Builder finished while a block still had unsealed incomplete phis.
    #[error("block {block} was left unsealed with unresolved phis")]
    UnsealedBlock {
        /// Unsealed block index.
        block: BlockIdx,
    },

    /// Loop dominator reconciliation did not converge within the pass limit.
    #[error(
        "dominator computation did not converge across {block_count} blocks after {passes} passes"
    )]
    DominatorsDidNotConverge {
        /// Number of blocks in the region being reconciled.
        block_count: usize,
        /// Pass limit reached before convergence.
        passes: usize,
    },
}

#[cfg(test)]
mod diagnostic_code_tests {
    use super::IrDiagnosticCode;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::str::FromStr;

    /// Computes a deterministic hash using [`Hash`].
    fn hash_of(value: &IrDiagnosticCode) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn diagnostic_codes_round_trip_canonical_strings_and_preserve_extensions() {
        let known = [
            (IrDiagnosticCode::AnnotationInvalid, "annotation_invalid"),
            (IrDiagnosticCode::AnnotationUnbound, "annotation_unbound"),
            (
                IrDiagnosticCode::JsReceiverIncomplete,
                "js.receiver.incomplete",
            ),
            (
                IrDiagnosticCode::JsBindingIncomplete,
                "js.binding.incomplete",
            ),
            (
                IrDiagnosticCode::PythonReboundModuleCall,
                "python.rebound_module_call",
            ),
            (IrDiagnosticCode::ParseRecovered, "parse.recovered"),
        ];
        for (variant, expected) in known {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.to_string(), expected);
            assert_eq!(IrDiagnosticCode::from_str(expected).unwrap(), variant);
            assert_eq!(IrDiagnosticCode::from(expected.to_owned()), variant);
            let encoded = serde_json::to_string(&variant).unwrap();
            assert_eq!(encoded, format!("\"{expected}\""));
            let decoded: IrDiagnosticCode = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, variant);
            let other = IrDiagnosticCode::Other(expected.to_owned());
            assert_eq!(other, variant);
            assert_eq!(hash_of(&other), hash_of(&variant));
            assert_eq!(other.cmp(&variant), std::cmp::Ordering::Equal);
        }

        let ext = IrDiagnosticCode::from_str("ext.custom.note").unwrap();
        assert_eq!(ext, IrDiagnosticCode::Other("ext.custom.note".to_owned()));
        let encoded = serde_json::to_string(&ext).unwrap();
        assert_eq!(encoded, "\"ext.custom.note\"");
        let decoded: IrDiagnosticCode = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, ext);
    }
}
