# Extension Architecture

> [QLens](../../README.md) › [Architecture](README.md) › Extensions

QLens Community defines a small, documented, publicly tested set of extension points so downstream tools can add knowledge base (KB) document kinds, cross-file source resolution, typed IR facts, analysis refinements, policy/remediation/export metadata, and CLI orchestration without relying on undocumented internals.

## Design principles

1. **One concept, one extension point.** Each capability exposes a single trait or data contract with neutral terminology, rustdoc, and a public test implementation in the crate's `tests/` directory backed by real pinned inputs.
2. **All extension APIs live in `ext` modules, with one canonical public path per item.** Extension traits, builders, and helpers live under `<crate>::ext` (`qlens_kb::ext`, `qlens_frontend_common::ext`, `qlens_analysis::ext`, `qlens_purpose::ext`, `qlens_remediate::ext`, `qlens_policy::ext`, `qlens_export::ext`). Items moved into `ext` become `pub(crate)` at their original location so rustdoc and semver checks expose no duplicate `pub use` re-exports. Items outside `ext` and the documented core API become `pub(crate)`.
3. **Neutral capability vocabulary.** Public names describe what a mechanism does (`SourceResolver`, `Refiner`, `ResolutionSource::Refined`, **KB extension**), never packaging tiers or downstream product names.
4. **Evidence accounting.** Extensions may add or refine evidence, never silently erase or overwrite direct observations. Refinements bind to original instruction handles and record their source explicitly so report readers can distinguish base claims from refined claims.
5. **Single KB layering noun.** Optional KB archives layered onto a verified base are called **KB extensions** everywhere in user-facing text—manifests (`extension:`), schemas, Rust APIs, CLI flags (`--kb-extension`), environment variables (`QLENS_KB_EXTENSIONS`), and documentation—so they are never confused with file extensions or Rust `ext` modules.
6. **No plugin runtime in the public crates.** KB extensions and the Rust `ext` modules below are the only public extensibility mechanisms.

## Stability policy

- Public extension structs and enums use `#[non_exhaustive]` where downstream construction is not required.
- Extension traits provide default implementations for optional methods so new capabilities can be added compatibly.
- Before `1.0.0`, breaking changes to any `ext` module require a minor version bump; from `1.0.0` onward, breaking changes require a major version bump.
- Published crates are checked with `cargo-semver-checks --baseline-rev <previous-semver-tag>` in CI once implemented, running only on release tags and pull requests that touch `ext` modules or core data model crates. The check is advisory before `1.0.0` and blocking from `1.0.0` onward.


## Extension points overview

```mermaid
flowchart LR
    KB["A. qlens_kb::ext\nKbDocumentKind, BaseTrust,\nKbCache, Extension"]
    FE["B. qlens_frontend_common::ext\nParsed, Lowered, SourceResolver\n+ language traits"]
    IR["C. qlens_ir\nMethodKind, ParamBinding,\nCallArg, ModuleFact"]
    AN["D. qlens_analysis::ext\nRefiner, reconcile, AnalysisReport,\nSiteBuilder, CallContext"]
    OUT["E. purpose / remediate /\npolicy / export ::ext"]
    DRV["F. qlens-driver + qlens-trust\nCLI orchestration & verification"]

    KB --> FE
    FE --> IR
    IR --> AN
    KB --> AN
    AN --> OUT
    OUT --> DRV
```

---

## A. Knowledge base document kinds, ecosystems, and extensions (`qlens_kb::ext`)

### Problem solved

The loader embeds 9 Draft 2020-12 JSON Schemas (`algorithms`, `curves`, `ecosystems`, `aliases`, `api-model`, `sinks`, `recipe`, `policy-pack`, and `manifest`), exposed through `qlens_kb::ext` alongside the legacy entry points that are being consolidated behind `Kb::builder()`.

### Target API (`crates/qlens-kb/src/ext.rs`)

```rust
use std::path::{Path, PathBuf};
use qlens_core::Digest;
use serde_json::Value;

/// A validated KB document loaded from a base archive, extension archive, or dev directory.
#[non_exhaustive]
pub struct KbDocument {
    /// Stable normalized archive-relative path (for example `models/node-crypto.yaml`).
    pub path: String,
    /// Namespaced kind identifier declared in the manifest.
    pub kind: String,
    /// Parsed JSON representation validated against the kind's schema.
    pub value: Value,
}

/// Core KB indexes supplied when building custom document-kind indexes.
#[non_exhaustive]
pub struct CoreIndexes<'a> {
    /// Algorithm definitions keyed by canonical identifier.
    pub algorithms: &'a std::collections::BTreeMap<String, crate::AlgorithmDef>,
    /// Curve definitions keyed by canonical identifier.
    pub curves: &'a std::collections::BTreeMap<String, crate::CurveDef>,
    /// Ecosystem alias tables keyed by validated ecosystem identifier.
    pub aliases: &'a std::collections::BTreeMap<Ecosystem, crate::AliasTable>,
}

/// A family of KB documents with its own schema and derived index.
pub trait KbDocumentKind: Send + Sync + 'static {
    /// Namespaced identifier, for example `qlens.api-model` or `vendor.fingerprints`.
    const ID: &'static str;
    /// Embedded JSON Schema (Draft 2020-12).
    const SCHEMA: &'static str;
    /// Immutable index built from all documents of this kind.
    type Index: Send + Sync + 'static;

    /// Builds the index, reporting errors with file path and JSON pointer.
    ///
    /// # Errors
    /// Returns [`crate::KbError`] if any document fails semantic validation.
    fn index(docs: &[KbDocument], core: &CoreIndexes<'_>) -> Result<Self::Index, crate::KbError>;
}

/// How the base KB input is authenticated before loading extensions.
#[non_exhaustive]
pub enum BaseTrust {
    /// Verify Sigstore publisher identity (and ML-DSA co-signature when PQ keys are configured).
    Signed(crate::TrustPolicy),
    /// Require an exact archive SHA-256 digest and verify any signatures present using `trust`.
    Pinned {
        /// Expected SHA-256 digest of the complete base archive.
        digest: Digest,
        /// Operator signature policy enforced on any signatures present on the base archive.
        trust: crate::TrustPolicy,
    },
    /// Load an unpacked directory for local development and tests; emits a report warning.
    Development,
}

/// Caller-owned, cheaply cloneable in-memory and optional on-disk snapshot cache.
/// Internally reference-counted; replaces the process-global directory cache and environment variable lookup.
#[derive(Clone)]
pub struct KbCache { /* private Arc<...> */ }

impl KbCache {
    /// Creates an empty cache with an optional snapshot directory.
    #[must_use]
    pub fn new(snapshot_dir: Option<&Path>) -> Self { /* ... */ }
}

/// Validated publisher namespace identifier authorized for a KB extension digest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtensionNamespace(Box<str>);

/// Trusted operator input describing one ordered KB extension archive.
#[non_exhaustive]
pub struct Extension {
    /// Local archive path. No network fetching occurs during loading.
    pub path: PathBuf,
    /// Required digest of the complete archive, including signatures.
    pub digest: Digest,
    /// Validated publisher namespace authorized for this exact digest.
    pub namespace: ExtensionNamespace,
    /// Signature policy enforced on this extension archive.
    pub trust: crate::TrustPolicy,
}

/// Validated ecosystem identifier matching `^[a-z][a-z0-9-]*$` and declared in alias data.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ecosystem(Box<str>);

/// Builder for loading a verified base KB and optional ordered KB extensions.
pub struct KbBuilder { /* private owned fields */ }

impl KbBuilder {
    /// Registers a document kind schema and index builder.
    #[must_use]
    pub fn register<K: KbDocumentKind>(self) -> Self { /* ... */ }
    /// Sets authentication policy for the base input.
    #[must_use]
    pub fn trust(self, policy: BaseTrust) -> Self { /* ... */ }
    /// Sets the base archive or (under `BaseTrust::Development`) source directory path.
    #[must_use]
    pub fn base(self, path: impl Into<PathBuf>) -> Self { /* ... */ }
    /// Supplies ordered KB extension archives bound to the base digest.
    #[must_use]
    pub fn extensions(self, extensions: impl IntoIterator<Item = Extension>) -> Self { /* ... */ }
    /// Attaches a caller-owned cloneable cache handle.
    #[must_use]
    pub fn cache(self, cache: KbCache) -> Self { /* ... */ }
    /// Validates and loads all registered kinds as one immutable [`crate::Kb`].
    ///
    /// # Errors
    /// Fails closed on unknown manifest kinds, bad digests/signatures, or incompatible additions.
    pub fn load(self) -> Result<crate::Kb, crate::KbError> { /* ... */ }
}
```

Methods added to `qlens_kb::Kb`:

```rust
impl Kb {
    /// Starts configuring a KB load with registered document kinds and KB extensions.
    #[must_use]
    pub fn builder() -> ext::KbBuilder { /* ... */ }
    /// Returns the built index for a registered [`ext::KbDocumentKind`], if registered.
    #[must_use]
    pub fn index<K: ext::KbDocumentKind>(&self) -> Option<&K::Index> { /* ... */ }
    /// Returns the data-declared alias ecosystem precedence order for `language`.
    #[must_use]
    pub fn alias_ecosystems(&self, language: qlens_ir::Language) -> &[ext::Ecosystem] { /* ... */ }
}
```

### Core vs registered kinds

- **Core kinds** registered by default: `qlens.algorithms`, `qlens.curves`, `qlens.aliases`, `qlens.api-model`, `qlens.recipe`, `qlens.policy-pack`, and `qlens.sinks` (standard-library sources only).
- **Conditional kind dispositions** (all three were queried in public code with no Community KB data):
  - **Sinks (`qlens.sinks`) — stays public with Community data.** Add standard-library `env_read` and `config_read` source definitions consumed by `qlens-frontend-go/src/lower.rs:3329` with real pinned corpus `tests:` entries. Measure scan delta on real projects. Downstream extensions keep network sinks in their own KB extension.
  - **Calibration — moves out of `qlens-kb`.** When absent, `apply_for` at `qlens-kb/src/model.rs:2457` already returns the raw value clamped to `[0.0, 1.0]`, so Community output is unchanged. Downstream consumers apply calibration via `qlens_purpose::ext`.
  - **Library catalog — moved out of `qlens-kb`.** JavaScript module-alias mappings live directly in Community API models in schema 1 so the JS frontend needs no catalog query.
- **Open ecosystems.** Alias documents declare `ecosystem: <id>` and `applies_to: [<language>, ...]` with explicit precedence order, replacing hardcoded tables in `qlens-kb/src/kb.rs` and `qlens-analysis`.
- **CLI integration.** `qlens` accepts `--kb-extension <archive>` and `QLENS_KB_EXTENSIONS` (matching the existing `QLENS_KB_TRUST` / `QLENS_KB_SHA256` naming convention), exercising the KB extension loader end to end.
- **Completed removals.** Legacy wrappers (`load_ordered`, `load_cached_ordered`, `load_pinned_bundle`, `kb_import_ordered`, `kb_update_ordered`, `DeploymentPolicy::legacy`), local model/recipe merge APIs (`merge_model_files`, `merge_recipe_files`, `matches_local`, `DeploymentPolicy::matches_origin`), and `load_dir_cached` (plus `QLENS_KB_DIR_CACHE_DIR`) have been removed in favor of `Kb::builder()` and `KbCache`.

### Real-data example (test implementation)

A public test registers a custom `KbDocumentKind` (`example.policy-notes`) alongside the Community base and an extension referencing the real rule `hygiene.broken_hash` from `qlens-kb/policies/qlens-hygiene.yaml` and the alias `aes-128-gcm` from `qlens-kb/algorithms/aliases/node.yaml`:

```rust
struct PolicyNotes;

impl KbDocumentKind for PolicyNotes {
    const ID: &'static str = "example.policy-notes";
    const SCHEMA: &'static str = include_str!("data/policy-notes.schema.json");
    type Index = std::collections::BTreeMap<String, String>;

    fn index(docs: &[KbDocument], core: &CoreIndexes<'_>) -> Result<Self::Index, KbError> {
        let mut out = Self::Index::new();
        for doc in docs {
            let alg = doc.value["algorithm"].as_str().unwrap_or_default();
            if core.algorithms.contains_key(alg) {
                out.insert(alg.to_owned(), doc.value["note"].as_str().unwrap_or_default().to_owned());
            }
        }
        Ok(out)
    }
}

let cache = KbCache::new(None);
let kb = Kb::builder()
    .register::<PolicyNotes>()
    .trust(BaseTrust::Development)
    .base("tests/fixtures/kb")
    .cache(cache)
    .load()?;
let notes = kb.index::<PolicyNotes>().expect("registered kind");
assert!(notes.contains_key("aes-gcm"));
```

---

## B. Frontend resolution and lowering (`qlens_frontend_common::ext`)

### Problem solved

Three separate hook families (`JsResolution` with 13 methods, Python's `ExternalBindings`/`PythonExtensions`/`ClassLookup`, and Go's `GoLookup`/`TargetResolver`) and three dual-view lowering APIs (`lower_pair`, `lower_with_projection`, `lower_parsed_pair`) duplicate one concept: parse a file once, then lower it directly or with cross-file resolution facts.

### Target API (`crates/qlens-frontend-common/src/ext.rs`)

```rust
use std::any::Any;
use qlens_core::{ClassifiedFile, RepoPath, Symbols};
use qlens_ir::{CallTarget, Module};
use crate::FrontendError;

/// Result of lowering a single parsed source file.
#[non_exhaustive]
pub struct Lowered {
    /// Validated `qIR` module.
    pub module: Module,
    /// `true` when tree-sitter recovered from syntax errors in the input.
    pub recovered: bool,
}

/// Source file parsed once and lowered one or more times without re-parsing.
pub trait Parsed: Send + Sync {
    /// Lowers the parsed tree. Passing `None` produces direct single-file observations;
    /// passing `Some(resolver)` enriches lowering with facts from outside this file.
    ///
    /// # Errors
    /// Returns [`FrontendError`] if lowering fails or yields invalid `qIR`.
    fn lower(&self, resolver: Option<&dyn SourceResolver>) -> Result<Lowered, FrontendError>;
}

/// Resolution services supplied from outside the current file.
pub trait SourceResolver: Send + Sync {
    /// Resolves an import specifier relative to `file` to a canonical module path.
    fn resolve_import(&self, _file: &RepoPath, _specifier: &str) -> Option<String> { None }
    /// Resolves an external symbol spelling to a canonical call target.
    fn resolve_symbol(&self, _symbol: &str) -> Option<CallTarget> { None }
    /// Returns declared supertypes of `type_name`.
    fn supertypes(&self, _type_name: &str) -> Vec<String> { Vec::new() }
    /// Returns declared return types of `function`.
    fn return_types(&self, _function: &str) -> Vec<String> { Vec::new() }
    /// Optional language-specific services, accessed by downcasting to the frontend's trait.
    fn language(&self) -> Option<&dyn Any> { None }
}
```

Addition to `qlens_frontend_common::Frontend`:

```rust
pub trait Frontend: Send + Sync {
    // Existing: language(), accepts(), lower()
    /// Parses `src` once into a reusable handle; `lower` delegates to `parse(..)?.lower(None)`.
    ///
    /// # Errors
    /// Returns [`FrontendError::Parse`] on invalid UTF-8 or parser initialization failure.
    fn parse(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<Box<dyn Parsed>, FrontendError>;
}
```

### Language traits and concrete wrappers (at most one per frontend)

Because Rust's `std::any::Any::downcast_ref` only targets a concrete type and cannot downcast directly to `&dyn JsModuleResolver`, each language crate exposes a concrete newtype wrapper returned by `SourceResolver::language()` along with a `from_source` helper and a public test proving the conversion works without naming any downstream concrete type:

```rust
// crates/qlens-frontend-js/src/ext.rs
/// Concrete wrapper enabling `SourceResolver::language` downcasting to [`JsModuleResolver`].
/// `JsModuleResolver` requires `Send + Sync + 'static` so `JsResolver` satisfies `Any` bounds.
pub struct JsResolver(Box<dyn JsModuleResolver>);

impl JsResolver {
    /// Wraps a [`JsModuleResolver`] implementation for exposure via `SourceResolver::language`.
    #[must_use]
    pub fn new(inner: Box<dyn JsModuleResolver>) -> Self { Self(inner) }

    /// Extracts the [`JsModuleResolver`] exposed by `resolver`, if present.
    #[must_use]
    pub fn from_source(resolver: &dyn SourceResolver) -> Option<&dyn JsModuleResolver> {
        resolver.language()?.downcast_ref::<Self>().map(|r| r.0.as_ref())
    }
}
```

Only semantics that genuinely differ by language live behind these wrappers:

- **`qlens_frontend_js::ext::JsModuleResolver`** (wrapped by **`JsResolver`**) — CommonJS / loader and export semantics (`load_target`, `defines_exports`, `exports_target`, `path_target`, plus `choose_method` / `choose_callable` when unambiguous). Catalog-forwarding methods (`factory_option`, `operation_target`) become KB queries instead of resolver hooks.
- **`qlens_frontend_python::ext::PythonClassResolver`** (wrapped by **`PythonResolver`**) — class hierarchy and field-inference queries without exposing `FileLowerCtx` publicly. Existing `PythonClassSummary`, `python_module_paths`, `resolve_relative_python_import`, and `qualify_python_class` sit in `qlens_frontend_python::ext`.
- **`qlens_frontend_go::ext::GoPackageResolver`** (wrapped by **`GoResolver`**) — package field/global type lookups where `SourceResolver::return_types` is insufficient (`GoFileSignatures` and `go_pkg_dir_for_file` sit in `qlens_frontend_go::ext`).
- **`qlens_frontend_common` cleanup.** Non-Community `*_DECL_KINDS` constants move to their respective frontends; redundant `qlens_ir` re-exports are removed (`ModuleIr` is already removed).

### Real-data example (test implementation)

A public test parses `examples/quantum/backup.js` and `examples/quantum/restore.ts` once and lowers twice—first with `None` (direct view) and then with a minimal `SourceResolver` resolving `"node:crypto"` and a pinned cross-file helper export from a real open-source multi-file fixture at a pinned commit:

```rust
struct FixtureImportResolver {
    imports: std::collections::BTreeMap<(String, String), String>,
}

impl SourceResolver for FixtureImportResolver {
    fn resolve_import(&self, file: &RepoPath, specifier: &str) -> Option<String> {
        self.imports
            .get(&(file.as_str().to_owned(), specifier.to_owned()))
            .cloned()
    }
}

let parsed = frontend.parse(&file, src, &symbols)?;
let direct = parsed.lower(None)?;
let enriched = parsed.lower(Some(&resolver))?;
assert_eq!(direct.recovered, enriched.recovered);
```

---

## C. Typed IR facts and call-argument contract (`qlens_ir`)

### Problem solved

`qlens_ir::Module` carries language-specific side tables (`static_method_reference_factories`, `private_static_receivers`, `complete_byte_arguments`, `js_exports`, `js_calls`, `js_summaries`, `js_receivers`). Python method kinds and formal parameter binding rules are encoded as `Inst::Opaque` strings (`python:method_kind:...`, `python:param_bindings:...`), violating the documented meaning of `Inst::Opaque` ("unmodeled expression"). `Inst::Call` mixes positional operands and keyword suffixes differently in Python versus JavaScript.

### Target API (`crates/qlens-ir/src/ir.rs` and `facts.rs`)

```rust
use serde::{de::DeserializeOwned, Serialize};

/// Receiver-binding semantics of a lowered callable, replacing Python opaque markers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MethodKind {
    #[default]
    Free,
    Instance,
    Class,
    Static,
}

/// Formal parameter binding rule, replacing Python opaque parameter markers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ParamBinding {
    #[default]
    PositionalOrKeyword,
    PositionalOnly,
    KeywordOnly,
    VarArgs,
    VarKeywords,
}

/// One actual argument at an [`Inst::Call`] site, uniform across languages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CallArg {
    Positional(ValueIdx),
    Keyword(String, ValueIdx),
    Spread(ValueIdx),
}

/// Explicit module export shared across languages (avoids clashing with CLI `Export`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ModuleExport {
    pub name: String,
    pub local: String,
    pub source: Option<String>,
    pub span: Span,
}

/// A typed, serializable fact attached to a [`Module`] by a frontend.
pub trait ModuleFact: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Stable wire identifier, for example `js.call-bindings`.
    const ID: &'static str;
}

/// Typed error returned by [`ModuleFacts::insert`] and [`ModuleFacts::get`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FactError {
    /// A fact with the same [`ModuleFact::ID`] is already stored on this module.
    #[error("duplicate module fact id: {id}")]
    DuplicateId { id: &'static str },
    /// Serializing a fact to JSON failed.
    #[error("failed to encode module fact `{id}`: {source}")]
    Encode {
        id: &'static str,
        #[source]
        source: serde_json::Error,
    },
    /// Decoding stored JSON into the requested fact type failed.
    #[error("failed to decode module fact `{id}`: {source}")]
    Decode {
        id: &'static str,
        #[source]
        source: serde_json::Error,
    },
}

/// Typed, deterministic JSON-backed fact storage attached to `Module::facts`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleFacts {
    entries: std::collections::BTreeMap<String, serde_json::Value>,
}

impl ModuleFacts {
    /// Inserts a typed fact keyed by [`ModuleFact::ID`].
    ///
    /// # Errors
    /// Returns [`FactError::DuplicateId`] if `F::ID` is already present, or [`FactError::Encode`]
    /// if serialization fails.
    pub fn insert<F: ModuleFact>(&mut self, fact: &F) -> Result<(), FactError> { /* ... */ }
    /// Decodes an owned typed fact previously attached under [`ModuleFact::ID`].
    ///
    /// # Errors
    /// Returns [`FactError::Decode`] if stored JSON does not match `F`.
    pub fn get<F: ModuleFact>(&self) -> Result<Option<F>, FactError> { /* ... */ }
}
```

Storing `BTreeMap<String, serde_json::Value>` keyed by `ModuleFact::ID` guarantees deterministic serialization order and keeps `Module` cloneable without a global type registry. Duplicate IDs fail closed on `insert`.

Placement notes:

- `FuncAttrs::method_kind: MethodKind` and `Param::binding: ParamBinding` eliminate `qlens-ir/src/python.rs` and its `decode_python_*` functions.
- Unused opaque kinds `getattr_dyn:` and `dynamic_digest_selector` in `qlens-frontend-python/src/lower/` are removed.
- `JsCallBindings`, `JsSummaries`, and `JsReceivers` become `ModuleFact` types defined in `qlens_frontend_js::ext`. Because `qlens-analysis` already depends on `qlens-frontend-js`, `qlens-analysis/src/inventory/wrappers.rs` reads `module.facts.get::<JsSummaries>()` and `module.facts.get::<JsReceivers>()` with no circular dependency.
- Non-Community Java/C side tables move to the frontends that produce them as external `ModuleFact` types.
- Option-object properties in JavaScript stay as facts on the argument value, never as extra `CallArg` entries.
- Public binary IR serialization (`serialize_module` / `deserialize_module` / `IR_FORMAT_VERSION`) has been removed from `qlens-ir`.

### Real-data example (test implementation)

Lowering `examples/quantum/backup.js` attaches `JsCallBindings` for `wrapBackupKey` and `crypto.publicEncrypt`, verifies `module.facts.get::<JsCallBindings>()?` returns `Some(_)` without any type registry, rejects duplicate insertion of the same `ModuleFact::ID`, and asserts `Inst::Opaque` never contains `python:` metadata strings when lowering `examples/legacy/manifest.py`.

---

## D. Analysis refinement (`qlens_analysis::ext`)

### Problem solved

`qlens-analysis/src/decision.rs` (990 lines) reconciles direct observations with cross-file proposals via `reconcile`, returning `qlens_qlg::analysis::AnalysisReport`, yet lacks a documented trait contract or public test implementation. `ResolvedModelCall::from_tier2` is always `false` in public code, and `make_api_evidence` hardcodes `"1.0.0"` instead of reading `kb.version()`.

### Target API (`crates/qlens-analysis/src/ext.rs`)

```rust
use qlens_core::{Evidence, Site, SiteId, Tier};
use qlens_kb::Kb;
use qlens_qlg::analysis::AnalysisReport;

// Canonical public paths (original module definitions become `pub(crate)`):
// `direct_assertions`, `reconcile`, `DirectModule`, `InstructionHandle`,
// `FactBatch`, `ArgTextConstraint`, `ArgumentFacts`.

/// Typed error returned by [`Refiner::refine`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RefinerError {
    /// Cross-file refinement could not complete for a module or symbol.
    #[error("refinement failed: {reason}")]
    Failed { reason: String },
    /// Refinement attempted to bind conflicting or ambiguous instruction handles.
    #[error("invalid handle mapping: {reason}")]
    InvalidHandle { reason: String },
}

/// Origin of a resolved KB model call. Replaces `ResolvedModelCall::from_tier2`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ResolutionSource {
    /// Matched using only single-file syntax, imports, and local types.
    #[default]
    Direct,
    /// Matched or narrowed using cross-file or inter-procedural evidence.
    Refined,
}

/// Refines direct observations using context outside a single file.
pub trait Refiner {
    /// Proposes refined facts bound to the original instruction handles observed directly.
    ///
    /// # Errors
    /// Returns [`RefinerError`] if refinement fails before reconciliation.
    fn refine(&mut self, direct: &[DirectModule], kb: &Kb) -> Result<FactBatch, RefinerError>;
}

/// Inputs required to construct a source site and API match evidence consistently.
#[non_exhaustive]
pub struct CallContext<'a> {
    /// Loaded KB supplying version and algorithm metadata.
    pub kb: &'a Kb,
    /// Direct module containing the instruction.
    pub module: &'a DirectModule,
    /// Resolution tier recorded on emitted evidence.
    pub tier: Tier,
}

/// Helper for constructing canonical `Site` and `Evidence` records without hardcoding KB versions.
pub struct SiteBuilder<'a> {
    ctx: CallContext<'a>,
}

impl<'a> SiteBuilder<'a> {
    /// Creates a builder bound to `ctx`.
    #[must_use]
    pub const fn new(ctx: CallContext<'a>) -> Self { Self { ctx } }
    /// Emits `Evidence` carrying `self.ctx.kb.version()` (replacing the hardcoded `"1.0.0"` helper).
    #[must_use]
    pub fn api_evidence(
        &self,
        site_id: SiteId,
        resolved: &crate::resolve::ResolvedModelCall,
    ) -> Evidence { /* ... */ }
    /// Builds a canonical `Site` anchored to `handle`.
    #[must_use]
    pub fn site(&self, handle: InstructionHandle) -> Site { /* ... */ }
}
```

Invariants of `reconcile(direct, proposals, kb, handles) -> Result<AnalysisReport, RefinerError>`:

1. Every direct claim produced by `direct_assertions` must appear in the returned `AnalysisReport` accounting with an explicit `Outcome` (`Retained`, `Refined`, `Linked`, `Superseded`, or `Unresolved`).
2. Mapping handles must be injective; duplicate or ambiguous instruction handles return an error and discard the pending `FactBatch`.
3. `DirectModule::workspace_handles` is renamed to a neutral name (`refined_handles`).
4. `ResolutionSource::Direct` / `ResolutionSource::Refined` replaces `ResolvedModelCall::from_tier2`.
5. `ecosystem_for_language` and `alias_ecosystems_for_language` are deleted once `Kb::alias_ecosystems` supplies data-declared precedence.

### Real-data example (test implementation)

A public test refiner in `crates/qlens-analysis/tests/` operates on the direct observations from `examples/quantum/backup.js` and `examples/quantum/restore.ts`, attaches an additional evidence record via `SiteBuilder::api_evidence`, runs `reconcile`, and asserts:

- Every direct claim is accounted for in `AnalysisReport::counts`.
- The returned evidence records the loaded KB's version, not `"1.0.0"`.
- Duplicate handles and conflicting claims fail closed with explicit errors.

---

## E. Purpose, remediation, policy, and export (`<crate>::ext`)

Each crate groups its downstream hooks under `ext` with a dedicated public test using real fixtures:

| Crate | `ext` exports | Public test contract |
| --- | --- | --- |
| `qlens-purpose` | `PurposeEvidence`, `classify_with(usage, kb, evidence)`, `exposure_if_broken(usage, kb)` | Classify a usage from `examples/quantum/backup.js` with and without `PurposeEvidence` |
| `qlens-remediate` | `SelectorEvidence`, `GuidanceGroups`, `GuidanceGroup`, `PlanLinks`, `link_plans`, `choice_matches`, `kb_primitive`, `selectors_match`, `safety_class`, `authorized_recipes` | Select guidance for `examples/legacy/manifest.py` using supplied `SelectorEvidence` |
| `qlens-policy` | `PackCompiler`, `ResolvedRule`, `RuleError`, `insert_algorithm_fields`, `usage_fields`, `quantum_value`, `observation_values`, `parse_verdict`, `recipe_ids`, `visit_matches`, `new_assessment` | Compile and evaluate a real policy pack carrying `deadline` and `then` fields against a fixture QLG document |
| `qlens-export` | `SarifDetails`, `CbomDetails`, `SarifFinding`, `SarifFix`, `format_policy_rule_id`, `is_passing_verdict`, suppression helpers, `usages_by_asset`, `asset_sites`, `push_collection_loss`, `collect_sarif_losses` | Export a fixture QLG document with non-`None` `SarifDetails` and `CbomDetails`, validating against SARIF 2.1.0 and CycloneDX schemas |

---

## F. Driver and trust crates (`qlens-driver`, `qlens-trust`)

- **`qlens-driver`** houses the reusable library API extracted from `qlens-cli` (`discover`, `kb`, `scan`, `gate` with `Threshold` and `GateOutcome`, `export` returning `LossReport`, and `explain` returning a `Serialize`-derived `Explanation` struct). Errors use `thiserror`. `GateOutcome` is the single gate result enum, mapping one-to-one to exit codes `0` (`Pass`), `1` (`Violation`, or `Unknown` with `--fail-on-unknown`), and `2` (`Unknown`). Exit codes `3` (runtime error) and `64` (usage error) remain CLI error paths.
- **`qlens-cli`** is a thin binary containing only clap parsing, environment/flag config loading, output rendering, and exit-code mapping.
- **`qlens_qlg::read_any`** (in `crates/qlens-qlg/src/json.rs`) reads both JSON and NDJSON documents.
- **`qlens-trust`** provides Sigstore and ML-DSA verification, publisher identities, SHAKE256 external-µ helpers, and the `qlens-verify-release` binary, with signing gated behind the `signing` Cargo feature so scanner binaries carry no signing code. The HTTP OCI client crate previously used for `kb_update_ordered` has been removed from the workspace.

---
