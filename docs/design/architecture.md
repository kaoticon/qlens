# Architecture Overview

> [QLens](../../README.md) › [Architecture](README.md) › Architecture overview

QLens Community is a deterministic static analysis pipeline organized into 17 workspace crates. Frontends lower source code into a language-neutral SSA intermediate representation (`qIR`), resolve API calls against an external Knowledge Base (`KB`), build an immutable content-addressed `FactGraph`, evaluate local policy rules, and emit canonical `QLG 1.0` reports.

## Crate map

| Crate | Responsibility |
| --- | --- |
| `qlens-core` | Core `FactGraph`, deterministic BLAKE3 identifiers, `Value<T>`, confidence, assets, sites, flows, evidence, usages, and witnesses |
| `qlens-ir` | Language-neutral SSA intermediate representation (`qIR`), builders, printers, shape hashing, and IR validator |
| `qlens-trust` | Sigstore keyless verifier, ML-DSA verifier, SHAKE256 external-µ helpers, feature-gated signing helpers (`signing`), and `qlens-verify-release` |
| `qlens-kb` | Knowledge Base loader, Draft 2020-12 schema validator (9 schemas), schema 1 tar packager (`xtask`), and deployment trust checks |
| `qlens-frontend-common` | Shared `Frontend` trait, file classification, test path detection, comment directives, and `qIR` lowering helpers |
| `qlens-frontend-go` | Tree-sitter Go frontend lowering source files to `qIR` |
| `qlens-frontend-js` | Tree-sitter JavaScript and TypeScript frontend lowering source files to `qIR` |
| `qlens-frontend-python` | Tree-sitter Python frontend lowering source files to `qIR` |
| `qlens-purpose` | Local cryptographic operation classification (`Purpose`), quantum exposure lookup, and alternative scoring |
| `qlens-analysis` | Direct scan driver, KB call/constructor matching, argument-conditioned evaluation (`when_arg`), local typestate, and coverage inventory |
| `qlens-qlg` | QLG 1.0 document model, streaming RFC 8785 (JCS) canonical SHA-256 digests, JSON/NDJSON codecs, schema validation, diffs, and in-toto attestations |
| `qlens-policy` | Conservative CEL-expression evaluation of hygiene rules against QLG scan facts |
| `qlens-remediate` | Manual remediation guidance instantiated from matching KB recipes |
| `qlens-export` | Validated SARIF 2.1.0 and CycloneDX CBOM (1.6 / 1.7) exporters and coverage-loss reporting |
| `qlens-driver` | Shared source discovery, KB loading, scan orchestration, gating, export, and explanation driver |
| `qlens-cli` | `qlens` command-line interface, operator config loading, output rendering, and exit-code mapping |
| `qlens-scanner-lint` | Static AST and regex lint (`publish = false`) keeping cryptographic API models out of scanner code |

## Dependency structure

The workspace forms a strict directed acyclic graph:

```mermaid
flowchart TD
    CORE["qlens-core"]
    IR["qlens-ir"]
    TRUST["qlens-trust"]
    KB["qlens-kb"]
    FC["qlens-frontend-common"]
    GO["qlens-frontend-go"]
    JS["qlens-frontend-js"]
    PY["qlens-frontend-python"]
    PURP["qlens-purpose"]
    QLG["qlens-qlg"]
    AN["qlens-analysis"]
    POL["qlens-policy"]
    REM["qlens-remediate"]
    EXP["qlens-export"]
    DRV["qlens-driver"]
    CLI["qlens-cli"]
    LINT["qlens-scanner-lint"]

    KB --> CORE
    KB --> TRUST
    FC --> CORE
    FC --> IR
    GO --> CORE
    GO --> FC
    GO --> IR
    GO --> KB
    JS --> CORE
    JS --> FC
    JS --> IR
    JS --> KB
    PY --> CORE
    PY --> FC
    PY --> IR
    PY --> KB
    PURP --> CORE
    PURP --> KB
    QLG --> CORE
    AN --> CORE
    AN --> IR
    AN --> KB
    AN --> FC
    AN --> GO
    AN --> JS
    AN --> PY
    AN --> PURP
    AN --> QLG
    POL --> CORE
    POL --> KB
    POL --> QLG
    REM --> CORE
    REM --> KB
    REM --> QLG
    EXP --> CORE
    EXP --> QLG
    DRV --> AN
    DRV --> CORE
    DRV --> EXP
    DRV --> KB
    DRV --> POL
    DRV --> QLG
    DRV --> REM
    CLI --> DRV
    CLI --> EXP
    CLI --> KB
    CLI --> QLG
    CLI --> TRUST
    LINT --> KB
```

## Scan pipeline

1. **Discover.** `qlens-driver::discover` walks the scan target in deterministic byte-sorted path order (`Traversal::Local` or `Traversal::Repository`), enforces file-size and traversal limits, classifies source extensions, and hashes file contents into the root digest.
2. **Parse and lower to `qIR`.** `qlens-analysis::direct::Frontends` dispatches Python, Go, JavaScript, and TypeScript files to their tree-sitter frontends (`qlens-frontend-*`), validates every lowered `Function`, and flags syntax recovery errors.
3. **Resolve against the KB.** Calls, allocations, composite literals, and module imports are matched by `qlens-analysis::resolve` against indexed declarations, aliases, and macros from the loaded `Kb`. Unrecognized members of known cryptographic libraries and invalid argument shapes are tracked explicitly in `ApiCallInventory`.
4. **Bind arguments and track local state.** `qlens-analysis::when_arg` and `qlens-analysis::site_emit` evaluate KB `when_arg` predicates, dynamic `ReturnSpec` overrides, and intra-function object lifecycles (`factory -> configure -> update -> terminal`).
5. **Classify purpose and exposure.** `qlens-purpose::infer_local` assigns initial `Purpose` classifications, NIST quantum status, and classical bit-strength baselines directly from KB algorithm definitions.
6. **Assemble the `FactGraph`.** Verified sites, flows, evidence records, assets, and usages are inserted idempotently into `FactGraph` (`qlens-core`), checking referential integrity before creating the scan document header (`urn:qlg:scan:...`).
7. **Assess policy and attach guidance.** `qlens-policy::assess` compiles CEL rule expressions from loaded policy packs and emits `Assessment` verdicts; `qlens-remediate::guide` binds manual migration steps from matching KB recipes.
8. **Canonicalize, validate, and export.** `qlens-qlg` canonicalizes sort order, validates against the embedded QLG 1.0 schema and referential rules, streams JSON or ordered NDJSON, and optionally hands off to `qlens-export` (`sarif`, `cbom`) or `qlens-driver::gate`.

## Where Knowledge Base data enters

Cryptographic facts enter exclusively through `qlens_kb::Kb`:

- **Frontends and analysis:** Query indexed library models, macro expansions, composite-literal factories, and `when_arg` / `returns` contracts via `KbAnalysisIndex` without hardcoding library names or algorithm tables in Rust.
- **Purpose and quantum status:** Reads algorithm families, curves, key-size defaults, and quantum exposure classifications from the KB algorithm registry.
- **Policy and remediation:** Evaluates declarative CEL matchers (`policies/`) and manual step templates (`recipes/`) supplied by the loaded KB.

See [Knowledge base boundary](kb-boundary.md) for enforcement rules.

## Public extension boundaries

Community components isolate domain extensions cleanly behind data-driven traits and explicit separation boundaries. See [Extension architecture](extensions.md) for the target `ext` module design, trait contracts, and stability policy:

- **Frontends (`qlens_frontend_common::Frontend`):** New languages implement tree-sitter lowering to `qIR` without changing core IR or graph types.
- **Inter-procedural argument facts (`qlens_analysis::when_arg::ArgumentFacts`):** Generic hook allowing callers with richer cross-function dataflow or type information to supply resolved scalar, string-constraint, or integer facts without duplicating KB predicate logic.
- **Exporter details (`SarifDetails`, `CbomDetails`):** Allow richer downstream metadata while preserving base SARIF 2.1.0 and CycloneDX CBOM conformance.
- **KB extensions:** Downstream tooling can extend a verified base KB monotonically without duplicating or mutating upstream public declarations.
