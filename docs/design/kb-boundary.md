# Knowledge Base Boundary

> [QLens](../../README.md) › [Architecture](README.md) › Knowledge base boundary

QLens separates **scanner mechanics** (in `qlens`) from **cryptographic API knowledge** (in `qlens-kb`). A scanner crate never hardcodes what library functions imply an algorithm, which cipher strings are weak, or how framework calls bind parameters.

## Why API knowledge lives in data

- **Independent updates:** Adding a new library API, parameter mapping, alias, or policy rule only requires updating and verifying a Knowledge Base archive, without recompiling or redistributing scanner binaries.
- **Auditable provenance:** KB models pair declarations with pinned upstream repository citations, commits, spans, and content digests so API semantics can be reviewed independently of scanner code.
- **Uniform behavior across tools:** Both direct local analysis (`qlens`) and extended consumers read the same verified schema 1 definitions.

## Allowed generic capabilities in scanner code

Production code across frontends, `qIR`, analysis, KB loading, policy evaluation, remediation, and CLI may implement only generic capabilities:

- Tree-sitter parsing and language lowering to `qIR`
- Generic call/receiver/import resolution and intra-procedural dataflow or typestate tracking
- Evaluating KB `when_arg` predicates and dynamic `ReturnSpec` rules (`crates/qlens-analysis/src/when_arg.rs`)
- Graph merging, canonicalization, JCS digests, schema validation, and output formatting
- Allowlisted runtime intrinsics and KB-syntax normalizers explicitly documented in `scanner-lint.toml` (for example, `node:module.require` in JS CommonJS resolution or extracting package prefixes in `qlens-kb`)

Scanner crates must never branch on specific library names, function names, model IDs, or `calg:` literals to infer claims or suppress findings.

## What `qlens-scanner-lint` enforces

`qlens-scanner-lint` runs statically in CI against non-test Rust sources across all 16 production crates under `crates/` (matching `[scope]` in `scanner-lint.toml`):

- `crates/qlens-analysis/**`
- `crates/qlens-cli/**`
- `crates/qlens-core/**`
- `crates/qlens-driver/**`
- `crates/qlens-export/**`
- `crates/qlens-frontend-common/**`
- `crates/qlens-frontend-go/**`
- `crates/qlens-frontend-js/**`
- `crates/qlens-frontend-python/**`
- `crates/qlens-ir/**`
- `crates/qlens-kb/**`
- `crates/qlens-policy/**`
- `crates/qlens-purpose/**`
- `crates/qlens-qlg/**`
- `crates/qlens-remediate/**`
- `crates/qlens-trust/**`

`crates/qlens-scanner-lint` itself is excluded, along with `**/tests/**`, `**/benches/**`, `**/examples/**`, `**/target/**`, `crates/qlens-kb-tool/src/main.rs`, `crates/qlens-export/src/spdx.schema.json`, and `crates/qlens-export/src/cryptography-defs.schema.json`.

Using `syn` AST inspection and patterns configured in `scanner-lint.toml`, it detects and counts:

1. `calg:` URI string literals
2. Hardcoded cryptographic library/API symbol literals (OpenSSL, Go stdlib `crypto/`, Noble, Web Crypto, JCA, BouncyCastle, etc.)
3. Hardcoded check-name or configuration-directive strings
4. `model_id` string comparisons and unallowlisted recipe ID literals

Permitted exceptions live in `scanner-lint.toml` under explicit categories (`language_intrinsic`, `language_semantics`, `kb_symbol_syntax`, `kb_schema_key`, `ecosystem_identifier`, `calg_grammar`, `wire_format`, `packaging_metadata`, `trust_verifier`). All remaining legacy counts are pinned in `scanner-lint-baseline.json`, which enforces a strict monotonic ratchet: **baseline counts may only shrink**.

## Handling a detection gap

When a cryptographic operation is missed or misclassified:

1. Inspect whether a tree-sitter lowering bug, missing generic `qIR` construct, or missing `when_arg` / typestate capability caused the miss — fix that generically in `qlens`.
2. If the gap is missing or inaccurate API semantics (symbol names, aliases, factories, defaults, parameter positions, or return types), add or correct the declarative definition in `qlens-kb` along with a pinned upstream `tests` entry.
3. Verify both the KB tests and `cargo nextest` + `qlens-scanner-lint` before committing.
