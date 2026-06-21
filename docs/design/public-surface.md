# Public Surface

> [QLens](../../README.md) › [Design](README.md) › Public Surface

This document defines what belongs in the public `qlens` crates, which crates are published to crates.io, and how shared format enums behave when a value is not emitted by QLens Community.

## Boundary rule (D2)

A public crate in `qlens` may name a concept (type, field, enum variant, constant, trait, or documented wire token) **only if**:

1. It is part of a documented public format (such as QLG or the public KB schema), **or**
2. The Community scanner itself reads or emits it.

Consequences for API and schema design:

- **Format values stay public and open-ended.** Public enums and structs representing format data use `#[non_exhaustive]` where downstream construction is not required, or represent open vocabularies as KB-defined string tokens, so new format values can be introduced in minor versions without breaking consumers.
- **Implementation-only material stays downstream.** Helper types, internal pipeline states, and concepts that are neither part of a documented format nor read/emitted by Community belong in the downstream consumer that uses them.
- **Cryptographic API knowledge stays in the KB.** The D2 boundary complements [Knowledge base boundary](kb-boundary.md), which keeps library-specific API semantics out of scanner code and is enforced by `qlens-scanner-lint`.

## crates.io publish set (D7)

Exactly **4** workspace crates are designated for publication on crates.io. All other **13** workspace crates declare `publish = false` and either remain internal workspace crates or ship as CLI binaries / container images.

| Crate | Publish status | Distribution / purpose |
| --- | --- | --- |
| `qlens-core` | crates.io | Fact graph types, stable IDs, `Value<T>`, confidence, and derivation |
| `qlens-qlg` | crates.io | QLG wire model, JSON/NDJSON codecs, canonical digests, and validation |
| `qlens-kb` | crates.io | Knowledge Base schemas, loader, signature verification, and query API |
| `qlens-trust` | crates.io | Sigstore keyless and ML-DSA post-quantum verifier (`qlens-verify-release`) |
| `qlens-analysis` | `publish = false` | Internal direct scan analysis crate |
| `qlens-cli` | `publish = false` | `qlens` CLI binary / container image |
| `qlens-driver` | `publish = false` | Internal scan orchestration, gating, and export driver |
| `qlens-export` | `publish = false` | Internal SARIF and CycloneDX CBOM exporter |
| `qlens-frontend-common` | `publish = false` | Internal shared frontend trait and lowering helpers |
| `qlens-frontend-go` | `publish = false` | Internal Go tree-sitter frontend |
| `qlens-frontend-js` | `publish = false` | Internal JavaScript / TypeScript tree-sitter frontend |
| `qlens-frontend-python` | `publish = false` | Internal Python tree-sitter frontend |
| `qlens-ir` | `publish = false` | Internal `qIR` SSA representation and validator |
| `qlens-policy` | `publish = false` | Internal CEL policy evaluator |
| `qlens-purpose` | `publish = false` | Internal local purpose and exposure classifier |
| `qlens-remediate` | `publish = false` | Internal manual remediation guide builder |
| `qlens-scanner-lint` | `publish = false` | Internal static AST/regex lint for the KB boundary |

All internal `qlens-*` dependencies are declared once in the root `Cargo.toml` under `[workspace.dependencies]` with matching `path` and `version`, and the 4 published crates declare `repository.workspace = true` alongside the inherited `version`, `edition`, `rust-version`, and `license`.

## Shared enum values marked "Community never emits"

A documented format enum may define a variant that QLens Community never produces during a scan. Recording that a variant is "Community never emits" means:

1. **It is a legitimate format value under D2.** Because the variant belongs to the documented public format, it remains in the public enum rather than moving out of the workspace.
2. **Community writers never emit it.** The Community scanner and analyzers do not construct or serialize that variant.
3. **Community readers still handle it.** Readers, validators, diffing, canonicalization, and exporters MUST accept documents containing the variant without rejecting them, preserve the variant faithfully on round-trip, and treat it conservatively wherever policy or gating inspects it.
4. **Downstream producers remain wire-compatible.** Another producer implementing the corresponding capability may emit the variant and interchange documents cleanly with Community tooling.
5. **Callers stay open-ended.** Match expressions in consumers SHOULD handle unemitted or future variants explicitly via wildcard arms (matching `#[non_exhaustive]` and the minor-version rules in [Format Contract](format-contract.md)).

## Related documents

- [Format Contract](format-contract.md) — Identity rule (D3), versioning, open-content policy, and `extensions` namespacing
- [Architecture overview](architecture.md) — Crate layout, pipeline stages, and dependency graph
- [Knowledge base boundary](kb-boundary.md) — Enforcement keeping cryptographic API knowledge in data
- [Extension architecture](extensions.md) — Target `ext` module contracts
