# QLens Design Documentation

> [QLens](../../README.md) › Architecture

This directory describes the architecture, wire format, and knowledge base boundary of QLens Community.

## Documents

| Document | Topic |
| --- | --- |
| [Architecture overview](architecture.md) | Crate layout, scan pipeline, KB integration points, and public extension boundaries |
| [QLG format](qlg.md) | QLens Graph (QLG 1.0) document kinds, entity model, IDs, JSON/NDJSON serialization, and canonical digests |
| [Knowledge base boundary](kb-boundary.md) | Separation between scanner engine logic and cryptographic API data, enforced by `qlens-scanner-lint` |
| [Extension architecture](extensions.md) | Target `ext` module contracts for KB kinds, frontend resolution, IR facts, analysis refinement, output hooks, and driver/trust crates |
| [Format contract](format-contract.md) | Identity rule (D3), versioning and reader rules, open-content policy (`extra` vs `extensions`), and reverse-DNS namespacing |
| [Public surface](public-surface.md) | Public crate boundary (D2), crates.io publish set (D7), and shared enum values that Community never emits |

## Related docs

- [Worktree Docker caches](../worktrees.md)
- [Scanner container image](../runtime.md)
