# Changelog

> [QLens](README.md) › Changelog

## [0.1.0] — Initial public release

First public release of QLens Community.

### Added

- Local single-file static analysis for Python, Go, JavaScript, and TypeScript via tree-sitter frontends lowered to `qIR`, with KB-driven call matching, argument-conditioned rules (`when_arg`), local object-state tracking, and coverage inventory reporting.
- QLG 1.0 deterministic document format with compact JSON and ordered streaming NDJSON codecs, RFC 8785 (JCS) canonical SHA-256 digests, schema and referential integrity validation, diffs, and in-toto Statement v1 attestations.
- Knowledge Base schema 1 loader, Draft 2020-12 validators across all nine core schemas, deterministic archive packaging (`xtask`), Sigstore and optional ML-DSA-87 signature verification, and typed extension layering with `min_schema_version` range validation.
- Policy evaluation, manual remediation guidance, `explain`, `inventory`, `gate`, and validated SARIF 2.1.0 and CycloneDX CBOM exporters.
- Four published library crates (`qlens-core`, `qlens-qlg`, `qlens-kb`, and `qlens-trust`), the `qlens` CLI, `qlens-scanner-lint`, the composite scan Action, and the pre-commit hook.
- Standardized process exit codes: `0` (success or gate pass), `1` (policy violation at or above threshold, or unknown with `--fail-on-unknown`), `2` (undecided gate from unresolved evidence or incomplete coverage), `3` (runtime error), and `64` (usage error, `EX_USAGE`).
