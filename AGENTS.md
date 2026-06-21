# QLens Community development guide

> [QLens](README.md) › Development

This file gives concise guidance for automated agents and contributors working in `qlens`. See [CONTRIBUTING.md](CONTRIBUTING.md) for prerequisites, build commands, commit style, and security rules.

## Scope and repository boundaries

- Build and test from this checkout alone. The [Docker builder](docker-compose.yml) provides Rust and Python 3.15.2. The scanner accepts a separately supplied KB at runtime.
- Keep cryptographic API knowledge in KB data rather than scanner source code. See [Knowledge base boundary](docs/design/kb-boundary.md) for the exact scope and rules enforced by `qlens-scanner-lint` against [scanner-lint.toml](scanner-lint.toml) and [scanner-lint-baseline.json](scanner-lint-baseline.json).
- State which generic capability a scanner change implements (for example language semantics, `qIR`, dataflow, summaries, KB-driven proofs, canonicalization, or allowlisted runtime intrinsics).
- Never branch on library, type, or function names to decide operations, algorithms, argument meanings, return types, or suppressions. Never embed `calg:` literals, algorithm tables, model ID comparisons, call lists, or invented targets in scanner code.
- Fix API facts in KB models, aliases, macros, catalogs, or source/sink definitions with a `tests:` entry from a real, pinned upstream source file. When a generic capability is missing, preserve the failing case rather than weakening expectations.
- Keep credentials, scan reports, upstream clones, and build outputs outside Git. Use [docs/runtime.md](docs/runtime.md) to package a Linux scanner image.

## Focused checks

Use a separate linked Git worktree for each concurrent change. The [worktree helper](docs/worktrees.md) runs Cargo in Docker and keeps each checkout's volumes between edits. On first use run `python3 -IB scripts/worktree.py run --rm builder cargo fetch --locked`. Preview and apply cleanup before removing the checkout.

Run the affected tests and include `qlens-scanner-lint` for scanner changes:

```sh
python3 -IB scripts/worktree.py run --rm builder cargo nextest run --locked --offline \
  -p qlens-analysis --test direct_collection
python3 -IB scripts/worktree.py run --rm builder cargo nextest run --locked --offline \
  -p qlens-scanner-lint
```

For prose-only changes, verify links, published schemas, and shell examples without compiling:

```sh
python3 -IB .github/check.py
```
