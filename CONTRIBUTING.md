# Contributing to QLens Community

> [QLens](README.md) › Contributing

Thank you for contributing to QLens Community. Read [Architecture](docs/design/README.md), [Development guide](AGENTS.md), and the [Code of Conduct](CODE_OF_CONDUCT.md) before changing code.

## Prerequisites

- **Rust**: the toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) with `rustfmt` and `clippy`.
- **Native build tools**: a C compiler (`cc`) for tree-sitter grammars and cryptographic primitives (`aws-lc-rs`).
- **Cargo test and audit tools**: `cargo-nextest` and `cargo-deny` (versions pinned in [scripts/builder.env](scripts/builder.env)), or standard `cargo test` for local runs.
- **Python**: version pinned in [.python-version](.python-version) for helper scripts and repository checks.
- **Optional Docker path**: Docker with Compose when using the isolated builder defined in [docker-compose.yml](docker-compose.yml).

## Build and test locally

Run plain Cargo commands from the repository root with the locked dependency graph:

```sh
cargo build --locked --release -p qlens-cli --bin qlens
cargo nextest run --locked --workspace
cargo test --locked --workspace --doc
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

If you prefer isolated Docker volumes across concurrent checkouts, use the [worktree helper](docs/worktrees.md) instead:

```sh
python3 -IB scripts/worktree.py run --rm builder cargo fetch --locked
python3 -IB scripts/worktree.py run --rm builder cargo nextest run --locked --offline --workspace
```

### Check the published libraries

After fetching the locked dependencies, run the release package check in the same builder.

```sh
python3 -IB scripts/worktree.py run --rm builder python3 -IB scripts/release/check_packages.py
```

It unpacks each public crate, checks LICENSE and NOTICE against the repository copies, runs the default and all-feature suites, and compiles each Rust README example in a separate consumer. Keep shared KB test inputs under [the KB package](crates/qlens-kb/tests/fixtures). A published crate must be able to run its own tests without the workspace.

## Architecture and the knowledge base boundary

Scanner crates must implement generic capabilities (language parsing, `qIR` lowering, dataflow, typestate proofs, canonicalization and reporting) and keep cryptographic API knowledge in KB data rather than source code. Read the [Knowledge base boundary](docs/design/kb-boundary.md) and [Architecture overview](docs/design/architecture.md) for the crate boundaries.

`qlens-scanner-lint` enforces this separation against [scanner-lint.toml](scanner-lint.toml) and [scanner-lint-baseline.json](scanner-lint-baseline.json). Every exception requires an approved category and justification, and the baseline may only shrink:

```sh
cargo nextest run --locked -p qlens-scanner-lint
cargo run --locked -p qlens-scanner-lint -- check --config scanner-lint.toml --baseline scanner-lint-baseline.json
```

## Adding tests with real pinned inputs

Unit and integration tests for API recognition and resolution must use real, pinned upstream source fixtures with verifiable repository URL, commit SHA and file path rather than synthetic stubs or weakened assertions. Keep any downloaded third-party repositories outside Git.

## Commit style

Use Conventional Commits (`<type>(<scope>): <summary>`) with an imperative subject line, clear context explaining why the change is needed, key changes made and the checks you ran before opening a pull request.

## Security

Do not open public issues for suspected vulnerabilities. Follow [SECURITY.md](SECURITY.md) to report security issues privately. Third-party schema attributions are listed in [NOTICE](NOTICE).
