# QLens scan

> [QLens](../README.md) › Scan Action and local hook

## Scan Action

Use Bash on Linux x86-64. The [Action](action.yml) selects Python 3.15.2 from its own [version file](../.python-version) without changing the caller’s Python environment.

Use a read-only workflow and a trusted copy of this Action pinned by full commit. Never let the scanned project supply the Action, release settings or helper executables. Supply the relative input `path` or accept the checkout root. The `report` output points to sensitive QLG JSON under the runner’s temporary directory.

By default a successful scan only confirms that QLens produced a report. To gate the report, set `fail-on` to `disallowed`, `deprecated` or `needs-review`. The scanner writes the report before the gate runs. Every command uses the same exit codes:

| Code | Meaning | Produced by |
| --- | --- | --- |
| 0 | Success, or the gate passed | every command |
| 1 | Policy violation at or above the threshold (or unknown with `--fail-on-unknown`) | `gate`, `scan --fail-on`, policy gate presets |
| 2 | Gate could not decide: unresolved evidence or incomplete coverage | `gate`, `scan --fail-on` |
| 3 | Runtime error: I/O, invalid input file, failed verification or internal error | every command |
| 64 | Usage error: invalid arguments or conflicting settings (`EX_USAGE`) | argument parsing and configuration checks |

All nonzero codes fail the step. Runtime errors (3) and usage errors (64) are reported with their message and passed through unchanged.

### Version and digest inputs

- `version` (optional): plain SemVer 2.0 release tag (for example `1.0.0`). When set, the Action reads reviewed trust pins from `action/releases/<version>.env` instead of the default `action/release.env`. Non-SemVer values, symlinks, and missing pin files fail closed.
- `archive-sha256`, `provenance-sha256`, `kb-sha256` (optional): raw 64-character lowercase hexadecimal SHA-256 digests cross-checked against the selected policy file. Caller-supplied digests can only confirm matching pins; they cannot override or weaken the reviewed policy.

GitHub Marketplace listings require `action.yml` at a repository root. Because this Action currently lives under `action/action.yml`, Marketplace publication would require a dedicated action repository once releases are published.

## Review the release

**Downloads are disabled while the [release pins](release.env) are blank.** Review the verifier hash from a separate trusted distribution, the publisher workflow, signing key, exact commit, provenance statement and artifact hashes independently. Keep these settings in the trusted Action revision. For offline testing, use a separate policy file outside the checkout.

Set `KB_TRUST=pinned` (the default) to accept a schema 1 base with an approved archive pin, or `KB_TRUST=signed` to require keyless Sigstore verification (plus an ML-DSA-87 co-signature when post-quantum keys are configured). Either selection checks any signature material present. Both require an independently approved `KB_SHA256` of the entire archive as 64 lowercase hexadecimal digits. The installer supplies the same trust mode and `sha256:` digest to verification and scanning. An adjacent checksum cannot grant approval. The scanner release requires keyless Sigstore verification (with optional `QLENS_SIGSTORE_TRUSTED_ROOT`) and requires ML-DSA-87 when trusted keys are configured (`QLENS_RELEASE_PQ_TRUSTED_KEYS` or `--trusted-spki-pem`).

The release directory contains these assets.

- `qlens-<tag>-<target>.tar.gz` with one executable at `qlens-<tag>-<target>/qlens`, and `SHA256SUMS`.
- Archive names with suffixes `.sigstore.json`, `.ml-dsa-87.json` and `.intoto.json`. The last is the reviewed in-toto v1 statement with SLSA v1 provenance. Use the HTTPS repository URL as the resolved source URI and `gitCommit` as its digest key.
- For offline use, place the separately obtained `qlens-verify-release` and approved `kb.tar` in the directory.

## Community pre-commit hook

Select `qlens-scan` from the [hook manifest](../.pre-commit-hooks.yaml) at a trusted full revision. Put the verified `qlens` executable on a trusted `PATH` outside the checkout. Supply the archive and independent pin through the invoking environment. In this example `APPROVED_SHA256` includes the `sha256:` prefix.

```sh
export QLENS_KB="${BASE_BUNDLE:?}"
export QLENS_KB_TRUST=pinned
export QLENS_KB_SHA256="${APPROVED_SHA256:?}"
pre-commit run qlens-scan
```

The [hook](../scripts/release/scan-staged) scans each staged Python, Go, JavaScript and TypeScript file selected by pre-commit. It uses [the disallowed threshold](../scripts/release/hook.env) and leaves reports out of logs. No matching files means no scan. A violation takes precedence over incomplete coverage.

## Offline checks

Run from the source root with Python 3.15.2, Git and Bash. Use a private, executable temporary directory outside the source tree. The first command runs local tests without release assets. The next two require all the reviewed inputs and a supported Linux runner.

```sh
python3 -IB -m unittest discover -s scripts/release
python3 -IB scripts/release/verify.py verify "$RELEASE_DIR" --policy "$TRUSTED_POLICY"
python3 -IB scripts/release/rehearse.py release --directory "$RELEASE_DIR" --policy "$TRUSTED_POLICY"
```

The [rehearsal](../scripts/release/rehearse.py) sets `OFFLINE_DIRECTORY` in a temporary copy of the reviewed policy. It runs the composite Bash step using the local Python interpreter and invokes the hook on staged examples. It checks report paths, unchanged source, gate outcomes and rejection of missing or altered inputs. It does not run hosted setup or install files.

For a development check on a machine with a matching local scanner build, use two independently reviewed raw SHA-256 values. This check substitutes a hash-verified local executable for scanner release acquisition. It exercises KB verification, the Action step, reports and the hook. Scanner signatures, the release platform and publisher identity still need the separate release rehearsal.

```sh
python3 -IB scripts/release/rehearse.py component \
  --scanner "$SCANNER" --scanner-sha256 "$SCANNER_HEX" \
  --kb "$BASE_BUNDLE" --kb-sha256 "$BASE_HEX"
```
