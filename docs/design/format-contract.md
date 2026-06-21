# Format Contract

> [QLens](../../README.md) › [Design](README.md) › Format Contract

This document defines the stability, identity, versioning, and extensibility contract for QLens exchange and Knowledge Base formats. Where current schemas (`QLG 1.0` in [qlg.md](qlg.md) and KB schema 1) differ from the target contract, the target vocabulary and rules apply progressively across upcoming format revisions.

## Algorithm and usage identity (D3)

A canonical algorithm URI (`calg:`) identifies a cryptographic scheme and an optional standard parameter set — nothing else:

```text
calg:<registry-id>[@<parameter-set>]
```

- **Identity only.** `calg:` carries no mode, hash, key size, padding, or other algorithm options. Those properties live solely in structured `params` on the asset or usage record.
  - *Transition note:* `qlens_core::Calg` currently parses optional `?key=value` query parameters for compatibility with existing documents and KB data; upcoming format revisions move all parameters exclusively into `params`.
- **One identifier per scheme.** Distinct schemes have distinct registry IDs, while parameterized variants share one scheme ID with options in `params`:
  - RSA is represented as the four RFC 8017 schemes: `rsaes-pkcs1-v1-5`, `rsaes-oaep`, `rsassa-pkcs1-v1-5`, and `rsassa-pss`.
  - AES uses `aes` with `mode` (and key size, tag length, or IV details) in `params`.
  - HMAC uses `hmac` with `hash` in `params`.
  - Schemes with standardized fixed parameter tuples (for example `ML-KEM-768` or `ML-DSA-65`) use `@<parameter-set>`.
- **Usage identity excludes the algorithm.** A `UsageId` identifies the operation occurrence (site, operation, flow/context inputs) without embedding the algorithm identifier, so refining an unresolved or coarse algorithm into a more specific `calg:` does not change the `UsageId`.
  - *Transition note:* `UsageId::derive_from_parts` currently accepts `algorithm_or_unresolved`; upcoming format revisions drop the algorithm component from `UsageId` derivation.

## Versioning and reader rules

Target format versions are expressed as an integer pair `(major, minor)`:

- **Higher minor versions are accepted.** A reader implementing `(major, M)` MUST accept any document with `(major, m)` where `m >= M` (as well as `m < M` for the same `major`).
- **Unknown fields are ignored.** A reader MUST ignore fields it does not recognize instead of failing validation (preserving them on round-trip where the open-content policy below applies).
- **Unknown major versions are rejected.** A reader implementing `major` MUST reject any document with a different `major` version with an explicit error rather than attempting best-effort decoding.
- **Writers emit the lowest sufficient version.** A writer SHOULD emit the smallest `(major, minor)` version that defines every field it writes.

*Transition note:* `QLG` currently represents versions via `FormatVersion` strings matching `^1\.[0-9]+$` (current: `1.0`), and KB bundle loading enforces the supported integer range `[MIN_SUPPORTED_KB_SCHEMA_VERSION, SUPPORTED_KB_SCHEMA_VERSION]` (currently `1..=1`) with `min_schema_version <= schema_version`. Upcoming format revisions adopt integer `(major, minor)` pairs uniformly under the reader rules above.

## Open-content policy

One policy governs open content across QLens formats, cleanly separating forward compatibility from custom metadata:

| Mechanism | Purpose | Round-trip behavior | Who writes it |
| --- | --- | --- | --- |
| Unknown fields (`extra` passthrough) | Forward compatibility with future minor revisions of the core format | Readers capture unrecognized fields in `extra` (`BTreeMap<String, serde_json::Value>` with `#[serde(flatten)]`) and emit them unchanged | Core format revisions only; producers MUST NOT add unnamespaced custom fields |
| `extensions` | Tool-specific, optional, or downstream metadata | Readers ignore unrecognized extension keys without failing and preserve them unchanged | Any producer, under a reverse-DNS namespace it owns |

Putting custom data inside `extensions` keeps core schemas clean and avoids collisions with future minor-version core fields.

## `extensions` namespacing

Every key in an `extensions` map MUST be a lowercase reverse-DNS identifier in the form `<reverse-domain>.<name>`:

- **`com.kaoticon.qlens.*` is reserved for QLens.** Only documented QLens specifications may define keys under `com.kaoticon.qlens.*`. Existing keys include `com.kaoticon.qlens.diff`, `com.kaoticon.qlens.diff-evaluated`, `com.kaoticon.qlens.analysis`, `com.kaoticon.qlens.target-remediation`, and `com.kaoticon.qlens.site`. Downstream tools and third parties MUST NOT mint new keys inside `com.kaoticon.qlens.*`.
- **Ownership follows domain control.** Downstream and third-party producers MUST place custom keys under a reverse-DNS domain they control (for example `org.example.<feature>` or `com.vendor.<feature>`).
- **Non-interference.** Extension values MUST NOT contradict or redefine core document fields. Structured extension payloads SHOULD be JSON objects (with documented scalar exceptions where appropriate).
- **Canonical digest treatment.** Extension entries are included in canonical digests by default. When a `com.kaoticon.qlens.*` extension contains non-input operational fields, those excluded keys MUST be explicitly specified in the canonical digest specification (see [QLG format](qlg.md#canonical-digest-and-excluded-fields)).

## Related documents

- [QLG format](qlg.md) — Current QLG 1.0 envelope, entity model, NDJSON wire order, and canonical digests
- [Public surface](public-surface.md) — Public crate boundary (D2), crates.io publish set (D7), and shared enum semantics
- [Knowledge base boundary](kb-boundary.md) — Separation between scanner mechanics and cryptographic API data
- [Extension architecture](extensions.md) — Rust `ext` module contracts and KB extension layering
