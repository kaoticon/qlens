# QLG Format (QLens Graph)

> [QLens](../../README.md) › [Architecture](README.md) › QLG format

**QLG (QLens Graph)** is QLens's deterministic, content-addressed exchange format for cryptographic inventories, policy assessments, and scan diffs. Version `1.0` is the current normative specification. Every document conforms to the normative JSON Schema in `crates/qlens-qlg/schema/qlg-1.0.schema.json`.

## Document kinds

| Kind (`type`) | Document URN prefix | Contents |
| --- | --- | --- |
| `scan` | `urn:qlg:scan:<ulid>` | Envelope metadata, `facts` (`components`, `assets`, `sites`, `flows`, `evidence`, `usages`), optional `judgments`, `diagnostics`, `stats` |
| `assessment` | `urn:qlg:assessment:<ulid>` | References a prior `scan` via `facts_ref`, carrying updated `judgments` (`assessments`, `priorities`, `remediations`, `patches`, `metrics`) |
| `diff` | `urn:qlg:diff:<ulid>` | Compares `base` and `head` scan references directly on the document envelope, carrying `changes` and `metrics_delta` |

For reproducible scans, `qlens_analysis::scan_urn` derives the 26-character Crockford base32 ULID deterministically from the BLAKE3 hash of the tuple `(root_digest, kb_digest, config_digest)`.

The source digest covers relative paths and content in canonical path order. When discovery records omissions, `root_digest` also binds the out-of-scope count, the relative paths and reasons for budget exclusions, and unreadable paths using the `qlens:discovery:v1` encoding. It excludes machine-specific error text and bytes that discovery never read. The file-count limit records the first omitted path and stops traversal.

`config_digest` includes the effective test and example path rules. Duplicate or reordered entries have the same meaning. Older reports that omitted these rules have different configuration digests. Rescan both sides with the same version and settings for a comparable diff. Incomplete coverage or different configurations can make a diff gate unknown. A confirmed violation still takes precedence.

## Entity model

A QLG document separates objective observations (`facts`) from policy or workflow decisions (`judgments`):

- **`components` (`c:`):** Software modules, applications, or build units discovered in scope.
- **`assets` (`calg:`, `key:`, `cert:`, `proto:`, `lib:`):** Canonical algorithms, cryptographic keys, certificates, protocol configurations, and internal wrapper libraries.
- **`sites` (`s:`):** Exact source locations (`RepoPath`, byte/line/column `Span`), optionally recording an observed `api_call` and standalone `configurations`.
- **`flows` (`f:`):** Directed data-flow chains linking parameter descriptors, key loads, configurations, and terminal operations.
- **`evidence` (`e:`):** Machine-verifiable supporting facts, call witnesses, and observation records bound to sites, flows, or assets.
- **`usages` (`u:`):** Concrete cryptographic operations combining an `Operation`, resolved `Calg`, parameters, observed `Purpose`, and exposure metadata.
- **`judgments`:** `assessments` (`a:`), `priorities` (`pri:`), `remediations` (`r:`), `patches` (`p:` and staged series `ps:`), and summary `metrics`.

## Identifier grammar

All entity identifiers (except `calg:`, `key:` external hashes, and `cert:` hashes) use the first 128 bits of BLAKE3 over a length-prefixed input tuple (`IdInput`), formatted as `<prefix>:<26 lowercase RFC 4648 base32 chars>` (`a-z`, `2-7`):

| Prefix | Entity kind |
| --- | --- |
| `c:` | Component |
| `s:` | Site |
| `cfg:` | Configuration record |
| `f:` | Flow |
| `e:` | Evidence |
| `u:` | Usage |
| `a:` | Assessment |
| `pri:` | Priority |
| `r:` | Remediation |
| `p:` | Patch |
| `ps:` | Staged patch series |
| `n:` | Overlay annotation |
| `q:` | Migration guide question |
| `lib:` | In-house library asset |
| `proto:` | Protocol configuration asset |
| `key:local:` | Local or salted key asset |

`AssetId` sorts in ASCII byte order across prefixes: `calg: < cert: < key: < lib: < proto:`. Unknown entity fields are preserved across round trips via passthrough maps.

## JSON and NDJSON serialization

QLG supports two isomorphic wire representations:

1. **Compact JSON (`qlg`):** A single JSON object validated against `qlg-1.0.schema.json`.
2. **Streaming NDJSON (`qlg-ndjson`):** Line-delimited `{"t": "<tag>", "v": <payload>}` records written via a bounded-memory external sorter (`qlens_qlg::ndjson`) so large scans remain deterministic without loading an entire document DOM into memory.

Both writing and reading enforce canonical monotonic record ordering:

`header (0)` -> `component (1)` -> `asset (2)` -> `site (3)` -> `flow (4)` -> `evidence (5)` -> `usage (6)` -> `assessment (7)` -> `priority (8)` -> `remediation (9)` -> `patch (10)` -> `metrics (11)` -> `annotation (12)` -> `diagnostic (13)` -> `trailer (14)`

Every document stream must start with `header`, end with `trailer`, preserve strict non-decreasing record ranks, avoid conflicting duplicate IDs, and resolve all intra-document references.

## Canonical digest and excluded fields

`qlens_qlg::digest` streams RFC 8785 Canonical JSON (JCS) record-by-record directly into SHA-256 without cloning the full `Document`. Top-level keys and entity collections are emitted in deterministic sorted order.

To ensure semantically identical scans produce the same digest across timestamps, operational overlays, and non-deterministic assistant output, canonicalization excludes:

- Top-level `created`, `stats`, `id`, `annotations`, `tool.llm`, and `extensions["com.kaoticon.qlens.llm"]`
- `assessments[].decision.{patches,verification,diagnostic}`
- LLM-authored patches (`PatchAuthor::Llm`) along with references to them in `remediations[].patches` and `patches[].conflicts_with`
- Timing fields (`duration_ms`) on verification commands and behavior tests
- Non-input keys inside `extensions["com.kaoticon.qlens.target-remediation"]`

## Attestations and schema versioning

- QLG `1.0` (`^1\.[0-9]+$`) includes binary, certificate, configuration, and witness representations. `FlowStepKind::Expansion` (`"expansion"`) is an additive `1.0` step kind for protocol cipher-string or suite expansion flows; validators must accept `"expansion"`, and flow IDs derived from expansion steps hash `"expansion"` instead of `"config"`.
- Schema `$id`: `https://qlens.kaoticon.com/schema/qlg/1.0.schema.json`
- in-toto Statement v1 DSSE attestations (`qlens_qlg::attest`) wrap the document `subject` and `canonical_digest` using `predicateType = "https://qlens.kaoticon.com/qlg/1"`.
