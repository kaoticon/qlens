# Scanner image

> [QLens](../README.md) › Scanner image

The [Compose builder](../docker-compose.yml) compiles and tests the scanner.
The [runtime](../Dockerfile.scan) contains the Linux executable. It runs as UID
and GID 10001 in `/repo`. Supply the scan target and KB as read-only mounts.

## Build locally

Run from the checkout after the [release build](../README.md#build). Use a
Linux executable matching the Docker host architecture. The [image helper](../scripts/runtime.py)
checks the staged copy against the expected digest and sends only that file
as build context. Docker runs `--version` during the build.

```sh
umask 077
OUTPUTS="$(mktemp -d)"
digest="$(python3 -IB scripts/worktree.py run --rm -T builder sha256sum /build/release/qlens)"
python3 -IB scripts/worktree.py run --rm -T builder cat /build/release/qlens > "$OUTPUTS/qlens"
python3 -IB scripts/runtime.py --binary "$OUTPUTS/qlens" \
  --sha256 "sha256:${digest%% *}" --tag qlens:local
docker run --rm qlens:local --help
```

This checks the transfer from your trusted builder. For a distributed scanner,
verify its provenance and supply its independently approved executable digest.
Reuse the image for source and KB changes.

## Scan with a pinned KB

Set `SOURCE` and `QLENS_KB` to absolute host paths for a source directory
and an approved KB archive. Set `QLENS_KB_SHA256` to the independently trusted
archive digest in `sha256:<64 lowercase hex digits>` format. Both mounts must
be readable by the scanner. Keep `OUTPUTS` private and outside `SOURCE`.
The archive reader uses temporary storage. Give it an ephemeral,
non-executable `/tmp` when the root filesystem is read-only.

```sh
docker run --rm --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec --network none --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount "type=bind,src=${SOURCE:?},dst=/repo,readonly" \
  --mount "type=bind,src=${QLENS_KB:?},dst=/kb.tar,readonly" \
  --env QLENS_KB=/kb.tar --env QLENS_KB_TRUST=pinned --env "QLENS_KB_SHA256=${QLENS_KB_SHA256:?}" \
  qlens:local > "${OUTPUTS:?}/report.qlg.json"
```

To require a keyless Sigstore publisher signature, set `QLENS_KB_TRUST=signed` (which uses `QLENS_KB_TRUST_ISSUER` / `QLENS_KB_TRUST_SUBJECT` defaulting from `crates/qlens-trust/trust.env`, optional `QLENS_SIGSTORE_TRUSTED_ROOT`, and checks `QLENS_KB_PQ_TRUSTED_KEYS` when configured; release archive verification reads `QLENS_RELEASE_PQ_TRUSTED_KEYS`). The default mode is `pinned` and requires `QLENS_KB_SHA256`. The default command runs `scan` and writes the report to standard output.
For local development with reviewed source definitions, use the
[first scan](../README.md#first-scan) or mount the directory at `/kb` and
pass `scan --kb-source /kb` without the archive settings.
