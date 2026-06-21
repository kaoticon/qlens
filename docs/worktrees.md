# Reuse a checkout's Docker builder

> [QLens](../README.md) › Development › Worktree caches

Use Git, Python 3.15.2 and Docker Compose on Linux or macOS. Start in the
checkout root. The [helper](../scripts/worktree.py) uses this repository alone.
Inspect existing projects first. A preview checks the Docker host and cache
ownership without creating a project.

```sh
python3 -IB scripts/worktree.py inventory
python3 -IB scripts/worktree.py preview
python3 -IB scripts/worktree.py run --rm builder cargo fetch --locked
python3 -IB scripts/worktree.py run --rm builder cargo nextest run --locked --offline -p qlens-scanner-lint
python3 -IB scripts/worktree.py preview
```

On first use the helper builds the toolchain and records its local image ID.
Later runs reuse that image and the checkout's target, registry and advisory
volumes. A source edit keeps the project. A different checkout, build purpose,
platform or change to the [toolchain inputs](../scripts/worktree.env) selects
a separate project. For an existing reviewed builder, put
`--image "$IMAGE_ID"` before each subcommand, using the full local ID.
An explicit image has its own cache.

Keep using the helper for subsequent commands that read `/build`. Raw Compose
commands use their own project selection and bypass the helper's lock. Each
project accepts one command at a time. For concurrent work, use a separate
Git worktree or set a distinct `--purpose NAME` before each subcommand.
Use absolute, existing host paths for extra `-v` mounts. Mount inputs
read-only and keep writable output directories outside the checkout.

## Inspect and remove a project

`preview` reports `cold` when no build volumes exist, `partial` when some
resources are missing and `reuse` when the builder and all volumes are available.
Cargo still checks dependencies and fingerprints. Before removing the worktree,
inspect the project and review the exact names in the cleanup preview.

```sh
project="$(python3 -IB scripts/worktree.py project)"
python3 -IB scripts/worktree.py cleanup "$project"
```

After reviewing the preview, apply the same project name and verify the inventory.

```sh
python3 -IB scripts/worktree.py cleanup "$project" --apply
python3 -IB scripts/worktree.py inventory
```

For an older configuration, select its exact project name from `registered`
in the inventory. Use the original checkout and Docker daemon. Cleanup checks
the lock, registration, labels, mount drivers and container references before
removing each resource. It refuses busy, shared, unrelated or unregistered
resources. If interrupted, preview again before retrying. Cleanup leaves
host files, shared images, BuildKit data, Git worktrees and branches intact.

The [settings file](../scripts/worktree.env) defines the default state directory
and Docker inspection timeout. To override them, export `QLENS_WORKTREE_STATE`
as a private absolute directory outside Git with mode `0700`, or set
`QLENS_DOCKER_TIMEOUT_SECONDS` to a positive integer. Keep the same state
directory until cleanup finishes. The small lock files remain available for
subsequent runs.
