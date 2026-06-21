"""QLens / Release / Validate release tags, package archives deterministically, and emit metadata."""

import argparse
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

RELEASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = RELEASE_DIR.parents[1]
SCRIPTS_DIR = ROOT_DIR / "scripts"
for entry in (str(SCRIPTS_DIR), str(RELEASE_DIR)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from envfile import read_env
import verify

ZIP_MIN_EPOCH = 315532800  # 1980-01-01T00:00:00Z, earliest timestamp representable in ZIP headers.
IGNORED_METADATA_SUFFIXES = (".sigstore.json", ".intoto.json", ".ml-dsa-87.json")


def load_config():
    """Load pinned tool configuration and release settings from repository env files."""
    builder = read_env(SCRIPTS_DIR / "builder.env")
    ship = read_env(RELEASE_DIR / "ship.env")
    return builder, ship


def parse_semver(tag):
    """Parse a plain SemVer 2.0 tag without a ``v`` prefix into a precedence sort key."""
    verify.require(re.fullmatch(verify.SEMVER_RE, tag) is not None,
                   f"Invalid plain SemVer 2.0 tag (must not have a 'v' prefix): {tag!r}")
    without_build = tag.split("+", 1)[0]
    core_text, sep, pre_text = without_build.partition("-")
    major, minor, patch = (int(part) for part in core_text.split("."))
    if not sep:
        pre_key = (1, ())
    else:
        identifiers = tuple(
            (0, int(ident)) if ident.isdigit() else (1, ident)
            for ident in pre_text.split(".")
        )
        pre_key = (0, identifiers)
    return (major, minor, patch, pre_key)


def is_prerelease(tag):
    """Return ``True`` when a validated SemVer 2.0 tag carries prerelease identifiers."""
    return parse_semver(tag)[3][0] == 0


def is_blocking_version(tag):
    """Return ``True`` when SemVer compatibility checks must block (version ``>= 1.0.0``)."""
    return parse_semver(tag)[0] >= 1


def workspace_version(cargo_toml=None):
    """Read ``[workspace.package].version`` from the root ``Cargo.toml``."""
    path = Path(cargo_toml) if cargo_toml is not None else ROOT_DIR / "Cargo.toml"
    manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    version = manifest["workspace"]["package"]["version"]
    parse_semver(version)
    return version


def list_semver_tags(cwd=None):
    """Return valid plain SemVer 2.0 tags present in the Git repository."""
    output = subprocess.check_output(
        ["git", "tag", "--list"],
        cwd=cwd if cwd is not None else ROOT_DIR,
        text=True,
    )
    tags = []
    for line in output.splitlines():
        candidate = line.strip()
        if candidate and re.fullmatch(verify.SEMVER_RE, candidate):
            tags.append(candidate)
    return tags


def previous_semver_tag(tags, current=None):
    """Return the highest plain SemVer 2.0 tag strictly preceding ``current`` (or overall)."""
    current_key = parse_semver(current) if current is not None else None
    candidates = []
    for tag in tags:
        key = parse_semver(tag)
        if current_key is None or key < current_key:
            candidates.append((key, tag))
    if not candidates:
        return ""
    candidates.sort(key=lambda item: item[0])
    return candidates[-1][1]


def write_github_outputs(outputs, output_path):
    """Append ``key=value`` pairs to ``output_path`` when supplied."""
    if not output_path:
        return
    with Path(output_path).open("a", encoding="utf-8") as stream:
        for key, value in outputs.items():
            verify.require("\n" not in str(value) and "\r" not in str(value),
                           f"Invalid newline in output {key}")
            print(f"{key}={value}", file=stream)


def sha256_file(path):
    """Return the lowercase hex SHA-256 digest of ``path``."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def archive_layout(tag, target, allowed_targets):
    """Return ``(archive_filename, member_path, is_zip)`` for a validated release target."""
    parse_semver(tag)
    verify.require(target in allowed_targets, f"Unsupported release target: {target}")
    root = f"qlens-{tag}-{target}"
    if target.endswith("-windows-msvc"):
        return f"{root}.zip", f"{root}/qlens.exe", True
    return f"{root}.tar.gz", f"{root}/qlens", False


def _write_deterministic_tar_gz(binary, archive, member, epoch, level):
    """Write a deterministic gzip-compressed USTAR tar archive containing only ``member``."""
    info = tarfile.TarInfo(member)
    info.mode = 0o755
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = epoch
    info.size = binary.stat().st_size
    with archive.open("xb") as raw_out, gzip.GzipFile(
        fileobj=raw_out, filename="", mode="wb", mtime=0, compresslevel=level
    ) as gz_out, tarfile.open(
        fileobj=gz_out, mode="w:", format=tarfile.USTAR_FORMAT
    ) as tar_out:
        with binary.open("rb") as src:
            tar_out.addfile(info, src)


def _write_deterministic_zip(binary, archive, member, epoch, level):
    """Write a deterministic deflated ZIP archive containing only ``member``."""
    zip_epoch = max(epoch, ZIP_MIN_EPOCH)
    date_tuple = datetime.datetime.fromtimestamp(zip_epoch, datetime.UTC).timetuple()[:6]
    info = zipfile.ZipInfo(member, date_tuple)
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o755) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    info.compress_level = level
    with zipfile.ZipFile(archive, "x") as zip_out, zip_out.open(info, "w") as dst, binary.open("rb") as src:
        while block := src.read(65536):
            dst.write(block)


def _extract_zip_member(archive, member, destination, limit):
    """Extract and validate the sole regular executable member from a release ZIP archive."""
    with zipfile.ZipFile(archive) as zip_in:
        verify.require(zip_in.namelist() == [member], "Unexpected ZIP archive members")
        info = zip_in.infolist()[0]
        verify.require(0 < info.file_size <= limit and not info.flag_bits & 1,
                       "Invalid ZIP binary entry")
        with zip_in.open(info) as src, destination.open("xb") as dst:
            remaining = limit
            while block := src.read(65536):
                remaining -= len(block)
                verify.require(remaining >= 0, "Oversized extracted binary")
                dst.write(block)


def _extract_tar_member(archive, member, destination, limit):
    """Extract and validate the sole regular executable member from a release tar.gz archive."""
    found = False
    with tarfile.open(archive, mode="r|gz") as tar_in:
        for item in tar_in:
            verify.require(item.name == member and not found and item.isreg()
                           and not item.issparse() and 0 < item.size <= limit,
                           "Unexpected tar archive member")
            with tar_in.extractfile(item) as src, destination.open("xb") as dst:
                remaining = limit
                while block := src.read(65536):
                    remaining -= len(block)
                    verify.require(remaining >= 0, "Oversized extracted binary")
                    dst.write(block)
            found = True
    verify.require(found, "Scanner missing from tar archive")
    destination.chmod(0o500)


def pack_release(binary_path, tag, target, out_dir, *, ship_cfg=None, verify_version=False):
    """Package ``binary_path`` into a deterministic release archive and validate its contents."""
    if ship_cfg is None:
        _, ship_cfg = load_config()
    allowed_targets = ship_cfg["TARGETS"].split()
    epoch = int(ship_cfg["SOURCE_DATE_EPOCH"])
    level = int(ship_cfg["COMPRESSION_LEVEL"])
    max_binary = int(ship_cfg["MAX_BINARY_BYTES"])
    max_archive = int(ship_cfg["MAX_ARCHIVE_BYTES"])
    verify.require(1 <= level <= 9, "COMPRESSION_LEVEL must be between 1 and 9")
    verify.require(epoch >= 0, "SOURCE_DATE_EPOCH must be non-negative")

    binary = Path(binary_path)
    verify.require(binary.is_file() and not binary.is_symlink(), f"Missing binary: {binary}")
    size = binary.stat().st_size
    verify.require(0 < size <= max_binary, f"Invalid binary size: {size}")

    filename, member, is_zip = archive_layout(tag, target, allowed_targets)
    root_name = member.split("/", 1)[0]
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    destination = output_dir / filename

    with tempfile.TemporaryDirectory(dir=output_dir) as tmp_str:
        tmp = Path(tmp_str)
        staged = tmp / filename
        if is_zip:
            _write_deterministic_zip(binary, staged, member, epoch, level)
        else:
            _write_deterministic_tar_gz(binary, staged, member, epoch, level)
        archive_size = staged.stat().st_size
        verify.require(0 < archive_size <= max_archive, f"Oversized archive: {archive_size}")

        extracted = tmp / ("qlens.exe" if is_zip else "qlens")
        if is_zip:
            _extract_zip_member(staged, member, extracted, max_binary)
        elif target == "x86_64-unknown-linux-musl":
            verify.extract_scanner(staged, extracted, root_name, max_binary)
        else:
            _extract_tar_member(staged, member, extracted, max_binary)

        if verify_version:
            result = subprocess.run(
                [str(extracted), "--version"],
                capture_output=True,
                text=True,
                check=True,
            )
            expected = f"qlens {tag}"
            actual = result.stdout.strip()
            verify.require(actual == expected,
                           f"Version mismatch for {target}: expected {expected!r}, got {actual!r}")

        digest = sha256_file(staged)
        os.replace(staged, destination)
    return {"archive": filename, "sha256": digest, "bytes": archive_size}


def build_provenance(asset_name, asset_sha256, repository, tag, commit, workflow, run_id, run_attempt):
    """Build an in-toto Statement v1 with SLSA provenance v1 matching ``verify.verify_build``."""
    origin = f"https://github.com/{repository}"
    builder_id = f"{origin}/.github/workflows/{workflow}@refs/tags/{tag}"
    invocation_id = f"{origin}/actions/runs/{run_id}/attempts/{run_attempt}"
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"name": asset_name, "digest": {"sha256": asset_sha256}}],
        "predicate": {
            "buildDefinition": {
                "buildType": "https://slsa.dev/provenance/v1",
                "externalParameters": {
                    "ref": f"refs/tags/{tag}",
                    "repository": origin,
                    "workflow": f".github/workflows/{workflow}",
                },
                "resolvedDependencies": [
                    {"uri": origin, "digest": {"gitCommit": commit}},
                ],
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {"invocationId": invocation_id},
            },
        },
    }


def generate_metadata(dist_dir, repository, tag, commit, workflow, run_id, run_attempt, *, ship_cfg=None):
    """Generate ``SHA256SUMS`` and per-asset ``.intoto.json`` SLSA provenance statements."""
    if ship_cfg is None:
        _, ship_cfg = load_config()
    max_meta = int(ship_cfg["MAX_METADATA_BYTES"])
    verify.require(re.fullmatch(r"[\w-]+/[\w.-]+", repository, re.ASCII) is not None,
                   f"Invalid repository: {repository!r}")
    parse_semver(tag)
    verify.require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, f"Invalid commit: {commit!r}")
    verify.require(re.fullmatch(r"[\w-]+\.ya?ml", workflow, re.ASCII) is not None,
                   f"Invalid workflow filename: {workflow!r}")
    verify.require(bool(str(run_id).strip()) and bool(str(run_attempt).strip()),
                   "Run ID and run attempt must be non-empty")

    dist = Path(dist_dir)
    assets = sorted(
        path for path in dist.iterdir()
        if path.is_file()
        and not path.is_symlink()
        and not path.name.startswith(".")
        and path.name != "SHA256SUMS"
        and not path.name.endswith(IGNORED_METADATA_SUFFIXES)
    )
    verify.require(bool(assets), f"No release assets found in {dist}")

    origin = f"https://github.com/{repository}"
    builder_id = f"{origin}/.github/workflows/{workflow}@refs/tags/{tag}"
    checksum_lines = []
    for asset in assets:
        digest = sha256_file(asset)
        checksum_lines.append(f"{digest}  {asset.name}")
        statement = build_provenance(
            asset.name, digest, repository, tag, commit, workflow, run_id, run_attempt
        )
        encoded = (json.dumps(statement, sort_keys=True, indent=2) + "\n").encode("utf-8")
        verify.require(len(encoded) <= max_meta, f"Oversized provenance statement for {asset.name}")
        statement_path = dist / f"{asset.name}.intoto.json"
        statement_path.write_bytes(encoded)
        verify.verify_build(
            {
                "PROVENANCE_SHA256": sha256_file(statement_path),
                "ARCHIVE_SHA256": digest,
                "BUILDER_ID": builder_id,
                "COMMIT": commit,
            },
            statement_path,
            asset,
            origin,
        )

    checksums_bytes = ("\n".join(checksum_lines) + "\n").encode("utf-8")
    verify.require(len(checksums_bytes) <= max_meta, "Oversized SHA256SUMS")
    (dist / "SHA256SUMS").write_bytes(checksums_bytes)
    return {"assets": [asset.name for asset in assets], "checksums": str(dist / "SHA256SUMS")}


def cmd_validate(args):
    """Validate a release tag against SemVer 2.0 and ``Cargo.toml``, emitting workflow outputs."""
    builder_cfg, ship_cfg = load_config()
    parse_semver(args.tag)
    cargo_version = workspace_version()
    verify.require(args.tag == cargo_version,
                   f"Release tag {args.tag!r} does not match Cargo.toml version {cargo_version!r}")
    prev_tag = previous_semver_tag(list_semver_tags(), current=args.tag)
    outputs = {
        "tag": args.tag,
        "prerelease": str(is_prerelease(args.tag)).lower(),
        "prev_tag": prev_tag,
        "semver_blocking": str(is_blocking_version(args.tag)).lower(),
        "semver_checks_version": builder_cfg["SEMVER_CHECKS_VERSION"],
        "semver_crates": ship_cfg["SEMVER_CHECK_CRATES"],
        "cosign_url_amd64": builder_cfg["COSIGN_URL_AMD64"],
        "cosign_sha256_amd64": builder_cfg["COSIGN_SHA256_AMD64"],
        "pq_context": ship_cfg["PQ_CONTEXT"],
    }
    write_github_outputs(outputs, args.github_output)
    print(json.dumps(outputs, sort_keys=True))


def cmd_semver_plan(args):
    """Emit baseline tag, blocking flag, tool version, and crate list for ``cargo-semver-checks``."""
    builder_cfg, ship_cfg = load_config()
    version = args.tag if args.tag else workspace_version()
    parse_semver(version)
    prev_tag = previous_semver_tag(list_semver_tags(), current=args.tag)
    outputs = {
        "prev_tag": prev_tag,
        "blocking": str(is_blocking_version(version)).lower(),
        "semver_checks_version": builder_cfg["SEMVER_CHECKS_VERSION"],
        "crates": ship_cfg["SEMVER_CHECK_CRATES"],
    }
    write_github_outputs(outputs, args.github_output)
    print(json.dumps(outputs, sort_keys=True))


def cmd_pack(args):
    """CLI handler for deterministic release archive packaging."""
    result = pack_release(
        args.binary, args.tag, args.target, args.out_dir, verify_version=args.verify_version
    )
    print(json.dumps(result, sort_keys=True))


def cmd_metadata(args):
    """CLI handler for generating ``SHA256SUMS`` and SLSA provenance statements."""
    result = generate_metadata(
        args.dist, args.repository, args.tag, args.commit, args.workflow, args.run_id, args.run_attempt
    )
    print(json.dumps(result, sort_keys=True))


def main():
    """Parse CLI arguments and dispatch the requested release helper subcommand."""
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate", help="Validate tag and emit release outputs")
    validate.add_argument("--tag", required=True)
    validate.add_argument("--github-output")
    validate.set_defaults(func=cmd_validate)

    semver_plan = subparsers.add_parser("semver-plan", help="Plan cargo-semver-checks baseline")
    semver_plan.add_argument("--tag")
    semver_plan.add_argument("--github-output")
    semver_plan.set_defaults(func=cmd_semver_plan)

    pack = subparsers.add_parser("pack", help="Package a release archive deterministically")
    pack.add_argument("--binary", required=True)
    pack.add_argument("--tag", required=True)
    pack.add_argument("--target", required=True)
    pack.add_argument("--out-dir", required=True)
    pack.add_argument("--verify-version", action="store_true")
    pack.set_defaults(func=cmd_pack)

    metadata = subparsers.add_parser("metadata", help="Write SHA256SUMS and in-toto statements")
    metadata.add_argument("--dist", required=True)
    metadata.add_argument("--repository", required=True)
    metadata.add_argument("--tag", required=True)
    metadata.add_argument("--commit", required=True)
    metadata.add_argument("--workflow", required=True)
    metadata.add_argument("--run-id", required=True)
    metadata.add_argument("--run-attempt", required=True)
    metadata.set_defaults(func=cmd_metadata)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, tarfile.TarError, zipfile.BadZipFile,
            subprocess.CalledProcessError) as error:
        sys.exit(f"Release helper failed: {error}")
