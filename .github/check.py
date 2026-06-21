"""Verify docs, published schemas, and select affected CI jobs."""

import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tomllib

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)
from envfile import read_env

EXEMPTIONS_FILE = Path(".github/check.env")
SHIP_ENV_FILE = Path("scripts/release/ship.env")
KB_BUNDLE_RS = Path("crates/qlens-kb/src/bundle.rs")
KB_SCHEMA_DIR = Path("crates/qlens-kb/schema")
QLG_SCHEMA_DIR = Path("crates/qlens-qlg/schema")
SITE_SCHEMA_DIR = Path("site/schema")


def changed_paths(base):
    """Return repository-relative paths changed between ``base`` and ``HEAD``."""
    if not re.fullmatch("[0-9a-f]{40}", base):
        return []
    diff = subprocess.run(["git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD"],
                          capture_output=True)
    if diff.returncode:
        print("Base unavailable in shallow checkout. Testing the full workspace.")
        return []
    return [Path(os.fsdecode(name)) for name in diff.stdout.split(b"\0") if name]


def load_exemptions(path=EXEMPTIONS_FILE):
    """Load non-scanner glob patterns from ``.github/check.env``."""
    patterns = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def is_exempt(path, patterns):
    """Return whether ``path`` matches any configured exemption glob pattern."""
    candidate = PurePosixPath(path.as_posix())
    return any(candidate.full_match(pattern) for pattern in patterns)


def check_docs():
    """Verify relative Markdown links exist and shell code fences parse cleanly."""
    files = subprocess.check_output(["git", "ls-files", "-z", "*.md"])
    for name in filter(None, files.split(b"\0")):
        file = Path(os.fsdecode(name))
        text = file.read_text(encoding="utf-8")
        for url in re.findall(r"\]\(([^)\s]+)\)", text):
            if "://" in url or url.startswith(("#", "mailto:")):
                continue
            if not (file.parent / url.split("#")[0]).exists():
                raise ValueError(f"Broken relative link in {file}: {url}")
        for block in re.findall(r"^```(?:bash|sh)\n(.*?)^```", text, re.S | re.M):
            subprocess.run(["bash", "-n"], input=block, text=True, check=True)


def kb_schema_version(bundle_rs=KB_BUNDLE_RS):
    """Extract ``SUPPORTED_KB_SCHEMA_VERSION`` from ``crates/qlens-kb/src/bundle.rs``."""
    match = re.search(
        r"pub const SUPPORTED_KB_SCHEMA_VERSION:\s*u32\s*=\s*(\d+);",
        bundle_rs.read_text(encoding="utf-8"),
    )
    if not match:
        raise ValueError(f"Could not find SUPPORTED_KB_SCHEMA_VERSION in {bundle_rs}")
    return match.group(1)


def check_schemas():
    """Fail if published schemas under ``site/schema/`` differ from crate schema files."""
    kb_version = kb_schema_version()
    expected = []
    for source in sorted(KB_SCHEMA_DIR.glob("*.schema.json")):
        expected.append((source, SITE_SCHEMA_DIR / "kb" / kb_version / source.name))
    for source in sorted(QLG_SCHEMA_DIR.glob("qlg-*.schema.json")):
        version_name = source.name.removeprefix("qlg-")
        expected.append((source, SITE_SCHEMA_DIR / "qlg" / version_name))
    for source in sorted((QLG_SCHEMA_DIR / "extensions").glob("*.schema.json")):
        expected.append((source, SITE_SCHEMA_DIR / "qlg" / "extensions" / source.name))
    if not expected:
        raise ValueError("No crate schemas found to compare with site/schema/")
    for source, published in expected:
        if not published.is_file():
            raise ValueError(f"Missing published schema copy: {published} (from {source})")
        if source.read_bytes() != published.read_bytes():
            raise ValueError(f"Published schema {published} differs from {source}")


def dependencies(section):
    """Yield declared dependency package names from a Cargo manifest table."""
    for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, spec in section.get(kind, {}).items():
            yield spec.get("package", name) if isinstance(spec, dict) else name
    for child in section.get("target", {}).values():
        yield from dependencies(child)


def selection(paths, patterns=None):
    """Select affected workspace packages, returning ``None`` for a full run."""
    # None means a full workspace run. An empty set skips scanner builds.
    if not paths:
        return None
    if patterns is None:
        patterns = load_exemptions()
    affected = set()
    dependents = {}
    locations = {}
    for member in tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["workspace"]["members"]:
        manifest = tomllib.loads((Path(member) / "Cargo.toml").read_text(encoding="utf-8"))
        package = manifest["package"]["name"]
        locations[Path(member)] = package
        for dep in dependencies(manifest):
            dependents.setdefault(dep, set()).add(package)
    for path in paths:
        if is_exempt(path, patterns):
            continue
        owner = next((locations[p] for p in path.parents if p in locations), None)
        if not owner or path.suffix != ".rs":
            return None
        affected.add(owner)
    if affected:
        affected.add("qlens-scanner-lint")
    pending = list(affected)
    while pending:
        new = dependents.get(pending.pop(), set()) - affected
        affected.update(new)
        pending.extend(new)
    return affected


def needs_scripts(paths):
    """Return whether Python script tests should run for the given changed paths."""
    if not paths:
        return True
    return any(path.suffix != ".md" for path in paths)


def semver_crates(path=SHIP_ENV_FILE):
    """Return the configured set of crates checked by ``cargo-semver-checks``."""
    return set(read_env(path)["SEMVER_CHECK_CRATES"].split())


def needs_semver(paths, patterns=None, crates=None):
    """Return whether ``cargo-semver-checks`` should run for the given changed paths."""
    if not paths:
        return True
    if patterns is None:
        patterns = load_exemptions()
    if crates is None:
        crates = semver_crates()
    for path in paths:
        if is_exempt(path, patterns):
            continue
        posix = path.as_posix()
        if posix in {"Cargo.toml", "Cargo.lock"}:
            return True
        if re.fullmatch(r"crates/qlens-[^/]+/src/ext(?:\.rs|/.*)", posix):
            return True
        parts = PurePosixPath(posix).parts
        if len(parts) >= 3 and parts[0] == "crates" and parts[1] in crates:
            if path.suffix == ".rs" or path.name == "Cargo.toml":
                return True
    return False


def write_outputs(outputs, output_path):
    """Append key-value job outputs to ``output_path`` when running in GitHub Actions."""
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as stream:
        for key, value in outputs.items():
            print(f"{key}={value}", file=stream)


def main():
    """Run repository checks and emit CI job-selection outputs."""
    check_docs()
    check_schemas()
    paths = changed_paths(os.environ.get("BASE", ""))
    patterns = load_exemptions()
    packages = selection(paths, patterns)
    if any(p.as_posix() in {"Dockerfile.scan", "Dockerfile.scan.dockerignore"} for p in paths):
        subprocess.run(["docker", "build", "--check", "-f", "Dockerfile.scan", "."], check=True)
    rust = packages is None or bool(packages)
    flags = "--workspace" if packages is None else " ".join(
        f"-p {name}" for name in sorted(packages)
    )
    outputs = {
        "rust": str(rust).lower(),
        "full": str(packages is None).lower(),
        "packages": flags,
        "portable": str(packages is None or "qlens-core" in packages).lower(),
        "scripts": str(needs_scripts(paths)).lower(),
        "semver": str(needs_semver(paths, patterns)).lower(),
    }
    write_outputs(outputs, os.environ.get("GITHUB_OUTPUT"))


if __name__ == "__main__":
    main()
