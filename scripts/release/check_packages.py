"""QLens / Release / Test distributable crates outside the source workspace."""

import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from envfile import read_env


def expected_notice(package):
    """Return the NOTICE bytes expected for this packaged crate."""
    root_notice = (ROOT / "NOTICE").read_bytes()
    if (package / "src/sarif_schema.json").is_file():
        return root_notice
    # Non-export crates do not vendor the third-party export schemas listed after
    # the opening copyright and license paragraphs of the repository NOTICE.
    paragraphs = root_notice.split(b"\n\n", 2)
    return paragraphs[0] + b"\n\n" + paragraphs[1] + b"\n"


def unpack(archive, destination):
    """Extract one Cargo archive without providing sibling workspace paths."""
    with tarfile.open(archive, "r:gz") as stream:
        stream.extractall(destination, filter="data")
    package, = destination.iterdir()
    if (package / "LICENSE").read_bytes() != (ROOT / "LICENSE").read_bytes():
        raise ValueError(f"{package.name} has a stale LICENSE")
    if (package / "NOTICE").read_bytes() != expected_notice(package):
        raise ValueError(f"{package.name} has a stale NOTICE")
    return package


def check_package(name, packages, scratch):
    """Run the packaged tests and compile the README as a separate consumer."""
    print(f"Checking {name}", flush=True)
    package = packages[name]
    consumer = scratch / f"consumer-{name}"
    consumer.mkdir()
    # Point unpublished dependencies only at the unpacked archives. The temporary
    # lockfiles can change when Cargo substitutes a local path for a registry ID.
    patches = consumer / "dependencies.toml"
    patches.write_text("[patch.crates-io]\n" + "".join(
        f"{other} = {{ path = {json.dumps(str(path))} }}\n"
        for other, path in packages.items() if other != name
    ))
    # Test binaries embed CARGO_MANIFEST_DIR. Reuse dependencies only within
    # this extraction, so a cached binary cannot read an earlier archive.
    flags = ["--offline", "--quiet", "--target-dir", scratch / "target", "--config", patches]
    for features in ([], ["--all-features"]):
        subprocess.run(["cargo", "test", *flags, *features], cwd=package, check=True)

    metadata = tomllib.loads((package / "Cargo.toml").read_text())["package"]
    (consumer / "Cargo.toml").write_text(
        '[package]\nname = "readme-consumer"\n'
        f'version = "{metadata["version"]}"\nedition = "{metadata["edition"]}"\n'
        f'[dependencies]\n{name} = {{ path = {json.dumps(str(package))} }}\n'
    )
    examples = re.findall(r"^```rust\n(.*?)^```$", (package / "README.md").read_text(), re.M | re.S)
    if not examples:
        raise ValueError(f"{name} has no Rust usage example")
    binaries = consumer / "src/bin"
    binaries.mkdir(parents=True)
    for index, example in enumerate(examples):
        (binaries / f"example{index}.rs").write_text(example)
    subprocess.run(["cargo", "check", "--bins", *flags], cwd=consumer, check=True)


def main():
    """Package the reviewed public set together before checking each archive."""
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"], cwd=ROOT
    ))
    target = Path(metadata["target_directory"])
    crates = {p["name"]: p["version"] for p in metadata["packages"] if p["publish"] != []}
    reviewed = read_env(ROOT / "scripts/release/ship.env")["SEMVER_CHECK_CRATES"].split()
    if not crates or set(crates) != set(reviewed):
        raise ValueError(f"Review the public package set: {sorted(crates)} != {sorted(reviewed)}")
    selection = [value for name in reviewed for value in ("-p", name)]
    subprocess.run(["cargo", "package", "--locked", "--offline", "--no-verify", *selection],
                   cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory() as directory:
        scratch = Path(directory)
        packages = {
            name: unpack(target / "package" / f"{name}-{version}.crate", scratch / name)
            for name, version in crates.items()
        }
        for name in reviewed:
            check_package(name, packages, scratch)


if __name__ == "__main__":
    main()
