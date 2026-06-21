"""QLens / Release / Verify the scanner, build statement and KB before use."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from urllib.parse import urlsplit

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1])
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)
from envfile import read_env


SEMVER_RE = (
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def require(condition, message):
    """Raise ``ValueError(message)`` when ``condition`` is falsy."""
    if not condition:
        raise ValueError(message)


def read_policy(path):
    """Load and strictly validate a release policy environment file."""
    settings = read_env(path)
    for key, value in settings.items():
        require(value, f"Missing or invalid release pin {key}. Obtain the reviewed release policy.")
    hashes = {"VERIFIER_SHA256", "ARCHIVE_SHA256", "KB_SHA256", "PROVENANCE_SHA256"}
    limits = {"MAX_ARCHIVE_BYTES", "MAX_BINARY_BYTES", "MAX_METADATA_BYTES",
              "MAX_KB_BYTES", "TIMEOUT_SECONDS"}
    urls = {"VERIFIER_URL", "KB_URL", "ISSUER", "BUILDER_ID"}
    required = hashes | limits | urls | {"KEY_ID", "COMMIT", "HOST_REPOSITORY",
                                         "TAG", "WORKFLOW", "TARGET", "KB_TRUST"}
    missing = required - settings.keys()
    require(not missing, f"Missing release settings: {sorted(missing)}")
    require(settings.keys() <= required | {"OFFLINE_DIRECTORY"}, "Unknown release setting")
    require(settings["KB_TRUST"] in ("signed", "pinned"), "Invalid KB_TRUST")
    for key in hashes:
        require(re.fullmatch("[a-f0-9]{64}", settings[key]), f"Invalid {key}")
    for key in limits:
        settings[key] = int(settings[key])
        require(settings[key] > 0, f"Invalid {key}")
    require(re.fullmatch("sha256:[a-f0-9]{64}", settings["KEY_ID"]), "Invalid signing key ID")
    require(re.fullmatch("[a-f0-9]{40}", settings["COMMIT"]), "Invalid source revision")
    require(re.fullmatch(r"[\w-]+/[\w.-]+", settings["HOST_REPOSITORY"], re.ASCII),
            "Invalid publisher")
    require(re.fullmatch(SEMVER_RE, settings["TAG"]), "Invalid release tag")
    require(re.fullmatch(r"[\w-]+\.ya?ml", settings["WORKFLOW"], re.ASCII), "Invalid workflow")
    require(settings["TARGET"] == "x86_64-unknown-linux-musl", "Unsupported target")
    for key in urls:
        url = urlsplit(settings[key])
        require(url.scheme == "https" and url.hostname and not url.username and not url.password
                and "*" not in settings[key], f"Invalid {key}")
    if "OFFLINE_DIRECTORY" in settings:
        directory = Path(settings["OFFLINE_DIRECTORY"])
        require(directory.is_absolute() and directory.is_dir() and not directory.is_symlink(),
                "Invalid OFFLINE_DIRECTORY")
        settings["OFFLINE_DIRECTORY"] = directory.resolve(strict=True)
    return settings


def check_hash(path, expected):
    """Verify the SHA-256 hex digest of ``path`` equals ``expected``."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    require(digest.hexdigest() == expected, f"Digest mismatch for {path.name}")


class HttpsRedirect(urllib.request.HTTPRedirectHandler):
    """Redirect handler that rejects redirects to non-HTTPS URLs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Allow redirects only when the target URL uses the HTTPS scheme."""
        require(urlsplit(newurl).scheme == "https", "Non-HTTPS redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def acquire(destination, url, limit, timeout, offline):
    """Download ``url`` or copy from ``offline`` into ``destination`` with size enforcement."""
    if offline is None:
        opener = urllib.request.build_opener(HttpsRedirect)
        stream = opener.open(url, timeout=timeout)
    else:
        local = offline / destination.name
        require(local.is_file() and not local.is_symlink(), f"Missing file {local.name}")
        stream = local.open("rb")
    with stream, destination.open("xb") as output:
        remaining = limit
        while block := stream.read(65536):
            remaining -= len(block)
            require(remaining >= 0, f"Oversized {destination.name}")
            output.write(block)
        require(remaining < limit, f"Empty {destination.name}")


def verify_build(policy, statement, archive, origin):
    """Verify the in-toto SLSA provenance statement binds ``archive``, builder and commit."""
    # The independently pinned statement digest authenticates its exact bytes.
    check_hash(statement, policy["PROVENANCE_SHA256"])
    data = json.loads(statement.read_bytes())
    require(data["_type"] == "https://in-toto.io/Statement/v1"
            and data["predicateType"] == "https://slsa.dev/provenance/v1",
            "Unexpected build statement type")
    subjects = [s for s in data["subject"] if s["name"] == archive.name]
    require(len(subjects) == 1 and subjects[0]["digest"]["sha256"] == policy["ARCHIVE_SHA256"],
            "Build statement does not bind the archive")
    predicate = data["predicate"]
    require(predicate["runDetails"]["builder"]["id"] == policy["BUILDER_ID"], "Wrong builder")
    sources = [s for s in predicate["buildDefinition"]["resolvedDependencies"]
               if s["uri"] == origin]
    require(len(sources) == 1 and sources[0]["digest"]["gitCommit"] == policy["COMMIT"],
            "Build statement does not bind the approved source")


def check_executable(path):
    """Verify ``path`` begins with a 64-bit little-endian x86_64 ELF executable header."""
    with path.open("rb") as stream:
        header = stream.read(20)
    require(header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\x3e\x00"
            and int.from_bytes(header[16:18], "little") in (2, 3),
            f"Unexpected executable format for {path.name}")


def extract_scanner(archive, destination, name, limit):
    """Extract only ``<name>/qlens`` as a regular file from ``archive`` into ``destination``."""
    # Never materialize archive-supplied paths or attributes on the host.
    found = False
    seen_directory = False
    with tarfile.open(archive, mode="r|gz") as package:
        for item in package:
            if item.name == name and item.isdir() and not seen_directory and item.size == 0:
                seen_directory = True
                continue
            require(item.name == f"{name}/qlens" and not found and item.isreg()
                    and not item.issparse() and 0 < item.size <= limit, "Unexpected archive member")
            with package.extractfile(item) as src, destination.open("xb") as out:
                shutil.copyfileobj(src, out)
            found = True
    require(found, "Scanner missing from archive")
    check_executable(destination)
    destination.chmod(0o500)


def prepare(policy, work, offline=None):
    """Acquire and verify the release verifier, scanner binary, provenance, and KB archive."""
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "Unsupported runner")
    timeout = policy["TIMEOUT_SECONDS"]
    origin = "https://github.com/" + policy["HOST_REPOSITORY"]
    release = f"{origin}/releases/download/{policy['TAG']}/"
    require(not policy["VERIFIER_URL"].startswith(release), "Verifier requires a separate release")
    identity = f"{origin}/.github/workflows/{policy['WORKFLOW']}@refs/tags/{policy['TAG']}"
    verifier = work / "qlens-verify-release"
    acquire(verifier, policy["VERIFIER_URL"], policy["MAX_BINARY_BYTES"], timeout, offline)
    check_hash(verifier, policy["VERIFIER_SHA256"])
    check_executable(verifier)
    verifier.chmod(0o500)

    name = f"qlens-{policy['TAG']}-{policy['TARGET']}"
    archive = work / (name + ".tar.gz")
    acquire(archive, release + archive.name, policy["MAX_ARCHIVE_BYTES"], timeout, offline)
    check_hash(archive, policy["ARCHIVE_SHA256"])
    sigstore = work / (archive.name + ".sigstore.json")
    pq = work / (archive.name + ".ml-dsa-87.json")
    statement = work / (archive.name + ".intoto.json")
    checksums = work / "SHA256SUMS"
    for file in (sigstore, pq, statement, checksums):
        acquire(file, release + file.name, policy["MAX_METADATA_BYTES"], timeout, offline)
    verify_build(policy, statement, archive, origin)
    signature = json.loads(pq.read_bytes())
    require(signature["key_id"] == policy["KEY_ID"] and signature["alg"] == "ML-DSA-87"
            and signature["context"] == "qlens-release-v1", "Incorrect release signature policy")
    subprocess.run([verifier, "--archive", archive, "--sha256", policy["ARCHIVE_SHA256"],
                    "--checksums", checksums, "--sigstore", sigstore, "--pq", pq,
                    "--issuer", policy["ISSUER"], "--identity", identity],
                   cwd=work, env={"HOME": str(work)}, check=True, timeout=timeout,
                   capture_output=True)
    binary = work / "qlens"
    extract_scanner(archive, binary, name, policy["MAX_BINARY_BYTES"])
    return binary, acquire_kb(policy, work, offline)


def acquire_kb(policy, work, offline):
    """Acquire ``kb.tar`` and verify its SHA-256 matches ``policy['KB_SHA256']``."""
    kb = work / "kb.tar"
    acquire(kb, policy["KB_URL"], policy["MAX_KB_BYTES"], policy["TIMEOUT_SECONDS"], offline)
    check_hash(kb, policy["KB_SHA256"])
    return kb


def verify_kb(policy, binary, kb):
    """Run ``qlens kb verify`` and assert trust mode, digests, and signature state match policy."""
    pin = "sha256:" + policy["KB_SHA256"]
    trust = policy["KB_TRUST"]
    flags = ["--kb-trust", trust, "--kb-sha256", pin]
    result = subprocess.run([binary, "kb", "verify", kb, *flags],
                            cwd=binary.parent, env={"HOME": str(binary.parent)}, check=True,
                            timeout=policy["TIMEOUT_SECONDS"], capture_output=True)
    deployment = json.loads(result.stdout)["deployment"]
    archive, = deployment["archives"]
    require(deployment["trust"] == trust and archive.get("namespace") is None
            and archive["expected_sha256"] == pin
            and archive["actual_sha256"] == pin and isinstance(archive["signed"], bool)
            and (trust == "pinned" or archive["signed"]), "Unexpected KB verification result")
    print(json.dumps({"trust": trust, "expected_sha256": pin,
                      "actual_sha256": archive["actual_sha256"], "signed": archive["signed"]}))
    return flags


def resolve_policy_path(action_dir, version=""):
    """Return the reviewed policy file for ``version``, defaulting to ``action/release.env``."""
    if not version:
        return action_dir / "release.env"
    require(re.fullmatch(SEMVER_RE, version) is not None, "Invalid action version")
    releases_dir = (action_dir / "releases").resolve(strict=True)
    candidate = releases_dir / f"{version}.env"
    require(candidate.is_file() and not candidate.is_symlink(),
            f"Missing release pin file for version {version}")
    resolved = candidate.resolve(strict=True)
    require(resolved.is_relative_to(releases_dir), "Release pin path escapes action/releases")
    return resolved


def apply_digest_pins(policy, overrides):
    """Cross-check optional caller-supplied lowercase SHA-256 digests against ``policy``."""
    checked = dict(policy)
    for key, value in overrides.items():
        if not value:
            continue
        require(re.fullmatch("[a-f0-9]{64}", value) is not None, f"Invalid input {key}")
        require(checked[key] == value, f"Input {key} does not match reviewed policy pin")
    return checked


def main():
    """Parse CLI mode and run offline release verification or the GitHub Action scan."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_subparsers(required=True, dest="mode")
    mode.add_parser("scan", help="Verify, then scan the checked-out workspace")
    local = mode.add_parser("verify", help="Verify a local release directory offline")
    local.add_argument("directory", type=Path)
    local.add_argument("--policy", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "verify":
        policy = read_policy(args.policy)
        directory = args.directory.resolve(strict=True)
        require(policy.get("OFFLINE_DIRECTORY", directory) == directory,
                "Conflicting offline directories")
        with tempfile.TemporaryDirectory() as tmp:
            binary, kb = prepare(policy, Path(tmp), directory)
            verify_kb(policy, binary, kb)
        return
    action_dir = Path(__file__).resolve().parents[2] / "action"
    policy = read_policy(resolve_policy_path(action_dir, os.environ.get("QLENS_ACTION_VERSION", "")))
    policy = apply_digest_pins(policy, {
        "ARCHIVE_SHA256": os.environ.get("QLENS_ACTION_ARCHIVE_SHA256", ""),
        "PROVENANCE_SHA256": os.environ.get("QLENS_ACTION_PROVENANCE_SHA256", ""),
        "KB_SHA256": os.environ.get("QLENS_ACTION_KB_SHA256", ""),
    })
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    offline = policy.get("OFFLINE_DIRECTORY")
    require(offline is None or not offline.is_relative_to(workspace), "Release inside workspace")
    require(not Path(os.environ["SCAN_PATH"]).is_absolute(), "Source must be relative")
    source = (workspace / os.environ["SCAN_PATH"]).resolve(strict=True)
    require(source.is_relative_to(workspace), "Source escapes workspace")
    threshold = os.environ.get("FAIL_ON", "")
    require(threshold in ("", "disallowed", "deprecated", "needs-review"), "Invalid gate threshold")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(not temp.is_relative_to(workspace), "Runner temporary area is inside workspace")
    output_path = Path(os.environ["GITHUB_OUTPUT"]).resolve(strict=True)
    require(output_path.is_file() and not output_path.is_relative_to(workspace),
            "Invalid Action output destination")
    with tempfile.TemporaryDirectory(dir=temp) as tmp:
        work = Path(tmp)
        binary, kb = prepare(policy, work, offline)
        flags = verify_kb(policy, binary, kb)
        report = work / "report.qlg"
        subprocess.run([binary, "scan", source, "--kb", kb, *flags, "--out", report],
                       cwd=work, env={"HOME": str(work)}, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        require(report.is_file() and not report.is_symlink() and report.stat().st_size > 0,
                "No scan result")
        destination = Path(tempfile.mkdtemp(dir=temp)) / report.name
        require(not any(c in str(destination) for c in "\r\n"), "Invalid report path")
        report.rename(destination)
        with output_path.open("a", encoding="utf-8") as output:
            print("report=" + str(destination), file=output)
        if threshold:
            gate = subprocess.run([binary, "gate", "--in", destination, "--fail-on", threshold],
                                  cwd=work, env={"HOME": str(work)}, timeout=policy["TIMEOUT_SECONDS"],
                                  capture_output=True, text=True)
            if gate.stdout:
                sys.stdout.write(gate.stdout)
            if gate.returncode in (0, 1, 2):
                if gate.stderr:
                    sys.stderr.write(gate.stderr)
                sys.exit(gate.returncode)
            detail = gate.stderr.strip()
            message = f"{Path(binary).name} gate failed (exit {gate.returncode})"
            print(f"{message}: {detail}" if detail else message, file=sys.stderr)
            sys.exit(gate.returncode)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        detail = error.stderr or b""
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", errors="replace")
        detail = detail.strip()
        message = f"{Path(error.cmd[0]).name} failed (exit {error.returncode})."
        print(f"{message} {detail}" if detail else message, file=sys.stderr)
        sys.exit(error.returncode if error.returncode else 3)
    except (ValueError, TypeError, KeyError, OSError, tarfile.TarError, subprocess.TimeoutExpired) as error:
        sys.exit(f"QLens verification or scan failed: {error}")
