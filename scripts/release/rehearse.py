"""QLens / Release / Exercise the current Action and hook in disposable directories."""

import argparse
from functools import partial
import hashlib
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = str(ROOT / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)
from envfile import read_env

ENVFILE = ROOT / "scripts/envfile.py"
INSTALLER = ROOT / "scripts/release/verify.py"
verify = runpy.run_path(str(INSTALLER))
require = verify["require"]


def run_step(action, source, runner, *, target=".", threshold="", python=sys.executable):
    """Use the real composite step. Supply only its declared inputs and runner paths."""
    spec = (action / "action.yml").read_text()
    for line in ("shell: bash", "PYTHON: ${{ steps.runtime.outputs.python-path }}",
                 "SCAN_PATH: ${{ inputs.path }}", "FAIL_ON: ${{ inputs.fail-on }}",
                 "value: ${{ steps.scan.outputs.report }}"):
        require(line in map(str.strip, spec.splitlines()),
                f"Unexpected Action contract: {line}")
    block, = re.findall(r"^      run: \|\n((?:        .*\n)+)", spec, re.MULTILINE)
    outputs = runner / "outputs"
    outputs.write_text("")
    env = {"PATH": os.environ["PATH"], "PYTHON": str(python), "GITHUB_ACTION_PATH": str(action),
           "SCAN_PATH": target, "FAIL_ON": threshold, "GITHUB_WORKSPACE": str(source),
           "GITHUB_OUTPUT": str(outputs), "RUNNER_TEMP": str(runner)}
    result = subprocess.run(["bash", "-c", textwrap.dedent(block)], cwd=source,
                            capture_output=True, text=True, env=env)
    return result, outputs.read_text()


def prepare_component(policy, work, offline, *, expected):
    """Copy and digest-check local component build outputs without release signatures."""
    # Only in the component test process. These files are independently pinned local
    # build products. This test cannot qualify a release or verify its signatures.
    binary = work / "qlens"
    shutil.copyfile(offline / binary.name, binary)
    verify["check_hash"](binary, expected)
    binary.chmod(0o500)
    return binary, verify["acquire_kb"](policy, work, offline)


def component_launcher():
    """Patch ``verify.prepare`` for local component rehearsals and run ``verify.main``."""
    _, _, pin, flags, script, mode = sys.argv
    require(flags == "-IB" and mode == "scan", "Unexpected installer invocation")
    sys.argv = [script, mode]
    main = runpy.run_path(script)["main"]
    with patch.dict(main.__globals__, prepare=partial(prepare_component, expected=pin)):
        main()


def setup_component(args, scratch):
    """Stage local scanner and KB artifacts, policy template, and component launcher script."""
    assets = scratch / "local builds"
    assets.mkdir()
    shutil.copyfile(args.scanner, assets / "qlens")
    shutil.copyfile(args.kb, assets / "kb.tar")
    verify["check_hash"](assets / "qlens", args.scanner_sha256)
    verify["check_hash"](assets / "kb.tar", args.kb_sha256)
    # Isolated, deliberately unusable release identities for the policy parser.
    dummy = read_env(Path(__file__).with_name("component.env"))
    dummy["KB_SHA256"] = args.kb_sha256
    template = (ROOT / "action/release.env").read_text()
    for key, value in dummy.items():
        template = re.sub(rf"^{key}=.*$", lambda _: f"{key}={value}", template, flags=re.MULTILINE)
    launcher = scratch / "component-python"
    command = shlex.join([sys.executable, "-IB", str(Path(__file__).resolve()), "_component",
                          args.scanner_sha256])
    launcher.write_text(f'#!/bin/sh\nexec {command} "$@"\n')
    launcher.chmod(0o500)
    return assets, template, launcher


def snapshot(directory):
    """Capture file modes and SHA-256 digests under ``directory``, excluding ``.git``."""
    files = {}
    for path in directory.rglob("*"):
        if ".git" not in path.parts:
            content = path.read_bytes() if path.is_file() and not path.is_symlink() else b""
            files[str(path.relative_to(directory))] = (path.lstat().st_mode, hashlib.sha256(content).hexdigest())
    return files


def exercise(action, python, scratch, binary, kb, policy):
    """Run Action and pre-commit hook checks against passing, failing, and incomplete inputs."""
    runner = scratch / "runner"
    source = scratch / "source tree"
    runner.mkdir()
    source.mkdir()
    (source / ".env").write_text("QLENS_KB=/invalid\nQLENS_KB_TRUST=signed\n")
    cases = [("pass", ROOT / "examples/migration/manifest.py", 0),
             ("violation", ROOT / "examples/legacy/manifest.py", 1),
             ("incomplete", None, 2)]
    manifest = (ROOT / ".pre-commit-hooks.yaml").read_text()
    entry, = re.findall(r"^  entry: (\S+)$", manifest, re.MULTILINE)
    files, = re.findall(r"^  files: '(.*)'$", manifest, re.MULTILINE)
    require("language: script" in manifest and "pass_filenames: false" not in manifest,
            "Hook must receive staged paths")
    env = {"HOME": str(scratch), "PATH": f"{binary.parent}{os.pathsep}{os.environ['PATH']}",
           "QLENS_KB": str(kb), "QLENS_KB_TRUST": policy["KB_TRUST"],
           "QLENS_KB_SHA256": "sha256:" + policy["KB_SHA256"]}

    def git(*args):
        """Run a Git command inside ``source`` using the isolated test environment."""
        return subprocess.check_output(["git", "-C", source, *args], env=env)

    def hook(expected, **override):
        """Execute the staged pre-commit hook and assert its exit code and clean stdout."""
        paths = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split(b"\0")
        selected = [os.fsdecode(p) for p in paths if re.search(files, os.fsdecode(p))]
        result = subprocess.run([ROOT / entry, *selected], cwd=source, env=env | override,
                                capture_output=True, text=True)
        require(result.returncode == expected and not result.stdout,
                f"Hook exit {result.returncode}, expected {expected}: {result.stderr}")
        return result.stderr

    git("init", "-q")
    hook(0, QLENS_KB_SHA256="invalid")
    target = source / "-staged source.py"
    for name, example, code in cases:
        target.write_bytes(example.read_bytes() if example else b"def incomplete(")
        git("add", "--", target.name)
        target.chmod(0o400)
        before = snapshot(source)
        for threshold in ("", "disallowed"):
            result, outputs = run_step(action, source, runner, target=target.name,
                                       threshold=threshold, python=python)
            expected = code if threshold else 0
            require(result.returncode == expected, f"{name}: exit {result.returncode} {result.stderr}")
            output, = outputs.splitlines()
            require(output.startswith("report="), "Invalid Action report output key")
            path = Path(output.removeprefix("report="))
            require(path.is_absolute() and path.resolve().is_relative_to(runner)
                    and path.is_file() and not path.is_symlink(), "Invalid Action report")
            subprocess.run([binary, "validate", "--in", path], cwd=runner, env=env, check=True,
                           capture_output=True)
            gate = subprocess.run([binary, "gate", "--in", path, "--fail-on", "disallowed"],
                                  cwd=runner, env=env, capture_output=True)
            require(gate.returncode == code, f"Incorrect report gate: {gate.stderr!r}")
        hook(code)
        require(snapshot(source) == before, "Scan modified the checkout")
        target.chmod(0o600)
        print(f"Action and hook: {name}, gate exit {code}")
    target.write_bytes((ROOT / "examples/migration/manifest.py").read_bytes())
    git("add", "--", target.name)
    require("invalid QLENS_KB_TRUST" in hook(64, QLENS_KB_TRUST="invalid"),
            "Unexpected rejection of invalid hook settings")
    hook(3, QLENS_KB_SHA256="sha256:" + "0" * 64)
    for target_name, threshold in (("..", ""), (".", "invalid")):
        result, outputs = run_step(action, source, runner, target=target_name,
                                   threshold=threshold, python=python)
        require(result.returncode != 0 and not outputs, "Invalid input produced a report")


def reject_changes(action, python, scratch, policy, component):
    """Verify tampered release inputs, KB archives, and issuers are rejected without reports."""
    test_policy = action / "release.env"
    original = test_policy.read_text()
    assets = policy["OFFLINE_DIRECTORY"]
    copy = scratch / "tampered"
    copy.mkdir()
    modified = re.sub(r"^OFFLINE_DIRECTORY=.*$", lambda _: f"OFFLINE_DIRECTORY={copy}",
                      original, flags=re.MULTILINE)
    test_policy.write_text(modified)

    def rejected(reason):
        """Assert running the Action step fails with ``reason`` and produces no output."""
        result, outputs = run_step(action, scratch / "source tree", scratch / "runner", python=python)
        require(result.returncode != 0 and not outputs and reason in result.stderr,
                f"Expected rejection ({reason}): {result.stderr}")

    if component:
        scanner = "qlens"
    else:
        scanner = f"qlens-{policy['TAG']}-{policy['TARGET']}.tar.gz"
        rejected("Missing file qlens-verify-release")
        for name in ("qlens-verify-release", "SHA256SUMS", scanner + ".sigstore.json",
                     scanner + ".ml-dsa-87.json", scanner + ".intoto.json"):
            shutil.copyfile(assets / name, copy / name)
    for name in (scanner, "kb.tar"):
        shutil.copyfile(assets / name, copy / name)
        with (copy / name).open("ab") as file:
            file.write(b".")
        rejected("Digest mismatch for " + name)
        shutil.copyfile(assets / name, copy / name)
    if not component:
        test_policy.write_text(modified.replace("ISSUER=" + policy["ISSUER"],
                                                "ISSUER=https://untrusted.invalid"))
        rejected("qlens-verify-release failed")
    test_policy.write_text(original)
    print("Refused modified inputs without a report.")


def rehearse(args, scratch):
    """Assemble an isolated Action layout and exercise release or component checks."""
    action = scratch / "action"
    action.mkdir()
    shutil.copyfile(ROOT / "action/action.yml", action / "action.yml")
    script = scratch / "scripts/release/verify.py"
    script.parent.mkdir(parents=True)
    shutil.copyfile(INSTALLER, script)
    shutil.copyfile(ENVFILE, scratch / "scripts/envfile.py")
    if args.mode == "component":
        print("Development component test only. Signed scanner acquisition is excluded.")
        assets, template, python = setup_component(args, scratch)
        prepare = partial(prepare_component, expected=args.scanner_sha256)
    else:
        assets, template, python = args.directory.resolve(strict=True), args.policy.read_text(), sys.executable
        prepare = verify["prepare"]
    policy_file = action / "release.env"
    if not re.search(r"^OFFLINE_DIRECTORY=", template, re.MULTILINE):
        template += f"\nOFFLINE_DIRECTORY={assets}\n"
    policy_file.write_text(template)
    policy = verify["read_policy"](policy_file)
    require(policy["OFFLINE_DIRECTORY"] == assets, "Conflicting release paths")
    work = scratch / "verified"
    work.mkdir()
    binary, kb = prepare(policy, work, assets)
    verify["verify_kb"](policy, binary, kb)
    exercise(action, python, scratch, binary, kb, policy)
    reject_changes(action, python, scratch, policy, args.mode == "component")


def main():
    """Parse rehearsal mode arguments and run inside a temporary directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(required=True, dest="mode")
    release = modes.add_parser("release", help="Run the unchanged installer against offline assets")
    release.add_argument("--policy", type=Path, required=True)
    release.add_argument("--directory", type=Path, required=True)
    component = modes.add_parser("component", help="Local build test excluding scanner release verification")
    for name in ("scanner", "kb"):
        component.add_argument(f"--{name}", type=Path, required=True)
        component.add_argument(f"--{name}-sha256", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        rehearse(args, Path(temp).resolve())


if __name__ == "__main__":
    if sys.argv[1:2] == ["_component"]:
        component_launcher()
    else:
        main()
