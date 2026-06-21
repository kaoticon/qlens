"""QLens / Release / Offline refusal and KB policy checks for the current Action."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

import rehearse
import verify


class Action(unittest.TestCase):
    """Unit tests covering Action policy verification, KB trust, and exit codes."""

    def setUp(self):
        """Create temporary checkout, runner, and component policy fixtures."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "checkout"
        self.source.mkdir()
        self.runner = self.root / "runner"
        self.runner.mkdir()
        self.policy = self.root / "test.env"
        self.pin = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        self.args = types.SimpleNamespace(
            scanner=Path(sys.executable), kb=Path(__file__), kb_sha256=self.pin,
            scanner_sha256=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest())
        _, self.template, _ = rehearse.setup_component(self.args, self.root)
        self.policy.write_text(self.template)

    def test_unconfigured_action_refuses_before_scan(self):
        """Ignore untrusted checkout env files and refuse blank Action release pins."""
        # An untrusted checkout cannot supply the missing settings.
        (self.source / "release.env").write_text(self.template)
        (self.source / ".env").write_text(self.template)
        with tempfile.TemporaryDirectory() as temp:
            action = Path(temp) / "action"
            action.mkdir()
            script = action.parent / "scripts/release/verify.py"
            script.parent.mkdir(parents=True)
            script.write_bytes(rehearse.INSTALLER.read_bytes())
            (action.parent / "scripts/envfile.py").write_bytes(rehearse.ENVFILE.read_bytes())
            (action / "action.yml").write_bytes((rehearse.ROOT / "action/action.yml").read_bytes())
            (action / "release.env").write_text("KB_SHA256=\n")
            result, outputs = rehearse.run_step(action, self.source, self.runner)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Missing or invalid release pin", result.stderr)
        self.assertEqual(outputs, "")

    def test_policy_requires_exact_mode_and_raw_archive_pin(self):
        """Accept only exact trust modes, unique keys, and raw lowercase SHA-256 digests."""
        for trust in ("signed", "pinned"):
            self.policy.write_text(self.template.replace("KB_TRUST=pinned", "KB_TRUST=" + trust))
            self.assertEqual(verify.read_policy(self.policy)["KB_TRUST"], trust)
        for replacement in ("", "KB_TRUST=", "KB_TRUST=unsigned", "KB_TRUST=PINNED",
                            "KB_TRUST=pinned\nKB_TRUST=signed", "KB_TRUST=pinned\nHELPER=local"):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                self.policy.write_text(self.template.replace("KB_TRUST=pinned", replacement))
                verify.read_policy(self.policy)
        for pin in ("", self.pin.upper(), self.pin[:-1], "sha256:" + self.pin):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                self.policy.write_text(self.template.replace(self.pin, pin))
                verify.read_policy(self.policy)

    def test_verification_and_scan_use_identical_pin_and_mode(self):
        """Pass the same policy trust mode and digest to ``kb verify`` and ``scan``."""
        for trust, signed in (("signed", True), ("pinned", False), ("pinned", True)):
            with self.subTest(trust=trust, signed=signed):
                policy = {**verify.read_policy(self.policy), "KB_TRUST": trust}
                binary, kb = self.root / "qlens", self.root / "kb.tar"
                pin = "sha256:" + self.pin
                archive = {"signed": signed, "actual_sha256": pin, "expected_sha256": pin}
                evidence = {"deployment": {"archives": [archive], "trust": trust}}
                outputs = self.runner / "outputs"
                outputs.write_text("")
                env = {"SCAN_PATH": ".", "GITHUB_WORKSPACE": str(self.source),
                       "GITHUB_OUTPUT": str(outputs), "RUNNER_TEMP": str(self.runner),
                       "QLENS_KB_TRUST": "untrusted", "QLENS_KB_SHA256": "untrusted"}

                def run(cmd, **options):
                    """Simulate ``qlens`` subprocess execution with an isolated ``HOME``."""
                    self.assertEqual(list(options["env"]), ["HOME"])
                    if cmd[1] == "scan":
                        cmd[-1].write_text("result")
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(evidence))

                result = io.StringIO()
                with patch.dict("os.environ", env, clear=True), patch.object(sys, "argv", ["verify", "scan"]), \
                     patch("verify.read_policy", return_value=policy), \
                     patch("verify.prepare", return_value=(binary, kb)), \
                     patch("verify.subprocess.run", side_effect=run) as runner, \
                     contextlib.redirect_stdout(result):
                    verify.main()
                self.assertEqual(json.loads(result.getvalue()), {**archive, "trust": trust})
                kb_verify, scan = runner.call_args_list
                flags = ["--kb-trust", trust, "--kb-sha256", pin]
                self.assertEqual(kb_verify.args[0], [binary, "kb", "verify", kb, *flags])
                self.assertEqual(scan.args[0][:-2], [binary, "scan", self.source, "--kb", kb, *flags])

    def test_inconsistent_or_unsigned_result_cannot_satisfy_signed_policy(self):
        """Reject mismatched digests or unsigned archives when signed mode is required."""
        pin = "sha256:" + self.pin
        policy = {**verify.read_policy(self.policy), "KB_TRUST": "signed"}
        for delta in ({"actual_sha256": "other"}, {"expected_sha256": "other"},
                      {"signed": False}, {"signed": "false"}):
            archive = {"expected_sha256": pin, "actual_sha256": pin, "signed": True, **delta}
            evidence = {"deployment": {"archives": [archive], "trust": "signed"}}
            with self.subTest(delta=delta), patch("verify.subprocess.run") as run, \
                 self.assertRaisesRegex(ValueError, "Unexpected KB"):
                run.return_value.stdout = json.dumps(evidence)
                verify.verify_kb(policy, self.root / "qlens", self.root / "kb.tar")

    def test_changed_development_binary_never_runs(self):
        """Reject a development binary whose digest does not match before executing it."""
        self.args.scanner_sha256 = "0" * 64
        with tempfile.TemporaryDirectory() as tmp, patch("subprocess.run") as run:
            with self.assertRaisesRegex(ValueError, "Digest mismatch for qlens"):
                rehearse.setup_component(self.args, Path(tmp))
            run.assert_not_called()

    def test_verifier_failure_stops_before_extraction_for_both_kb_modes(self):
        """Stop before archive extraction or KB fetch when signature verification fails."""
        policy = verify.read_policy(self.policy)
        verifier = self.root / "qlens-verify-release"
        verifier.write_bytes(Path(sys.executable).read_bytes())
        policy["VERIFIER_SHA256"] = self.args.scanner_sha256
        name = f"qlens-{policy['TAG']}-{policy['TARGET']}"
        archive = self.root / (name + ".tar.gz")
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(verifier, arcname=f"{name}/qlens")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        policy["ARCHIVE_SHA256"] = digest
        origin = "https://github.com/" + policy["HOST_REPOSITORY"]
        statement = archive.with_name(archive.name + ".intoto.json")
        statement.write_text(json.dumps({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": archive.name, "digest": {"sha256": digest}}],
            "predicate": {
                "runDetails": {"builder": {"id": policy["BUILDER_ID"]}},
                "buildDefinition": {"resolvedDependencies": [
                    {"uri": origin, "digest": {"gitCommit": policy["COMMIT"]}}
                ]},
            },
        }))
        policy["PROVENANCE_SHA256"] = hashlib.sha256(statement.read_bytes()).hexdigest()
        pq = archive.with_name(archive.name + ".ml-dsa-87.json")
        pq.write_text(json.dumps({"key_id": policy["KEY_ID"], "alg": "ML-DSA-87",
                                  "context": "qlens-release-v1"}))
        archive.with_name(archive.name + ".sigstore.json").write_text("{}")
        (self.root / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")
        for trust in ("signed", "pinned"):
            work = self.root / trust
            work.mkdir()
            with self.subTest(trust=trust), patch("verify.platform.system", return_value="Linux"), \
                 patch("verify.platform.machine", return_value="x86_64"), patch("verify.check_executable"), \
                 patch("verify.subprocess.run", side_effect=subprocess.CalledProcessError(1, [])) as run, \
                 patch("verify.extract_scanner") as extract, patch("verify.urllib.request.build_opener") as web:
                with self.assertRaises(subprocess.CalledProcessError):
                    verify.prepare({**policy, "KB_TRUST": trust}, work, self.root)
                extract.assert_not_called()
                web.assert_not_called()
                run.assert_called_once()
                command, = run.call_args.args
                self.assertTrue(run.call_args.kwargs["check"])
                self.assertEqual(command[0], work / verifier.name)
                self.assertEqual(command[command.index("--issuer") + 1], policy["ISSUER"])
                self.assertEqual(command[command.index("--identity") + 1],
                                 f"{origin}/.github/workflows/{policy['WORKFLOW']}@refs/tags/{policy['TAG']}")
                self.assertEqual(command[command.index("--sha256") + 1], digest)
                self.assertEqual(command[command.index("--pq") + 1], work / pq.name)
                self.assertEqual(command[command.index("--sigstore") + 1], work / (archive.name + ".sigstore.json"))

    def test_action_passes_gate_and_error_exit_codes_unchanged(self):
        """Propagate gate verdicts and scanner error codes without masking exit statuses."""
        policy = verify.read_policy(self.policy)
        binary, kb = self.root / "qlens", self.root / "kb.tar"
        pin = "sha256:" + self.pin
        archive = {"signed": False, "actual_sha256": pin, "expected_sha256": pin}
        evidence = {"deployment": {"archives": [archive], "trust": "pinned"}}
        for code, stderr_text in ((0, "gate: Pass\n"), (1, "gate: Violation\n"),
                                  (2, "gate: Unknown\n"), (3, "qlens: corrupt report\n"),
                                  (64, "qlens: invalid flag\n")):
            with self.subTest(code=code):
                outputs = self.runner / "outputs"
                outputs.write_text("")
                env = {"SCAN_PATH": ".", "GITHUB_WORKSPACE": str(self.source),
                       "GITHUB_OUTPUT": str(outputs), "RUNNER_TEMP": str(self.runner),
                       "FAIL_ON": "disallowed"}

                def run(cmd, **options):
                    """Simulate ``kb verify``, ``scan``, and ``gate`` subprocess outputs."""
                    if cmd[1] == "scan":
                        cmd[-1].write_text("result")
                        return subprocess.CompletedProcess(cmd, 0, stdout="")
                    if cmd[1] == "gate":
                        return subprocess.CompletedProcess(cmd, code, stdout="", stderr=stderr_text)
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(evidence))

                stderr = io.StringIO()
                with patch.dict("os.environ", env, clear=True), patch.object(sys, "argv", ["verify", "scan"]), \
                     patch("verify.read_policy", return_value=policy), \
                     patch("verify.prepare", return_value=(binary, kb)), \
                     patch("verify.subprocess.run", side_effect=run), \
                     contextlib.redirect_stdout(io.StringIO()), \
                     contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as caught:
                        verify.main()
                self.assertEqual(caught.exception.code, code)
                self.assertIn(stderr_text.strip(), stderr.getvalue())
                if code in (3, 64):
                    self.assertIn(f"qlens gate failed (exit {code})", stderr.getvalue())
                else:
                    self.assertNotIn("gate failed", stderr.getvalue())

    def test_scan_staged_passes_runtime_and_usage_errors_unchanged(self):
        """Pass runtime and usage exit codes straight through ``scan-staged`` and stop on error."""
        script = rehearse.ROOT / "scripts/release/scan-staged"
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        shim = bin_dir / "qlens"
        shim.write_text('#!/bin/sh\nprintf "qlens exit %s\\n" "$TEST_EXIT" >&2\nexit "$TEST_EXIT"\n')
        shim.chmod(0o500)
        for code in (0, 1, 2, 3, 64):
            with self.subTest(code=code):
                env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "TEST_EXIT": str(code)}
                result = subprocess.run([script, "target.py"], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stdout, "")
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "TEST_EXIT": "3"}
        result = subprocess.run([script, "a.py", "b.py"], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 3)
        self.assertIn("a.py", result.stderr)
        self.assertNotIn("b.py", result.stderr)

    def test_version_selects_per_tag_policy_and_rejects_traversal(self):
        """Resolve per-tag pin files under ``action/releases/`` and refuse invalid versions."""
        action_dir = self.root / "action"
        releases = action_dir / "releases"
        releases.mkdir(parents=True)
        default_pin = action_dir / "release.env"
        default_pin.write_text(self.template)
        tagged = releases / "0.1.0.env"
        tagged.write_text(self.template)
        self.assertEqual(verify.resolve_policy_path(action_dir, ""), default_pin)
        self.assertEqual(verify.resolve_policy_path(action_dir, "0.1.0"), tagged.resolve())
        for bad in ("../release", "0.1.0/../../x", "v0.1.0", "not-semver"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "Invalid action version"):
                verify.resolve_policy_path(action_dir, bad)
        with self.assertRaisesRegex(ValueError, "Missing release pin file"):
            verify.resolve_policy_path(action_dir, "9.9.9")

    def test_digest_inputs_cross_check_policy_without_overriding(self):
        """Accept matching caller SHA-256 digests and reject mismatches or malformed inputs."""
        policy = verify.read_policy(self.policy)
        matched = verify.apply_digest_pins(policy, {
            "ARCHIVE_SHA256": policy["ARCHIVE_SHA256"],
            "PROVENANCE_SHA256": "",
            "KB_SHA256": policy["KB_SHA256"],
        })
        self.assertEqual(matched["KB_SHA256"], policy["KB_SHA256"])
        with self.assertRaisesRegex(ValueError, "does not match reviewed policy pin"):
            verify.apply_digest_pins(policy, {"KB_SHA256": "0" * 64})
        with self.assertRaisesRegex(ValueError, "Invalid input ARCHIVE_SHA256"):
            verify.apply_digest_pins(policy, {"ARCHIVE_SHA256": "sha256:" + policy["ARCHIVE_SHA256"]})
