"""Installer checks requiring no network or production keys."""

import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import verify


class Verification(unittest.TestCase):
    """Unit tests covering verifier, archive, provenance, and policy enforcement."""

    def setUp(self):
        """Create temporary workspace directories and a base test policy."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.work = self.root / "verified"
        self.work.mkdir()
        self.policy = {
            "TIMEOUT_SECONDS": 10, "MAX_BINARY_BYTES": 1024**3, "MAX_ARCHIVE_BYTES": 1024**3,
            "TARGET": "x86_64-unknown-linux-musl", "TAG": "1.0.0",
            "HOST_REPOSITORY": "test/scanner", "WORKFLOW": "ship.yml",
            "VERIFIER_URL": "https://fixture.invalid/verifier",
            "VERIFIER_SHA256": "0" * 64, "ARCHIVE_SHA256": "1" * 64,
        }

    def test_missing_or_replaced_verifier_never_executes_anything(self):
        """Reject missing or digest-mismatched verifiers before spawning subprocesses."""
        with patch("verify.platform.system", return_value="Linux"), \
             patch("verify.platform.machine", return_value="x86_64"), \
             patch("verify.subprocess.run") as run:
            with self.assertRaisesRegex(ValueError, "Missing file"):
                verify.prepare(self.policy, self.work, self.root)
            (self.root / "qlens-verify-release").write_bytes(Path(__file__).read_bytes())
            with self.assertRaisesRegex(ValueError, "Digest mismatch"):
                verify.prepare(self.policy, self.work, self.root)
            run.assert_not_called()

    def test_changed_archive_stops_before_execution_or_extraction(self):
        """Stop before verifier execution or extraction when the archive digest mismatches."""
        from shutil import copyfile
        verifier = self.root / "qlens-verify-release"
        copyfile(sys.executable, verifier)
        self.policy["VERIFIER_SHA256"] = hashlib.sha256(verifier.read_bytes()).hexdigest()
        (self.root / "qlens-1.0.0-x86_64-unknown-linux-musl.tar.gz").write_bytes(b"changed")
        with patch("verify.platform.system", return_value="Linux"), \
             patch("verify.platform.machine", return_value="x86_64"), \
             patch("verify.check_executable") as header, \
             patch("verify.subprocess.run") as run, patch("verify.extract_scanner") as extract:
            with self.assertRaisesRegex(ValueError, "Digest mismatch for qlens-1"):
                verify.prepare(self.policy, self.work, self.root)
            run.assert_not_called()
            extract.assert_not_called()
            header.assert_called_once_with(self.work / "qlens-verify-release")

    def test_non_executable_rejected_for_both_artifacts(self):
        """Reject non-ELF input files in executable format validation."""
        with self.assertRaisesRegex(ValueError, "Unexpected executable"):
            verify.check_executable(Path(__file__))

    def test_provenance_requires_matching_archive_builder_and_commit(self):
        """Reject provenance statements with mismatched builder, commit, or digests."""
        archive = self.root / "app.tar.gz"
        origin = "https://fixture.invalid/owner/project"
        builder = "https://fixture.invalid/runner"
        statement = self.root / "statement"
        body = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": archive.name, "digest": {"sha256": self.policy["ARCHIVE_SHA256"]}}],
            "predicate": {
                "runDetails": {"builder": {"id": builder}},
                "buildDefinition": {"resolvedDependencies": [
                    {"uri": origin, "digest": {"gitCommit": "c" * 40}}
                ]},
            },
        }
        statement.write_text(json.dumps(body))
        self.policy.update(BUILDER_ID=builder, COMMIT="c" * 40,
                           PROVENANCE_SHA256=hashlib.sha256(statement.read_bytes()).hexdigest())
        verify.verify_build(self.policy, statement, archive, origin)
        for field in ("BUILDER_ID", "COMMIT", "ARCHIVE_SHA256", "PROVENANCE_SHA256"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify.verify_build({**self.policy, field: "wrong"}, statement, archive, origin)

    def test_archive_refuses_traversal_links_duplicates_and_extra_members(self):
        """Refuse path traversal, symlinks, duplicate entries, and unexpected tar members."""
        archive = self.root / "input.tar.gz"
        for index, names in enumerate((("../outside",), ("app/qlens", "app/qlens"),
                                      ("other",), ("app/qlens", "extra"), ("link",))):
            with self.subTest(names=names), tarfile.open(archive, "w:gz") as tar:
                for name in names:
                    item = tarfile.TarInfo(name if name != "link" else "app/qlens")
                    if name == "link":
                        item.type = tarfile.SYMTYPE
                        item.linkname = "../outside"
                    else:
                        item.size = 1
                    tar.addfile(item, io.BytesIO(b"x"))
            dest = self.work / str(index)
            with self.assertRaisesRegex(ValueError, "Unexpected archive member"):
                verify.extract_scanner(archive, dest, "app", 16)
            self.assertFalse(dest.exists() and (dest.stat().st_mode & 0o111))
        self.assertFalse((self.root / "outside").exists())

    def test_unconfigured_release_is_disabled(self):
        """Fail closed when release policy pins are blank."""
        path = self.root / "policy"
        path.write_text("HOST_REPOSITORY=\n")
        with self.assertRaisesRegex(ValueError, "Missing or invalid release pin"):
            verify.read_policy(path)

    def test_unsupported_runner_refuses_before_fetch(self):
        """Refuse unsupported OS/architecture runners before downloading assets."""
        with patch("verify.platform.system", return_value="unsupported"), \
             patch("verify.acquire") as fetch:
            with self.assertRaisesRegex(ValueError, "Unsupported runner"):
                verify.prepare(self.policy, self.work)
            fetch.assert_not_called()
