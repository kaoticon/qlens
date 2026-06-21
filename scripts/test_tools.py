"""QLens / Development / Check Docker staging, CI selection, schemas, and docstrings."""
import ast
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
RUNTIME = runpy.run_path(str(SCRIPTS / "runtime.py"))
CHECK = runpy.run_path(str(ROOT / ".github/check.py"))


class CheckSelectionTests(unittest.TestCase):
    """Verify CI path exemptions and affected-package selection in ``.github/check.py``."""

    def test_non_scanner_paths_are_separate_from_scanner_changes(self):
        """Skip Rust builds for exempted paths and trigger full or targeted runs otherwise."""
        select = CHECK["selection"]
        needs_scripts = CHECK["needs_scripts"]
        changes = [
            Path("scripts/runtime.py"),
            Path("scripts/envfile.py"),
            Path("Dockerfile.scan"),
            Path(".github/check.py"),
            Path(".github/check.env"),
            Path("site/index.html"),
            Path("site/schema/qlg/1.0.schema.json"),
            Path("README.md"),
            Path("docs/runtime.md"),
        ]
        with contextlib.chdir(ROOT):
            self.assertEqual(select(changes), set())
            self.assertIsNone(select(changes + [Path("Cargo.lock")]))
            self.assertIsNone(select(changes + [Path("crates/qlens-core/README.md")]))
            self.assertIn("qlens-scanner-lint", select(changes + [Path("crates/qlens-core/src/lib.rs")]))
        self.assertFalse(needs_scripts([Path("README.md"), Path("docs/runtime.md")]))
        self.assertTrue(needs_scripts([Path("scripts/runtime.py")]))
        self.assertTrue(needs_scripts([]))

    def test_semver_selection_targets_ext_and_core_crates(self):
        """Trigger ``cargo-semver-checks`` only for ``ext`` modules, core crates, or manifests."""
        needs_semver = CHECK["needs_semver"]
        with contextlib.chdir(ROOT):
            self.assertFalse(needs_semver([Path("README.md"), Path("docs/runtime.md")]))
            self.assertFalse(needs_semver([Path("scripts/release/ship.py")]))
            self.assertFalse(needs_semver([Path("crates/qlens-cli/src/main.rs")]))
            self.assertTrue(needs_semver([Path("crates/qlens-kb/src/ext.rs")]))
            self.assertTrue(needs_semver([Path("crates/qlens-frontend-js/src/ext/mod.rs")]))
            self.assertTrue(needs_semver([Path("crates/qlens-core/src/lib.rs")]))
            self.assertTrue(needs_semver([Path("Cargo.toml")]))
            self.assertTrue(needs_semver([]))

    def test_published_schemas_match_crate_sources(self):
        """Confirm ``site/schema/`` matches crate schemas and fails on byte differences."""
        with contextlib.chdir(ROOT):
            CHECK["check_schemas"]()
        with tempfile.TemporaryDirectory() as scratch:
            tmp = Path(scratch)
            site_dir = tmp / "site/schema"
            kb_version = CHECK["kb_schema_version"](ROOT / "crates/qlens-kb/src/bundle.rs")
            shutil.copytree(ROOT / "site/schema", site_dir)
            target = site_dir / "kb" / kb_version / "manifest.schema.json"
            target.write_bytes(target.read_bytes() + b"\n")
            with patch.dict(CHECK["check_schemas"].__globals__, SITE_SCHEMA_DIR=site_dir), \
                 contextlib.chdir(ROOT), self.assertRaisesRegex(ValueError, "differs from"):
                CHECK["check_schemas"]()
            target.unlink()
            with patch.dict(CHECK["check_schemas"].__globals__, SITE_SCHEMA_DIR=site_dir), \
                 contextlib.chdir(ROOT), self.assertRaisesRegex(ValueError, "Missing published"):
                CHECK["check_schemas"]()
            shutil.copy2(ROOT / "site/schema/kb" / kb_version / "manifest.schema.json", target)
            ext_target = site_dir / "qlg/extensions/trust.schema.json"
            ext_target.write_bytes(ext_target.read_bytes() + b"\n")
            with patch.dict(CHECK["check_schemas"].__globals__, SITE_SCHEMA_DIR=site_dir), \
                 contextlib.chdir(ROOT), self.assertRaisesRegex(ValueError, "differs from"):
                CHECK["check_schemas"]()
            ext_target.unlink()
            with patch.dict(CHECK["check_schemas"].__globals__, SITE_SCHEMA_DIR=site_dir), \
                 contextlib.chdir(ROOT), self.assertRaisesRegex(ValueError, "Missing published"):
                CHECK["check_schemas"]()


class DocstringTests(unittest.TestCase):
    """Ensure every Python function in ``scripts/`` and ``.github/check.py`` has a docstring."""

    def test_all_script_functions_have_docstrings(self):
        """Walk ASTs of all repository tooling scripts and report any missing docstrings."""
        files = sorted(
            [*SCRIPTS.rglob("*.py"), ROOT / ".github/check.py"]
        )
        missing = []
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not ast.get_docstring(node):
                        missing.append(f"{path.relative_to(ROOT)}:{node.lineno}:{node.name}")
        self.assertEqual(missing, [], f"Functions missing docstrings: {missing}")


class RuntimeTests(unittest.TestCase):
    """Verify ``scripts/runtime.py`` stages only digest-checked ELF bytes."""

    def setUp(self):
        """Create a temporary ELF fixture and compute its SHA-256 pin."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.binary = Path(scratch.name) / "scanner"
        self.binary.write_bytes(b"\x7fELF-test")
        self.pin = "sha256:" + hashlib.sha256(self.binary.read_bytes()).hexdigest()
        (self.binary.parent / "unrelated").touch()

    def build(self):
        """Invoke ``runtime.main`` with the temporary fixture arguments."""
        with patch.object(sys, "argv", ["runtime", "--tag", "scanner:test",
                                        "--binary", str(self.binary), "--sha256", self.pin]):
            RUNTIME["main"]()

    def test_only_checked_bytes_reach_docker(self):
        """Confirm Docker receives a temporary context containing only the verified binary."""
        def inspect(command, *, check):
            """Assert the staged build context contains only the expected ``qlens`` bytes."""
            self.assertTrue(check)
            self.assertEqual(command[:2], ["docker", "build"])
            self.assertEqual(command[3], SCRIPTS.parent / "Dockerfile.scan")
            context = Path(command[-1])
            self.assertEqual(list(context.iterdir()), [context / "qlens"])
            self.assertEqual((context / "qlens").read_bytes(), self.binary.read_bytes())

        with patch("subprocess.run", side_effect=inspect) as docker:
            self.build()
            docker.assert_called_once()
            self.assertFalse(Path(docker.call_args.args[0][-1]).exists())

    def test_reject_changed_or_linked_executables_before_docker(self):
        """Refuse tampered binaries and symlinks before invoking Docker."""
        link = self.binary.with_name("link")
        link.symlink_to(self.binary)
        with patch("subprocess.run") as docker, contextlib.redirect_stderr(io.StringIO()):
            self.binary.write_bytes(b"\x7fELF-replaced")
            with self.assertRaises(SystemExit):
                self.build()
            self.binary.write_bytes(b"\x7fELF-test")
            self.binary = link
            with self.assertRaises(SystemExit):
                self.build()
            docker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
