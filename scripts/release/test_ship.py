"""Unit tests for deterministic release packaging, SemVer validation, and provenance helpers."""

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

RELEASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = RELEASE_DIR.parents[1]
SCRIPTS_DIR = ROOT_DIR / "scripts"
for entry in (str(SCRIPTS_DIR), str(RELEASE_DIR)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from envfile import read_env
import ship
import verify


class SemverTests(unittest.TestCase):
    """Verify plain SemVer 2.0 tag parsing, prerelease detection, and baseline selection."""

    def test_accepts_plain_semver_and_rejects_v_prefix_or_malformed(self):
        """Accept valid SemVer 2.0 tags and reject ``v``-prefixed or malformed tags."""
        for valid in ("0.1.0", "1.0.0", "2.1.3-alpha.1", "2.1.3-0.3.7", "1.2.3+build.4"):
            with self.subTest(valid=valid):
                self.assertIsNotNone(ship.parse_semver(valid))
        for invalid in ("v1.0.0", "v0.1.0", "1.0", "01.2.3", "1.0.0-01", "latest", "1.2.3 "):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ship.parse_semver(invalid)

    def test_precedence_prerelease_and_blocking_rules(self):
        """Order tags by SemVer 2.0 precedence and block only at major version ``>= 1``."""
        tags = ["0.1.0", "0.2.0-rc.1", "0.2.0-rc.2", "0.2.0-alpha.10", "0.2.0", "1.0.0-rc.1", "1.0.0"]
        self.assertEqual(ship.previous_semver_tag(tags, current="0.2.0"), "0.2.0-rc.2")
        self.assertEqual(ship.previous_semver_tag(tags, current="1.0.0"), "1.0.0-rc.1")
        self.assertEqual(ship.previous_semver_tag(tags, current="0.1.0"), "")
        self.assertEqual(ship.previous_semver_tag([], current="1.0.0"), "")
        self.assertEqual(ship.previous_semver_tag(tags), "1.0.0")
        self.assertTrue(ship.is_prerelease("1.0.0-rc.1"))
        self.assertFalse(ship.is_prerelease("1.0.0+build.1"))
        self.assertFalse(ship.is_blocking_version("0.9.9"))
        self.assertTrue(ship.is_blocking_version("1.0.0-rc.1"))
        self.assertTrue(ship.is_blocking_version("1.0.0"))

    def test_validate_rejects_tag_mismatch_with_cargo_toml(self):
        """Reject tags that do not match ``Cargo.toml`` workspace version."""
        current = ship.workspace_version()
        with self.assertRaisesRegex(ValueError, "does not match Cargo.toml version"):
            args = type("Args", (), {"tag": "999.0.0", "github_output": None})()
            ship.cmd_validate(args)
        with tempfile.TemporaryDirectory() as scratch:
            out_file = Path(scratch) / "github_output"
            args = type("Args", (), {"tag": current, "github_output": str(out_file)})()
            with patch("ship.list_semver_tags", return_value=[]):
                ship.cmd_validate(args)
            rendered = read_env(out_file)
            self.assertEqual(rendered["tag"], current)
            self.assertEqual(rendered["prev_tag"], "")
            self.assertEqual(rendered["semver_blocking"], "false")


class PackagingAndMetadataTests(unittest.TestCase):
    """Verify deterministic archive packaging, extraction rules, and provenance generation."""

    def test_tar_gz_and_zip_are_deterministic_and_normalized(self):
        """Produce byte-identical normalized archives with mtime 0 and gzip header mtime 0."""
        _, ship_cfg = ship.load_config()
        real_binary = Path(sys.executable).resolve(strict=True)
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            first_tar = root / "first-tar"
            second_tar = root / "second-tar"
            with patch("verify.check_executable"):
                res_a = ship.pack_release(
                    real_binary, "0.1.0", "x86_64-unknown-linux-musl", first_tar, ship_cfg=ship_cfg
                )
                res_b = ship.pack_release(
                    real_binary, "0.1.0", "x86_64-unknown-linux-musl", second_tar, ship_cfg=ship_cfg
                )
            self.assertEqual(res_a["sha256"], res_b["sha256"])
            tar_path = first_tar / res_a["archive"]
            self.assertEqual(tar_path.read_bytes(), (second_tar / res_b["archive"]).read_bytes())

            raw_gz = tar_path.read_bytes()
            gz_mtime = struct.unpack_from("<I", raw_gz, 4)[0]
            gz_flags = raw_gz[3]
            self.assertEqual(gz_mtime, 0)
            self.assertEqual(gz_flags & 0x08, 0, "gzip FNAME flag must be clear")

            with tarfile.open(tar_path, "r:gz") as archive:
                members = archive.getmembers()
                self.assertEqual([m.name for m in members], ["qlens-0.1.0-x86_64-unknown-linux-musl/qlens"])
                entry = members[0]
                self.assertEqual((entry.mtime, entry.uid, entry.gid, entry.uname, entry.gname, entry.mode),
                                 (0, 0, 0, "", "", 0o755))

            first_zip = root / "first-zip"
            second_zip = root / "second-zip"
            zip_a = ship.pack_release(
                real_binary, "0.1.0", "x86_64-pc-windows-msvc", first_zip, ship_cfg=ship_cfg
            )
            zip_b = ship.pack_release(
                real_binary, "0.1.0", "x86_64-pc-windows-msvc", second_zip, ship_cfg=ship_cfg
            )
            self.assertEqual(zip_a["sha256"], zip_b["sha256"])
            zip_path = first_zip / zip_a["archive"]
            self.assertEqual(zip_path.read_bytes(), (second_zip / zip_b["archive"]).read_bytes())
            with zipfile.ZipFile(zip_path) as archive:
                self.assertEqual(archive.namelist(), ["qlens-0.1.0-x86_64-pc-windows-msvc/qlens.exe"])
                info = archive.infolist()[0]
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual((info.external_attr >> 16) & 0o777, 0o755)

    def test_metadata_matches_verify_build_and_checksums(self):
        """Generate ``SHA256SUMS`` and SLSA v1 provenance accepted by ``verify.verify_build``."""
        _, ship_cfg = ship.load_config()
        commit = subprocess.check_output(["git", "-C", str(ROOT_DIR), "rev-parse", "HEAD"], text=True).strip()
        real_binary = Path(sys.executable).resolve(strict=True)
        with tempfile.TemporaryDirectory() as scratch:
            dist = Path(scratch) / "dist"
            packed = ship.pack_release(
                real_binary, "0.1.0", "aarch64-apple-darwin", dist, ship_cfg=ship_cfg
            )
            asset = dist / packed["archive"]
            (dist / "ignored.sigstore.json").write_text("{}", encoding="utf-8")
            result = ship.generate_metadata(
                dist, "kaoticon/qlens", "0.1.0", commit, "ship.yml", "12345", "1", ship_cfg=ship_cfg
            )
            self.assertEqual(result["assets"], [asset.name])

            checksums = (dist / "SHA256SUMS").read_text(encoding="utf-8")
            self.assertEqual(checksums, f"{packed['sha256']}  {asset.name}\n")

            statement_path = dist / f"{asset.name}.intoto.json"
            statement_sha = hashlib.sha256(statement_path.read_bytes()).hexdigest()
            policy = {
                "PROVENANCE_SHA256": statement_sha,
                "ARCHIVE_SHA256": packed["sha256"],
                "BUILDER_ID": "https://github.com/kaoticon/qlens/.github/workflows/ship.yml@refs/tags/0.1.0",
                "COMMIT": commit,
            }
            verify.verify_build(policy, statement_path, asset, "https://github.com/kaoticon/qlens")
            parsed = json.loads(statement_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["predicateType"], "https://slsa.dev/provenance/v1")

    def test_ship_env_and_builder_env_pins_exist(self):
        """Confirm required release and tool configuration keys exist in env files."""
        builder = read_env(SCRIPTS_DIR / "builder.env")
        ship_cfg = read_env(RELEASE_DIR / "ship.env")
        self.assertIn("SEMVER_CHECKS_VERSION", builder)
        self.assertIn("COSIGN_VERSION", builder)
        self.assertEqual(len(builder["COSIGN_SHA256_AMD64"]), 64)
        self.assertEqual(ship_cfg["SOURCE_DATE_EPOCH"], "0")
        self.assertEqual(ship_cfg["PQ_CONTEXT"], "qlens-release-v1")


if __name__ == "__main__":
    unittest.main()
