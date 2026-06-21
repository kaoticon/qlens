"""QLens / Development / Check project keys and cleanup without a Docker daemon."""
import contextlib
import copy
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

WT = runpy.run_path(str(Path(__file__).with_name("worktree.py")))
IMAGE = "sha256:" + "a" * 64


class SelectionTests(unittest.TestCase):
    """Verify worktree helper edits skip Rust builds while Dockerfile edits trigger them."""

    def test_helper_edits_run_script_checks_without_rust(self):
        """Check ``worktree.*`` edits are exempted from Rust selection while ``Dockerfile`` is not."""
        select = runpy.run_path(str(WT["ROOT"] / ".github/check.py"))["selection"]
        scripts = [Path("scripts") / name for name in ("worktree.py", "worktree.env", "test_worktree.py")]
        with contextlib.chdir(WT["ROOT"]):
            self.assertEqual(select(scripts), set())
            self.assertIsNone(select(scripts + [Path("Dockerfile")]))


class BuilderTests(unittest.TestCase):
    """Verify project hashing, Compose validation, and safe Docker cleanup."""

    def setUp(self):
        """Initialize a temporary checkout and saved registration record."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.repo = self.make_checkout("first")
        self.key = self.identity()
        self.name = WT["project"](self.key)
        self.entry = self.root / f"{self.name}.json"
        self.record = dict(project=self.name, key=self.key, daemon="daemon", image=IMAGE, owner="1" * 32)
        with WT["locked"](self.entry, create=True):
            WT["save"](self.entry, self.record)

    def make_checkout(self, name):
        """Create a minimal Git repository containing the Compose toolchain inputs."""
        repo = self.root / name / "scanner"
        subprocess.run(["git", "init", "-q", repo], check=True)
        for item in ["docker-compose.yml", *WT["SETTINGS"]["TOOLCHAIN_INPUTS"].split()]:
            (repo / item).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(WT["ROOT"] / item, repo / item)
        return repo

    def identity(self, repo=None, purpose="direct", image=None):
        """Compute a ``build_key`` for ``repo`` with default test parameters."""
        return WT["build_key"](repo or self.repo, purpose, image, {})

    def test_only_compatible_builds_share_the_project(self):
        """Varying checkout, purpose, image, or toolchain inputs must produce distinct projects."""
        (self.repo / "main.rs").write_text("fn main() {}")
        self.assertEqual(self.key, self.identity())
        other = self.make_checkout("second")
        self.assertNotEqual(self.name, WT["project"](self.identity(other)))
        self.assertNotEqual(self.name, WT["project"](self.identity(purpose="alt")))
        self.assertNotEqual(self.name, WT["project"](self.identity(image=IMAGE)))
        self.assertRaises(ValueError, self.identity, image="latest")
        (self.repo / "scripts/builder.env").write_text("NEXTEST_VERSION=changed")
        self.assertNotEqual(self.name, WT["project"](self.identity()))

    def test_compose_inputs_reject_external_resources_or_an_overridden_source(self):
        """Reject Compose configs that add external volumes, shared mounts, host networking, or writable repo."""
        volumes = {key: dict(name=self.name + "_" + key) for key in WT["MOUNTS"]}
        mounts = [dict(type="bind", source=str(self.repo), target="/workspace", read_only=True)]
        mounts.extend(dict(type="volume", source=name, target=target) for name, target in WT["MOUNTS"].items())
        builder = dict(build=dict(target="builder"), volumes=mounts)
        model = dict(name=self.name, services=dict(builder=builder), volumes=volumes)
        docker = Mock()
        docker.output.return_value = json.dumps(model)
        _, rendered = WT["configuration"](docker, self.repo, [], self.record)
        for item in rendered["volumes"].values():
            self.assertEqual(item["labels"], {WT["OWNER"]: self.record["owner"]})
        for case in ("external", "renamed", "shared", "host", "writable", "image"):
            with self.subTest(case=case):
                changed = copy.deepcopy(model)
                service = changed["services"]["builder"]
                if case == "external":
                    changed["volumes"]["target"]["external"] = True
                if case == "renamed":
                    changed["volumes"]["target"]["name"] = "another_target"
                if case == "shared":
                    service["volumes_from"] = ["container:other"]
                if case == "host":
                    service["network_mode"] = "host"
                if case == "writable":
                    service["volumes"][0]["read_only"] = False
                if case == "image":
                    service["image"] = "latest"
                docker.output.return_value = json.dumps(changed)
                self.assertRaises(ValueError, WT["configuration"], docker, self.repo, [], self.record)

    def test_cleanup_checks_registration_checkout_and_lock_before_docker(self):
        """Refuse cleanup when locked, bound to another checkout, invalid, or unregistered."""
        docker = Mock()
        with WT["locked"](self.entry, create=True):
            with self.assertRaisesRegex(ValueError, "Busy builder"):
                WT["cleanup"](docker, self.repo, self.entry, True)
        with self.assertRaisesRegex(ValueError, "another checkout"):
            WT["cleanup"](docker, self.make_checkout("second"), self.entry, True)
        WT["save"](self.entry, self.record | dict(key=self.identity(purpose="changed")))
        with self.assertRaisesRegex(ValueError, "Invalid registration"):
            WT["cleanup"](docker, self.repo, self.entry, True)
        self.entry.unlink()
        with self.assertRaisesRegex(ValueError, "Unregistered"):
            WT["cleanup"](docker, self.repo, self.entry, True)
        docker.owned.assert_not_called()

    def docker(self):
        """Construct an in-memory ``Docker`` double modeling owned volumes and networks."""
        # Exercise real label validation and command selection with an in-memory resource list.
        class Host(WT["Docker"]):
            """In-memory fake Docker daemon for exercising ownership checks and removals."""

            def __init__(host):
                """Populate owned volumes, default network, and one unrelated volume."""
                host.daemon = self.record["daemon"]
                host.busy = None
                host.removed = []
                host.objects = {"volume": {}, "network": {}}
                for kind, items in (("volume", WT["MOUNTS"]), ("network", ["default"])):
                    for item in items:
                        labels = {WT["OWNER"]: self.record["owner"], WT["COMPOSE"] + "project": self.name,
                                  WT["COMPOSE"] + kind: item}
                        key = self.name + "_" + item
                        host.objects[kind][key] = dict(Name=key, Labels=labels, Scope="local",
                                                       Driver="local" if kind == "volume" else "bridge")
                host.objects["volume"]["other_target"] = dict(Labels={WT["COMPOSE"] + "project": "other"})

            def identity(host):
                """Return the fake daemon identifier."""
                return host.daemon

            def resources(host, kind):
                """Return name-to-project mappings for fake resources of ``kind``."""
                return {key: obj["Labels"][WT["COMPOSE"] + "project"]
                        for key, obj in host.objects[kind].items()}

            def output(host, kind, op, *args):
                """Handle ``container ls``, ``inspect``, and ``rm`` against in-memory state."""
                if (kind, op) == ("container", "ls"):
                    return "using" if host.busy in args else ""
                if op == "inspect":
                    return json.dumps([host.objects[kind][key] for key in args])
                if op == "rm":
                    key, = args
                    host.removed.append(key)
                    del host.objects[kind][key]
                    return key
                raise AssertionError((kind, op, args))

        return Host()

    def test_preview_then_remove_only_the_listed_resources(self):
        """Confirm preview makes no mutations and apply removes only owned resources."""
        docker = self.docker()
        before = copy.deepcopy(docker.objects)
        preview = WT["cleanup"](docker, self.repo, self.entry, False)
        self.assertEqual(docker.objects, before)
        self.assertEqual(preview["networks"], [self.name + "_default"])
        self.assertEqual(preview["volumes"], sorted(self.name + "_" + item for item in WT["MOUNTS"]))
        self.assertEqual(WT["cleanup"](docker, self.repo, self.entry, True), preview | dict(apply=True))
        self.assertEqual(docker.removed, preview["networks"] + preview["volumes"])
        self.assertEqual(docker.objects["volume"], {"other_target": before["volume"]["other_target"]})
        self.assertFalse(self.entry.exists())

    def test_busy_or_unverified_resources_stop_cleanup_before_first_removal(self):
        """Abort cleanup without removing anything on host, label, mount, or container mismatches."""
        target = self.name + "_target"
        for case in ("daemon", "label", "mount", "container", "network", "extra"):
            with self.subTest(case=case):
                docker = self.docker()
                volume = docker.objects["volume"][target]
                if case == "daemon":
                    docker.daemon = "new"
                if case == "label":
                    volume["Labels"][WT["OWNER"]] = "another"
                if case == "mount":
                    volume["Options"] = {"type": "bind"}
                if case == "container":
                    docker.busy = "volume=" + target
                if case == "network":
                    docker.objects["network"][self.name + "_default"]["Containers"] = {"id": {}}
                if case == "extra":
                    docker.objects["volume"][self.name + "_shared"] = volume
                self.assertRaises(ValueError, WT["cleanup"], docker, self.repo, self.entry, True)
                self.assertEqual(docker.removed, [])
                self.assertTrue(self.entry.exists())

    def test_failed_removal_keeps_registration_and_allows_retry(self):
        """Retain the registration file when volume removal fails so cleanup can be retried."""
        docker = self.docker()
        original = docker.output

        def fail(kind, op, *args):
            """Fail volume removal once while delegating all other operations."""
            if kind == "volume" and op == "rm":
                raise subprocess.CalledProcessError(1, op)
            return original(kind, op, *args)

        with patch.object(docker, "output", side_effect=fail), self.assertRaises(subprocess.CalledProcessError):
            WT["cleanup"](docker, self.repo, self.entry, True)
        self.assertTrue(self.entry.exists())
        self.assertFalse(docker.objects["network"])
        WT["cleanup"](docker, self.repo, self.entry, True)
        self.assertEqual(list(docker.objects["volume"]), ["other_target"])


if __name__ == "__main__":
    unittest.main()
