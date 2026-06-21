#!/usr/bin/env python3
"""QLens / Development / Run a Compose builder and manage its checkout's Cargo caches."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)
from envfile import read_env

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = read_env(Path(__file__).with_suffix(".env"))
MOUNTS = dict(pair.split(":") for pair in SETTINGS["CACHE_MOUNTS"].split())
OWNER = "com.kaoticon.qlens.worktree"
COMPOSE = "com.docker.compose."


def digest(value):
    """Return the SHA-256 hex digest of the canonical JSON encoding of ``value``."""
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def project(key):
    """Derive the deterministic Compose project name for build ``key``."""
    return SETTINGS["PROJECT_PREFIX"] + "-" + digest(key)[:32]


def file_hash(path):
    """Return the SHA-256 hex digest of a regular, non-symlink file."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file at {path}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checkout(repo):
    """Return canonical identity metadata for the Git checkout root ``repo``."""
    root, admin = subprocess.check_output(
        ["git", "-C", repo, "rev-parse", "--show-toplevel", "--absolute-git-dir"],
        text=True).splitlines()
    if repo != Path(root).resolve():
        raise ValueError(f"Expected checkout root at {repo}")
    return dict(checkout=str(repo), git=admin, inode=repo.stat().st_ino)


def build_key(repo, purpose, image, dependencies):
    """Build the cache-isolation key for ``repo``, ``purpose``, ``image`` and ``dependencies``."""
    if image is not None and not re.fullmatch("sha256:[a-f0-9]{64}", image):
        raise ValueError("Specify a full local image ID")
    files = ["docker-compose.yml"]
    if image is None:
        files.extend(SETTINGS["TOOLCHAIN_INPUTS"].split())
    inputs = {name: file_hash(repo / name) for name in files}
    return dict(purpose=purpose, platform=os.getenv("DOCKER_DEFAULT_PLATFORM"), image=image,
                inputs=digest([inputs, dependencies]), **checkout(repo))


def state_directory():
    """Validate and return the owner-only directory holding worktree registration files."""
    path = Path(os.environ.get("QLENS_WORKTREE_STATE", SETTINGS["QLENS_WORKTREE_STATE"])).expanduser()
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("Use an absolute private state directory")
    if path.exists() and (not path.is_dir() or path.stat().st_uid != os.getuid()
                          or path.stat().st_mode & 0o077):
        raise ValueError(f"Expected a private state directory with mode 0700 at {path}")
    return path


@contextmanager
def locked(entry, create):
    """Hold a non-blocking exclusive advisory lock beside registration file ``entry``."""
    # Keep the inode stable across cleanup. A preview of a cold checkout is read-only.
    path = entry.with_suffix(".lock")
    if create:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    elif not path.exists() and not entry.exists():
        yield
        return
    with os.fdopen(os.open(path, os.O_NOFOLLOW | (os.O_CREAT if create else 0), 0o600), "r") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError(f"Busy builder {entry.stem}") from exc
        yield


def save(entry, record):
    """Atomically write registration ``record`` as JSON to ``entry``."""
    with tempfile.NamedTemporaryFile("w", dir=entry.parent, delete=False) as stream:
        json.dump(record, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, entry)


def read(entry):
    """Read and validate a registration JSON file at ``entry``."""
    if entry.is_symlink() or not entry.is_file():
        raise ValueError(f"Unregistered builder {entry.stem}")
    data = json.loads(entry.read_text())
    if (not isinstance(data, dict) or not isinstance(data.get("key"), dict)
            or data.get("project") != entry.stem or project(data["key"]) != entry.stem
            or not re.fullmatch("[a-f0-9]{32}", str(data.get("owner")))
            or not re.fullmatch("sha256:[a-f0-9]{64}", str(data.get("image")))):
        raise ValueError(f"Invalid registration {entry}")
    return data


class Docker:
    """Thin client wrapper for inspecting and managing isolated Compose resources."""

    def __init__(self):
        """Resolve the active Docker endpoint, command timeout, and daemon identity."""
        key = "QLENS_DOCKER_TIMEOUT_SECONDS"
        self.timeout = int(os.getenv(key, SETTINGS[key]))
        if self.timeout <= 0:
            raise ValueError(f"Expected a positive {key}")
        self.cmd = ["docker"]
        if os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT"):
            self.cmd += ["--host", os.environ["DOCKER_HOST"]]
        else:
            self.cmd += ["--context", self.output("context", "show")]
        self.daemon = self.identity()

    def output(self, *args):
        """Run a Docker CLI command with the configured timeout and return stripped stdout."""
        return subprocess.check_output([*self.cmd, *args], text=True, timeout=self.timeout).strip()

    def identity(self):
        """Return the current Docker daemon's unique ID."""
        daemon = self.output("info", "--format", "{{.ID}}")
        if not daemon:
            raise ValueError("Missing Docker daemon ID")
        return daemon

    def check_host(self, record):
        """Verify the connected Docker daemon matches the daemon stored in ``record``."""
        if record["daemon"] != self.daemon or self.identity() != self.daemon:
            raise ValueError(f"Wrong Docker host for {record['project']}")

    def present(self, image):
        """Return whether the exact local image ID ``image`` exists on the daemon."""
        command = [*self.cmd, "image", "inspect", "--format", "{{.Id}}", image]
        result = subprocess.run(command, capture_output=True, text=True, timeout=self.timeout)
        if result.returncode and "No such image:" in result.stderr:
            return False
        result.check_returncode()
        if result.stdout.strip() != image:
            raise ValueError("Docker returned an unexpected image ID")
        return True

    def resources(self, kind):
        """Return a mapping of Docker resource names to their Compose project label."""
        template = '{{.Name}} {{.Label "com.docker.compose.project"}}'
        return dict(line.partition(" ")[::2] for line in self.output(kind, "ls", "--format", template).splitlines())

    def inventory(self, state):
        """Collect registered builders and matching Compose projects, volumes, and networks."""
        records = [read(path) for path in sorted(state.glob("*.json"))]
        volumes = self.resources("volume")
        names = {r["project"] for r in records}
        names.update(name for key, name in volumes.items() if name and key.endswith("_cargo-target"))

        def relevant(name):
            """Return whether a Docker resource name belongs to QLens worktree state."""
            return name.startswith("qlens") or name in names

        return dict(daemon=self.daemon, registered=[dict(project=r["project"], daemon=r["daemon"],
                    checkout=r["key"]["checkout"], purpose=r["key"]["purpose"], image=r["image"]) for r in records],
                    projects=[p["Name"] for p in json.loads(self.output("compose", "ls", "-a", "--format", "json"))
                              if relevant(p["Name"])],
                    volumes={k: v for k, v in volumes.items() if relevant(v) or relevant(k)},
                    networks={k: v for k, v in self.resources("network").items() if relevant(v) or relevant(k)})

    def owned(self, record):
        """Allow only our labelled local caches and default bridge, unused even by stopped containers."""
        self.check_host(record)
        name = record["project"]
        if self.output("container", "ls", "-aq", "--filter", f"label={COMPOSE}project={name}"):
            raise ValueError(f"Busy project {name}")
        owned = {}
        for kind, allowed in (("volume", MOUNTS), ("network", {"default"})):
            matches = {key: label for key, label in self.resources(kind).items()
                       if label == name or key.startswith(name + "_")}
            if (matches.keys() - {name + "_" + suffix for suffix in allowed}
                    or any(label != name for label in matches.values())):
                raise ValueError(f"Unrelated {kind} for {name}")
            owned[kind] = sorted(matches)
            if not matches:
                continue
            objects = json.loads(self.output(kind, "inspect", *matches))
            if sorted(item["Name"] for item in objects) != owned[kind]:
                raise ValueError(f"Incomplete {kind} inventory for {name}")
            filters = []
            for item in objects:
                key = item["Name"]
                labels = item.get("Labels") or {}
                if (labels.get(OWNER) != record["owner"] or labels.get(COMPOSE + "project") != name
                        or labels.get(COMPOSE + kind) != key.removeprefix(name + "_")
                        or item["Scope"] != "local" or (kind == "volume" and item.get("Options"))
                        or item["Driver"] != ("local" if kind == "volume" else "bridge")):
                    raise ValueError(f"Unverified {kind} {key}")
                if item.get("Containers"):
                    raise ValueError(f"Busy network {key}")
                filters.extend(["--filter", f"{kind}={key}"])
            if self.output("container", "ls", "-aq", *filters):
                raise ValueError(f"Busy or shared {kind} for {name}")
        return owned


def cleanup(docker, repo, entry, apply):
    """Preview or delete verified Docker volumes and networks for a checkout registration."""
    with locked(entry, create=False):
        record = read(entry)
        current = checkout(repo)
        if any(record["key"][name] != value for name, value in current.items()):
            raise ValueError("The registration belongs to another checkout")
        resources = docker.owned(record)
        report = dict(project=entry.stem, daemon=docker.daemon, apply=apply,
                      volumes=resources["volume"][:], networks=resources["network"][:])
        if apply:
            for kind in ("network", "volume"):
                for key in list(resources[kind]):
                    if docker.owned(record) != resources:
                        raise ValueError("Resources changed during cleanup")
                    docker.output(kind, "rm", key)
                    resources[kind].remove(key)
            if any(docker.owned(record).values()):
                raise ValueError("Docker cleanup incomplete")
            entry.unlink()
        return report


def configuration(docker, repo, files, record):
    """Freeze the resolved inputs before launching Compose. Permit no external named resources."""
    base = repo / "docker-compose.yml"
    args = ["compose", "--env-file", os.devnull, "--project-directory", repo, "-p", record["project"]]
    config = [*args, "-f", base]
    for file in files:
        # Compose consumes a generated stdin overlay once, while resolving the model.
        path = file if file == Path("-") else file.resolve(strict=True)
        if path != base:
            config += ["-f", path]
    model = json.loads(docker.output(*config, "config", "--format", "json"))
    name = record["project"]
    if (model["name"] != name or set(model["services"]) != {"builder"}
            or model.keys() - {"name", "services", "volumes", "networks"}
            or model["volumes"].keys() != MOUNTS.keys() or model.get("networks", {}).keys() - {"default"}):
        raise ValueError("Unexpected Compose project resources")
    for group in ("volumes", "networks"):
        for key, resource in model.get(group, {}).items():
            if resource != {"name": name + "_" + key} and not (
                    group == "networks" and resource == {"name": name + "_" + key, "ipam": {}}):
                raise ValueError(f"Refusing external or customized {group} entry {key}")
            resource["labels"] = {OWNER: record["owner"]}
    service = model["services"]["builder"]
    if (service.get("network_mode", "none") != "none" or service.get("volumes_from")
            or service.get("container_name") or service.get("privileged")
            or service.get("platform") not in {None, record["key"]["platform"]}):
        raise ValueError("Non-isolated builder")
    mounts = service["volumes"]
    workspace = [m for m in mounts if m["target"] == "/workspace"]
    if (len(workspace) != 1 or workspace[0]["source"] != str(repo) or not workspace[0].get("read_only")
            or any(m["type"] not in {"volume", "bind"} for m in mounts)
            or sorted((m["source"], m["target"]) for m in mounts if m["type"] == "volume")
            != sorted(MOUNTS.items())):
        raise ValueError("Unexpected workspace or Cargo mounts")
    if service.get("image", record["image"]) != record["image"]:
        raise ValueError("Unexpected builder image")
    service.pop("build", None)
    return args, model


def launch(docker, repo, record, command, args, model):
    """Run ``command`` inside the verified Compose builder using a frozen JSON config."""
    model["services"]["builder"].update(image=record["image"], pull_policy="never")
    # A second Compose parse must preserve literal dollars in paths and values.
    with tempfile.NamedTemporaryFile("w", suffix=".json") as config:
        config.write(json.dumps(model).replace("$", "$$"))
        config.flush()
        docker.owned(record)
        subprocess.run([*docker.cmd, *args, "-f", config.name, "run", "--rm", *command],
                       cwd=repo, check=True)


def execute(args, repo, image, dependencies):
    """Resolve the project registration and perform project, preview, build, or run actions."""
    key = build_key(repo, args.purpose, image, dependencies)
    name = project(key)
    if args.action == "project":
        return name
    command = run_options(args) if args.action == "run" else None
    docker = Docker()
    entry = state_directory() / (name + ".json")
    preview = args.action == "preview"
    with locked(entry, create=not preview):
        record = (read(entry) if entry.exists() or entry.is_symlink()
                  else dict(key=key, project=name, owner=secrets.token_hex(16), daemon=docker.daemon, image=image))
        if record["key"] != key or (image and record["image"] != image):
            raise ValueError("Mismatched project inputs")
        owned = docker.owned(record)
        ready = bool(record["image"] and docker.present(record["image"]))
        if image and not ready:
            raise ValueError(f"Missing local builder {image}")
        compose = configuration(docker, repo, args.file, record)
        if preview:
            cache = "cold" if not owned["volume"] else "partial"
            if len(owned["volume"]) == len(MOUNTS) and ready:
                cache = "reuse"
            return dict(project=name, purpose=args.purpose, cache=cache, volumes=owned["volume"],
                        image=record["image"] if ready else None)
        if not ready or args.action == "build":
            if image:
                raise ValueError("Cannot rebuild a pinned image")
            build = [*docker.cmd, "build", "--quiet", "--target", "builder", "."]
            built = subprocess.check_output(build, cwd=repo, text=True).strip()
            if not re.fullmatch("sha256:[a-f0-9]{64}", built) or not docker.present(built):
                raise ValueError("Expected full local builder ID")
            record["image"] = built
        save(entry, record)
        if args.action == "build":
            return record["image"]
        launch(docker, repo, record, command, *compose)


def run_options(args):
    """Validate and translate ``run`` CLI arguments into Docker Compose run flags."""
    options = ["-T"] if args.no_tty else []
    for flag, value in (("--user", args.user), ("--entrypoint", args.entrypoint), ("-w", args.workdir)):
        if value is not None:
            options.extend([flag, value])
    for flag, values in (("-e", args.env), ("--env-from-file", args.env_from_file), ("-v", args.volume)):
        for value in values:
            if flag == "-v":
                parts = value.split(":")
                if (len(parts) not in (2, 3) or not Path(parts[0]).is_absolute() or not Path(parts[0]).exists()
                        or not Path(parts[1]).is_absolute() or ".." in Path(parts[1]).parts
                        or str(Path(parts[1])) in {"/workspace", *MOUNTS.values()}
                        or len(parts) == 3 and parts[2] not in {"ro", "rw"}):
                    raise ValueError(f"Expected an absolute host bind mount, got {value}")
            options.extend([flag, value])
    return [*options, args.service, *args.command]


def local_inputs(repo, image):
    """Verify ``repo`` matches this checkout root and return local build inputs."""
    if repo != ROOT:
        raise ValueError("Use this checkout's builder script")
    return image, {}


def main(inputs=local_inputs):
    """Parse CLI arguments and dispatch worktree builder commands."""
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--repo", type=Path, default=Path.cwd())
    cli.add_argument("--purpose", default=SETTINGS["PURPOSE"])
    cli.add_argument("--image", help="use this full local image ID instead of building")
    cli.add_argument("-f", "--file", type=Path, action="append", default=[], help="additional Compose file")
    commands = cli.add_subparsers(dest="action", required=True)
    for action in ("inventory", "project", "preview"):
        commands.add_parser(action)
    clean = commands.add_parser("cleanup", allow_abbrev=False)
    clean.add_argument("name")
    clean.add_argument("--apply", action="store_true")
    commands.add_parser("build").add_argument("service", choices=["builder"])
    run = commands.add_parser("run", allow_abbrev=False)
    run.add_argument("--rm", action="store_true", required=True)
    run.add_argument("-T", "--no-tty", action="store_true")
    run.add_argument("-u", "--user")
    run.add_argument("--entrypoint")
    run.add_argument("-w", "--workdir")
    for flags in (("-e", "--env"), ("-v", "--volume"), ("--env-from-file",)):
        run.add_argument(*flags, action="append", default=[])
    run.add_argument("service", choices=["builder"])
    run.add_argument("command", nargs=argparse.REMAINDER)
    args = cli.parse_args()
    try:
        repo = args.repo.resolve(strict=True)
        if args.action == "inventory":
            result = Docker().inventory(state_directory())
        elif args.action == "cleanup":
            if not re.fullmatch(re.escape(SETTINGS["PROJECT_PREFIX"]) + "-[a-f0-9]{32}", args.name):
                raise ValueError("Provide an exact registered project name")
            result = cleanup(Docker(), repo, state_directory() / (args.name + ".json"), args.apply)
        else:
            result = execute(args, repo, *inputs(repo, args.image))
        if result is not None:
            print(result if isinstance(result, str) else json.dumps(result, indent=2, sort_keys=True))
    except subprocess.CalledProcessError as err:
        if err.stderr:
            print(err.stderr, file=sys.stderr)
        sys.exit(err.returncode)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as err:
        cli.error(str(err))


if __name__ == "__main__":
    main()
