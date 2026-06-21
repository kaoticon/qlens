"""QLens > Build a local scanner image from a pinned Linux executable."""

import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    """Verify the staged scanner ELF binary digest and build ``Dockerfile.scan``."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="trusted Linux scanner")
    parser.add_argument("--sha256", required=True, help="sha256:<64 lowercase hex digits>")
    parser.add_argument("--tag", required=True, help="local Docker image tag")
    args = parser.parse_args()

    if args.binary.is_symlink() or not args.binary.is_file():
        parser.error("--binary must be a regular file and cannot be a symlink")

    dockerfile = Path(__file__).resolve().parents[1] / "Dockerfile.scan"
    with tempfile.TemporaryDirectory(prefix="qlens-runtime-") as context:
        # Verify exactly the bytes sent to Docker, even if the input changes later.
        staged = Path(context) / "qlens"
        shutil.copyfile(args.binary, staged, follow_symlinks=False)
        if staged.is_symlink():
            parser.error("scanner changed to a symlink during staging")
        with staged.open("rb") as scanner:
            if scanner.read(4) != b"\x7fELF":
                parser.error("expected a Linux ELF executable")
            scanner.seek(0)
            if "sha256:" + hashlib.file_digest(scanner, "sha256").hexdigest() != args.sha256:
                parser.error("scanner SHA-256 mismatch")
        subprocess.run(
            ["docker", "build", "--file", dockerfile, "--tag", args.tag, context],
            check=True,
        )


if __name__ == "__main__":
    main()
