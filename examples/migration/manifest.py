"""Updated feed after the publisher and updater agree on signed SHA-256 entries."""

import hashlib
from pathlib import Path


def verify_download(package: Path, algorithm: str, expected_hex: str) -> None:
    """The caller must authenticate the manifest before passing its fields."""
    if algorithm != "sha256":
        raise ValueError("expected a SHA-256 manifest entry")

    actual = hashlib.sha256(package.read_bytes()).hexdigest()
    if actual != expected_hex:
        raise ValueError("download differs from the signed manifest")
