"""Legacy updater reading an authenticated vendor manifest. Scan only."""

import hashlib
from pathlib import Path


def verify_download(package: Path, algorithm: str, expected_hex: str) -> None:
    """Older vendor feeds identify the package by either MD5 or SHA-1."""
    payload = package.read_bytes()
    if algorithm == "md5":
        actual = hashlib.md5(payload).hexdigest()
    elif algorithm == "sha1":
        actual = hashlib.sha1(payload).hexdigest()
    else:
        raise ValueError("unsupported manifest digest")

    if actual != expected_hex:
        raise ValueError("download differs from the signed manifest")
