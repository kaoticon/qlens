"""Compare a file with a legacy checksum published by a data provider."""

import hashlib
import sys
from pathlib import Path


def checksum(path: Path) -> str:
    return hashlib.sha1(path.read_bytes()).hexdigest()


if __name__ == "__main__":
    print(checksum(Path(sys.argv[1])))
