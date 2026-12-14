"""Build a 68 MiB test file containing 17 distinct deterministic chunks."""
import hashlib
from pathlib import Path
import sys

path = Path(sys.argv[1])
digest = hashlib.sha256()
size = 4 * 1024 * 1024
zeros = bytes(size - 1)
with path.open("xb") as file:
    for marker in range(1, 18):
        prefix = bytes((marker,))
        file.write(prefix)
        file.write(zeros)
        digest.update(prefix)
        digest.update(zeros)
print(digest.hexdigest())
