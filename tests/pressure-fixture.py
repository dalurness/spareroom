"""Build a deterministic, bounded, chunk-distinct synthetic file."""
import argparse
import hashlib
from pathlib import Path


def chunk_count(value):
    if value not in {str(n) for n in range(17, 66, 3)}:
        raise argparse.ArgumentTypeError("chunk count must be one of 17, 20, ..., 65")
    return int(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("chunks", type=chunk_count, nargs="?", default=17)
    args = parser.parse_args()
    digest = hashlib.sha256()
    zeros = bytes(4 * 1024 * 1024 - 1)
    with args.path.open("xb") as file:
        for marker in range(1, args.chunks + 1):
            prefix = bytes((marker,))
            file.write(prefix)
            file.write(zeros)
            digest.update(prefix)
            digest.update(zeros)
    print(digest.hexdigest())


if __name__ == "__main__":
    main()
