"""Check the two selected synthetic browser downloads against an off-source baseline."""
import argparse
import hashlib
from pathlib import Path
import re
import stat

_ENTRY = re.compile(rb"([0-9a-f]{64})  ([a-z0-9_-]{1,32}\.[a-z0-9]{1,8})\n")


def verify(manifest, downloads):
    with manifest.open("rb") as stream:
        data = stream.read(513)
    entries = _ENTRY.findall(data)
    if (len(data) > 512 or len(entries) != 2
            or b"".join(digest + b"  " + name + b"\n" for digest, name in entries) != data):
        raise ValueError("expected exactly two sha256sum manifest lines with plain fixture names")
    expected = {name.decode("ascii"): digest.decode("ascii") for digest, name in entries}
    if len(expected) != 2:
        raise ValueError("duplicate filename in the expected manifest")

    if downloads.is_symlink() or {entry.name for entry in downloads.iterdir()} != expected.keys():
        raise ValueError("downloads must be a fresh directory containing only the two selected files")
    for name, digest in expected.items():
        path = downloads / name
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f"{name} is not a regular file")
        computed = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                computed.update(block)
        if computed.hexdigest() != digest:
            raise ValueError(f"{name} does not match the pre-outage SHA-256")
    return len(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("expected_manifest", type=Path)
    parser.add_argument("fresh_download_directory", type=Path)
    args = parser.parse_args()
    try:
        count = verify(args.expected_manifest, args.fresh_download_directory)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Restore evidence not verified: {error}\n")
    print(f"Verified SHA-256 for exactly {count} selected files.")


if __name__ == "__main__":
    main()
