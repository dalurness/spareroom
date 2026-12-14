"""Reference converter for a Bitwarden personal CSV login export."""
import argparse
import csv
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from uuid import uuid4

FORMAT = "spareroom-vault"
MAX_BYTES = 2 * 1024 * 1024
MAX_ENTRIES = 4096
HEADER = "folder favorite type name notes fields reprompt login_uri login_username login_password login_totp".split()


def convert(raw, created):
    if len(raw) > MAX_BYTES:
        raise ValueError("Export exceeds 2 MiB")
    content = raw.decode("utf-8-sig")
    if content.lstrip().startswith("{"):
        try:
            encrypted = json.loads(content).get("encrypted") is True
        except (ValueError, AttributeError):
            encrypted = False
        if encrypted:
            raise ValueError("Encrypted export requires Bitwarden and its original recovery secret")
        raise ValueError("Expected a Bitwarden personal CSV export")
    rows = csv.reader(io.StringIO(content, newline=""), strict=True)
    if next(rows, None) != HEADER:
        raise ValueError("Expected a Bitwarden personal CSV header")
    items = []
    for row in rows:
        if len(row) != len(HEADER):
            raise ValueError("Malformed CSV record")
        data = dict(zip(HEADER, row, strict=True))
        if data["type"] != "login":
            continue
        entry = {key: data[field] for key, field in (
            ("name", "name"), ("username", "login_username"), ("password", "login_password")
        )}
        if not entry["name"] or any(len(value.encode("utf-8")) > 8192 for value in entry.values()):
            raise ValueError("Missing name or oversized login field")
        items.append(entry)
        if len(items) > MAX_ENTRIES:
            raise ValueError("Export exceeds 4,096 logins")
    if not items:
        raise ValueError("Export has no login entries")
    result = json.dumps({"format":FORMAT,"version":1,"created":created,
                         "entries":items},ensure_ascii=False,separators=(",",":")).encode("utf-8")
    if len(result) > MAX_BYTES:
        raise ValueError("Converted export exceeds 2 MiB")
    return result


def overlaps(first, second):
    return first.is_relative_to(second) or second.is_relative_to(first)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(source_file, backup_source, staging):
    source_file, backup_source, staging = (p.resolve(strict=True)
                                          for p in (source_file, backup_source, staging))
    if overlaps(backup_source, staging) or source_file.is_relative_to(backup_source):
        raise ValueError("Keep the CSV and staging outside the mounted backup source")
    if not stat.S_ISREG(source_file.stat().st_mode):
        raise ValueError("Expected a regular input file")
    if backup_source.stat().st_dev != staging.stat().st_dev:
        raise ValueError("Staging and backup source must be on the same filesystem")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    with source_file.open("rb") as input_file:
        payload = convert(input_file.read(MAX_BYTES + 1), now.isoformat().replace("+00:00","Z"))
    version = backup_source / ("vault-" + now.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex)
    with tempfile.TemporaryDirectory(prefix=".vault-", dir=staging) as temp:
        pending = Path(temp) / "complete"
        pending.mkdir(mode=0o700)
        fd = os.open(pending / "vault.srvault.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        sync_dir(pending)
        pending.rename(version)
        sync_dir(backup_source)
        sync_dir(Path(temp))
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("backup_source", type=Path)
    parser.add_argument("staging", type=Path)
    args = parser.parse_args()
    try:
        print(publish(args.csv, args.backup_source, args.staging).name)
    except ValueError as error:
        # Parsing errors emitted by libraries can contain private data.
        print(str(error) if type(error) is ValueError else "Invalid CSV encoding", file=sys.stderr)
        return 1
    except (OSError, csv.Error):
        print("Could not read the CSV or publish the export atomically", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
