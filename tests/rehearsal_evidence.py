#!/usr/bin/env python3
"""Check evidence from two independently collected, disposable worker inventories."""

import argparse
import re
import sys
from pathlib import Path

ID = re.compile(r"[0-9a-f]{64}")
CHECKSUM = re.compile(
    r"([0-9a-f]{64}) [ *](/storage/(?:chunks|metadata)/([0-9a-f]{2})/([0-9a-f]{64}))"
)


def expected_ids(lines):
    result = set()
    for number, line in enumerate(lines, 1):
        item = line.rstrip("\r\n")
        if not ID.fullmatch(item):
            raise ValueError(f"baseline line {number}: expected one full lowercase object ID")
        if item in result:
            raise ValueError(f"baseline line {number}: duplicate object ID")
        result.add(item)
    if not result:
        raise ValueError("baseline is empty")
    return result


def verified_objects(lines, host):
    paths = {}
    for number, line in enumerate(lines, 1):
        match = CHECKSUM.fullmatch(line.rstrip("\r\n"))
        if not match:
            raise ValueError(f"{host} line {number}: invalid checksum or non-serving path")
        digest, path, shard, name = match.groups()
        if shard != name[:2] or digest != name:
            raise ValueError(f"{host} line {number}: digest or shard disagrees with live filename")
        if path in paths:
            raise ValueError(f"{host} line {number}: duplicate path")
        paths[path] = digest
    if not paths:
        raise ValueError(f"{host}: no verified serving files")
    return paths


def verified_ids(lines, host):
    return set(verified_objects(lines, host).values())


def read_report(report, host):
    with report.open(encoding="ascii") as lines:
        return verified_objects(lines, host)


def verify_pair(expected, c_objects, d_objects):
    errors = []
    extras = []
    for host, objects in (("C", c_objects), ("D", d_objects)):
        observed = set(objects.values())
        missing = expected - observed
        if missing:
            example = min(missing)
            errors.append(f"{host}: missing {len(missing)} baseline object(s), including {example}")
        extras.append(len(observed - expected))
    if errors:
        raise ValueError("; ".join(errors))
    return len(expected), extras


def verify(baseline, c_report, d_report):
    if c_report.samefile(d_report):
        raise ValueError("C and D must have separate evidence files")
    with baseline.open(encoding="ascii") as lines:
        expected = expected_ids(lines)
    return verify_pair(expected, read_report(c_report, "C"), read_report(d_report, "D"))

def require_separate(paths):
    for i, path in enumerate(paths):
        if any(path.samefile(previous) for previous in paths[:i]):
            raise ValueError("use separate evidence files for each snapshot, host and phase")


def verify_return(baseline, c_before, d_before, c_after, d_after):
    require_separate((baseline, c_before, d_before, c_after, d_after))
    with baseline.open(encoding="ascii") as lines:
        expected = expected_ids(lines)
    phases = []
    previous = None
    for phase, c_report, d_report in (("Before return", c_before, d_before),
                                      ("After return", c_after, d_after)):
        try:
            current = read_report(c_report, "C"), read_report(d_report, "D")
            phases.append(verify_pair(expected, *current))
            if previous is not None:
                for host, old, new in zip(("C", "D"), previous, current):
                    lost = old.keys() - new.keys()
                    if lost:
                        raise ValueError(
                            f"{host}: {len(lost)} verified path(s) disappeared, including {min(lost)}"
                        )
            previous = current
        except ValueError as error:
            raise ValueError(f"{phase}: {error}") from error
    return phases


def cleanup_delta(old, retained, before, after):
    exclusive = old - retained
    if not exclusive or not old & retained:
        raise ValueError("fixture needs both shared and exclusive object IDs")
    if (old | retained) - before:
        raise ValueError("missing pre-expiration objects")
    if retained - after:
        raise ValueError("missing retained objects after expiration")
    if exclusive & after:
        raise ValueError("exclusive objects still present after expiration")
    if before - after - exclusive:
        raise ValueError("objects outside the expired set unexpectedly disappeared")
    return len(exclusive), len(retained)


def verify_cleanup(old, retained, b_before, c_before, b_after, c_after):
    require_separate((old, retained, b_before, c_before, b_after, c_after))

    def baseline(path):
        with path.open(encoding="ascii") as lines:
            return expected_ids(lines)

    def inventory(path, label):
        with path.open(encoding="ascii") as lines:
            return verified_ids(lines, label)

    old_ids, retained_ids = baseline(old), baseline(retained)
    for host, before, after in (("B", b_before, b_after), ("C", c_before, c_after)):
        try:
            result = cleanup_delta(old_ids, retained_ids,
                                   inventory(before, f"{host} before"),
                                   inventory(after, f"{host} after"))
        except ValueError as error:
            raise ValueError(f"{host}: {error}") from error
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("worker_c", type=Path)
    parser.add_argument("worker_d", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--cleanup", nargs=3, type=Path,
                        metavar=("RETAINED_IDS", "B_AFTER", "C_AFTER"),
                        help="compare old baseline and B/C before reports against retained IDs and B/C after")
    mode.add_argument("--after-return", nargs=2, type=Path, metavar=("C_AFTER", "D_AFTER"),
                      help="require both independent worker inventories before and after the peer returns, without losing any verified path")
    args = parser.parse_args(argv)
    try:
        if args.cleanup:
            retained, b_after, c_after = args.cleanup
            exclusive_count, retained_count = verify_cleanup(
                args.baseline, retained, args.worker_c, args.worker_d, b_after, c_after)
        elif args.after_return:
            phases = verify_return(args.baseline, args.worker_c, args.worker_d, *args.after_return)
        else:
            count, extras = verify(args.baseline, args.worker_c, args.worker_d)
    except (OSError, ValueError) as error:
        print(f"Evidence check failed: {error}", file=sys.stderr)
        return 1
    if args.cleanup:
        print(f"Both workers lost exactly {exclusive_count} expired-only IDs and still verify {retained_count} retained IDs.")
    elif args.after_return:
        for label, (count, extras) in zip(("Before return", "After return"), phases):
            print(f"{label}: both reports verify all {count} baseline IDs. Extra IDs: C={extras[0]}, D={extras[1]}.")
    else:
        print(f"Both reports contain all {count} baseline IDs with matching hashes.")
        print(f"Extra verified IDs: C={extras[0]}, D={extras[1]}.")
    print("This comparison cannot prove host independence, browser recovery, or quorum state.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
