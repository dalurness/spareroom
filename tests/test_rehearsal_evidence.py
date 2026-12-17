import contextlib
import hashlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path

import rehearsal_evidence


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def checksum(item, kind="chunks", shard=None, actual=None):
    return f"{actual or item}  /storage/{kind}/{shard or item[:2]}/{item}\n"


class RehearsalEvidenceTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.baseline, self.c, self.d = (root / name for name in ("baseline", "c", "d"))
        self.one, self.two, self.extra = map(digest, ("one", "two", "extra"))
        self.baseline.write_text(f"{self.one}\n{self.two}\n")
        self.c.write_text(checksum(self.one) + checksum(self.two, "metadata"))
        self.d.write_text(checksum(self.two, "metadata") + checksum(self.one))

    def verify(self):
        return rehearsal_evidence.verify(self.baseline, self.c, self.d)

    def test_each_report_can_have_extra_verified_copies(self):
        with self.c.open("a") as out:
            out.write(checksum(self.extra))
        self.assertEqual(self.verify(), (2, [1, 0]))

    def test_disjoint_reports_do_not_prove_two_surviving_copies(self):
        self.c.write_text(checksum(self.one))
        self.d.write_text(checksum(self.two))
        with self.assertRaisesRegex(ValueError, "C: missing .*D: missing"):
            self.verify()

    def test_bad_bytes_wrong_shard_duplicates_and_quarantine_fail(self):
        valid = self.c.read_text()
        for line in (
            checksum(self.one, actual=self.extra),
            checksum(self.one, shard="ff"),
            checksum(self.one),
            checksum(self.extra, kind="quarantine/.tmpRepair"),
        ):
            with self.subTest(line=line):
                self.c.write_text(valid + line)
                with self.assertRaises(ValueError):
                    self.verify()

    def test_inventory_skips_only_reserved_temporaries_and_hashes_live_files(self):
        root = self.baseline.parent / "storage"
        for kind, text in (("chunks", "one"), ("metadata", "two")):
            item = digest(text)
            shard = root / kind / item[:2]
            shard.mkdir(parents=True)
            (shard / item).write_text(text)
            (shard / ".tmpAbC123").write_text("in flight")
            (shard / ".tmp-operator").write_text("not reserved")
        report = subprocess.check_output(
            ["sh", Path(__file__).with_name("rehearsal_inventory.sh"), root], text=True,
        ).replace(str(root), "/storage")
        self.assertNotIn(".tmpAbC123", report)
        self.assertEqual(report.count(".tmp-operator"), 2)
        with self.assertRaisesRegex(ValueError, "non-serving path"):
            rehearsal_evidence.verified_ids(report.splitlines(), "C")
        live = [line for line in report.splitlines() if not line.endswith(".tmp-operator")]
        self.assertEqual(rehearsal_evidence.verified_ids(live, "C"), {self.one, self.two})

    def test_cannot_reuse_one_evidence_file(self):
        with self.assertRaisesRegex(ValueError, "separate evidence"):
            rehearsal_evidence.verify(self.baseline, self.c, self.c)

    def test_return_requires_two_complete_phases_with_separate_files(self):
        c_after = self.c.with_name("c-after")
        d_after = self.d.with_name("d-after")
        c_after.write_text(self.c.read_text())
        d_after.write_text(self.d.read_text() + checksum(self.extra))
        result = rehearsal_evidence.verify_return(self.baseline, self.c, self.d, c_after, d_after)
        self.assertEqual(result, [(2, [0, 0]), (2, [0, 1])])
        d_after.write_text(checksum(self.one))
        with self.assertRaisesRegex(ValueError, "After return: D: missing"):
            rehearsal_evidence.verify_return(self.baseline, self.c, self.d, c_after, d_after)
        d_after.unlink()
        d_after.hardlink_to(self.d)
        with self.assertRaisesRegex(ValueError, "separate evidence files"):
            rehearsal_evidence.verify_return(self.baseline, self.c, self.d, c_after, d_after)

    def test_return_refuses_lost_or_moved_nonbaseline_paths(self):
        c_after = self.c.with_name("c-after")
        d_after = self.d.with_name("d-after")
        c_before = self.c.read_text()
        self.c.write_text(c_before + checksum(self.extra))
        d_after.write_text(self.d.read_text() + checksum(self.extra))
        for report in (c_before, c_before + checksum(self.extra, "metadata")):
            with self.subTest(report=report):
                c_after.write_text(report)
                with self.assertRaisesRegex(ValueError, "After return: C: 1 verified path"):
                    rehearsal_evidence.verify_return(self.baseline, self.c, self.d, c_after, d_after)

    def test_cleanup_reports_require_shared_exclusive_and_no_unexpected_loss(self):
        old = {self.one, self.two}
        kept = {self.two, self.extra}
        unrelated = digest("unrelated")
        before = old | kept | {unrelated}
        after = kept | {unrelated}
        self.assertEqual(rehearsal_evidence.cleanup_delta(old, kept, before, after), (1, 2))
        for invalid, reason in (
            (after | {self.one}, "still present"),
            (after - {unrelated}, "unexpectedly disappeared"),
            (after - {self.two}, "missing retained"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                rehearsal_evidence.cleanup_delta(old, kept, before, invalid)
        with self.assertRaisesRegex(ValueError, "missing pre-expiration"):
            rehearsal_evidence.cleanup_delta(old, kept, before - {self.one}, after)
        with self.assertRaisesRegex(ValueError, "shared and exclusive"):
            rehearsal_evidence.cleanup_delta(kept, kept, before, after)

    def test_cleanup_cannot_reuse_reports_across_hosts_or_phases(self):
        retained = self.baseline.with_name("retained")
        retained.write_text(f"{self.two}\n{self.extra}\n")
        b_after = self.baseline.with_name("b_after")
        c_after = self.baseline.with_name("c_after")
        before = checksum(self.one) + checksum(self.two) + checksum(self.extra)
        after = checksum(self.two) + checksum(self.extra)
        for file, contents in ((self.c, before), (self.d, before), (b_after, after), (c_after, after)):
            file.write_text(contents)
        self.assertEqual(rehearsal_evidence.verify_cleanup(
            self.baseline, retained, self.c, self.d, b_after, c_after), (1, 2))
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(rehearsal_evidence.main(list(map(str, (
                self.baseline, self.c, self.d, "--cleanup", retained, b_after, c_after)))), 0)
        self.assertIn("lost exactly 1 expired-only IDs", stdout.getvalue())
        c_after.unlink()
        c_after.hardlink_to(b_after)
        with self.assertRaisesRegex(ValueError, "separate evidence files"):
            rehearsal_evidence.verify_cleanup(self.baseline, retained, self.c, self.d, b_after, c_after)

    def test_cli_fails_on_invalid_empty_or_duplicate_baseline(self):
        for baseline in ("", "aabb\n", f"{self.one}\n{self.one}\n"):
            with self.subTest(baseline=baseline):
                self.baseline.write_text(baseline)
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    status = rehearsal_evidence.main(list(map(str, (self.baseline, self.c, self.d))))
                self.assertEqual(status, 1)
                self.assertIn("Evidence check failed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
