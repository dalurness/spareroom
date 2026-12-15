import contextlib
import hashlib
import io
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

    def test_cannot_reuse_one_evidence_file(self):
        with self.assertRaisesRegex(ValueError, "separate evidence"):
            rehearsal_evidence.verify(self.baseline, self.c, self.c)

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
