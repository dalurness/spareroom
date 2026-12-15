import hashlib
from pathlib import Path
import tempfile
import unittest

from rehearsal_restore import verify


class RehearsalRestore(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.downloads = root / "downloads"
        self.downloads.mkdir()
        self.manifest = root / "expected.sha256"
        (self.downloads / "check.txt").write_bytes(b"sample\n")
        (self.downloads / "large.bin").write_bytes(b"a" * (1024 * 1024 + 1))
        self.lines = [
            f"{hashlib.sha256((self.downloads / name).read_bytes()).hexdigest()}  {name}\n"
            for name in ("check.txt", "large.bin")
        ]
        self.manifest.write_text("".join(self.lines), encoding="ascii")

    def test_exact_set_and_bytes(self):
        self.assertEqual(verify(self.manifest, self.downloads), 2)

    def test_incomplete_changed_and_extra_downloads(self):
        path = self.downloads / "check.txt"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "selected files"):
            verify(self.manifest, self.downloads)
        path.write_bytes(b"wrong!\n")
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify(self.manifest, self.downloads)
        path.write_bytes(b"sample\n")
        (self.downloads / "other.txt").touch()
        with self.assertRaisesRegex(ValueError, "selected files"):
            verify(self.manifest, self.downloads)

    def test_no_symlinks_or_directories(self):
        path = self.downloads / "check.txt"
        copy = self.manifest.parent / "elsewhere"
        path.rename(copy)
        path.symlink_to(copy)
        with self.assertRaisesRegex(ValueError, "regular file"):
            verify(self.manifest, self.downloads)
        path.unlink()
        path.mkdir()
        with self.assertRaisesRegex(ValueError, "regular file"):
            verify(self.manifest, self.downloads)

    def test_ambiguous_duplicate_and_unsafe_manifest_entries(self):
        for data in (self.lines[0] * 2, self.lines[0], "".join(self.lines).rstrip(),
                     self.lines[0].replace("check.txt", "../check.txt") + self.lines[1],
                     "".join(self.lines) + "\n", "x" * 513):
            with self.subTest(data=data[:45]):
                self.manifest.write_text(data, encoding="ascii")
                with self.assertRaisesRegex(ValueError, "manifest"):
                    verify(self.manifest, self.downloads)
