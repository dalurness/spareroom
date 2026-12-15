import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "load-tested-image.sh"
IMAGE_ID = "sha256:" + "a" * 64


class LoadTestedImageTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.checkout = root / "checkout"
        deploy = self.checkout / "deploy"
        deploy.mkdir(parents=True)
        self.loader = deploy / SCRIPT.name
        shutil.copyfile(SCRIPT, self.loader)

        def git(*args):
            return subprocess.check_output(
                ["git", "-C", self.checkout, *args],
                env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
                text=True,
                stderr=subprocess.PIPE,
            ).strip()

        git("init", "-q")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "test checkout", "--allow-empty")
        self.commit = git("rev-parse", "HEAD")
        self.bundle = root / "artifact bundle"
        self.bundle.mkdir()
        self.archive = self.bundle / f"spareroom-linux-amd64-{self.commit}.tar.gz"
        self.archive.write_bytes(b"synthetic image fixture")
        sha = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        (self.bundle / "SHA256SUMS").write_text(f"{sha}  {self.archive.name}\n")
        self.metadata = self.bundle / "image.txt"
        self.metadata.write_text(
            f"commit={self.commit}\nimage=spareroom:{self.commit}\n"
            f"image_id={IMAGE_ID}\nplatform=linux/amd64\n"
        )

        self.calls = root / "calls"
        self.loaded = root / "loaded"
        fake_docker = root / "docker"
        fake_docker.write_text("""#!/bin/sh
printf '%s\n' "$*" >> "$FIXTURE_CALLS"
case "$*" in
    version*) printf '%s\n' "$FIXTURE_PLATFORM" ;;
    "image inspect"*)
        if [ -f "$FIXTURE_LOADED" ]; then cat "$FIXTURE_LOADED"; else exit 1; fi ;;
    "image load --input "*) printf '%s\n' "$FIXTURE_LOAD_RESULT" > "$FIXTURE_LOADED" ;;
    *) exit 99 ;;
esac
""")
        fake_docker.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{root}:{os.environ['PATH']}",
            "FIXTURE_CALLS": str(self.calls),
            "FIXTURE_LOADED": str(self.loaded),
            "FIXTURE_PLATFORM": "linux/amd64",
            "FIXTURE_LOAD_RESULT": f"{IMAGE_ID} linux/amd64",
        }

    def run_loader(self, commit=None):
        return subprocess.run(
            ["bash", self.loader, self.bundle, commit or self.commit],
            env=self.env, capture_output=True, text=True, timeout=8,
        )

    def test_load_verifies_image_and_reuses_matching_tag(self):
        result = self.run_loader()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"SPAREROOM_IMAGE=spareroom:{self.commit}", result.stdout)
        result = self.run_loader()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls.read_text().count("image load --input"), 1)

    def test_bad_checkout_and_bad_checksum_never_reach_docker(self):
        self.assertIn("Check out", self.run_loader("b" * 40).stderr)
        self.archive.write_bytes(b"damaged")
        self.assertIn("checksum", self.run_loader().stderr)
        self.assertFalse(self.calls.exists())

    def test_invalid_metadata_is_not_evaluated(self):
        self.metadata.write_text(self.metadata.read_text() + "extra=not metadata\n")
        self.assertIn("metadata", self.run_loader().stderr)
        self.assertFalse(self.calls.exists())

    def test_wrong_engine_and_conflicting_tag_never_load(self):
        self.env["FIXTURE_PLATFORM"] = "linux/arm64"
        self.assertIn("x86-64", self.run_loader().stderr)
        self.env["FIXTURE_PLATFORM"] = "linux/amd64"
        self.loaded.write_text(f"sha256:{'b' * 64} linux/amd64\n")
        self.assertIn("Refusing to replace", self.run_loader().stderr)
        self.assertNotIn("image load", self.calls.read_text())

    def test_wrong_loaded_id_fails(self):
        self.env["FIXTURE_LOAD_RESULT"] = f"sha256:{'b' * 64} linux/amd64"
        result = self.run_loader()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Loaded image did not match", result.stderr)
