import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/image-review-inventory.sh"
IMAGE = "sha256:" + "a" * 64


class ImageReviewInventory(unittest.TestCase):
    def test_uses_script_checkout_even_from_packaging_output(self):
        with tempfile.TemporaryDirectory() as path:
            output = Path(path)
            docker = output / "docker"
            docker.write_text(
                "#!/bin/sh\n"
                'test "$*" = "run --rm -i --pull never --network none --read-only --cap-drop ALL '
                '--security-opt no-new-privileges --entrypoint /bin/sh ' + IMAGE + ' -s" || exit 2\n'
                'grep -q "dpkg-query" || exit 3\n'
                'echo "synthetic runtime marker"\n', encoding="ascii")
            docker.chmod(0o755)
            report = subprocess.run(
                ["bash", str(SCRIPT), IMAGE], cwd=output, text=True, capture_output=True,
                env={**os.environ, "PATH": f"{output}:{os.environ['PATH']}"}, check=True).stdout
            commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
            locked = subprocess.check_output(["git", "show", f"{commit}:Cargo.lock"], cwd=ROOT)
            self.assertIn(f"commit={commit}\n", report)
            self.assertIn(f"image_id={IMAGE}\n", report)
            self.assertIn(f"input_sha256={hashlib.sha256(locked).hexdigest()}  Cargo.lock\n", report)
            self.assertIn("synthetic runtime marker", report)
