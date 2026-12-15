import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("wait-source-health.sh")


class SourceHealthTest(unittest.TestCase):
    def run_probe(self, responses, port="18100", expected="ok"):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            attempts = root / "attempts"
            status = root / "responses"
            status.write_text("\n".join(map(str, responses)) + "\n")
            curl = root / "curl"
            curl.write_text("""#!/bin/sh
printf '%s\n' "$*" >> "$HEALTH_ATTEMPTS"
attempt=$(wc -l < "$HEALTH_ATTEMPTS")
reply=$(sed -n "${attempt}p" "$HEALTH_RESPONSES")
case "$reply" in
    ok|setup) printf '%s\n' "$reply" ;;
    '') exit 99 ;;
    *) exit "$reply" ;;
esac
""")
            sleep = root / "sleep"
            sleep.write_text("#!/bin/sh\nexit 0\n")
            curl.chmod(0o755)
            sleep.chmod(0o755)
            run = subprocess.run(
                ["bash", SCRIPT, port, expected],
                env={
                    **os.environ,
                    "PATH": f"{temp}:{os.environ['PATH']}",
                    "HEALTH_ATTEMPTS": str(attempts),
                    "HEALTH_RESPONSES": str(status),
                },
                capture_output=True,
                text=True,
                timeout=5,
            )
            calls = attempts.read_text().splitlines() if attempts.exists() else []
            return run, calls

    def test_retries_a_startup_reset_and_keeps_the_expected_host(self):
        run, calls = self.run_probe([56, 7, 52, "ok"])
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(len(calls), 4)
        self.assertIn("--resolve localhost:18100:127.0.0.1", calls[0])
        self.assertIn("http://localhost:18100/healthz", calls[0])

    def test_unhealthy_and_http_errors_do_not_pass_or_retry(self):
        for response in ("setup", 22):
            with self.subTest(response=response):
                run, calls = self.run_probe([response, "ok"])
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(len(calls), 1)

    def test_setup_probe_retries_transport_but_requires_setup_mode(self):
        run, calls = self.run_probe([7, "setup"], expected="setup")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(len(calls), 2)

        run, calls = self.run_probe(["ok", "setup"], expected="setup")
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(len(calls), 1)

    def test_persistent_timeouts_have_a_fixed_attempt_budget(self):
        run, calls = self.run_probe([28] * 12 + ["ok"])
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(len(calls), 12)

    def test_bad_port_is_rejected_without_a_probe(self):
        for port in ("0", "99999", "0123", "foo"):
            with self.subTest(port=port):
                run, calls = self.run_probe(["ok"], port)
                self.assertEqual(run.returncode, 2)
                self.assertFalse(calls)
