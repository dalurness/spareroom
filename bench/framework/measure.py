#!/usr/bin/env python3
"""Linux-only transport comparison; uses synthetic bytes and ephemeral builds."""
import gzip
import json
import os
from pathlib import Path
import platform
import socket
import statistics
import subprocess
import tempfile
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "bench/framework/src/main.rs"
OBJECT = b"Z" * (4 * 1024 * 1024)
EVENTS = b"event: progress\ndata: 42\n\n" * 128
SHELL = (ROOT / "web/assets/index.html").read_bytes()


def runtime(binary):
    with socket.socket() as candidate:
        candidate.bind(("127.0.0.1", 0))
        port = candidate.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    env = dict(os.environ, SERVER_HOST="127.0.0.1", SERVER_PORT=str(port), APP_URL=base)
    with subprocess.Popen([binary], cwd=ROOT, env=env, stdout=subprocess.DEVNULL) as server:
        try:
            def fetch(path):
                with urlopen(base + path, timeout=2) as response:
                    return response.headers.get_content_type(), response.read()

            for _ in range(200):
                if server.poll() is not None:
                    raise RuntimeError(f"server exited before listening: {server.returncode}")
                try:
                    fetch("/")
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("server never listened")

            def proc():
                stat = Path(f"/proc/{server.pid}/stat").read_text().split(") ", 1)[1].split()
                pages = int(stat[21])
                return (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"), (
                    pages * os.sysconf("SC_PAGE_SIZE")
                )

            start_cpu, rss = proc()
            idle_start = time.monotonic()
            time.sleep(3)
            end_cpu, _ = proc()
            idle_core_percent = 100 * (end_cpu - start_cpu) / (time.monotonic() - idle_start)
            latencies = []
            for _ in range(25):
                start = time.monotonic()
                assert fetch("/") == ("text/html", SHELL)
                assert fetch("/object") == ("application/octet-stream", OBJECT)
                assert fetch("/events") == ("text/event-stream", EVENTS)
                latencies.append(1000 * (time.monotonic() - start))
            peak_rss = int(next(row.split()[1]
                for row in Path(f"/proc/{server.pid}/status").read_text().splitlines()
                if row.startswith("VmHWM:"))) * 1024
            return dict(idle_rss_bytes=rss, idle_percent_one_core=idle_core_percent,
                        median_verified_roundtrip_ms=statistics.median(latencies),
                        peak_rss_bytes=peak_rss)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()


def build(feature, target):
    cmd = ["cargo", "build", "--release", "--locked", "-p", "spareroom-framework-bench",
           "--no-default-features", "--features", feature, "--target-dir", str(target)]
    start = time.monotonic()
    subprocess.run(cmd, cwd=ROOT, check=True)
    return time.monotonic() - start


def main():
    subprocess.run(["cargo", "fetch", "--locked"], cwd=ROOT, check=True)
    results = {}
    with tempfile.TemporaryDirectory(prefix="spareroom-framework-") as tmp:
        for feature in ("plain", "laravel-app"):
            target = Path(tmp) / feature
            cold = build(feature, target)
            SOURCE.touch()
            rebuild = build(feature, target)
            binary = target / "release/spareroom-framework-bench"
            subprocess.run(["strip", str(binary)], check=True)
            results[feature] = dict(cold_build_seconds=cold, app_rebuild_seconds=rebuild,
                                    binary_bytes=binary.stat().st_size,
                                    gzip_binary_bytes=len(gzip.compress(binary.read_bytes(), mtime=0)),
                                    **runtime(binary))
    print(json.dumps(dict(platform=platform.platform(), cpus_available=len(os.sched_getaffinity(0)),
                          cargo_build_jobs=os.environ.get("CARGO_BUILD_JOBS"),
                          rustc=subprocess.check_output(["rustc", "--version"], text=True).strip(),
                          results=results), indent=2))


if __name__ == "__main__":
    main()
