# Laravel Rust vs. plain Axum

Run the synthetic comparison from a Linux checkout with the repository Rust toolchain, Python 3, and binutils:

```sh
CARGO_BUILD_JOBS=4 python3 bench/framework/measure.py
```

The harness builds each adapter separately with the same lockfile and a fresh target directory. It serves the same recovery HTML, four MiB of opaque synthetic bytes in 64 KiB blocks, and a finite event stream. It checks the content type and exact bytes on every request. It reports cold and application-only rebuild time, stripped and gzip-compressed executable size, idle and peak process memory, idle CPU, and median time for a verified request to each route in succession. Dependency downloads are excluded from build timings.

Use several runs on the same machine before comparing small differences. The compressed executable is **not** an image size measurement. This does not exercise TLS, SQLite, crypto, a slow client, or peak repair memory. It is an adapter baseline; keep Laravel Rust in the product until matched production-like resource measurements justify a change. Do not use real credentials or data.

## First baseline: 14 December 2026

One shared Linux x86-64 runner, Rust 1.99.0, nine available logical CPUs and four Cargo build jobs. Both adapters returned the expected bytes on all 25 rounds.

| Metric | Plain Axum 0.8.9 | Laravel Rust 0.3.0 |
|---|---:|---:|
| Cold release build | 22.8 s | 176.6 s |
| Application-only rebuild | 3.06 s | 1.22 s |
| Stripped executable | 1.28 MiB | 18.08 MiB |
| Gzip executable | 0.53 MiB | 7.42 MiB |
| Idle RSS | 1.92 MiB | 16.11 MiB |
| Peak RSS across the synthetic workload | 2.35 MiB | 16.55 MiB |
| Idle CPU over three seconds | Below measurement resolution | Below measurement resolution |
| Median time per three-request round | 9.53 ms | 4.23 ms |

Laravel's idle adapter fit below the design's 50 MiB target for the whole service in this test, with more cold-build overhead. These numbers do not establish whole-service memory, image size, or a roundtrip speed winner. Keep Laravel Rust for the pilot and measure the actual image, active repair, and slow-client streaming before locking in the framework.

## Actual image and active workload

The [Linux Docker drill](../tests/container.sh) can also record the running Laravel Rust image, rather than an adapter executable. The container CI job saves the JSON lines as the `container-footprint` artifact. To reproduce the same measurements on a Docker host:

```sh
npm ci --prefix tests --ignore-scripts
tests/node_modules/.bin/playwright-core install --with-deps chromium
SPAREROOM_PROFILE_OUT="$PWD/container-footprint.jsonl" bash tests/container.sh
```

The report includes the Docker image size, byte size of a gzip-compressed Docker archive, and local build time. Archive size is not a registry transfer measurement. A five-second idle sample records CPU time and RSS for each service's PID 1. Other points report RSS and the lifetime memory high-water mark after backup, throttled recovery and repair. The browser download runs at a configured 1 MiB/s and verifies the multi-chunk file byte for byte. These are repeatable single-machine pilot measurements, not a full-memory-pressure test or an independent comparison of production images.

### First actual Docker run: 14 December 2026

The [hosted Docker run](https://github.com/dalurness/spareroom/actions/runs/49355956487) used Linux x86-64, four runner CPUs and Docker 28.0.4. It built the image in 205 seconds. Docker reported 128.3 MB; the gzip-compressed Docker archive was 46.7 MB. Idle RSS was 24.6 MB for the source, 24.7 MB for recovery and 12.8–13.0 MB per worker. Idle CPU was below the resolution of the approximately 5.4-second samples. The source peaked at 34.1 MB after backup; recovery peaked at 30.2 MB during the 4 MiB throttled browser restore, which took 4.78 seconds. A surviving worker peaked at 17.8 MB during the recovery and repair phase. These are observed pilot results, not maximums. They support keeping Laravel Rust for the pilot.

### File larger than the gateway's memory cap

Use the same command with `SPAREROOM_PRESSURE=1` to include the memory regression. The default writes a synthetic 68 MiB file in 17 distinct chunks and destroys the source before attempting recovery. CI requests a 260 MiB fixture with `SPAREROOM_PRESSURE_CHUNKS=65`. Allowed chunk counts are 17 through 65 in steps of three so the fixture preserves its replica rotation. The gateway runs with a 64 MiB Docker memory limit and no extra swap. Chromium drives the ordinary streaming save code, with a digesting sink standing in for its unavailable native file picker. The drill resets a ciphertext request mid-restore, requires a retry of the same object, verifies the complete SHA-256 and largest browser write, and checks that the gateway did not restart. This tests bounded application streaming; it does not test native save dialog or disk-write behavior.

The [first hosted pressure run](https://github.com/dalurness/spareroom/actions/runs/49366861219) passed the checksum, interrupted-object retry, 4 MiB maximum browser write, and no gateway restart under the configured cap. Repeat on independent hosts before treating these figures as deployment sizing.

The [260 MiB hosted run](https://github.com/dalurness/spareroom/actions/runs/50187908777) restored 272,629,760 bytes in 6.08 seconds after retrying one interrupted object. The largest browser write was 4 MiB; the gateway process high-water RSS was 29.5 MiB. This was one machine, not a WAN transfer or a cgroup peak measurement. Before saving, browsers without the streaming picker read the verified manifest and refuse files over 64 MiB without requesting chunks.

The pressure option also adds 84 small independent chunks to exercise repair across more than one background tick. The default 68 MiB streaming fixture and its checksum are unchanged.
