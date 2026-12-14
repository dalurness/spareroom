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
