# Laravel Rust vs. plain Axum

Run the synthetic comparison from a Linux checkout with the repository Rust toolchain, Python 3, and binutils:

```sh
CARGO_BUILD_JOBS=4 python3 bench/framework/measure.py
```

The harness builds each adapter separately with the same lockfile and a fresh target directory. It serves the same recovery HTML, four MiB of opaque synthetic bytes in 64 KiB blocks, and a finite event stream. It checks the content type and exact bytes on every request. It reports cold and application-only rebuild time, stripped and gzip-compressed executable size, idle and peak process memory, idle CPU, and median time for a verified request to each route in succession. Dependency downloads are excluded from build timings.

Use several runs on the same machine before comparing small differences. The compressed executable is **not** an image size measurement. This does not exercise TLS, SQLite, crypto, a slow client, or peak repair memory. It is an adapter baseline; keep Laravel Rust in the product until matched production-like resource measurements justify a change. Do not use real credentials or data.
