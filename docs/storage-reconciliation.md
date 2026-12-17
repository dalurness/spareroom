# Worker storage reconciliation

Each Linux worker audits its private object volume before binding the peer listener. After startup, a background pass compares active transfer claims and signed receipts with the installed files, including files outside published snapshot indexes. The results appear in the worker log as `Storage reconciliation complete`. The local owner’s **Storage → Local storage audit** shows counts from the startup audit or most recent completed sweep, when available. An interrupted sweep leaves the last completed observation in place; check the host log for errors. Counts can overlap, are not live cluster evidence, and never authorize deletion.

The journal pass fixes the last transfer row at the start of a sweep so new uploads cannot indefinitely postpone checking disk contents. It validates each active claim's worker, transfer ID and generation, checks any stored signature, and verifies the installed object's length and digest. The reverse pass visits all 256 chunk shards and all 256 metadata shards. It looks up each canonical kind and digest using a SQLite expression index and also checks the contents of unclaimed objects. Released generations are excluded from the active set.

| Log field | Meaning and action |
| --- | --- |
| `verified` | An active signed claim matched the ciphertext observed during the sweep. |
| `pending` | A pending transfer has matching installed bytes. An authorized retry rechecks and syncs those bytes, then commits the receipt, even at zero spare quota. |
| `missing` | An active journal claim lacks installed bytes. An authorized upload can retry a pending transfer. Published dependencies remain eligible for repair from a survivor. |
| `corrupt` | The observed object has a length or digest mismatch or exceeds the V1 peer envelope bound. An authorized retry of a damaged pending transfer reserves space, verifies the replacement, and preserves the damaged inode in quarantine before completing the claim. |
| `orphans` | A canonical object path has no active journal claim. The worker retains the bytes and charges their space. A damaged orphan also contributes to `corrupt`. |
| `removed_released` | The sweep finished a committed unlink after verifying the journal intent, signed generation and ciphertext and ruling out every active claim for that path. |
| `removed_staging` | The worker unlinked an abandoned writer temporary name in a data shard and synced its directory. |
| `unexpected` | An unrecognized regular file in a data shard remains available for operator inspection. |

A batch examines up to 16 journal rows, shard positions or directory entries, then releases the receiver lock for two seconds. The worker holds one shard iterator and hashes through a 64 KiB buffer. Each digest check reads at most the V1 envelope limit plus one byte. A new sweep starts one minute after the previous pass finishes or reports an error. A process restart starts a fresh sweep. Concurrent changes can appear in the following sweep. Startup inventory and admission's filesystem usage sample still traverse the full volume.

The receiver holds an exclusive advisory lock on its object directory for the lifetime of the Linux process. Its mutex serializes reclamation with active transfers. For staging cleanup, only regular files in the writer's reserved staging namespace (`.tmp` and six ASCII alphanumeric characters under a canonical shard) qualify for unlink. The worker opens the shard relative to its pinned volume, checks mount identity and removes that entry relative to the open directory. A crash after unlink can leave a staging name for the next sweep. Startup inventory and quota accounting use the same naming rule. A lookalike such as `.tmp-operator` is unexpected stored data, not a temporary write, and remains charged. The worker retains unexplained installed names and quarantine evidence. A process crash also drops live quota permits. Abandoned bytes still on disk are counted at the next admission.

To reproduce the synthetic restart and quota checks, run `cargo test --locked -p spareroom-storage` on Linux. The [disk-pressure drill](../tests/disk-pressure.sh) separately exercises an interrupted transfer on a real full filesystem. [Generation-specific release](worker-transfer-journal.md) governs deletion of published allocations. These local observations supply no evidence of replacement copies on other workers.

## Healthy copies and excess replicas

In **Manage → Storage**, enable **Balance healthy copies and remove verified excess copies**. This separate setting defaults to off, including on upgrade from a worker that already migrates over-quota allocations. Quota migration takes priority when enabled. An over-quota worker with only healthy balancing enabled waits.

Within quota, a non-voter scans at most one retained page and 64 references per ten-second tick and probes voters for at most one verified local allocation. It considers two cases.

- Two eligible voters in distinct zones already hold verified copies. The non-voter can propose removing its extra copy.
- One eligible voter already holds a verified copy. A second eligible voter in a different zone must report enough headroom for the allocation and overhead. The destination's projected quota utilization must still be at least ten percentage points lower than the outgoing worker's projected utilization. Prefer the most reported headroom.

The same proposal must recur at least six hours after the first observation. This is sampled stability. An observed failed voter check, changed pair or changed proposal restarts the wait for that allocation. A restart loses all observations. The worker tracks up to 4,096 proposals in memory and defers additional candidates. It rechecks the plan under the administration lock, uses the ordinary drain copy and commitment path restricted to that pair, and rechecks both receipts after commit. Current voters remain protected. Clusters without two eligible voters retain their copies. Unpublished bytes never qualify through this process.
