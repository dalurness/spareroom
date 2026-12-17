# Upgrade a private group

Use this procedure for the multi-host deployment. Keep a separate known-good backup throughout the trial.

1. Record the current image ID, roster revision and voter list. Verify all three voters are online. Restore a file through another host and record its digest and snapshot number. Finish pending captures and roster updates. Pause scheduled expiration and avoid membership edits during maintenance.
2. Load the [same tested image](tested-image.md) on every host. Stop the group with `sr_compose stop node`. Keep every host's original state, source and storage paths together. Set `SPAREROOM_IMAGE` in each host's local `.env` to the new image tag.
3. Run `sr_compose up -d --no-build node` on the voters, then the remaining hosts. Verify the image ID, running roster revision and reachable voters. If startup fails, check the mounts and logs before retrying. Preserve all journals and pending files. An older image may reject new signed records. Never roll back a single voter's database or reinitialize a host as an upgrade step.
4. Sign in again. Restore the same version through another machine and compare the digest. Capture a change, verify two remote zones and restore it. Resume schedules after both checks pass.

## Reproduce with disposable volumes

Build the previous multi-host image from commit `78b63fc` and the current checkout in separate Docker builds. With the [browser dependencies](../README.md#verify) installed, run in Bash from the repository root.

```sh
git archive 78b63fc | docker build -t spareroom:upgrade-from -
docker build -t spareroom:host .
SPAREROOM_UPGRADE_FROM=spareroom:upgrade-from node tests/multihost.mjs
```

The drill checks for distinct image IDs, provisions five independent Compose projects, captures two accounts, changes images with their volumes intact and verifies a pre-upgrade download through a remote gateway. It checks that one old and one new voter can certify a fresh fixture with the third voter offline, and that the old gateway restores it. This brief compatibility check is not support for rolling upgrades or mixed-version administration. The drill then continues on one image through credential replacement and source loss.

## Operating limits

The signed roster supports 3–32 slots including retired identities, three voters in separate zones and up to 1 MiB of signed roster history. Plan for two remote copies plus headroom for repairs and retained versions. A full key replacement needs room for another complete upload.

Chunk plaintext and individual encrypted metadata pages have a 4 MiB plaintext limit. [Paged manifests](manifest-v2.md) support up to 4,096 pages of 1,024 entries or chunks each. Upgrade all hosts before [pairing devices](devices.md) or writing v2 indexes. Serialized names and references affect the actual limit. The published index must fit 32 MiB including certificate space. An oversized capture stops before publication. The last completed version remains available. Reduce the capture inventory if the published index exceeds its limit. Browsers without streaming save support buffer at most 64 MiB.

The [measured workload](framework-benchmark.md) includes an interrupted 68 MiB download through a 64 MiB gateway. It gives no long-term ceiling for the in-memory history or the on-disk consensus log. Monitor the separate state volume, memory and restart time as snapshot count grows. Each source retains summaries and its latest index in memory. Voters automatically migrate committed entries to [compressed SQLite blocks](consensus-storage.md). Older images cannot restart a voter after its first block is written. Multi-household measurements remain outstanding.
