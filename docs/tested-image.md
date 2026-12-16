# Carry a tested image to another host

Use this for either the [disposable friend smoke test](friend-trial.md) or the [four-zone acceptance rehearsal](four-zone-rehearsal.md). Use the same commit on every host and match it to the successful CI run and its image archive. Loading the image does not provision a cluster, verify independent physical zones, or approve use with real backups.

1. Open the GitHub Actions run for the exact commit you want. Check that Rust, browser and Docker jobs all passed. Download the **spareroom-host-linux-amd64** artifact from that run and extract it. The artifact is generated on pushes, is retained for 14 days, and may require signing in to GitHub. Other architectures and expired artifacts can use a local build from the same commit.
2. Use a Linux x86-64 Docker engine, or a matching Docker Desktop Linux environment. From a checkout of the **full commit shown in the successful run**, run:

   ```sh
   bash deploy/load-tested-image.sh /path/to/extracted-artifact FULL_COMMIT_FROM_GITHUB
   ```

   Copy the commit from the run, not from the downloaded archive. The script checks the checkout, archive checksum, image metadata and Docker platform. It refuses to overwrite a different image already using the commit tag. It verifies the resulting Docker image ID and does not start containers or modify volumes. The checksum detects accidental changes; it is not an independent signature. Only load archives from a trusted run in the expected repository.

3. Use the [multi-host setup guide](multi-host.md#prepare-each-machine) from the **same commit** on each machine. Set `SPAREROOM_IMAGE=spareroom:<commit>` in each machine's local `.env`. For startup use the same Compose files as in that guide, but use `up -d --no-build --pull never` instead of `up -d --build`. For CLI setup, skip the initial `build node` step. Confirm `docker compose -f compose.host.yaml config --images` prints `spareroom:<commit>` (include `-f compose.volume.yaml` if using it). If the image is missing, load the verified archive instead of removing the no-build or no-pull flags. Keep each machine's source, contributed storage, state, and private credentials separate.

The artifact holds the Docker image, its checksum and image metadata. It contains no state volumes, enrollment material or source data. The workflow reloads the archive, verifies Docker reports the same image ID and starts a smoke-check container with networking disabled.

Before publishing the archive, Linux CI also starts the exact reloaded image with `compose.host.yaml` and `compose.volume.yaml`, without building or pulling. It checks the container image ID, the disposable mounts and the loopback setup listener. This is a fresh-host startup check, not an independent multi-host rehearsal or a Docker Desktop test.

New archives also include `review-inputs.txt` for the [independent review](release-review.md). It is not needed to load the image and does not certify dependency security.
