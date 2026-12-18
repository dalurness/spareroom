# Carry a tested image to another host

Most hosts should pull the [published image](self-hosting.md#use-the-published-image), which is this same tested amd64 archive pushed to the GitHub Container Registry. Use this page to carry an archive by hand, for example without registry access, and only for the [disposable friend trial](friend-trial.md). It does not provision a cluster or approve use with real backups.

1. Open the GitHub Actions run for the exact commit you want. Check that Rust, browser and Docker jobs all passed. Download the **spareroom-host-linux-amd64** artifact from that run and extract it. The artifact is generated on pushes, is retained for 14 days, and may require signing in to GitHub. Other architectures and expired artifacts can use a local build from the same commit.
2. Use a Linux x86-64 Docker host, or a matching Docker Desktop Linux environment. Verify the downloaded archive before loading it. Run these in the extracted directory:

   ```sh
   sha256sum -c SHA256SUMS
   cat image.txt
   commit=$(sed -n 's/^commit=//p' image.txt)
   docker image load --input "spareroom-linux-amd64-$commit.tar.gz"
   docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "spareroom:$commit"
   ```

   Check that the commit in `image.txt` matches the run, then compare the printed image ID and platform with that file. The checksum detects accidental changes; it is not an independent signature. Only use a run from the expected repository and commit.
3. Use the [multi-host setup guide](multi-host.md#prepare-each-machine) from the **same commit** on each machine. Set `SPAREROOM_IMAGE=spareroom:<commit>` in each machine's local `.env`. For startup use the same Compose files as in that guide, but use `up -d --no-build` instead of `up -d --build`. For CLI setup, skip the initial `build node` step. Keep each machine's source, contributed storage, state, and private credentials separate.

The artifact holds the Docker image, its checksum and image metadata. It contains no state volumes, enrollment material or source data. The workflow reloads the archive, verifies Docker reports the same image ID and starts a smoke-check container with networking disabled.
