# Add read-only sources to a multi-host node

By default the [host deployment](multi-host.md) accepts ordinary directories under `/backup` and rejects every nested mount. To add a separate bind mount, register its direct child name in `SPAREROOM_SOURCE_MOUNTS`. Separate names with commas, for example `docs,photos`. Use unique names made of ASCII letters, digits, dots, underscores and hyphens. The names `.` and `..` are reserved.

## Add a photos directory

With `SPAREROOM_SOURCE=./backup`, create an **empty** directory at `./backup/photos` before starting the container. Docker needs the mount point to exist inside the read-only parent. The bind will hide anything already there. Verify that `/mnt/photos` on the host contains the intended data, is readable by UID 10001 and is separate from the other sources, storage and state.

Set `SPAREROOM_SOURCE_MOUNTS=photos` in the host’s local `.env`. Keep this list separate from the override so an omitted override still fails the required mount check. Save this override as `compose.sources.yaml` beside `compose.host.yaml`.

```yaml
services:
  node:
    volumes:
      - type: bind
        source: /mnt/photos
        target: /backup/photos
        read_only: true
        bind:
          create_host_path: false
```

Use both files for **every** Compose command on this host, including setup, upgrades and recreation. For an enrolled host, run

```sh
docker compose -f compose.host.yaml -f compose.sources.yaml up -d node
docker compose -f compose.host.yaml -f compose.sources.yaml exec -T node preflight --mount-token
```

The check prints a digest on success. After capture, verify a restore from `photos/` in the same snapshot as the other source files.

## Failure behavior

Startup checks the mount layout and access modes. Missing registrations, missing mounts, writable sources, overlapping roots on one device, duplicate targets and additional mounts below a child fail validation. Empty directories can still start for recovery. Capture requires each registered child to contain at least one ordinary file or directory. Links and special files alone do not count. The parent can contain just the registered mount points.

Each capture pins a directory descriptor per mount and checks the mount identities again before publication. These checks apply inside the container and across one capture. A new container can bind a different host directory at the same path. If a removable disk or network share backs a bind, verify the expected device or share on the host before starting or recreating the node. A private Docker bind can also remain attached after a host unmount. If checks fail, restore the intended mounts, recreate the container and repeat the check before retrying capture.
