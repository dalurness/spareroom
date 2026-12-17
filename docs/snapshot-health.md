# Checking a backup's health

On the private listener, sign in as the source owner. Open **Manage**, choose a completed version under **Snapshot health**, and select **Check copies**. Other members and the public recovery listener cannot run this administration request. Filenames, directory entries and unwrapped keys stay in the owner's browser during the scan.

Each eligible remote worker checks the encrypted object on disk and its allocation journal. The source checks the signed receipt against the expected device, allocation generation, digest, kind and length. The overview groups the resulting copies by configured zone. It excludes retired members and the source zone. The host list reports reachability at its last refresh. The scan displays a separate verification time window. Hosts and files can change during or after these samples.

## Reading the totals

The browser verifies the signed snapshot inventory and reads authenticated directory and file manifests. A logical range needs its chunk, the file manifest and every directory from the root. Its coverage is the lowest distinct-zone count among these dependencies. Two copies of a 10 MiB file protect 10 MiB. Two files referencing the same 10 MiB chunk represent 20 MiB of logical data. Chunks stay on the workers during this check. An actual restore additionally decrypts the chunks and checks the file digest when present.

A version is labeled **Protected at the check** only if every object in the signed inventory, including metadata, was observed in two or more eligible remote zones and manifests could be checked. **Recoverable at the check** means at least one verified remote copy per required object but not two zones for every object. These labels describe the scan, not a restore or a current guarantee. Incomplete manifest checks cannot produce either label.

A range with no verified path may still exist on an offline host. If a manifest cannot be opened or a range conflicts with the signed inventory, the report flags partial totals and excludes that portion. A missing directory can conceal any number of files. An empty snapshot can legitimately have zero logical bytes. Expand **Replica locations** to see checked hosts and encrypted sizes per object.

## Losing one zone

Each zone row removes the checked copies in that zone. A range remains readable if every dependency has at least one surviving verified copy. Different dependencies can survive on different hosts. This models access to the encrypted objects with a surviving gateway, available snapshot index and unlocked account. It does not exercise a new login, metadata quorum, full-file decryption or an actual repair.

The rebuild estimate counts unique encrypted objects. For each object left with one surviving zone, it charges the ciphertext length once. The estimate checks aggregate receiver headroom and whether a remaining eligible host in another zone can fit each object. Headroom includes the disk safety floor, quota, staging and in-flight reservations. The report identifies missing copies and insufficient observed capacity. A positive estimate does not reserve space or prove that all objects can be placed together. Older workers can report unknown headroom and reservations.

The scan is manual. The last completed summary stays in memory for the same snapshot and unchanged roster while you use the dashboard. It is a historical sample, not a status guarantee. Returning to the summary does not restore the detailed rows or the baseline download; run a fresh check for those. An interrupted scan can be restarted. Historical scrub timestamps and account event streaming remain open.

If capture has saved retry work, **My backups** shows a pending notice, including after a browser reload. The notice reports local retry state, not a recovered or newly published snapshot. A run that fails before saving a candidate may show only its error. Only completed, visible versions appear in the chooser.
