# First private group trial

Use disposable files on a private network. Keep the originals and a separate known-good backup. The purpose of this trial is to check independent locations, link speeds and recovery habits before anyone relies on this service. Keep real vaults and personal files out of the trial.

## Choose the group

For an optional [second-device trial](devices.md), give one owner two host names. Pair before creating the second account. Put different disposable files on each device and verify both histories through a third host.

Three separate locations can publish and restore with everyone online. **Four locations are preferable.** That gives the group a spare voting candidate and allows a source to reach two other storage zones while one peer is unavailable. Two computers in the same building belong in the same zone.

Pick a founder who will keep their state volume available. Choose three voting machines in different zones that normally stay online. Decide how to reach each other if the private network is down. Each participant should have their own code, passphrase, source folder and storage allowance. Agree on disk and upload limits. Set per-host upload and download limits in **Manage → Storage**. Record the limits alongside transfer times.

## Bring up the hosts

1. Use the same release on every machine. Follow [browser setup](multi-host.md#set-up-in-the-browser) on each. Expose only the peer port to the private group. Leave the optional public recovery listener disabled.
2. Verify all fingerprints independently, such as by voice. Never send a passphrase, installation code, private key or Docker volume to a friend.
3. Put a small text file and a disposable file larger than 4 MiB in each source. Record SHA-256 checksums outside the source. Use `Get-FileHash -Algorithm SHA256` on Windows or `sha256sum` on Linux.
4. Wait for a completed backup. Change the text file, record the new checksum and back up again. Check **Manage → Overview → Check copies** on each machine. Record the reachable voters and verified zones. Keep going through every page of objects.

This smoke test can run with three sites. For the acceptance drill that disconnects the source and a voter while independently verifying both survivors, use the [four-zone rehearsal](four-zone-rehearsal.md); passing this smoke test is not a substitute.

## Test the loss of a machine

1. Stop one source service. Keep its volumes intact. Using a fresh browser profile on another trusted machine, sign in to that host's local gateway with the original owner's trial credentials. The gateway operator can change the browser code, so use a unique trial passphrase.
2. Restore both versions of the text file and the larger file. Compare checksums. Sign out and remove those disposable downloads.
3. With four locations, test a second outage only after confirming where the copies are. Losing two voters should pause publication. Existing recovery still needs surviving objects. Restore connectivity, wait for the voting majority to recover and retry any pending capture.
4. Exercise [quota migration](operations.md#rebalance-contributed-storage), [expiration](operations.md#expire-older-snapshots) and [voter replacement](operations.md#replace-one-voter) separately. Verify recovery after each change. Keep expiration disabled on anything that must survive. Exercise [permanent majority loss](majority-recovery.md) only in a disposable group whose old voters can be permanently isolated.

## Record the result

Record the build, number of distinct locations, source size, available worker space, initial backup duration, upload traffic, time to restore, checksum results and the time needed to regain two copies after a failure. Omit credentials, signed invitations, private addresses and file contents. Pause the trial on a checksum mismatch, a missing retained version or a release without verified replacements. Preserve the volumes for investigation.
