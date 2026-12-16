# Recover after losing two voters

Use this offline procedure after permanent loss of two of the three voters. For a temporary outage, reconnect the original machines. One surviving voter needs its intact committed SQLite log. Every active surviving member and both replacement voters must participate. The original founder signs first when still active and surviving. If the founder was retired or is one of the two permanently fenced voters, the surviving voter signs first. A missing active non-voter still blocks unanimous recovery. Recovery preserves certified history available to those hosts. File recovery still requires a readable copy of each object. Information held only by the two lost machines may be gone.

## Prepare the group

1. Restore a sample of the old backups through a surviving gateway. Preserve the surviving state volumes and storage. Record the last known snapshot and credential changes. A host that observes a certified decision missing from the proposed log will refuse to sign.
2. Permanently fence both lost voters. Disable their private network access and prevent any recovered volume, clone or old gateway from serving the original group. A partition alone cannot establish permanent loss. Two old machines brought up together could still form their own majority.
3. Use the same current image on every participating machine. Use the shell helpers from [multi-host setup](multi-host.md#command-line-setup) with the same Compose project and volume overrides. Run `sr_compose stop node` on every remaining host. Keep all volumes. Choose two replacements that have never voted. All three new voters need distinct zones.
4. On the surviving voter, save the installed roster with `sr_node export > current.roster`. Use the independently recorded cluster fingerprint. The examples assume Alice is the surviving voter and founder, with Bob and Eve as replacements. If a different machine coordinates recovery, substitute its name for Alice in the signing sequence. The checkpoint always comes from the surviving voter.

### Enroll a fresh replacement if needed

Use an empty state volume and a new username. Configure its source and storage mounts as in multi-host setup. Initialize it locally with `sr_node init eve ADDRESS:8443 ZONE`. Keep its service stopped. Transfer the current signed roster to it and run

```sh
sr_node recover-join CLUSTER_FINGERPRINT < current.roster > eve.claim
```

Return the claim privately. Confirm the candidate fingerprint over a separate channel. Existing enrolled replacements skip this step. Use a unique name for each replacement and keep the roster within the 32-member limit, including retired identities.

## Export and approve one checkpoint

On the surviving voter, with two existing replacements, run

```sh
sr_node recover-export bob eve > draft.json
```

For one fresh replacement, use `sr_node recover-export bob eve --join < eve.claim > draft.json`. For two fresh replacements, concatenate the two signed JSON claims into the command's standard input. Keep checkpoints private. They include signed application records and encrypted account material. The export limit is 63 MiB.

Give the draft to every participant. On each stopped host run `sr_node recover-inspect < draft.json`. Compare the printed recovery fingerprint, voter names, excluded hosts, candidate fingerprints and required signers through an independent channel. Resolve discrepancies before signing. A pending roster edit or conflict with a surviving signed history blocks recovery. Preserve the evidence and restore available files through a surviving gateway if the prerequisites cannot be met.

After fencing, sign sequentially. Replace PIN with the agreed 64-character recovery fingerprint. Each signer reads the preceding output and writes a new file. Collect all required signatures, including from ordinary surviving members. Signing persists one choice locally and prevents the old service from restarting.

```sh
# Founder
sr_node recover-sign PIN OLD-VOTERS-FENCED < draft.json > founder.json
# Bob, after receiving founder.json
sr_node recover-sign PIN OLD-VOTERS-FENCED < founder.json > bob.json
# Eve, after receiving bob.json
sr_node recover-sign PIN OLD-VOTERS-FENCED < bob.json > final.json
```

## Install and verify

Distribute the fully signed final file to every signer. On each stopped host run

```sh
sr_node recover-install PIN OLD-VOTERS-FENCED < final.json
```

Retry an interrupted installation with the same file and fingerprint. After installation on all hosts, run `sr_compose start node` on previously deployed machines. On a fresh machine use `sr_compose up -d --no-build`. Verify the three voter identities and two retired slots in **Manage → Overview**. Restore a pre-loss snapshot from a second host, check its checksum, publish a changed file and restore that version too. Check available replicas and allow additive repairs. Store the new signed roster and keep the old voter identities isolated.

The recovered voters replay the agreed application records in a distinct database. Existing snapshots keep their original certificates. Peers authenticate the recovered group's fingerprint on every connection. The old database stays available for investigation. For the automated drill, run `node tests/dashboard.mjs --majority-loss`, then run it with `--fresh-voter` to exercise offline enrollment.
