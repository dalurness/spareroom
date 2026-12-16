# Changing an enrolled host’s physical zone

A host signs a change to its own zone and obtains a voter-majority certificate. The three current voters must remain in distinct zones. The host keeps its device identity, owner, endpoint and signing keys. An empty label selects its stable owner zone. Use the same explicit label for hosts sharing a site.

1. Upgrade all hosts to a version supporting zone edits. Complete backups and drains and verify a restore before moving hardware.
2. On the moving host, open **Manage → Membership → Change this host’s zone**. Enter the physical zone and confirm the host name. The CLI equivalent is `sr_live change-zone north > next.roster`.
3. Distribute the signed roster, then reload the moving host. Confirm the new revision on the other hosts. During a partition a host can report only the roster it has installed.
4. Check retained [snapshot health](snapshot-health.md) and restore a file through another gateway. Check the next backup. A move can leave too few distinct remote zones or too little capacity for repair. Losing eligibility preserves the old encrypted files.

## Replay and compatibility

Each zone edit starts a placement epoch identified by the roster revision. A snapshot index and its quorum decision bind this epoch. A missing field represents the original policy and preserves earlier signed bytes. Replaying the certified roster reconstructs source and worker zones at capture. The current source and worker zones determine eligibility for health, publication, repair and drain. Registry labels describe the members’ declarations; the service cannot verify physical independence.

A moved worker rechecks an existing eligible allocation on disk and can issue a receipt under the new zone revision. A single journal transaction creates the new generation and fences the earlier one. The ciphertext stays in place. This needs journal headroom. Missing, corrupt, stale and unreachable copies cannot increase verified coverage. Quorum replay rejects delayed snapshot proposals with an obsolete placement epoch. A source with an interrupted capture keeps the original candidate until it recovers its committed decision or two voters confirm the old epoch has passed without that candidate. A superseded candidate stays in the private history directory.

Earlier software cannot consume a roster containing a zone edit. Complete the software rollout before editing zones. Zone changes do not enroll a second device under an account or replace a lost source signing key.
