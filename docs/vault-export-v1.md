# Synthetic vault export and recovery

The reference adapter accepts the [Bitwarden personal CSV format](https://bitwarden.com/help/condition-bitwarden-import/#csv-for-individual-vault). Bitwarden documents that [CSV exports are plaintext](https://bitwarden.com/help/export-your-data/). This integration is a **synthetic-data pilot**, not a full Bitwarden backup or independent security review. It includes only login names, usernames and passwords. It omits notes, fields, TOTP, URLs, passkeys, attachments and organization data. Keep another backup and do not use this pilot with a real vault.

## Publish a completed version

Use a private staging directory outside the mounted source, on the same filesystem. Supply a complete, immutable CSV file outside that source. The exporter needs no access to the cluster configuration, device keys or Docker socket. Use a private filesystem and run the converter as the account that can write the source and whose UID can read it from the backup container. Do not widen the permissions of a real export.

```sh
# Use the synthetic fixture while evaluating the pilot.
mkdir -m 700 private-stage backup-source
python3 plugins/vault/export.py tests/fixtures/bitwarden-synthetic.csv backup-source private-stage
```

Publication creates a new immutable directory named `vault-<UTC timestamp>-<random ID>`. The completed directory has one UTF-8 JSON file, `vault.srvault.json`, containing `format: "spareroom-vault"`, integer `version: 1`, UTC `created`, and `entries`. Each entry contains `name`, `username` and `password` strings. The file and staging directory are private. The converter flushes the file and staging directory before renaming the complete directory into the source, then flushes the parent directories. Readers cannot see the staged file through the source mount. This is a same-filesystem atomic publication, not a rotation or retention policy. If a final sync fails, inspect the destination before rerunning. Do not edit completed versions in place.

The exporter rejects inputs or outputs above 2 MiB, more than 4,096 login entries, fields above 8 KiB, a staging directory overlapping the backup source, and independent encrypted exports. Keep any independently encrypted backup and its original unlock secret separately. The converter neither asks for nor stores that secret. Do not use this partial export as a replacement for the vendor's native backup.

## Recover one password

Sign in through a trusted recovery gateway and select the desired snapshot. Open the version folder, choose **View vault**, search by login name or username, and use **Reveal password**. The browser requests and verifies only the selected vault file, renders values as text, and does not send plaintext or password searches to the gateway. The viewer does not create a download or copy data to the clipboard. Close it or sign out to remove the displayed values. The operator and browser remain trusted, and opening the viewer decrypts the selected vault file into browser memory.

The normal cluster credentials suffice for this reference format because it does not add a second encryption layer. This trades away password-manager encryption on the local source: the completed source file remains plaintext until SpareRoom reads it for encryption. Real use would require an explicit decision about that tradeoff and a security review first.
