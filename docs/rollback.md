# Local rollback and recovery

This development build is not a production release. Stop Happy before handling its private data directory; keep access-token private. Back up the entire directory while stopped, together with the exact binary and source commit. Backups contain local credentials: protect them, never include them in CI artifacts.

Configuration snapshots are accessible in job history. Loading one service from a snapshot only fills the form; validation and explicit approval are still required. Newly created service entries can currently be disabled, not removed. There is no automatic compensating rollback and no cross-service restore transaction in this foundation.

Schema 1→2 writes a separate fsynced `state.json.v1.backup` before migration. An interrupted migration resumes only with an identical existing backup. Never rename an old backup over a running service. To restore schema 1, stop the service and restore the saved schema-1 state with its matching previous binary; reverting only the binary is insufficient. Credential rotation, encrypted backups and migration downgrade tooling are pending.

If a job is unknown after interruption, inspect actual services and current configuration first. Unknown is never treated as cancelled or rolled back. No public network/firewall/proprietary-account changes are supported by this milestone.

M09 adds the ipdb configuration kind and private content-addressed files under data/ipdb. An older Happy binary without that kind will reject the saved configuration even though the enclosing schema remains2. Reverting only the binary is unsafe. Keep the entire stopped data directory and matching binary/source commit together; use a separately verified pre-IPDB backup when downgrading to an older build. Do not delete blobs while running or edit stored hashes to bypass validation. Same-object historical IPDB restoration is available through a new explicit preview/approval, provided the retained blob still validates. This creates a new current configuration version and preserves other current objects; missing/corrupt files and conflicting priorities fail explicitly. Retention/GC and source re-download are not automated. Binaries without ipdbPriority support also reject positive-priority saved configurations; keep the stopped data directory and matching binary together.

## Pending local identity transition

Do not delete state.json.identity-pending or the permanent identity-required marker to force an older binary to start. New startup refuses pending identity transactions before any listener restoration. Use the current custody-checked local identity resume procedure in local-identity.md, review the exact saved candidate and confirm with fresh authority. Capacity/source mismatch or corrupt initialized identity is an explicit blocker; retain the private journal/state and use a separately qualified backup procedure. Rolling back a binary is not permission to roll back identity epochs, credentials or completed audit receipts. Never advertise bootstrap fallback for enrolled state.


## Bounded stop-only history

At128 ordinary snapshots, an exact existing enabled service may still be disabled through a fresh bound review/approval, retaining the full original Spec except Enabled=false and appending the full pre-change snapshot. This tail is capped at256 snapshots and validated as one exact true-to-false transition per consecutive version. There is no history deletion, compaction, new schema or automatic rollback. Inserts, activation, no-ops, arbitrary edits, historical restore and frontend-TLS listener actions cannot borrow the tail.

The reserve transaction first atomically saves disabled desired state, the new full snapshot, version, running receipt and original retry key. Only then does it stop runtime and save the terminal audit/receipt. An uncertain write closes the target runtime and fences new mutations. If the first write never reached disk, reopening can legitimately recover the prior enabled state with no committed stop. Never infer durable success from a stopped RAM listener or automatically replay an unknown operation. Query the original receipt and inspect the actual disk/recovery state.

The8MiB state ceiling,16KiB recovery allowance and10,000-job/key/20,000-audit budgets still apply, including admitted asynchronous completion/recovery records. The stop reserve does not provide capacity when these budgets, disk durability or required authority are unavailable. Shared protected/mixed listener uncertainty may stop siblings too; it is not proof of their continued availability.

Downgrade compatibility is limited: older ordinary readers retain the disabled desired services but do not validate the stop-only tail, and the prior recovery inspector rejects more than128 snapshots. Use the matching binary and complete stopped data directory, not an old recovery tool or a manually shortened history. Schema19 private-file guards remain unchanged. Cloud protocol/codec checks do not qualify native custody, browser workflows or the full private-store identity journey.
