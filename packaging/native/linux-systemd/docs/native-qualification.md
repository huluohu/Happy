# Native qualification is pending

The adapter has real Linux source, portable tests, owned-temporary-tree tests and compile-only artifacts. These are distinct from target authorization and native lifecycle qualification. Do not run host operations merely because the current OS is Linux.

| Target | Design | Adapter-source tests | Cross compilation | Native lifecycle |
| --- | --- | --- | --- | --- |
| Linux amd64 / GOAMD64=v1 | Defined | Portable/FakeHost only | check.sh builds | NOT RUN |
| Linux arm64 / GOARM64=v8.0 | Defined | Portable/FakeHost only | check.sh builds | NOT RUN |

`sh packaging/native/linux-systemd/check.sh` checks formatting, vets, executes the entire adapter's portable and race suites, verifies deterministic archive construction, and builds six Linux artifacts without executing them. Native syscall tests require the separate `happy_native_qualification` build tag, used by this script for compilation only. The script refuses that tag in runtime GOFLAGS. It saves command/exit/timing/count/source-hash evidence under a new `.cache/native-portable-check-*` directory and never deletes earlier evidence. Use the pinned toolchain through scripts/go.sh; the caller supplies a trusted toolchain PATH, writable owned temporary directory and available offline dependency cache.

## Later authorized target checklist

For each separately authorized amd64 and arm64 target, record exact OS/kernel/CPU/ISA/systemd, filesystem/mounts/ACLs, storage, memory, source tree and bundle hashes. A VM proves only that VM. NAS/router hardware and storage power-loss qualification are separate.

- Validate systemd >=255, exact show serialization, loaded unit semantics and no foreign units, aliases, masks, drop-ins or links.
- Validate persistent dedicated nonroot local UID/GID, no other primary-group users or supplementary groups, original data/control ownership and ACL/mount boundaries. No account changes or recursive permission repair are adapter features.
- Preflight, initial installation stopped/disabled, genuine controlling-TTY initialization using synthetic credentials and an operator-supplied policy, then explicit start/stop/boot.
- Check exact service UID/GID, descriptor execution, loopback address, MainPID/starttime/executable/cgroup/socket attribution and absence of proxy/redirect behavior. Management readiness is not business health.
- Verify a second process cannot acquire the same existing data lock, and recovery inspection is run only in the appropriate nonroot/cold domain.
- Exercise evidenced forward cold upgrade, same-version restart with historical unresolved jobs, stop timeout and unknown start/enable outcomes. Verify no old selection after candidate authorization and no identity, marker or job-history repair.
- Exercise receipt rename/fsync/directory-sync uncertainty, each removal member, unit removal/reload, retained receipt/tombstone, archive failure and exact-ID settlement. Observe actual process/cgroup death and existing lock before deletion.
- Retain data/account/backups and original provenance through uninstall. Verify explicit retained reuse with the same identity/data root and same or evidenced-forward artifact remains stopped and never initializes or starts.
- Test malformed/missing original provenance, changed UID/data inode, foreign/mutated content, missing or partial initial manifest, and all finite settlement rows. A blocked manual case must preserve evidence.
- Test real filesystem durability, ENOSPC during copying, interrupted storage/power, permission denial, file descriptor/resource bounds and manager behavior. Portable fault injection is not hardware durability proof.

No native syscall/ACL/flock, systemd service, network probe, credential drop, TTY identity operation, boot, storage interruption, Linux binary, account or physical device has been run as part of Mac verification. OpenWrt procd, Synology and QNAP remain separate unimplemented adapters.

## Explicit conservative boundaries

Initial cancellation needs the complete original ownership and candidate manifest, or its exact previously durable removal intent. If those are missing or partial, preserve all evidence and report manual_recovery_required. Where original provenance is intact, the same pinned bundle can first finish-install, followed by an explicit uninstall. No incomplete staging directory is adopted or deleted.

Retained reuse requires the original receipt, immutable retained record, exact archived removal transaction, exact removal-intent bytes and original manifest, original ownership/data identities, and the same UID/GID. A readable directory, matching schema, release name or isolated activation is never authority. It requires an existing product state lock; uninitialized retained empty data does not gain an initialization shortcut.

Earlier source-review fixes now cover backup empty-directory kind checks, executable-mode classification of nested docs/happy and synthetic partial-copy ENOSPC. These are source/owned-tree results, not filesystem or power-loss qualification. The reviewed canonical-verifier limitation remains: a correctly pinned noncanonical archive order/tar-mtime variant can pass the library verifier; builder output is canonical. Task6 package verification additionally requires exact equality with a canonical reconstruction, without widening the installer verifier's guarantee.

Task6 StageA final focused race passed184 cases/41 top-level on clean78e4dc6/tree4a351716, superseding the intermediate182-count checkpoint. Controlled StageB on that exact source then passed one complete public gate, native ordinary/race each658 cases/192 top-level, two-architecture helper/qualification-tag/CLI compilation, six-target product compilation, independent product build, real four legacy plus two native bundles and strict verification. Native happy bytes match their corresponding existing Linux legacy binaries; predecessor/compatibility/upgrade arrays remain empty. Formal npm/actionlint/Premium scans passed; Go reports0 reachable/0 imported-package vulnerabilities and the unimported OpenPGP module advisory GO-2026-5932. See [StageB source, commands and raw evidence](../evidence/task6-stage-b/REPORT.md). Later documentation-only commits do not replace the verified78e4dc6 identity or imply a second gate.

The build-only inventory Lstat→Open replacement/FIFO race is a reviewed Minor parked for stable private build-owned regular inputs in this controlled gate. It is not a guarantee for arbitrary hostile concurrent input replacement. Actual native lifecycle, Linux old/new binary compatibility, physical durability and browser/device qualification remain NOT RUN.


## Controlled WoL integration boundary

Task4 portable tests recognize exact old17/current18 manifest capabilities under the unchanged CLI profile, retain predecessor identity/artifact-evidence checks, and apply unchanged restart versus upgrade handling to schema18 unresolved history. Separate synthetic core tests retain unknowns after acknowledgment, later acceptance and profile kind/name changes. These are model/server/portable evidence only. Qualification-tag builds remain compile-only. No native Linux syscall, service/account installation, actual old/new binary execution, interface enumeration, broadcast, physical device or storage-durability qualification is implied, and no upgradeFrom entry is added.

### Private file lifecycle qualification boundary

Schema19 adds an exact native capability tuple and companion-aware read-only inspection. Portable synthetic tests exercise17/18/19 tuple rejection, unchanged restart/upgrade admission, full-tree backup hashing and retained unresolved history. Task5 also builds archived pre-feature product code for owned Darwin inspection/startup refusal fixtures, with a synthetic embedded UI asset. This is not a distributed release or a Linux compatibility run. The old CLI's management bind precedes core validation; refusal is established before service restoration, bootstrap/state writes and HTTP serving, not before that existing bind.

Linux runtime, systemd/service installation, physical device/network operation and physical power-loss durability remain NOT RUN. No predecessor qualification is inferred and `upgradeFrom` remains empty. Final integration still owns the single aggregate gate.
