# Native Linux systemd adapter source

This is lifecycle adapter source, not a native-qualified installation release.
Linux amd64 (GOAMD64=v1) and arm64 (GOARM64=v8.0), CGO disabled, are the intended targets. macOS entrypoints reject before host effects. No Linux service, account, target directory, network probe or native binary has been operated during Mac verification.

## Package both Linux architectures without Darwin

From the same clean source checkout, prepare the web build and dependencies
as for a normal release, then run both commands with the same version:

```sh
sh scripts/package.sh --linux-only "$VERSION"
python3 -B scripts/verify-packages.py --linux-only "$VERSION"
```

This produces two portable Linux archives and two native bundles (amd64
and arm64) in `bin/packages/`, with a separate four-entry
`SHA256SUMS.linux`. Native bundles reuse the exact portable Linux binaries.
Verification still requires the original build evidence, helper inventory,
runtime notices and deterministic native archive readback. It does not
launch or install either build. Use a fresh output version: existing archive
names are never replaced. Use a clean private checkout under your exclusive
control for the entire build. The initial directory check does not lock later
build steps. Linux-only creates missing `bin/` and `bin/packages/`
with mode 0700. Existing directories must belong to the builder, allow owner
read/write/traversal, and have no symlinks or group/other write permissions.
The command refuses older group-writable paths rather than changing permissions.
Omitting the flag keeps the normal six archives,
including both Darwin targets, and the release workflow's `SHA256SUMS`.
A Linux-only set is not a substitute for the six-archive release manifest.

## Implemented boundary

- `preflight --operation install --bundle FILE --bundle-sha256 SHA256 [--service-user NAME]` and `install --bundle FILE --bundle-sha256 SHA256 --service-user NAME` validate a byte-bound bundle and a pre-existing dedicated nonroot account. Install records ownership and transaction intent, stages the immutable release, publishes a blocked gate, installs the exact unit, reloads and observes it, and ends **stopped and disabled** with a selected gate and `installed_initialization_required`. It never creates accounts, policy, passwords, tokens, product state, identity markers or a product lock.
- `stop` requires the recorded installation, reobserves after acquiring operation custody, records a stop intent bound to the current ready/selected gate and its archived provenance, without changing activation bytes or boot eligibility, and requires inactive/dead, MainPID zero, no pending job, empty cgroup, no product process, and the **existing** product state lock. A lost manager response is an uncertain outcome, not automatically retried; there is no SIGKILL escalation. On an exact fresh selection with no product lock, a confirmed stopped and disabled unit with empty data is a read-only no-op. If lockless setup has left any data or the manager state is uncertain, stop refuses before recording a transaction.
- `service-check` is a separate nonroot, read-only public-file domain. It checks actual UID/GID, no additional groups, its own selected helper inode/hash, public manifest/product/unit bindings and gate authorization, then executes the existing product recovery inspector as itself. It cannot acquire root controller custody, open private receipts/operation locks, create product locks, write records or run systemctl. A primary GID reported again by getgroups is not an additional group.
- Root inspection executes the verified product descriptor with the recorded nonzero UID/GID and an empty supplementary group vector. Both inspection paths use a small clean environment and only existing product flags. Inspector stdout is exact bounded JSON; stderr is discarded, never interpreted.
- Restart admission accepts historical running/unknown jobs when the actual inspector projection has matching nonzero unresolved counts. Upgrade admission independently returns `upgrade_unresolved_jobs`. No history, marker or identity is edited to obtain admission.
- Management readiness requires four matching before/after observations around two successful existing CLI health probes separated by at least 500 ms, with a 15-second overall budget and a 2-second budget per probe. Each tuple binds MainPID/starttime/executable inode+hash, UID/GID, exact cgroup/argv/data, host network namespace, unique loopback LISTEN inode and MainPID fd ownership. Wildcard/IPv6/duplicate port listeners, foreign fd owners, PID reuse, unreadable proc or any tuple change refuse readiness. This is not business health or an adversarial instantaneous same-UID/root socket-swap guarantee.

## Activation and transaction settlement

- `start [--enable-at-boot]` validates the exact owned release/unit and normal restart admission under the existing product lock. It durably records candidateMayHaveRun before publishing a same-boot start-authorized gate, releases the product lock, and issues one start. Ready publication follows exact management readiness, and boot enablement follows ready. A second exact readiness observation after enablement is required before the terminal receipt. Unknown results are never blindly replayed. A health failure blocks execution and attempts bounded disable/stop; `stopStatus` separately reports `not_attempted`, `not_verified`, `unknown`, or `verified_stopped`.
- `upgrade --bundle FILE --bundle-sha256 SHA256` verifies the byte-bound forward relation and stages before stopping. It records original running/boot intent, blocks execution, disables owned boot links, proves stopped custody, persists the whole-data inventory before both credentialed upgrade inspections, verifies the full cold backup, selects the candidate, and follows the same durable startup boundary. Originally stopped stays stopped. Enabled-but-stopped becomes `boot_restore_pending` until an explicit start or leave-stopped decision. Exact current Install/Upgrade artifacts are reverified no-ops; pending work or mismatched artifacts refuse.
- `reconcile --transaction ID` uses a dedicated read-only ownership view, takes no locks, writes or repairs nothing, and compares private/public/unit/manager observations plus release verification around its report. Changes yield an unknown observation with no proposed action. It never runs offline product recovery inspection on a live service.
- `settle --transaction ID --action ACTION` reobserves under operation custody. Available actions are finish-install, finish-uninstall, restore-old-selection, complete-ready, stop-selected, start-selected, and leave-stopped. finish-install requires the same pinned bundle only when verified staging is missing; it never initializes product data. Exact initial journal/transaction provenance is mandatory, including a descriptor lock before the initial operation lock exists. Existing unobserved objects and ownership-only/orphan roots are never adopted.
- restore-old-selection requires that the candidate was never authorized, the complete held data tree still matches the durable stopped inventory, any completed backup re-verifies, and the exact old release/unit passes normal restart admission. It never restores data, credentials, identity or job history. Once candidateMayHaveRun is true, selecting old code is forbidden, including the gap before the controller start call.
- complete-ready observes exact current process/socket readiness and boot state, without repeating a successful start or enable. start-selected requires a finished manager job, dead process/cgroup and existing state lock, and retains the previous attempt under a new attempt ID. stop-selected explicitly blocks/disables, unlike ordinary Stop, which preserves its established gate and boot intent. leave-stopped explicitly abandons pending boot restoration. All attempts are bounded, and terminal history is durably retained before the pending pointer is removed. Terminal same-action retries verify actual artifacts/state and perform no repeated manager effects.

`preflight --operation upgrade` is read-only relation/ownership admission; it does not claim the later held-lock cold inspections have passed. `uninstall` and exact-ID `finish-uninstall` block execution, disable owned boot links, prove stopped custody, remove only the exact registered unchanged release/unit, reload and retain data. Immutable retained records bind the exact removal transaction to original removal-intent bytes and original manifest. `install --reuse-retained INSTALL_ID` verifies the full chain and same owner/data identity, accepts only the same or evidenced-forward artifact, and ends stopped without initialization or start. `diagnose` is read-only and never reads product state or runs recovery inspection; product data is `not_assessed`. The build-time `bundle` command and shared candidate packaging consume the strict inventory and exact already-built Linux product artifacts. See [bundle contract](../../../docs/native-linux-systemd.md). No restore, downgrade, purge, identity replay or arbitrary settle action exists.

### State compatibility warning

The default native adapter (ABI 1) refuses a cold start when the persisted application state schema is above 19. This check applies to both `happy-native start` and the installed systemd unit's `service-check`, including boot. The application can persist higher schemas while running. For example, enabling automatic DDNS after owner confirmation can persist schema 36. A healthy running service or a successful upgrade preflight does not establish that the installation can restart afterwards.

Do not use this adapter for workloads that require those features until their restart and upgrade compatibility is qualified. Do not edit the schema number, bypass `service-check`, or use `restore-old-selection` to try to repair the state. That action never restores data.

### Optional same-release restart candidate (ABI 2)

For a **fresh installation only**, choose one architecture (amd64 or arm64).
If you already ran the two Linux packaging and verification commands above,
keep that checkout and skip preparation. Otherwise, in a separate, clean
checkout at the reviewed full commit, with the repository-pinned Go and Node
toolchains, npm 11.19.1 and Python 3.11+, run:

~~~sh
ARCH=arm64
(cd web && npm ci --ignore-scripts)
python3 -IB scripts/prepare-native-restart-v2.py "$VERSION" "$ARCH" --source "$REVIEWED_COMMIT"
~~~

Preparation builds the web interface, one Linux product and matching helper,
then retains their build records, licenses, SBOMs and inventory. It requires
absent web/dist, bin/packages and bin/native-helper. Use a fresh checkout
after a failed attempt. No default archives or SHA256SUMS.linux are produced;
do not reuse this checkout for a regular release.

From the same checkout, with the selected ARCH and VERSION:

~~~sh
python3 -B scripts/native-packages.py native-restart-v2 "$VERSION" "$ARCH"
# After independent review, supply the approved archive hash:
python3 -IB scripts/verify-native-restart-v2.py "$VERSION" "$ARCH" --sha256 "$APPROVED_V2_SHA256"
~~~

The packaging command creates
`bin/packages/happy-native-restart-v2-$VERSION-linux-$ARCH.tar.gz` and prints
its separate SHA-256. It does not change the default archives or checksum
roster. Independently verify the artifact and matching helper before using
the normal pinned install procedure. A local hash is not publisher approval.

The installed product and helper must agree on the exact clean revision
and reader profile. Both controller start and boot-time service-check use
the selected product's read-only inspection of the enrolled state. The
controller releases its exclusive state lock before asking systemd to start.
During ABI 2 service-check only, the service account takes a nonblocking
shared lock on the existing product lock file and rechecks its identity.
It never creates the lock or carries it into ExecStart. Supported
enrolled schemas are 3–12, 16–28 and 31–36, subject to the full state checks.
Restart is not permission to re-arm a scheduled provider operation. There
is no upgrade or rollback relation to another release, including ABI 1.
This is not a repair path for an existing installation, a migration, or
a qualified production release.

## Separate ABI 2 loopback HTTPS candidate

Use the same clean prepared ABI 2 inputs described above, but select this
profile explicitly. Do not edit an installed HTTP unit or reuse its pin.

~~~sh
python3 -B scripts/native-packages.py native-restart-https-v2 "$VERSION" "$ARCH"
python3 -IB scripts/verify-native-restart-v2.py "$VERSION" "$ARCH" --https --sha256 "$APPROVED_HTTPS_SHA256"
~~~

The distinct archive is
`bin/packages/happy-native-restart-https-v2-$VERSION-linux-$ARCH.tar.gz`.
Its manifest binds the HTTPS template and the release ID
`candidate-https-v2-<commit>`. Do not use it for a cross-profile upgrade,
rollback, or an HTTP retention takeover. Verification is not installation,
publisher approval, or a runtime test.

After a separately reviewed first installation, leave the service stopped
and boot disabled. Complete normal local owner enrollment. Provision the
service user's private `management-tls.json` and `management-ca.pem` in
`/var/lib/happy` outside the package, each mode 0600. Require an approved
CA and a server certificate with IP SAN 127.0.0.1. Run
`happy-native check-management-tls` before a separate explicit start.
Never pass private material on a command line. The controller and service
pre-start inspect the key pair and CA before admitting restart. The serving
process checks its loaded certificate again. Readiness uses the CA only
at `https://127.0.0.1:16666/health/ready`, with no HTTP or system trust
fallback. This profile does not turn on a cloud provider.

## Narrow production assumptions

The root controller uses fixed paths and `/usr/bin/systemctl --system --no-pager --no-ask-password`; no fake transport or arbitrary installation paths are accepted. Before start/enable and after reload, the controller also requires exact loaded execution/UID/GID/working-directory/safety settings and NeedDaemonReload=no. Unsupported systemd show serialization fails closed and still requires native qualification. The >=255 check queries the running manager’s exact `Version` property, not the installed client’s banner. Typed `show --all --property=...` output has a 64 KiB cap and each command a 35-second budget. The systemd v255 source prints an empty Job value for no pending job, and a positive decimal ID otherwise; missing, duplicate, unknown or unsupported values refuse admission.

Task 2 filesystem/NSS restrictions remain unchanged: exclusively local passwd/group/initgroups, persistent dedicated numeric identity, root-owned trusted ancestry, ext4/btrfs/xfs, no mount crossing, no extra ACLs and descriptor verification. The process observer currently requires unified cgroup v2 and readable IPv4/IPv6 proc socket tables. This deliberately fails closed on unsupported layouts; systemd >=255 alone does not imply host eligibility. Existing aliases, masks, vendor/transient definitions, drop-ins, symlinked relationship directories and unrecorded enablement links are refused. Existing files are never repaired by chmod/chown.

## Verification and operator qualification

Mac evidence covers only pure parsing/state-machine tests, FakeHost and owned temporary trees, plus Linux cross-compilation. Linux ACL/fsync/mount/proc/cgroup semantics, descriptor execution and credential drop, unit parser/systemd behavior, real TTY initialization, actual start/stop/boot, dual-start locking, upgrades, retained uninstall/reuse, storage interruption and device resource limits are **NOT RUN**. They require separately authorized amd64 and arm64 target qualification and the later lifecycle tasks.

The product's first initialization happens on its own setup page in a browser: start the service and create the first administrator there. The adapter does not manufacture initialization authority or a production password policy.

CLI exit codes are 0 success, 2 usage, 3 refusal/unsupported host, 4 known partial changes, and 5 uncertain effects or durability. Unavailable operations use refusal code 3; uncertainty is propagated by a typed error, never inferred from error text. Outcomes contain no product state, credentials, environment or raw manager stderr. The dedicated `backup-app` result includes the verified receipt checksum on success.

## Cold application backup

As the authorized root operator, run `happy-native backup-app` only when the established service is already **stopped and disabled**, the existing application state lock is available, and Happy can establish that no external folder-media store is enrolled. A running or enabled service, enrolled external media, or an unverified enrollment state is refused. This command never stops, disables, starts or enables the service.

On success, `status: verified` and `scope: application-only` describe a root-private copy of the managed application data and selected release metadata/artifacts. `receiptSHA256` hashes the exact `/var/lib/happy-native/backups/<backupID>/verified.json` bytes. The `application-only-v1` receipt describes the contents and is not an archive checksum or an independent/off-host copy. No external user-files disk is backed up; this is not a dual-disk backup.

A refusal is not a backup. A partial or unknown result may leave private files behind; do not treat them as a verified backup or blindly retry an unknown operation. There is no implicit restore or restart. The separate upgrade action `restore-old-selection` re-selects eligible old code; it does not restore data from this or any other backup.

## Import a first Linux password policy (optional)

After a fresh install, with the service stopped and boot disabled, the
dedicated non-root service account can import **only** a reviewed policy
into the still-empty data directory. This is not for upgrades, retained
state, credentials or replacement. Use a trusted checkout, trusted Python
3.11+, procfs and a filesystem supporting `O_TMPFILE`. The service account
must own both 0700 private directories and the 0600 source file; use
canonical paths, not symlinks. Keep all inputs and directories under
exclusive control throughout. Do not run installation or startup concurrently.

Independently approve the installed product and policy SHA-256 values
and record the data directory's decimal device, inode and mount ID
(`stat -c '%d:%i' /var/lib/happy` plus `findmnt -n -o ID -T /var/lib/happy`
in the same mount namespace). Verify the policy dataset and license separately.

```sh
/usr/bin/python3 -IBS scripts/import-linux-first-policy.py \
  --happy /opt/happy/releases/RELEASE_DIRECTORY/happy --binary-sha256 "$PRODUCT_SHA256" \
  --policy /PRIVATE/policy/password-policy.json --policy-sha256 "$POLICY_SHA256" \
  --data /var/lib/happy --data-id "$DEV_INO_MOUNT" --confirm import-first-policy-only
```

The pinned product runs only `password-policy-check --file` against the
source (up to 4 MiB). It opens that path itself, so do not use shared or
untrusted staging areas. The importer publishes the reviewed bytes as
`password-policy.json` without replacement, syncs and rereads them.
`first-policy-imported` and the policy digest confirm this file only.
After any uncertainty inspect the directory before proceeding; a final
file can exist after a late error. No owner enrollment, launch permission
or service changes are made. Continue with the product's browser setup page to create the first administrator.

## Operator command reference

These are instructions for a later separately authorized Linux target, not commands used in Mac development. Obtain a reviewed, hash-pinned bundle and a separately verified helper. Run controller commands as the authorized root operator; the adapter never creates/removes the service account. Replace placeholders with verified values. Bundle creation is build-only and does not authorize any operator action below.

```sh
happy-native preflight --operation install --bundle RELEASE.tar.gz --bundle-sha256 SHA256 --service-user happy
happy-native install --bundle RELEASE.tar.gz --bundle-sha256 SHA256 --service-user happy
```

Install ends selected, stopped and disabled. An operator must prepare the existing product's explicit production password policy and private input file. In the dedicated service user's real controlling terminal, using the exact installed product executable, initialize only a genuinely eligible new installation:

```sh
/opt/happy/releases/RELEASE_DIRECTORY/happy -data /var/lib/happy -identity-action initialize -identity-input /PRIVATE/OWNER_INPUT.json -password-policy /var/lib/happy/password-policy.json
```

Review and type the single-use plan ID in that terminal. Input is the existing strict username/displayName/newPassword/confirmPassword JSON contract, maximum 8KiB; never put secrets in argv, environment, logs or screenshots. See [local identity](../../../docs/local-identity.md) and [password policy](../../../docs/password-policy.md). Never delete a marker/pending journal or attempt disabled recover/resume to force startup.

要让「文件」与 DLNA 使用同一块独立用户文件盘，在此处先保持服务停止并完成
[独立文件盘登记](../../../docs/files/owned-folders.md#在独立文件盘启用-dlna-大文件)。
在所选发行版的同一控制终端，以同一个服务用户运行该发行版的 `happy folders-enroll`；
不要把文件盘当作 `--data`。原挂载确认在线后再启动。

```sh
happy-native start --enable-at-boot
happy-native stop
happy-native preflight --operation upgrade --bundle NEXT.tar.gz --bundle-sha256 NEXT_SHA256
happy-native upgrade --bundle NEXT.tar.gz --bundle-sha256 NEXT_SHA256
happy-native diagnose
happy-native reconcile --transaction EXACT_TRANSACTION_ID
happy-native settle --transaction EXACT_TRANSACTION_ID --action finish-install --bundle ORIGINAL.tar.gz --bundle-sha256 ORIGINAL_SHA256
happy-native settle --transaction EXACT_TRANSACTION_ID --action finish-uninstall
happy-native settle --transaction EXACT_TRANSACTION_ID --action restore-old-selection
happy-native settle --transaction EXACT_TRANSACTION_ID --action complete-ready
happy-native settle --transaction EXACT_TRANSACTION_ID --action stop-selected
happy-native settle --transaction EXACT_TRANSACTION_ID --action start-selected
happy-native settle --transaction EXACT_TRANSACTION_ID --action leave-stopped
happy-native uninstall
happy-native preflight --operation install --reuse-retained ORIGINAL_INSTALL_ID --bundle RELEASE.tar.gz --bundle-sha256 SHA256 --service-user happy
happy-native install --reuse-retained ORIGINAL_INSTALL_ID --bundle RELEASE.tar.gz --bundle-sha256 SHA256 --service-user happy
```

After a completed uninstall, run `happy-native diagnose`. Use
`retainedInstallID` from a successful `removed_data_retained` result as
`ORIGINAL_INSTALL_ID`, not the separate `transactionID`. An absent
`retainedInstallID` does not authorize retained reuse. This only identifies
the retained installation; run the pinned install preflight above and do
not assume that application contents have been checked or restored.

Settlement commands are alternatives with distinct preconditions, not a script to run in order. Use only the exact ID and action supported by the current observation. finish-install needs the same pinned bundle only if candidate input is missing; retained finish-install preserves its immutable removal-source marker. Terminal retries verify actual artifacts, source records and stopped/ready/boot observations rather than replay effects.

Partial initial installation is directly cancellable only with complete original resource ownership and the complete verified candidate manifest (or already bound removal intent), no execution, and empty data. Missing/partial staging or incomplete original ownership is manual_recovery_required. Where original ownership is intact, finish-install with the original pinned bundle first, then explicitly uninstall. No successful installed receipt is invented to authorize initial cancellation. Uninstall never purges data, backups, history, tombstones, account or unknown files. Retained reuse requires the existing state lock and does not initialize previously uninitialized data.

Run the isolated check with `sh packaging/native/linux-systemd/check.sh`. See [native qualification](docs/native-qualification.md) for the full NOT RUN checklist and distinctions between portable tests, cross compilation and actual native qualification.

The absent-lock removal exception is limited to a truly empty original data directory with no recorded controller service-start authorization, proven from exact initial-install/activation history. It is never used for a busy, unreadable or uncertain lock. It does not prove that a human never ran initialization manually. Every removal guard rechecks this proof without creating a lock.

## Offline check of the private loopback TLS inputs

With Happy already stopped, run `happy-native check-management-tls` as
the native controller administrator. The selected product must support
the v1 offline check. The service account must own both private files
(`management-tls.json` and `management-ca.pem`, mode 0600) in
`/var/lib/happy`. The service-account product checks the key, certificate
for 127.0.0.1 and CA twice without opening a listener. An older product,
a changed installation or either missing file cannot yield verified status.

This checks the inputs at that moment, not a network endpoint. It does not
switch the installed HTTP unit to HTTPS, grant permission to start, or
enable cloud storage. The private bundle is inside the application data
tree: protect backups of that tree as carefully as the private key.
