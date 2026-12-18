# Happy native package for fnOS (x86-64)

Already running? [Open the management page from another computer](#open-the-management-page-from-another-computer).

## Prepare just the x86-64 Linux inputs

If you do not already have the native Linux archives, use a clean, private
checkout with the repository's pinned tools. Set a fresh `NATIVE_VERSION`
and run from its root:

```sh
(cd web && npm ci --ignore-scripts --include=dev && npm run build)
sh scripts/package.sh --linux-amd64 "$NATIVE_VERSION"
python3 -B scripts/verify-packages.py --linux-amd64 "$NATIVE_VERSION"
```

Keep `--include=dev` even on production build hosts. Vite and its Vue
plugin are build dependencies, not runtime requirements of the FPK.

This selects only the Linux amd64 portable and native archives, with a
separate `bin/packages/SHA256SUMS.linux-amd64`. Keep the build records and
archives in place for the next step. For a dual-architecture distribution
use `--linux-only` instead on both commands, starting in a clean checkout.
Neither mode installs or starts Happy.

## One-command unsigned FPK build

Use the same clean checkout and the existing Linux amd64 build record,
program and native archive produced by `scripts/package.sh`. No second Go
build is needed. Set `NATIVE_VERSION` to that command's version argument,
`SOURCE_COMMIT` to its full Git revision and `BUNDLE_SHA256` to the reviewed
digest of `bin/packages/happy-native-$NATIVE_VERSION-linux-amd64.tar.gz`.
`HAPPY_VERSION` is the separate numeric fnOS version, for example `1.2.3`.
Supply the reviewed PNGs described below and an already-executable official
Linux amd64 fnpack 1.3.4 at a canonical absolute path. The required SHA-256 is
`f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269`.
Verify the tool independently before running it; the command does not
download it, grant permissions, sign a package or install anything.

```sh
python3 -IB packaging/native/fnos/build-fpk.py \
  --native-version "$NATIVE_VERSION" --revision "$SOURCE_COMMIT" \
  --sha256 "$BUNDLE_SHA256" --version "$HAPPY_VERSION" \
  --icons "$ICONS" --icon-sha256 "$ICON_SHA256" \
  --large-icon-sha256 "$ICON_256_SHA256" --fnpack "$FNPACK"
```

The builder verifies the original product's build evidence, matches the
bundle to the Git commit, tree and binary digest, stages the project, and
runs the pinned tool with `--nosign`. It reads back the outer controls and
nested payload against the lock, checks the vendor checksum and reuses the
platform-cohort binary check. The checksum is not a signature.

Look in `bin/packages/happy-fnos-$NATIVE_VERSION-$HAPPY_VERSION/` for
`Happy-$HAPPY_VERSION-x86-unsigned.fpk`, `Happy.lock.json` and `fnos.json`.
The last file records the detached lock digest and the fnOS artifact row
for a separately assembled release cohort. A missing receipt means the
build is incomplete. Use a private `bin/packages` directory on a Linux
filesystem and libc supporting `renameat2(RENAME_NOREPLACE)`. The builder
publishes all three files together. If a build stops before publication,
correct the cause and retry the same command. An existing destination,
even an incomplete one from an older build, is never reused or deleted.
Unsigned outputs are for local debugging only, not App Center releases.

## Check a received unsigned FPK

Copy only the three output files together into an owned private directory.
Keep the original filenames and receipt bytes. Obtain the reviewed SHA-256
of `fnos.json` separately, **not** by hashing the received copy. From a
trusted copy of the matching Happy source on Linux with Python 3.11+:

```sh
python3 -IB packaging/native/fnos/verify-fpk.py \
  --directory "$RECEIVED_DIRECTORY" --receipt-sha256 "$APPROVED_RECEIPT_SHA256"
```

Use an absolute, non-symlink directory path. The checker reads the local
trio, never the producer's former location. It verifies the receipt, lock,
FPK contents and embedded amd64 product without running fnpack or Happy.
`unsigned_fpk_verified` does not establish a signature, reproduce the
original native build, install the application or authorize a launch.

For the trio from a **formal GitHub Release**, download the original
`release.json` and `SHA256SUMS.release` into a separate directory outside the
trio. Obtain the approved SHA-256 of `SHA256SUMS.release` through a trusted
channel independent of the files being verified. Do not rely on a checksum
copied only from the same untrusted download page, or generated from the
downloaded checksum file.

```sh
python3 -IB packaging/native/fnos/verify-fpk.py \
  --directory "$RECEIVED_DIRECTORY" --release-directory "$RELEASE_PROOF_DIRECTORY" \
  --release-tag "$SELECTED_TAG" --release-seal-sha256 "$APPROVED_RELEASE_SEAL"
```

This mode replaces `--receipt-sha256`. It checks the selected tag, source
commit/tree, Linux amd64 product and native-archive binding, and the exact
sealed hashes of all three local fnOS files. It does not read the Linux
archive or other platforms' local files. Require `releaseTag` and
`releaseSealSHA256` matching the independently approved release. The package
is still unsigned; neither this release check nor a detached Happy receipt
signature substitutes for an fnOS vendor signature or authorizes installation.

To additionally check a detached **Happy publisher** signature, use Python
with `cryptography` (Ed25519) and add all three options to the command above:
`--happy-public-key "$ED25519_KEY_HEX" --happy-key-sha256 "$TRUSTED_KEY_SHA256" --happy-receipt-signature "$SIGNATURE_HEX"`.
Require the receipt digest and publisher key fingerprint from an independent
trusted channel, never from the received files. Use lowercase hex for the
32-byte raw public key, its SHA-256 and the 64-byte signature. The publisher
signs ASCII `Happy/fnOS/unsigned-receipt/v1`, one NUL byte and the 32 raw
SHA-256 bytes of the original `fnos.json`, in that order. Keep this proof
outside the trio. Require `happyReceiptSignerSHA256` matching the trusted
fingerprint on success. The FPK stays `signed: false`; this is neither an
fnOS signature nor official installation approval.

For a transferred trio included in a six-platform candidate, add these
options together to the ordinary `scripts/verify-platform-cohort.py` command
on the receiving workstation (Python with Ed25519 support):

```sh
  --fnos-receipt-sha256 "$APPROVED_RECEIPT_SHA256" \
  --fnos-happy-public-key "$ED25519_KEY_HEX" \
  --fnos-happy-key-sha256 "$TRUSTED_KEY_SHA256" \
  --fnos-happy-receipt-signature "$SIGNATURE_HEX"
```

The independently approved cohort must already bind this received
`fnosHandoffSHA256`. Keep the cohort digest and all other platform checks.
Require `happyReceiptSHA256` and `happyReceiptSignerSHA256` on the fnOS
result. Without the three publisher options no publisher check is claimed.
This proof covers the original receipt, not the cohort or an fnOS package
signature. The FPK remains unsigned and the candidate is not a release.

## Review a local Linux build before packaging

If you have the local build records and original Linux amd64 product from
the first step but no fnpack on this host, use the verified local path:

```sh
python3 -IB packaging/native/fnos/build-fpk.py --stage-only \
  --native-version "$NATIVE_VERSION" --revision "$SOURCE_COMMIT" \
  --sha256 "$BUNDLE_SHA256" --version "$HAPPY_VERSION" \
  --icons "$ICONS" --icon-sha256 "$ICON_SHA256" \
  --large-icon-sha256 "$ICON_256_SHA256" --output "$BUILD"
```

Use a new absolute directory under a private 0700 parent outside the
checkout and artwork. Keep the original native archive, product and build
record in place. In addition to the project checks below, this checks the
local product record and binary against the clean checkout, including the
source tree and timestamp. The report includes the product record digest
(`nativeProductEvidenceSHA256`). Only `Happy/` and `Happy.lock.json` are
published for review, not an FPK or launch grant. Review the lock
independently before using the reviewed-stage build below. For a transferred
archive, use all three transfer options described later instead.

## Stage only, without executing fnpack

Start with a reviewed Happy Linux amd64 native bundle, **not** a container
image. Use the SHA-256 of the entire native archive, its full source commit,
an explicit dotted version, and reviewed Happy artwork (80×80 `ICON.PNG`
and 256×256 `ICON_256.PNG`). Use Python 3.11+ on Linux in a private build
directory. The output directory must not exist.

```sh
python3 -IB packaging/native/fnos/stage-project.py \
  --bundle "$NATIVE_BUNDLE" --sha256 "$BUNDLE_SHA256" \
  --source "$SOURCE_COMMIT" --version "$HAPPY_VERSION" \
  --icons "$ICONS" --icon-sha256 "$ICON_SHA256" \
  --large-icon-sha256 "$ICON_256_SHA256" --output "$BUILD"
```

The command writes the complete no-UI project under `$BUILD/Happy`.
It takes only the native executable and indexed runtime notices from the
bundle, adds package-owned commands, helpers, icons and metadata, then reads
back each file's mode, size and SHA-256. The detached `$BUILD/Happy.lock.json`
records these values and the native source commit, tree and archive digest.
Require a completed lock, review it against the approved inputs, and keep it
outside the project. Discard incomplete output; never pack it or overlay a
stock template. The lock records build inputs and is not a signature.

## Build from an independently reviewed stage

After reviewing the complete stage, keep the approved SHA-256 of
`Happy.lock.json` separately. Do not derive approval from the files being
packed. Use the same clean checkout, verified Linux build and pinned
fnpack as above. Keep the checkout, reviewed stage and tool separate.
Supply an absolute private stage directory instead of the six release inputs:

```sh
python3 -IB packaging/native/fnos/build-fpk.py \
  --native-version "$NATIVE_VERSION" --fnpack "$FNPACK" \
  --reviewed-stage "$BUILD" --lock-sha256 "$APPROVED_LOCK_SHA256"
```

Only the pinned lock and both icon files are read from that directory.
Happy rebuilds the project privately from the native archive and clean
source. It does not execute external stage scripts or include local edits.
The new lock must match the approved bytes before fnpack runs. Output is
the same unsigned FPK, lock and receipt; the reviewed stage is not modified.

## Build from a transferred Linux amd64 release

The receiving build host needs the same clean source revision, the pinned
Go toolchain already available offline for metadata inspection, and the
approved fnpack above. No producer checkout or recompilation is required.
Copy these files without changing their names or contents into a separate
private cache outside the checkout:

- `happy-native-$NATIVE_VERSION-linux-amd64.tar.gz`
- `native-evidence/happy-$NATIVE_VERSION/amd64-{inventory,product,helper}.json`

Obtain the inventory and product ELF SHA-256 digests independently.
Use the approved stage above (including its archive pin), or supply all
six explicit release inputs. Reserve a new output under a separate owned
0700 parent outside the checkout and cache. Keep the files quiescent.

```sh
python3 -IB packaging/native/fnos/build-fpk.py \
  --native-version "$NATIVE_VERSION" --fnpack "$FNPACK" \
  --reviewed-stage "$BUILD" --lock-sha256 "$APPROVED_LOCK_SHA256" \
  --native-archives "$CACHE" --native-inventory-sha256 "$INVENTORY_SHA256" \
  --native-product-sha256 "$HAPPY_ELF_SHA256" --output "$NEW_OUTPUT"
```

The archive, inventory, both program records, source tree and source epoch
must agree. Neither archived program runs. The output is still unsigned.

### Split intake and packaging between two workstations

If fnpack is not available on the intake host, use the same clean revision,
offline Go metadata tools and transferred files above. Unlike plain
`stage-project.py`, this also checks both Linux build records and their
source against the checkout before publishing a review project.

```sh
python3 -IB packaging/native/fnos/build-fpk.py --stage-only \
  --native-version "$NATIVE_VERSION" --revision "$SOURCE_COMMIT" \
  --sha256 "$BUNDLE_SHA256" --version "$HAPPY_VERSION" \
  --icons "$ICONS" --icon-sha256 "$ICON_SHA256" --large-icon-sha256 "$ICON_256_SHA256" \
  --native-archives "$CACHE" --native-inventory-sha256 "$INVENTORY_SHA256" \
  --native-product-sha256 "$HAPPY_ELF_SHA256" --output "$BUILD"
```

Use a new absolute `BUILD` under an owned 0700 directory outside the
checkout, cache and icons. `review_required` means only `Happy/` and
`Happy.lock.json` are staged, not an FPK or release receipt. Review the
project independently and supply the approved lock digest separately.
On the packaging workstation, use the transferred-release command above
with that stage, the same source and cache inputs, and a **different** new
output. It verifies the Linux inputs again and regenerates the project
before invoking fnpack. No signing profile or local configuration is needed.

To consume the original flat output of `scripts/review-release-nas.py`,
use it directly instead of rearranging the lock or either icon. Independently
approve the original lock's SHA-256 first. Use the exact preview checkout,
release label and original amd64 archive evidence, an approved executable
fnpack, and a fresh private output outside the review and native cache:

```sh
python3 -IBS packaging/native/fnos/build-fpk.py \
  --native-version "$PREVIEW_TAG" --fnpack "$FNPACK" \
  --reviewed-preview "$NAS_REVIEW_OUTPUT" --lock-sha256 "$APPROVED_LOCK_SHA256" \
  --native-archives "$CACHE" --native-inventory-sha256 "$INVENTORY_SHA256" \
  --native-product-sha256 "$HAPPY_ELF_SHA256" --output "$NEW_OUTPUT"
```

This builds the same unsigned FPK. It is not an installation or launch approval.

## Installed commands

The package runs as the dedicated non-root `happy_fnos` user and group.
It requires /usr/bin/python3 (3.11+), Linux procfs, pidfd support and private
Unix SOCK_SEQPACKET sockets. Approving and archiving launch records also
requires libc and a configuration filesystem supporting
`renameat2(RENAME_NOREPLACE)`. Each record is published separately. A
reported failure after publication does not prove the record is absent:
check with `setup_happy verify` before retrying. Do not unlink or adopt
records with multiple links from an older interrupted setup.
The package manager must supply canonical,
non-symlink paths and the corresponding TRIM identity labels. This package
does not create shares, add privileges or open an external management port.

* `install_callback` requires separate empty private `TRIM_PKGVAR` and
  `TRIM_PKGETC` directories. Both must be outside the replaceable
  `TRIM_APPDEST` tree, with no overlapping backing paths. A replacement
  during the callback or retry invalidates the result. The callback writes
  only a stopped record under
  `TRIM_PKGVAR/happy-lifecycle`. A retry accepts just this verified stopped
  record and an empty configuration directory. A retry rechecks and syncs
  the same marker, lifecycle directory and app directory before reporting
  success. If a failure leaves an empty or ambiguous lifecycle directory,
  keep the package stopped and reconcile it before retrying. Use the upgrade
  path for an existing installation. No installation or configuration hook
  starts Happy.
  Upgrade, configuration and pre-removal hooks require a known stopped state.
  Both upgrade hooks refuse an unfinished owner enrollment. Preserve the
  private identity journal and use the existing owner recovery path before
  attempting to upgrade; do not remove the journal to proceed.
  Before accepting a package replacement or removal, the hooks also sync
  the lifecycle directory under the transition lock and recheck the same
  stopped record. If this fails, keep the package stopped and resolve the
  storage error. Never clear a pending journal or socket to force an upgrade.
  Before removal, the hook also checks that the existing folder registration
  is unambiguous and does not overlap the package being removed or private
  state. The external folder is not opened; a detached external disk does
  not need to be reconnected or granted to the package for this check.
  They neither migrate data nor remove files. The manager's own retention
  policy remains a separate deployment decision.
* First launch approval checks the enrolled owner, installed loopback TLS
  and private password policy with the reviewed executable before publishing
  the launch records. If either startup input is missing or invalid, keep
  the original state stopped and complete the corresponding setup step.
  Approval does not start Happy or prove login.
* `cmd/main start` is disabled without explicit private approval. It requires
  an existing enrolled owner, verified password policy and trusted loopback
  TLS. It does not initialize accounts. It verifies the pinned executable
  and runs read-only checks before spawning that executable. Success requires
  the owned child to hold 127.0.0.1:16666 before and after a trusted HTTPS
  health probe. This is not an owner login.
* `cmd/main status` reports 0 for a live owned process, 3 for confirmed
  stopped, and 1 for unknown or failed custody. `cmd/main stop` asks the
  surviving supervisor to terminate only its own child via pidfd and waits
  for a durable stopped record. It does not signal a PID read from disk.
  An unclean supervisor exit can leave a pending record. Do not delete it
  and retry: reconcile the package and process ownership independently.

### If the package refuses to start

Keep the package stopped. In the same manager context, run `setup_happy verify`
with the existing independently reviewed lock and storage grant. If that
passes, run the installed diagnostic as the same non-root package actor:

```sh
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/happy-fnos-lifecycle.py" check-config
```

This checks the current approved configuration under the stopped-package
lock. It does not start or stop the worker, send a readiness request,
change files, enroll an owner or prove that login works. Exit 0 means the
checks passed at that moment. Before launch approval, use the first-install
`setup_happy check-enrollment` path for owner enrollment instead.

Both the diagnostic and `cmd/main start` may report a failed configuration
step on standard error. These labels cover unavailable private inputs,
storage or failed or timed-out native checks:

* `application-storage`: check that the original application mount, state
  directory and lifecycle directory are still writable by the same actor.
  Keep the data in place; do not switch to the user-files mount, recreate
  state or clear a lifecycle journal to get the service to start.
* `owner-state`: verify the existing owner enrollment and recovery state.
  Do not initialize over existing state or delete a pending journal.
* `management-tls`: check the private TLS bundle and trust anchor together
  with `"$TRIM_APPDEST/bin/happy" management-tls-check --data="$TRIM_PKGVAR/state" --listen=127.0.0.1:16666`.
* `password-policy`: check the private policy with
  `"$TRIM_APPDEST/bin/happy" password-policy-check --file "$TRIM_PKGETC/happy/password-policy.json"`.

Run checks as the package actor while stopped. The labels do not include
native diagnostics or private paths. A refusal before these steps, such as
missing launch approval, need not produce a configuration label.

## Review and enable the installed configuration

Run the installed CLI as the dedicated package actor in a trusted manager
environment. Use canonical absolute paths. The administrator must first
grant the chosen user-files directory, review the package and storage
independently, and supply the trusted release lock digest separately. Do
not compute that approval digest from whatever file is on the device.

```sh
setup_happy() {
    /usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
        setup "$1" --files "$AUTHORIZED_FILES" \
        --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256"
}
setup_happy preview
```

Preview displays the proposed UID/GID, directory paths and filesystem
identities, version, native source and executable pins. It never writes
records. The disabled proposal is **not** a reading of current approval.
For a **new installation only**, complete the manual steps below before
approving the launch. After checking those details, run `setup_happy approve` with the package
stopped. It shows the exact proposal again and requires typing its approval
phrase on the controlling terminal. Press Enter to cancel. No unattended
option exists. The command rechecks the inputs, creates the two private
records below without replacing an approval, then validates both with the
launcher's own readers. It does not start Happy.

Preview, approval, verification and stopped upgrade checks also compare
the four installed `app/libexec` scripts to the independently reviewed lock.
An old worker or mismatched setup script can prevent startup even when the
Happy executable is unchanged. If the helpers differ, restore the complete
reviewed package before enabling it. This check cannot establish the trust
of the running setup script itself. It does not introduce a new condition
for revocation.

Use `setup_happy verify` for read-only verification of this generated pair.
Verification does not attest account enrollment, TLS, platform identity
or service health. If an interruption leaves only the exact reviewed file,
repeat the interactive review. If an existing approval or changed review
blocks setup, reconcile those records separately; never grant access by
simply selecting a newly detected mount.

To abandon an interrupted **first** approval instead of enabling it, keep
Happy stopped. Only if you retained the original preview’s `reviewSHA256`
independently and the sole launch record is the matching review, run:

```sh
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
  setup withdraw-review --files "$AUTHORIZED_FILES" \
  --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256" \
  --prior-review-sha256 "$ORIGINAL_PREVIEW_SHA256"
```

Check the same release, actor and grant before typing `WITHDRAW REVIEW Happy …`
at the terminal. This retains the original file as `withdrawn-review.json`,
without creating an approval or starting Happy. It rejects an approval,
any previous archive or other unexpected entries. Do not derive a missing
pin from the remaining file or use this for an interrupted revocation.

## First owner and separate folder library

Use a controlling terminal **as the existing package actor**, with Happy
stopped and no active launch approval. These are native commands, not
installer callbacks. If no approved terminal is available to that actor,
do not run them as root or emulate the package identity. First verify
`setup_happy preview`. On a fresh, stopped installation with only
`happy-lifecycle` under `TRIM_PKGVAR` and an empty `TRIM_PKGETC`, run:

```sh
setup_happy prepare-directories
```

Review both paths on the controlling terminal and type the displayed
`PREPARE Happy …` phrase. This creates only the empty 0700 directories
`$TRIM_PKGVAR/state` and `$TRIM_PKGETC/happy`. It does not create an owner,
write secrets, grant launch approval, start a service or modify the user
file store. Existing directories, even empty ones, are never adopted or
replaced. Creation across two roots is not atomic: if interrupted, leave
any partial result in place and reconcile independently before continuing.
Do not use this command for upgrades or existing installations.

After an interrupted first setup, keep Happy stopped. With the same
package actor, manager grant and reviewed release lock, run:

```sh
setup_happy inspect-directories
```

This reads directory metadata and checks for entries under the stopped
package lock. It never reads file contents in the two proposed directories,
follows a leaf symlink, adopts a directory or changes either path. The
result names only the roles `state` and `config`:

* Both `missing`: verify the initial grant, available space and permissions
  before repeating the interactive preparation.
* One `empty-private`, one `missing`: do not repeat preparation. Use the
  limited completion below only with the original failure receipt. Otherwise
  have the administrator identify the retained directory from the original
  install and provision **only** the missing directory through the authorized
  package environment. Repeat inspection. Do not switch users or replace
  an existing directory.
* Both `empty-private`: this checks shape, not provenance. Continue with
  first enrollment only after independently establishing that both belong
  to this new installation.
* Any `conflict` or refusal: leave all contents untouched. Have the package
  administrator reconcile ownership, mounts and installation history first.

For `state: empty-private` and `config: missing` only, a new preparation
failure may report `--state-id DEV:INO --preparation-sha256 SHA256` after
the first directory was synced but the second mkdir was denied or out of
space. Independently retain that original failure output and the initial
preview's `reviewSHA256`. Have the administrator verify the first directory
and resolve the underlying failure without replacing or editing either root.
Use that exact actor, package lock, storage grant and original receipt:

```sh
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
  setup complete-directories --files "$AUTHORIZED_FILES" \
  --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256" \
  --prior-review-sha256 "$ORIGINAL_PREVIEW_SHA256" \
  --state-id "$ORIGINAL_STATE_ID" --preparation-sha256 "$ORIGINAL_PREPARATION_SHA256"
```

Review the paths, then type `COMPLETE Happy …` on the controlling terminal.
This creates only the missing empty configuration directory, not an owner
or launch approval. Repeat inspection before proceeding. The receipt binds
observed identities, mount IDs and timestamps; it is not a signature or a
history of filesystem activity. For old or missing receipts, changed paths,
uncertain history or an unconfirmed result, keep stopped and reconcile
manually. Never derive a replacement receipt from the remaining directories.

Continue only with the same freshly prepared directories and reviewed
package, still stopped. Preparation rechecks the installed executable
against the release lock. If the package or paths have changed, stop and
review them again. To install the reviewed
[password policy](../../../docs/password-policy.md) into the still-empty
configuration directory, keep the 0600 policy in a separate private 0700
directory owned by the package actor outside all four roots. Obtain its
approved SHA-256 separately. With both prepared directories empty, run:

```sh
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
  setup install-policy --files "$AUTHORIZED_FILES" \
  --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256" \
  --policy "$PRIVATE_POLICY" --policy-sha256 "$APPROVED_POLICY_SHA256"
```

Check the digest and destination and type the displayed `INSTALL POLICY Happy …`
phrase. Happy checks a private staged copy with the installed native policy
checker before publishing it without replacement. No policy entries are
printed. This checks format, not dataset suitability or licensing. It does
not enroll an owner or authorize launch. If interrupted or refused, leave
the package stopped. Do not remove or replace an unconfirmed record.

If a known interruption left exactly one complete private
`.happy-setup-<32 lowercase hex digits>` file in `$TRIM_PKGETC/happy`,
first have the administrator verify its device and inode (`stat -c '%d:%i'`)
and its origin in that first installation. Keep the original external
policy and its independently approved digest. Repeat the command above
with `setup finish-staged-policy` in place of `setup install-policy`
and add `--staged-policy-id "$REVIEWED_STAGED_DEV_INO"`. Check the
displayed staged path, identity and policy digest before typing
`FINISH POLICY Happy …`. The helper validates the original and staged
bytes, then publishes that same inode without replacing an existing file.
It does not re-stage the bytes, enroll the owner or enable launch.

If only the final `password-policy.json` is already present and matches
the original approval, do not import it again. The first-owner command
below verifies and syncs it before entering the wizard. A partial file,
extra entries, or an unclear history requires independent reconciliation.
Do not run another owner or service command during policy recovery.

If the reviewed 0600 policy was provisioned separately by the package
administrator, skip installation. Obtain the expected policy SHA-256 from
the independent approval, not the installed file. With the same package
actor and controlling terminal, run the first-owner wizard once:

```sh
happy="$TRIM_APPDEST/bin/happy"
state="$TRIM_PKGVAR/state"
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
  setup enroll-owner --files "$AUTHORIZED_FILES" \
  --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256" \
  --policy-sha256 "$APPROVED_POLICY_SHA256"
```

The setup command holds the stopped-package lock and requires an empty
state directory, no launch approval and only the approved policy in the
private configuration directory. The installed program checks the policy
then runs `initialize-interactive` directly on the controlling terminal.
Enter the username and display name, then
enter the password twice (input is hidden). Review the first-owner plan and type its
full ID to confirm. No password file is needed for this step. This enrolls
the owner only; it neither grants launch approval nor starts Happy.
Never initialize an existing or uncertain installation.

On a **fresh** installation only, append `--offer-owner-retry` to the first
`setup enroll-owner` command if you want a chance to correct an input error
without exiting setup. The default remains one attempt. If the wizard exits
with code 1 and only its empty private lock remains, this same process can
offer one retry on the controlling terminal. Only after a known input error,
verify the paths and type the displayed `RETRY OWNER Happy …` phrase. Enter
all values again and confirm the new plan's full ID. Press Enter to decline.
No earlier input or confirmation is reused. The option does not accept a
lock left by a previous invocation. Never delete the lock to force a retry.

Setup rechecks the original installation with the offline enrollment reader.
If the result is lost or the wizard is interrupted, **do not repeat enrollment**.
Keep Happy stopped and check the original installation before granting launch
or enrolling a file store:

```sh
setup_happy check-enrollment
```

Use the same authorized files path, reviewed release lock and package
identity as above. This runs the pinned native offline reader on the
private state itself while holding the stopped-package lock. No credentials,
TLS, login or running worker are needed. Only
`ownerState: enrolled_login_not_checked` reports an enrolled state with a
matching fence and no pending transition. It does not identify or authenticate
the owner, check the password policy, authorize recovery or enable launch.
If the check is refused, leave all records untouched and reconcile the
installation independently. Do not repeat initialization on that basis.

### Import loopback TLS on a new, stopped installation

After confirming enrollment, **before** registering folders or approving a
launch, prepare a separate private 0700 directory outside all four roots.
Supply only the pre-approved 0600 files `management-ca.pem` (trust anchor)
and `management-tls.json` (private server bundle for
`https://127.0.0.1:16666`). Both must belong to the package actor and group.
Keep the private bundle out of the package and terminal output. Obtain both
file SHA-256 values independently. This command does not issue certificates.

```sh
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
  setup install-management-tls --files "$AUTHORIZED_FILES" \
  --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256" \
  --tls-directory "$PRIVATE_TLS_DIRECTORY" \
  --ca-sha256 "$APPROVED_CA_SHA256" --tls-sha256 "$APPROVED_TLS_SHA256"
```

Verify both paths and digests, then type the displayed `INSTALL TLS Happy …`
phrase on the controlling terminal. The installed program checks the
source pair, then checks the installed pair again under the stopped-package
and native state locks. Neither file is overwritten. This does not grant
launch approval, start Happy or rotate existing TLS.

Publication is sequential, CA first. If interrupted, **keep Happy stopped
and do not repeat the initial import**. Preserve the original input pair.
Only for a known interrupted first installation with the original CA already
installed and the private bundle missing, run:

```sh
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
  setup complete-management-tls --files "$AUTHORIZED_FILES" \
  --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256" \
  --tls-directory "$PRIVATE_TLS_DIRECTORY" \
  --ca-sha256 "$APPROVED_CA_SHA256" --tls-sha256 "$APPROVED_TLS_SHA256"
```

Use the same independently reviewed pins, not digests derived from installed
files. Verify the displayed paths and digests before typing `COMPLETE TLS Happy …`.
This preserves the CA, installs only the missing bundle and checks the installed
pair. It cannot establish why the bundle is missing.

If **both** files are present after a known interrupted first import, the
last directory sync or reply may have been lost. Do not repeat either write.
While stopped, use the same command and original independent pins above,
replacing `complete-management-tls` with `resync-management-tls`. Verify
the paths and digests before typing `RESYNC TLS Happy …`. This checks the
original and installed pairs and syncs the installed state directory without
rewriting either file. Success confirms this check and sync only, not the
outcome of an earlier command. It does not enable launch.

If the history is unclear or the result is still unconfirmed, leave stopped
for independent reconciliation. Do not use these first-install commands to
rotate keys or repair an existing deployment.

#### Continue first TLS setup after a premature launch approval

An older release could approve an enrolled owner before the first TLS pair
was installed. If that happened, keep Happy stopped. Before using
`setup_happy revoke`, independently retain the verified original
`approvalSHA256` from `setup_happy verify` and the original
`reviewSHA256`. Keep the exact `archive` name from the revocation receipt.
Do not recreate missing pins from the files you are trying to verify.

With the corrected installed release and its reviewed lock, use the
`install-management-tls` command above with the same independently
approved TLS inputs and append:

```sh
--archive "$ORIGINAL_REVOKED_DIRECTORY" \
--prior-review-sha256 "$ORIGINAL_REVIEW_SHA256" \
--prior-approval-sha256 "$ORIGINAL_APPROVAL_SHA256"
```

This only accepts the one complete original revocation, the same enrolled
installation, its original independent writable storage, and no current or
uncertain grant. It is not a certificate rotation or library migration.
For an interrupted recovery, use the same archive and pins with the
appropriate `complete-management-tls` or `resync-management-tls` check
above. It preserves the archived records and any already verified TLS
file. Success leaves Happy stopped and unapproved; any later approval
and start are separate actions.

For a **new** [separate library](../../../docs/files/owned-folders.md)
use a separate private input file and an independently authorized, mounted
file store on a different filesystem from app state. With Happy stopped,
first run `setup_happy check-first-library` for the same explicit
`AUTHORIZED_FILES` and independently reviewed release lock. It checks that
fnOS granted that exact, distinct writable mount, and refuses existing or
unfinished enrollment or launch records. Only continue on
`first-library-path-checked`. This is a read-only check, not permission or a
reservation. If any input or mount changes, stop and check again.

Confirm the separate enrollment plan on the terminal as the original
owner. Do not repeat enrollment for an existing library.

```sh
"$happy" folders-enroll --data="$state" --owner-input="$PRIVATE_FOLDER_OWNER_INPUT" \
    --media-root="$AUTHORIZED_FILES" --media-profile=mounted-media-v1
setup_happy preview
```

Check the new `mediaRegistrationSHA256` before approval. For an external
library, setup binds the private registration to the reviewed directory.
Start rechecks both and passes that exact path to Happy as
`--require-enrolled-media-root`. A new external enrollment under an old
approval, a changed registration or a missing pinned registration requires
reconciliation. Never delete a registration to switch storage. Legacy
app-only libraries and installations without a library require no external
registration pin. These commands do not provision TLS or start a service.

### Check a running worker once

After a separately authorized start, use `setup_happy check-ready` in the
same manager context as `setup_happy verify`. It checks the current approval
and sends one private readiness request. The existing supervisor checks its
child's loopback listener before and after the local HTTPS health probe.
Only a successful observation reports `workerReportedReady: true`. It is
not an owner login, independent proof of the running build, or continued
availability. A failure means readiness is unconfirmed; no start, stop,
repair or retry is performed. `cmd/main status` retains its process semantics.

To check the running package's authentication mode, use
`setup_happy check-owner-status` in that same approved context. It checks
the supervisor's listener ownership before and after one HTTPS request
to the fixed loopback origin with the private installation's public CA.
`ownerStatus` is `owner_enrolled_login_not_checked`, `owner_enrollment_required`
or `owner_recovery_required`. The latter two are unexpected for an approved
launch: reconcile the installation before doing anything else. This does
not authenticate, initialize or recover an account. A failed check or an
older supervisor without this operation leaves the mode unknown.

### Open the management page from another computer

This package has no desktop shortcut. After an approved start, Happy
listens on the **NAS** loopback interface. In your browser, the same
address refers to **your computer**. Keep both ends on IPv4 loopback.

1. Use an existing SSH account authorized for local forwarding to this
   NAS. Verify the NAS host key independently and ensure it is already in
   your trusted hosts. If local TCP port 16666 is busy, stop here. On the
   computer running the browser, replace `user@nas` and keep this running:

   ```sh
   ssh -N -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
     -L 127.0.0.1:16666:127.0.0.1:16666 user@nas
   ```

2. In another terminal on that computer, use the **public CA certificate**
   for this installation. Verify its fingerprint against the independent
   enrollment record first. The server certificate must cover the IP
   address `127.0.0.1` in its subject alternative names. Never copy the
   server key or TLS JSON. The tunnel alone does not prove readiness.

   ```sh
   curl -q --noproxy '*' --cacert /path/to/management-ca.pem \
     --silent --show-error --max-time 5 --write-out '\nHTTP %{http_code}\n' \
     https://127.0.0.1:16666/health/ready
   ```

3. Require HTTP 200 and `{"status":"ready"}`. On each client, the browser
   must separately trust this CA under your approved trust policy. If it
   uses a system trust store, use your organization's managed trust setup.
   Use a separate browser profile per NAS to isolate cookies, not CA trust.
   Open **https://127.0.0.1:16666/** and sign in as the enrolled owner.
   Do not substitute a hostname, another port or HTTP. Stop on any trust
   warning. Sign out and close the page before ending the tunnel with Ctrl+C.

## Disable future starts before changing a grant, upgrading or uninstalling

Stop Happy with the package manager and check for confirmed stopped status.
While the current release, its reviewed lock and its storage grant **still
match**, run `setup_happy verify` followed by `setup_happy revoke` using the
same values as above. Review the displayed current configuration and type
the separate `REVOKE Happy …` phrase at the terminal. This does not stop a
running service, issue new grants or delete user data.

Before uninstalling, revoke the current launch approval while the package
and its storage grant are still available. The pre-removal hook refuses
either active or incomplete launch records. An installation that has never
been approved needs no new grant. If only one record remains, keep Happy
stopped and reconcile the interrupted setup or revocation first. The hook
does not select the package manager's data-retention options.

The command moves the active approval and review, in that order, into a
new private `revoked-…` directory under `TRIM_PKGETC` and reports its name.
Starts remain disabled. Keep this directory for manual reconciliation;
the launcher does not search it for older approvals. After changing the
release or storage, review the new inputs and repeat preview, approval
and verification before starting. An interrupted archival, changed mount,
missing grant or already replaced binary needs independent reconciliation;
do not restore a record from an archive just to make a launch succeed.

### Complete one interrupted revocation

Before revoking, independently preserve the verified `reviewSHA256` and
SHA-256 of the exact approved `launch-approval.json` bytes. If either
was not recorded before interruption, **do not derive it from the leftovers**.
Keep the package stopped for independent reconciliation.

Only if the selected private archive contains just that approval and the
original review alone remains active, use the same installed version, actor,
lock and grant. By default the only other configuration-root entry allowed
is the optional `happy` directory. A second copy or hard link does not qualify.
For an upgraded installation with separate writable app and user-file mounts,
append `--retained-pair "$EARLIER_ARCHIVE:$EARLIER_REVIEW_SHA256:$EARLIER_APPROVAL_SHA256"`
once for **each** earlier complete revocation (at most eight). Use only the
independently retained name and digests from that version. The prior pairs
must be distinct, with the same actor, storage and registration. Missing pins,
another incomplete archive or ambiguous copies require manual reconciliation.

```sh
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
    setup finish-revoke --files "$AUTHORIZED_FILES" \
    --lock "$REVIEWED_LOCK" --lock-sha256 "$TRUSTED_LOCK_SHA256" \
    --archive "$REVOKED_DIRECTORY_NAME" --prior-review-sha256 "$OLD_REVIEW_SHA256" \
    --prior-approval-sha256 "$OLD_APPROVAL_SHA256"
```

Confirm `FINISH REVOKE Happy …` on the controlling terminal only after
checking the archive and original pins. This only moves the remaining review
without replacement. It never re-enables launch. On uncertain results,
leave stopped and inspect both locations; do not repeat or restore an approval.

## Check retained storage after upgrading a configured installation

Before revoking, run `setup_happy verify` and independently retain the
`approvalSHA256` of the verified private approval as `OLD_APPROVAL_SHA256`.
Keep the `archive` and `reviewSHA256` from the subsequent revocation receipt.
The directory review alone does not pin the previous media registration.
Never calculate the missing approval digest from a received archive.
Only a legacy installation with no registered media before or after the
upgrade may omit `--prior-approval-sha256`; that check does not establish
the original approval bytes. Upgrade hooks refuse active or unfinished launch
records, even if the process has stopped. If the private registration
selects an external folder, both upgrade hooks require its exact path once
in `TRIM_DATA_ACCESSIBLE_PATHS`. Restore the original grant and independent
writable mount before retrying. Other grants are not substitutes. Each
hook checks the selected directory and its mount across the stop barrier
without listing user files. Uninstall does not require that mount.
The hooks alone do not establish continuity between releases, verify a
new payload or grant permission to start it.

While the new installation is still stopped, use the new reviewed release
lock and the old receipt. Keep the same manager grant and package actor.

```sh
/usr/bin/python3 -IB "$TRIM_APPDEST/libexec/installer-input-preflight.py" \
    setup check-upgrade --files "$AUTHORIZED_FILES" \
    --lock "$NEW_REVIEWED_LOCK" --lock-sha256 "$NEW_TRUSTED_LOCK_SHA256" \
    --archive "$REVOKED_DIRECTORY_NAME" --prior-review-sha256 "$OLD_REVIEW_SHA256" \
    --prior-approval-sha256 "$OLD_APPROVAL_SHA256"
```

This read-only command verifies the new executable and checks the archived
review against the retained application, configuration and user-files
directories. The installation directory may have a new inode at the same
path. Application data and user files must be on **distinct writable Linux
mounts**. Separate directories on one mount do not qualify. This checks
mount IDs, read-only flags and actor access without writing probe files;
it does not establish distinct physical drives or test actual writes.
The result must show `stopped: true`, `enabled: false` and
`separateWritableMounts: true`. To keep these same checks through manual
approval, repeat that command with `setup approve-upgrade` in place of
`setup check-upgrade`. Both original digests are mandatory for this action.
When both are supplied, check that `approvalDistinct` is true. This compares
the proposed launch grant with the selected archived grant, not version
labels or JSON formatting. It does not prove a successful package install.
If false, approval is refused before confirmation. Keep Happy stopped and
reconcile the installed release with the package manager; do not restore
the revoked records. A legacy check without an approval pin omits this field.
Review the new release and storage before typing `APPROVE UPGRADE Happy …`
on the controlling terminal. It creates a new approval without starting
Happy. Verify it separately before starting. If interrupted after writing
only the matching review, repeat the full approval with the original pins
and grant. Never substitute a fresh approval for a failed retention check.
This path is not for first installation or moving data to another directory.

Before approving, independently retain `upgradeObservationSHA256` from
`check-upgrade` with both original revocation pins. If approval becomes
uncertain, keep Happy stopped. Run the same `check-upgrade` command with
`check-recorded-upgrade` instead, adding
`--upgrade-observation-sha256 "$ORIGINAL_UPGRADE_OBSERVATION"`.
A match only observes the existing approval, stopped state and retained
storage now. It does not prove the earlier command ran, permit replay, or
authorize starting. Do not reconstruct a missing observation.


### Abandon an interrupted upgrade approval

Before approving, retain the new `reviewSHA256` from `check-upgrade` with the
new release lock digest. If only the new review was written, you can abandon
approval **without enabling the service**. Keep the installation stopped;
repeat the exact `check-upgrade` command above, replacing `check-upgrade` with
`withdraw-upgrade-review` and adding
`--new-review-sha256 "$NEW_REVIEW_SHA256"`. Keep both old pins and the original
archive name. Do not infer a missing pin from a file left on the machine.

Review the proposed identities and type `WITHDRAW UPGRADE REVIEW Happy …`
on the controlling terminal. Supply the immediately preceding archive with
`--archive` and both prior pins. If other complete revocations remain, add
`--retained-pair "$EARLIER_ARCHIVE:$EARLIER_REVIEW_SHA256:$EARLIER_APPROVAL_SHA256"`
for each additional archive (up to eight). All approvals must be distinct,
with the same actor, storage, registration and unchanged grant and mounts.
If any original pin is missing or a record is ambiguous, leave Happy stopped.
This moves only the current review to `withdrawn-review.json` without
replacement; no account, data, authorization or package version is restored.
If the result is uncertain, leave stopped and reconcile the records.

## Private inputs, never inside the FPK

Use the manager's dedicated private directories (0700), with regular,
single-link 0600 files owned by the package actor. Keep these four roots
separate: installed target `TRIM_APPDEST`, application state `TRIM_PKGVAR`,
configuration `TRIM_PKGETC`, and an independently approved user-files path
in `TRIM_DATA_ACCESSIBLE_PATHS`. A label alone does not establish manager
identity, storage ACLs or physically separate mounts.

The existing enrolled state belongs under `$TRIM_PKGVAR/state`, including
`state.json`, `state.json.identity-required`, `management-tls.json` and
`management-ca.pem`. The private policy is
`$TRIM_PKGETC/happy/password-policy.json`. Provision both private JSON
records below separately, only after verifying the selected storage and
installed release. No packaged example enables launch.

* `$TRIM_PKGETC/launch-review.json`: exact fields `format`
  (`happy-fnos-installer-path-input-v1`), `appname` (`Happy`), integer
  `uid`, integer `gid` and `roots`. Each of `target`, `app`, `etc` and
  `files` in `roots` has an absolute `path`, integer `dev` and integer
  `ino` for that directory.
* `$TRIM_PKGETC/launch-approval.json`: exact fields `enabled` (only Boolean
  true opts in), `reviewSHA256` (SHA-256 of the exact review bytes),
  `payloadSHA256` and integer `payloadBytes` from the reviewed
  `app/bin/happy` lock entry. External folder libraries additionally require
  `mediaRegistrationSHA256`, the SHA-256 of Happy's exact private registration.
  Use lowercase hex digests. A changed payload
  or directory identity requires a fresh review. Withdrawing approval
  blocks the next launch; use `stop` to end an active instance.

References: [fnpack CLI](https://developer.fnnas.com/docs/cli/fnpack/),
[application framework](https://developer.fnnas.com/docs/core-concepts/framework/),
[manifest](https://developer.fnnas.com/docs/core-concepts/manifest/),
and [privilege configuration](https://developer.fnnas.com/docs/core-concepts/privilege/).
