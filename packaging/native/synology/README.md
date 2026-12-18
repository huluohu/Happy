# DSM 7 SPK staging metadata preflight

Already running? [Open the management page from another computer](#open-the-management-page-from-another-computer).

## Install a downloaded release for the first time

On a Linux workstation running Python 3.11+, download the SPK for your NAS,
`dsm-pair.json`, `release.json` and `SHA256SUMS.release` from the **same
formal GitHub Release** into an absolute `RELEASE_DIRECTORY`. You do not need the SPK
for the other architecture. From a trusted channel independent of the
downloads, obtain the approved SHA-256 of the entire `SHA256SUMS.release`
as `APPROVED_RELEASE_SEAL`. A hash copied only from the same download page
is not independent approval.

Choose the target from your DSM model's
[platform mapping](https://help.synology.com/developer-guide/appendix/platarchs.html):
`x86_64` for the released x86-64 package, or `armv8` for the released ARM64
package. Set `SELECTED_TAG` to the exact Release tag, including the leading
`v`. Use the verifier from the corresponding clean release source checkout:

```sh
python3 -IBS packaging/native/synology/verify-release-spk.py \
  --release-directory "$RELEASE_DIRECTORY" --release-tag "$SELECTED_TAG" \
  --release-seal-sha256 "$APPROVED_RELEASE_SEAL" --dsm-arch "$DSM_ARCH"
```

Check the reported `releaseTag` and `releaseSealSHA256` against your approved
values. The command verifies the tag, Synology build number, architecture,
source commit/tree and Linux binary digests against the exact local package
and pair. It reads without extracting files or invoking hooks. The downloaded
SPK is unsigned; this check is not a Synology signature, a compatibility
certification, or approval to install. If it reports
`dsmReadback: staged-media-v2-read-only`, the selected SPK contains exactly
the seven read-only tools declared in the independently pinned release seal,
and each tool's bytes matched. If the field is absent, this check does not
attest a readback profile.

For a private transfer where you already have independently approved SPK
and pair digests, the direct mode remains available. Use the full DSM
package version, including its build number (for example `1.2.3-7`):

```sh
python3 -IBS packaging/native/synology/verify-release-spk.py \
  --spk "$ABSOLUTE_SPK" --spk-sha256 "$APPROVED_SPK_SHA256" \
  --pair "$ABSOLUTE_DSM_PAIR_JSON" --pair-sha256 "$APPROVED_PAIR_SHA256" \
  --dsm-arch "$DSM_ARCH" --version "$DSM_PACKAGE_VERSION"
```

Keep the verified `binarySHA256` as `APPROVED_ELF_SHA256` for first-owner
setup and launch below. It is not the SPK archive SHA-256.

For a fresh installation only, use DSM **Package Center → Manual Install**
and select the exact verified SPK. If the wizard offers **Run after
installation**, leave it unchecked: Happy needs its own owner and TLS inputs
before it can start. An existing Happy installation is not a fresh install.
After installing, leave the package stopped and continue with the package-user
[setup and manual enablement](#generate-a-native-manually-enabled-dsm-7-stage).
Do not use a different architecture or bypass DSM warnings to force installation.

## Review the staging metadata

On the Linux build host, with kernel procfs available at `/proc`, pass the proposed staging directory and the package target
you intend to build. Use the exact DSM SDK architecture and minimum version
for your selected device; the preflight does not pick either one.

```sh
python3 -I packaging/native/synology/build-input-preflight.py /absolute/path/to/stage \
  --package "$PACKAGE_ID" --version "$PACKAGE_VERSION" \
  --dsm-arch "$DSM_ARCH" --minimum-dsm "$DSM_MINIMUM"
```

Without a payload pin, exit 0 means the two staged metadata files match the
explicit target. The JSON receipt includes the SHA-256 of each file. Exit 1 gives a typed refusal. This narrow
Happy profile requires one architecture string, DSM 7, package-user execution,
and no resource worker or privilege overrides. The only accepted INFO fields
are `package`, `version`, `arch`, `os_min_ver`, `maintainer` and `description`;
other fields (including install or lifecycle options) are rejected.
Architecture checking is a literal string match to the supplied target, not
validation against Synology's device or SDK mapping. It is not a generic
SPK linter.

Before creating `package.tgz`, put the unpacked Happy binary at
`package/bin/happy` in the stage and add `--payload-sha256 "$APPROVED_ELF_SHA256"`
to check its bytes against an independently approved hash and its ELF machine
against the selected DSM family. This optional check accepts the exact family/platform strings
`x86_64` or `geminilake` for ELF x86-64 and `armv8` or `rtd1619b` for
ELF AArch64, per Synology's [architecture mapping](https://help.synology.com/developer-guide/appendix/platarchs.html).
Keep the exact selected platform in INFO; the check does not rewrite it to
a family. Other target strings still work for metadata-only checks.

The preflight does not pack, sign, install, start, or verify the resulting
SPK or DSM device compatibility. It does not establish a package user's
runtime identity or authorize access to user folders.

See Synology's [required INFO fields](https://help.synology.com/developer-guide/synology_package/INFO_necessary_fields.html)
and [privilege configuration](https://help.synology.com/developer-guide/privilege/privilege_config.html).

## Assemble an unsigned review SPK

On Linux, use a prepared, private DSM 7 stage and a separately reviewed JSON
roster. The assembler does not generate or execute lifecycle hooks, invoke the
SDK, install the package, or sign it.

```sh
python3 -IB packaging/native/synology/build-spk.py \
  --stage "$ABSOLUTE_STAGE" --review "$REVIEW_JSON" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" --output "$NEW_ABSOLUTE_SPK"
```

The stage must contain exactly these files. Use modes `0644` for metadata,
icons and the payload archive, and `0755` for the seven lifecycle scripts.

- `INFO`, `conf/privilege` (package user, not root), `package.tgz`.
- `PACKAGE_ICON.PNG` (64 × 64), `PACKAGE_ICON_256.PNG` (256 × 256).
- `scripts/preinst`, `scripts/postinst`, `scripts/preuninst`,
  `scripts/postuninst`, `scripts/preupgrade`, `scripts/postupgrade`,
  and `scripts/start-stop-status`. Supply reviewed DSM scripts, not a
  placeholder that reports success without managing the service.

In `package.tgz`, include the reviewed, executable `bin/happy` and
`share/source.json` with exactly `revision`, `tree`, and `sha256` (the
Happy executable's SHA-256). Store ordinary files and directories only;
do not include credentials, live application state, or user files.
The JSON review uses exactly these keys:

| Key | Value |
| --- | --- |
| `format` | `happy-synology-spk-input-v1` |
| `package` | `Happy` |
| `version`, `dsmArch`, `minimumDSM` | Exact values from the reviewed `INFO` |
| `elfArch` | `amd64` or `arm64`, checked against the reviewed DSM target mapping |
| `revision`, `tree` | Full reviewed Git commit and tree IDs |
| `binarySHA256` | SHA-256 of the exact packaged Happy ELF |
| `files` | Object mapping every stage file path listed above to its SHA-256 |

The independent review digest is required, not inferred from the stage.
Assembly checks the approved bytes and ELF layout, then reads back the exact
SPK member set before creating the output. The source marker records the
reviewed source-to-binary binding; it is not signed build provenance.
The receipt does not establish Package Center acceptance, signing,
installation, runtime, or device compatibility.

Lifecycle scripts must keep packaged code under the DSM target directory,
persistent Happy state in package-owned storage, and user files in a
separately selected, authorized directory. Neither a switch of package target
nor removal of the package authorizes touching the user directory. The
assembler does not create or repermission a share, infer mount independence,
or implement the vendor lifecycle.

See Synology's [SPK structure](https://help.synology.com/developer-guide/synology_package/introduction.html)
and [required lifecycle scripts](https://help.synology.com/developer-guide/synology_package/scripts.html).

## Package the verified Linux product pair

Use a clean checkout with both native Linux products and build records
already present. Supply the exact SDK target and minimum DSM version for
each device, the two approved executable pins, both icons and a new private
absolute output directory outside the checkout. Both targets must specify
DSM 7.0-40314 or later: the generated hooks use the
[permanent package data directory](https://help.synology.com/developer-guide/integrate_dsm/fhs.html)
(`SYNOPKG_PKGVAR`). Select the actual device and SDK minimum if higher.
The pinned Go toolchain
reads the product metadata without recompiling.

```sh
python3 -IB packaging/native/synology/prepare-pair.py \
  --native-version "$NATIVE_VERSION" --version "$PACKAGE_VERSION" --icons "$ICON_DIR" \
  --amd64 "$AMD64_DSM_ARCH" "$AMD64_DSM_MINIMUM" "$APPROVED_AMD64_ELF_SHA256" \
  --arm64 "$ARM64_DSM_ARCH" "$ARM64_DSM_MINIMUM" "$APPROVED_ARM64_ELF_SHA256" \
  --output "$REVIEW_DIR"
```

If the Linux build was transferred from another workstation, use a clean
checkout of the **same commit**, with the pinned Go toolchain already
installed for metadata inspection. In a private directory outside the
checkout, retain both `happy-native-$NATIVE_VERSION-linux-{amd64,arm64}.tar.gz`
archives and the original `native-evidence/happy-$NATIVE_VERSION/` subdirectory
with each architecture's `-inventory.json`, `-product.json` and `-helper.json`.
Keep exact bytes and names, single-link regular files, no symlinks or
group/other write permissions. Do not edit paths inside these records.
Add all three options below to the prepare command, retaining both approved
ELF hashes, target settings and the original native version:

```sh
  --native-archives "$TRANSFERRED_PACKAGES" \
  --amd64-native-pins "$APPROVED_AMD64_ARCHIVE_SHA256" "$APPROVED_AMD64_INVENTORY_SHA256" \
  --arm64-native-pins "$APPROVED_ARM64_ARCHIVE_SHA256" "$APPROVED_ARM64_INVENTORY_SHA256"
```

Use independently approved archive and inventory hashes. The original
build host is not accessed. The output contains only unapproved stages.
After separate review of both, use the `--reviewed-stages` build command
below, **not** the local build-record command.

For the same two DSM targets, you can replace `--version "$PACKAGE_VERSION"`
above with `--next-after "$PREVIOUS_DSM_PAIR_JSON" "$APPROVED_PAIR_SHA256"`.
Use the independently approved SHA-256 of the previous `dsm-pair.json`
(0600) and retain both original SPKs beside it at their recorded absolute
paths. This keeps the feature version and increments the common build
number by one. Optionally add `--next-feature "$FEATURE_VERSION"` to raise
the feature version. Compare the selected predecessor with what is actually
installed: this does not inspect a device, approve a release or run an upgrade.

If the original build directory is unavailable, copy the intact
`dsm-pair.json` (0600) and both original, unrenamed SPKs together into
a different private directory. Replace `--next-after` and its arguments
with `--relocated-predecessor "$MOVED_PAIR_JSON" "$APPROVED_PAIR_SHA256"`.
Use the absolute path of the copied receipt and its independently retained
original digest. Do not edit paths or reissue the receipt. Both recorded
paths must share the original directory. This mode reads only the two
local SPK siblings, checks both contents and retains the same version
rules, including optional `--next-feature`. It does not install an upgrade.

Review both `stage/` directories, including callbacks, and independently
approve each `review.json`. The ELF pins are not review approvals.
Use `$REVIEW_DIR/amd64/review.json` as `AMD64_REVIEW` and
`$REVIEW_DIR/arm64/review.json` as `ARM64_REVIEW`.

```sh
python3 -IB packaging/native/synology/build-pair.py \
  --native-version "$NATIVE_VERSION" --icons "$ICON_DIR" \
  --amd64 "$AMD64_REVIEW" "$APPROVED_AMD64_REVIEW_SHA256" \
  --arm64 "$ARM64_REVIEW" "$APPROVED_ARM64_REVIEW_SHA256" \
  --output "$NEW_PRIVATE_DIRECTORY"
```

For offline assembly after both native products and both full stages have
been independently reviewed, replace `--native-version "$NATIVE_VERSION"
--icons "$ICON_DIR"` above with `--reviewed-stages "$REVIEW_DIR"`. Keep
the same two review files under their original architecture directories
and use independently approved digests. Run from the same clean Git source
with the same Python and compression environment. This mode reproduces the
package layout and hooks from that source and the pinned staged payloads;
it neither needs the original build directory nor rechecks Go provenance.
Do not use it to skip product or source approval.

The output directory must be new, absolute and outside the checkout. Use
only the two unsigned SPKs recorded in the final `dsm-pair.json`. If the
receipt is absent, the pair is incomplete. For the six-platform draft,
pass `--dsm-pair "$NEW_PRIVATE_DIRECTORY/dsm-pair.json"` to
`scripts/join-platform-cohort.py` instead of the separate DSM arguments.
It checks the package versions and the INFO targets against the ELF
architectures. This is not a signature or permission to install.

## Reconstruct a pair after losing the stage directories or paired receipt

Keep both original unsigned SPKs from this assembler (private, mode 0600,
single-link regular files), their independent whole-file pins and both
matching approved reviews. From the same clean Git checkout with matching
Python and compression versions, use absolute paths:

```sh
python3 -IB packaging/native/synology/build-pair.py \
  --retained-pair "$AMD64_SPK" "$APPROVED_AMD64_SPK_SHA256" \
                  "$ARM64_SPK" "$APPROVED_ARM64_SPK_SHA256" \
  --amd64 "$AMD64_REVIEW" "$APPROVED_AMD64_REVIEW_SHA256" \
  --arm64 "$ARM64_REVIEW" "$APPROVED_ARM64_REVIEW_SHA256" \
  --output "$NEW_PRIVATE_DIRECTORY"
```

This reproduces both package envelopes exactly after replaying their
generated stage profiles from source. It publishes the pair together,
without replacing an existing directory. The new dsm-pair.json refers to
the new local paths; it does not recreate the original receipt or carry
over its approval. Review that receipt separately before any downstream
use. No Go build provenance is rechecked, no package code runs, and this
does not authorize installation, rollback or access to DSM data.

## Recover an exact retained SPK without rebuilding Happy

If the stage or compiler is no longer available, use a previously retained
unsigned SPK from this assembler on the Linux build host. Supply its original
independently approved whole-package digest and the matching review pin,
not hashes calculated from the recovery inputs themselves.

```sh
python3 -IB packaging/native/synology/build-spk.py \
  --retained-spk "$SAVED_SPK" --retained-sha256 "$APPROVED_SPK_SHA256" \
  --retained-dsm-arch "$DSM_ARCH" --review "$REVIEW_JSON" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" --output "$NEW_ABSOLUTE_SPK"
```

This rechecks the reviewed files and executable and reconstructs a new
private archive only if its bytes match the original package exactly.
No hook runs. The archive contains neither the owner configuration nor
the user library. Keep separate verified data backups. Recovering the
package file does not authorize a downgrade, make a newer database
readable by an old binary, or perform a DSM reinstall.

## Rebuild an approved package in one command

From the exact clean, reviewed source checkout, use the previously reviewed
JSON from the stage generator below, without editing it. Supply its
**independently approved** SHA-256, not a digest computed during this run.
Keep review material and the new private output outside the checkout.

```sh
python3 -IB packaging/native/synology/build-reviewed.py \
  --review "$REVIEW_JSON" --review-sha256 "$APPROVED_REVIEW_SHA256" \
  --dsm-arch "$DSM_ARCH" --icons "$ICON_DIR" --output "$NEW_ABSOLUTE_SPK"
```

This rebuilds the web assets and native Linux Go product. Add
`--binary "$HAPPY_ELF"` to reuse the approved executable and skip both
compilations. Both paths check the pinned Go toolchain, product role, target,
clean Git revision, executable digest and full approved roster before
assembly. A changed script, icon, compiler output or archive fails the build;
prepare a new review separately rather than overriding the pin. The output
is unsigned. Run concurrent source builds in separate clean worktrees.

## Generate a native, manually enabled DSM 7 stage

This optional profile requires a **dedicated non-root Happy package user**,
a DSM 7 package environment with `SYNOPKG_PKGNAME=Happy`, `SYNOPKG_PKGDEST`
and `SYNOPKG_PKGVAR`, Linux procfs, directory flock and Python 3.9+ at
`/usr/bin/python3`. Both paths must resolve to the standard
`/volumeN/@appstore/Happy` and `/volumeN/@appdata/Happy` layout respectively.
Do not switch the privilege declaration to root to work around a refusal.

On a Linux build host with Python 3.11+, supply the reviewed native Happy
executable (mode 0755) and both PNGs named above. The output must be a new
absolute directory under a private parent.

```sh
python3 -IB packaging/native/synology/prepare-stage.py \
  --binary "$HAPPY_ELF" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --revision "$GIT_REVISION" --tree "$GIT_TREE" --icons "$ICON_DIR" \
  --version "$PACKAGE_VERSION" --dsm-arch "$DSM_ARCH" \
  --minimum-dsm "$DSM_MINIMUM" --output "$NEW_DIRECTORY"
```

Review `stage/` and `review.json` under the new directory independently,
including all seven generated callbacks and both maintenance scripts in
`package.tgz`. The generated review **is not
approval**. Use the assembler above only after obtaining its approved digest.
The stage contains no credentials, launch grant, owner state or user share.

Installation verifies the executable and creates only a private
`$SYNOPKG_PKGVAR/happy` directory (0700). It never starts Happy. Prepare an
enrolled native owner, password policy and trusted loopback management TLS
profile there as the package user before enabling. Only after reviewing
the deployment, place the approved executable SHA-256 plus a single newline
in `happy/enable` (package-owned, 0600). The service uses HTTPS on
`127.0.0.1:16666`. The hooks neither provision nor authorize a user share;
keep user files outside the package target and application data.

For a fresh install or a completed upgrade, use the following alternative
to writing `enable` by hand. The reviewed package includes the setup commands
beside their matching `lifecycle.py` in
`/var/packages/Happy/target/share/happy/maintenance`. With Happy stopped, use
only a separately authorized Happy package-user session with the package
environment described above, outside all callbacks. If unavailable, do not
substitute root or simulate a callback. These commands never run automatically.

On a fresh install, use `import-password-policy.py --help` before first
owner enrollment and `import-management-tls.py --help` immediately after
enrollment, before configuring services. Invoke each with `/usr/bin/python3
-IBS`, using independently approved input hashes. Neither grants launch.

If the first import stopped before publication and the only file in the
app directory is a complete private `.policy-<32 lowercase hex digits>`,
review that file independently. Reuse the original external policy file
and both approved hashes. Replace `--confirm import-first-policy` with
`--confirm finish-staged-policy --staged-policy-id "$APPROVED_DEV_INO"`
using the reviewed decimal device and inode (`stat -c '%d:%i'`). This
rechecks and renames the same file without replacing an installed policy.
If the file is partial or there are other entries, stop and preserve them.

After importing the first password policy, **before importing TLS**, use
a private foreground terminal owned by the Happy package account. Reuse
the two approved hashes, without `--policy`:

```sh
/usr/bin/python3 -IBS /var/packages/Happy/target/share/happy/maintenance/import-password-policy.py \
  --binary-sha256 "$APPROVED_ELF_SHA256" --policy-sha256 "$APPROVED_POLICY_SHA256" \
  --confirm enroll-first-owner
```

This opens Happy's own first-owner prompt. Enter account details only
there. Review the plan before confirming its exact ID. The command does
not recover an existing account or start Happy. If enrollment is uncertain,
keep Happy stopped; do not delete state or retry as another user. Continue
with the initial TLS import only after Happy confirms enrollment.

To retain an independent review **before** the first publication, optionally
add `--emit-pair-review` to `--confirm import-initial-tls`. Use a private
interactive terminal or dedicated stdin/stdout pipes with a trusted controller.
Do not share the streams with other readers or writers or redirect them to
regular files. After staging both files, the tool writes one unbuffered stdout
line and waits with the package locks held. One **180-second** deadline covers
the entire exchange, including blocked output and a partial line on stdin:

```text
dsm-tls-prepublish-v1 APP_DEV_INO CA_DEV_INO TLS_DEV_INO REVIEW_SHA256
```

Check the identities against the private application directory and the
two staged files, respectively. Save the complete line independently and
durably outside the installation, source and backup directories. **Only then**
enter the final digest alone and press Enter. Do not echo it automatically.
A timeout, incomplete write or wrong acknowledgment leaves both files staged
before the first rename. There is no automatic cleanup or service restart.
Keep Happy stopped, review the pending files and follow the staged recovery
procedure below. This is a plan, not a success receipt. The tool cannot
verify that you kept it.

If the first `import-management-tls.py` was interrupted, keep Happy stopped
and **do not grant launch**. Use the same package user, original private
input directory and independently approved binary, CA and TLS SHA-256 values.
Repeat the original arguments **except** `--confirm`, choosing one case:

- Before `management-ca.pem` appears, if only the complete
  `.initial-management-tls.pending` exists, use
  `--confirm finish-staged-tls --staged-tls-id "$APPROVED_TLS_DEV_INO"`.
  If `.initial-management-ca.pending` is also present and complete, add
  `--staged-ca-id "$APPROVED_CA_DEV_INO"`. Each ID is the reviewed file's
  decimal device and inode (`DEV:INO`).
- After `management-ca.pem` appears, with only the TLS file still pending,
  use `--confirm complete-initial-tls` without staged IDs.

Neither command repairs truncated files or replaces published files. If
both final files exist or the layout differs, do not retry either step.
Keep the package stopped until the installation has been reviewed.

If both final files exist and the final reply was lost, use the retained
prepublication line from the optional procedure. Repeat the original
arguments, omitting `--emit-pair-review` and replacing `--confirm` as follows:

```sh
--confirm inspect-installed-tls --pair-review-sha256 "$REVIEW_SHA256" \
  --installed-app-id "$APP_DEV_INO" --installed-ca-id "$CA_DEV_INO" \
  --installed-tls-id "$TLS_DEV_INO"
```

Use the same approved binary and CA/TLS digests and the same unchanged
input directory, files and initial account state. Even same-byte input
replacement can invalidate the review. Never reconstruct it from current
files. A match describes only the current objects. It cannot prove earlier
success or durable publication. This check does not write, rename, issue
certificates or grant launch permission. With no prior independent record,
do not use it.

Supply the independently approved **installed binary** digest, not the SPK
digest. The host must support Linux `renameat2(RENAME_NOREPLACE)`.

```sh
/usr/bin/python3 -IBS /var/packages/Happy/target/share/happy/maintenance/configure-launch.py \
  --binary-sha256 "$APPROVED_ELF_SHA256" --confirm allow-manual-start
```

This checks the stopped state, private inputs, local TLS, password policy and
any enrolled media before writing the launch grant. It does not enroll an
owner, replace an existing grant or start Happy. Use the normal package
start action separately. If the result is uncertain, inspect the existing
grant before retrying. Never reuse a previous version's approval.

If the grant command failed **after** publishing `enable`, do not assume
manual launch is blocked. With Happy stopped and the existing state lock
available, the same package user can recheck and sync the existing grant.
First review that specific file and its decimal device and inode
(`DEV:INO`), the installed binary and the intended launch inputs. Do not
derive approval from a file merely because it occupies the expected path.

```sh
/usr/bin/python3 -IBS /var/packages/Happy/target/share/happy/maintenance/configure-launch.py \
  --binary-sha256 "$APPROVED_ELF_SHA256" --confirm finish-manual-start \
  --grant-id "$APPROVED_ENABLE_DEV_INO"
```

This confirms the reviewed grant as it stands now, not the history of the
previous command or a successful startup. It never creates or replaces a
grant. A missing grant, unavailable state lock, changed file, failed sync or
unverified inputs leave the result unconfirmed. Do not manufacture a lock;
resolve the cause before retrying or withdrawing permission.

To withdraw that permission without uninstalling Happy, stop the package
first. As the same package user, outside any callback, run:

```sh
/usr/bin/python3 -IBS /var/packages/Happy/target/share/happy/maintenance/configure-launch.py \
  --binary-sha256 "$APPROVED_ELF_SHA256" --confirm revoke-manual-start
```

This removes only the matching private grant for the installed binary.
Repeating it with no grant is safe. It does not stop a running service,
change settings or access user media. To start again, review and grant
permission again before using the package start action.

An interrupted approval can leave one complete `.launch-xxxxxxxx` but
**no** `enable`. That blocks upgrade. To decline the unpublished permission
without first activating it, keep Happy stopped, exclude other package-user
writers and use the reviewed **installed** tool as that package user.
Independently review the current binary and the sole private staged file
(its full contents must be the binary digest and one newline). Record
decimal device and inode (`stat -c '%d:%i'`) separately for the file
and the `$SYNOPKG_PKGVAR/happy` directory, not the package var parent.

```sh
/usr/bin/python3 -IBS /var/packages/Happy/target/share/happy/maintenance/configure-launch.py \
  --binary-sha256 "$APPROVED_ELF_SHA256" --confirm withdraw-staged-manual-start \
  --grant-id "$APPROVED_STAGED_DEV_INO" --app-id "$APPROVED_APP_DEV_INO"
```

Success retains the original 0600 file as
`$SYNOPKG_PKGVAR/.withdrawn-launch-DEV-INO`, outside Happy's application
directory. It does not approve the upgrade or change any existing active
grant. If interrupted, preserve both locations and inspect them before
retrying. Never remove ambiguous or incomplete files by hand. This does
not replace a backup or bypass other upgrade checks.

For a **new empty** library on a separate persistent filesystem, keep
Happy stopped. Use the approved installed Happy executable and the same
dedicated package account in a private foreground terminal. Verify the
resolved absolute application directory (`APP_DATA` is the installed
`$SYNOPKG_PKGVAR/happy`) and mounted private user-files directory first.
Keep the private owner-input file outside both directories; supply only
its absolute path. As the package user, check the exact new destination
first. This checks the package's storage rules without granting permission,
reserving the mount, or creating anything. If the mount changes, recheck.

```sh
/usr/bin/python3 -IBS /var/packages/Happy/target/share/happy/maintenance/configure-launch.py \
  --binary-sha256 "$APPROVED_ELF_SHA256" --check-first-library "$PRIVATE_MEDIA_MOUNT"
```

Continue only on `first-library-path-checked no-approval-or-reservation`.
Before enrolling, repeat that command with `--check-maintenance-capability`
if you need DSM's paired backup or managed upgrade. Continue for that use
only if it also reports `external-library-unique-mount-id-available`. These
operations require the unique mount ID Linux added upstream in 6.8; a DSM
release number alone cannot establish that capability. An unavailable or
unconfirmed result is not a reason to change mounts or force enrollment.
Happy without an external library does not need this check. A positive
result checks only this mount's current kernel capability, not whether an
existing library, backup or upgrade is approved or will succeed.

The existing owner must review the enrollment plan and type its exact ID.
Do not use this operation on a backup or an existing library.

```sh
/var/packages/Happy/target/bin/happy folders-enroll \
  --data="$APP_DATA" --owner-input="$OWNER_INPUT" \
  --media-root="$PRIVATE_MEDIA_MOUNT" --media-profile=mounted-media-v1 \
  --registration-receipt=sha256
```

Only after successful exit and a final `enrolled` result, review and
retain `registrationSHA256` separately for `APPROVED_REGISTRATION_SHA256`
below. This is a digest of the new registration, not permission to restore
or start. Omitting the receipt option keeps the original status-only result.
If output was lost or enrollment was interrupted, preserve both directories.
A leftover `.folders-enrollment-*` entry in the application directory
blocks DSM start and manual launch approval, including interrupted approvals.
Stop, withdrawal and read-only inspection remain available. Preserve the
entry for investigation; do not remove it to force startup.
Do not retry to obtain a digest or infer approval from an existing file.

After the owner has explicitly enrolled an independent library with Happy
(`folders-enroll` with `-media-root` and `-media-profile mounted-media-v1`),
the next start reads Happy's private registration and passes its exact path
as `--require-enrolled-media-root`. The mount must already exist, be writable
and package-private, and use a different filesystem from app data. The
launcher checks the registered mounted-media-v1 catalog with the reviewed
binary before starting. A missing disk or invalid catalog refuses launch
instead of creating a local replacement. Existing app-only registrations
and installations without folder enrollment need no extra mount. The
launcher neither mounts nor imports, moves or deletes user files.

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

### Create and compare a private stopped backup

Stop Happy first. Use a separately authorized maintenance session as the
existing non-root Happy package user, outside any callback, with **no**
`SYNOPKG_*` environment variables. Do not switch identities, change file
permissions or manufacture a callback. If no such session is available,
this command is not available. Package Center runs the package callbacks as
the package account, but that does not provide an interactive maintenance
session. A normal administrator shell or root is not accepted.
The installed tool resolves the DSM
[package links](https://help.synology.com/developer-guide/integrate_dsm/fhs.html)
`/var/packages/Happy/target` and `/var/packages/Happy/var` and requires the
volume-installed layout above.

During independent package review, retain SHA-256 pins for
`share/happy/maintenance/backup-pair.py` and its sibling `lifecycle.py`.
Before execution, independently check both installed files against the
reviewed bytes. The program's own checks cannot establish initial trust.

The supported source is the flat private app profile with
a registered `mounted-media-v1` library on a different filesystem. This
does not back up a whole NAS share, other service directories, a launch grant
or a live lock. A successful retry of an interrupted stop may leave a private
`.retained-stopped-*` receipt. Keep it in place: the backup tool verifies
it against the original app and file identities without archiving it.
Unknown entries and pending operations are refused.

The archives contain **plaintext secrets, including TLS private material**.
Choose a separate encrypted backup filesystem yourself. The helper checks
that its pre-existing destination parent is private (0700), belongs to the
package user and is on neither source filesystem. It cannot check encryption.
Verify the mounted destination before recording its decimal device and inode
(`stat -c '%d:%i' "$VAULT"`). Set `PAIR` to a new absolute directory name
immediately below that parent. Use the independently approved installed ELF
digest and the original approved SHA-256 of `file-folders-enrolled-v1.json`.
Do not infer approval from the current files.

```sh
tool=/var/packages/Happy/target/share/happy/maintenance/backup-pair.py
/usr/bin/python3 -IBS "$tool" create --binary-sha256 "$APPROVED_ELF_SHA256" \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --lifecycle-sha256 "$APPROVED_LIFECYCLE_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --confirm private-plaintext
```

Keep the printed receipt digest separately as `RECEIPT_SHA256`. Before
changing versions or mounts, compare the two archives and receipt with the
same unchanged, stopped sources:

```sh
/usr/bin/python3 -IBS "$tool" compare --binary-sha256 "$APPROVED_ELF_SHA256" \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --lifecycle-sha256 "$APPROVED_LIFECYCLE_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$RECEIPT_SHA256"
```

Creation uses Linux `renameat2(RENAME_NOREPLACE)` for `app.tar`,
`media.tar` and `receipt.json` as one directory. On an uncertain result,
keep Happy stopped and preserve the destination for inspection. A match
does not authorize restoration, downgrade or an upgrade.

### Verify a V2 backup without the original disks

For a new backup, use `create-v2` instead of `create` in the command
above, from the reviewed installed tool. It uses the same stopped profile
and fresh output rules, adding a private per-file inventory to the receipt.
V1 and V2 are separate: `compare`, `restore-preflight` and
`prepare-restore` above or below use only V1. Do not relabel old backups.

While both original disks and the same installation are available, stop
Happy and use the installed tool with the `compare` command above, changing
the operation to `compare-v2` and supplying the independent V2 receipt
digest. `matched-v2` verifies both archives and the per-file inventory
against the current stopped sources and original mount observation. It
does not approve an upgrade. After a remount the observation can differ
even if the bytes match; `verify-cold-v2` checks only the retained backup.

To prepare for a lost reply, add `--emit-create-review` to `create-v2`
and keep stderr in a separate private record. `create-v2-candidate SHA256`
appears after the stopped source and both staged archives have been checked,
but **before** publication. It does not mean a backup was created. If the
command does not report `created-v2`, keep Happy stopped and preserve the
destination; do not retry creation into it. If the exact original destination
exists, use `compare-v2` with that independently retained candidate digest
and the original approvals. Only `matched-v2` confirms the three final files
and unchanged stopped sources. Without the original candidate record or on
any mismatch, preserve the files; do not derive approval from the destination
or treat it as a restore or upgrade authorization.

Before losing access to the installation, retain a separately reviewed
0644 copy of `backup-pair.py` (outside the backup directory), its approved
SHA-256, the original approved product and registration digests, the
backup parent device/inode and the digest printed by `created-v2` in a
separate trusted record. Do not derive these pins from the backup. The
registration digest binds the approved owner and original library scope;
it does not transfer ownership.

If only the separate reader copy has been lost, and the original
independent approvals still exist, use the matching original generated
SPK, its full review and the **original reader's** approved SHA-256.
On an offline Linux workstation as a non-root user, use absolute paths
outside all installations and backups. Choose a new directory inside a
private 0700 parent. Do not run in a package callback.

```sh
python3 -IBS packaging/native/synology/build-spk.py --export-cold-tool \
  --retained-spk "$SAVED_SPK" --retained-sha256 "$APPROVED_SPK_SHA256" \
  --retained-dsm-arch "$DSM_ARCH" --review "$ORIGINAL_REVIEW" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" --tool-sha256 "$APPROVED_TOOL_SHA256" \
  --output "$NEW_OFFLINE_DIR"
```

This publishes only `backup-pair.py` (0644), never runs it and does not
read the backup. After success separately confirm the bytes, permissions
and account before using the file as `REVIEWED_TOOL_COPY`. Keep any
uncertain output for review without running it. A different reader, a newer
SPK or an approval derived from the recovery inputs is not a substitute.
This does not authenticate an owner, change a mount or restore data.

With the same authorized non-root Happy package account and original
private backup parent still available, independently verify the retained
script *before* invoking it. No installation links, source data, product
executable, lifecycle script or service are needed:

```sh
/usr/bin/python3 -IBS "$REVIEWED_TOOL_COPY" verify-cold-v2 \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256"
```

`cold-verified-v2` confirms byte integrity against the independently
retained receipt, including both complete archives and their member
names, sizes, modes and SHA-256 values. It does not prove a different
machine can use the contents, extract files, contact old mounts, restore
a service, change registration or approve an upgrade.

### Retain both V2 archives together in a new encrypted vault

Only for an explicit decision by the original owner to keep **another
plaintext copy including application secrets and TLS material**. For media
alone use the next section. Keep Happy stopped; use the same non-root Happy
account, independently reviewed source checkout, pinned V2 reader and
original approvals above. Do not use a vault under a live data root.

First independently verify encryption at rest, separate physical storage,
access controls and the actual destination mount. If unsure, stop. Prepare
a dedicated empty private directory (0700, package user) on that other
filesystem. Independently record its decimal `DEV:INO:MOUNT_ID`: the first
two values are `stat -c '%d:%i'`, the third is Linux `mnt_id` from the
opened directory's `/proc/self/fdinfo` entry in the same mount namespace.
These IDs and different filesystem device numbers **do not verify**
encryption or physical isolation. Keep both vaults and the trusted tools
under exclusive custody. After explicit approval only:

```sh
/usr/bin/python3 -IBS scripts/retain-dsm-cold-pair.py \
  --pair "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256" \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --vault "$NEW_PRIVATE_VAULT" --vault-id "$APPROVED_DEV_INO_MOUNT" \
  --confirm owner-approved-encrypted-vault-v2
```

Successful exit with `retained-cold-v2` reports the **same** receipt digest.
Only `receipt.json`, `app.tar` and `media.tar` are copied, unchanged and
0600, published together as `cold-v2/` without replacement. Keep the
original. Independently run the preceding `verify-cold-v2` command with
the new `cold-v2` path, the approved new parent's **DEV:INO only** and all
original pins. No running-service, launch, old checkpoint, migration or
restore authority carries over. On any uncertainty preserve the private
`.cold-v2.incomplete` or `cold-v2` directory; a final sync may fail after
publication. Do not adopt leftovers or retry in place.

### Export only the file library for offline review

If the original owner has explicitly authorized this export, use the same
stopped, non-root Happy package account, original private backup parent
and independently retained approvals for that original V1 or V2 backup. Work from an independently
reviewed source tree containing the exporter and its matching
`packaging/native/synology/backup-pair.py`; supply the reviewed digest of
that **tool**, never one selected by the backup. Approve the exact original
library path as text. Do not point the exporter at live application data.

Choose a new, empty, encrypted, private 0700 directory on independent
storage outside any package or live library. Check the physical separation,
mount and ownership yourself. The exporter checks device numbers but
cannot identify a physical disk or verify encryption. Independently record
the directory ID with `stat -c '%d:%i'` and keep it quiescent.

```sh
/usr/bin/python3 -IBS scripts/export-dsm-folder-copy.py \
  --pair "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256" \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" --original-media-root "$ORIGINAL_MEDIA_ROOT" \
  --private-parent "$EXPORT_PARENT" --private-parent-id "$EXPORT_PARENT_ID" \
  --confirm export-private-media-v2
```

For an original V1 pair, use the original V1 receipt digest instead of
`V2_RECEIPT_SHA256` and use `--confirm export-private-media-v1`. The tool
checks both original archives and the source approvals before producing the
same two media-only files on the separate private filesystem. V1 cannot use
the V2 pending, finish or staged-review modes. If a V1 attempt is interrupted,
preserve the output for private inspection; do not retry into that directory.

Only after `offline_media_exported`, retain the printed SHA-256 values
separately. The new `offline-media/` contains the original confidential
registration and `media.tgz`, not account state, TLS or an application backup.
Do not launch it. If interrupted, preserve any partial directory privately;
do not reuse it. Only mounted-media-v1 libraries within the native copy
limits are supported (64 blobs, 32 MiB each, 124 MiB total).

On a trusted Linux receiver use the original root text, both independently
approved digests, and a separately approved compatible reader with
[`verify-native-folder-copy.py --emit-import-manifest`](../../../scripts/verify-native-folder-copy.py).
Verify catalog contents there before approving that manifest and choosing a
new, unused private parent and ID for
[`stage-native-folder-copy.py`](../../../scripts/stage-native-folder-copy.py).
No path, owner or installation authority transfers. Neither step remaps the
old registration or activates a replacement library.

### Retrieve inactive copies from an original V1 backup without the live disks

Use only an intact V1 pair made with `create`. Keep Happy stopped. Use a
separately approved offline copy of the tool supporting `prepare-cold-v1`,
as the authorized Happy package user without callback variables. Use the
same encrypted, unused and separately mounted destinations and private
backup directory required below. Supply the original independently retained
V1 receipt, ELF and registration pins. Do not calculate approvals from the
received backup, rename files or convert the receipt.

Before provisioning candidate disks, verify the original pair on its own:

```sh
/usr/bin/python3 -IBS "$REVIEWED_TOOL_COPY" verify-cold-v1 \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$RECEIPT_SHA256"
```

`cold-verified-v1` reports the original receipt digest after checking both
complete archives. It does not access the installed package or original
library, write to a destination, or authorize a restore, upgrade or start.
Use `verify-cold-v2` for V2, never interchange the receipt types.

```sh
/usr/bin/python3 -IBS "$REVIEWED_TOOL_COPY" prepare-cold-v1 \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$RECEIPT_SHA256" \
  --candidate-app "$EMPTY_APP" --candidate-app-id "$EMPTY_APP_ID" \
  --candidate-store "$EMPTY_STORE" --candidate-store-id "$EMPTY_STORE_ID" \
  --confirm prepare-inactive-cold-v1
```

`prepared-inactive-cold-v1` means both original streams were checked and
their private copies read back. These contain plaintext secrets. Neither
copy is an active library or a launch grant. Do not point Happy at either
directory. V1 has no resumable journal. On interruption, retain both
directories and use fresh empty destinations for a new attempt. No V2
receipt is created.

### Prepare inactive copies from a V2 backup with the live disks absent

Use the same trusted backup, independent pins and reviewed offline tool as
for `verify-cold-v2`. Keep the service stopped. Independently approve
two **new, empty** 0700 directories owned by the Happy account, one on
each of two separate, encrypted filesystems other than the backup volume.
Keep them outside any deployed package or user library. Record each
decimal device and inode (`stat -c '%d:%i'`) after checking the mounts.
The tool rejects the original registered media path, but the V2 inventory
cannot identify an old device mounted elsewhere or determine encryption.
Do not proceed unless both destinations are known to be unused.

```sh
/usr/bin/python3 -IBS "$REVIEWED_TOOL_COPY" prepare-cold-v2 \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256" \
  --candidate-app "$EMPTY_APP" --candidate-app-id "$EMPTY_APP_ID" \
  --candidate-store "$EMPTY_STORE" --candidate-store-id "$EMPTY_STORE_ID" \
  --confirm prepare-inactive-cold-v2
```

The command verifies the full backup before writing either destination.
`prepared-inactive-cold-v2` plus a digest confirms readback of both
inactive copies. Treat these plaintext files as confidential. Only the
identity-required marker keeps its original name. Registration, account
state, TLS, settings, the index and user blobs all have an extra
`.inactive` suffix. The old registration still points at the original
storage. There is **no service restoration**: safe remapping, fresh owner
review and activation are not provided. Never rename or launch the copies.

There is no transaction across filesystems. A failed operation may leave
`.happy-app.incomplete` or `happy-app.inactive` and/or
`.happy-store.incomplete` or `happy-store.inactive`. Preserve them
privately for inspection. No cleanup, replacement or startup is attempted.

### Recheck the contents of both inactive copies

Keep Happy stopped. Use the original independent pins and a separately
approved offline tool, under the package account as above.

For a **V2 byte comparison**, use the same two parent directories and
independently recorded IDs as in `prepare-cold-v2`, not their `.inactive`
children. Keep the original backup pair. Neither the original NAS nor the
Happy executable is needed.

```sh
/usr/bin/python3 -IBS "$REVIEWED_TOOL_COPY" verify-cold-v2 \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256" \
  --candidate-app "$EMPTY_APP" --candidate-app-id "$EMPTY_APP_ID" \
  --candidate-store "$EMPTY_STORE" --candidate-store-id "$EMPTY_STORE_ID"
```

`inactive-v2-bytes-only` means both final copies match the pinned archives.
This read-only check does not verify the catalog, start Happy, transfer
ownership or authorize an upgrade.

For the separate **catalog check**, supply the exact
original Happy executable from your independently reviewed release, not a
file extracted from the backup. It must run natively on this machine. Use
a separate read-only, execution-permitted release medium. The private 0700
directory must contain only the regular 0755 file `happy`, both owned by
the package account. This optional check requires x86-64 or ARM64 Linux
and an original executable **already protected by [fs-verity](https://docs.kernel.org/filesystems/fsverity.html)**
on ext4, f2fs or btrfs. A read-only bind mount alone is insufficient.
Ordinary copies without fs-verity, including those on unsupported DSM
systems, cannot run this check. The tool neither enables protection nor
changes mounts. Use the original full-file SHA-256, not a Merkle digest.
Record the file's decimal device and inode independently
(`stat -c '%d:%i' "$RELEASE/happy"`). Do not grant additional privileges.

```sh
/usr/bin/python3 -IBS "$REVIEWED_TOOL_COPY" verify-inactive-v1 \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$RECEIPT_SHA256" \
  --candidate-app "$APP_PARENT" --candidate-app-id "$APP_PARENT_ID" \
  --candidate-store "$STORE_PARENT" --candidate-store-id "$STORE_PARENT_ID" \
  --catalog-product "$RELEASE/happy" --catalog-product-id "$PRODUCT_ID"
```

Use the original candidate parent directories and IDs. For V2, select
`verify-inactive-v2` and the corresponding V2 receipt digest instead.
Only the two final `.inactive` directories are accepted. The tool checks the
backup and each copy, then passes only the folder binding and index to the
pinned product's `folders-cold-catalog-check` and compares every returned blob
ID, size and digest. `inactive-content-matched` is a read-only content result,
not a journal acknowledgment, owner authentication, restore or start permission.

### Resume interrupted publication of inactive V2 copies

For a new offline pair, use these two steps **instead of** `prepare-cold-v2`
when publication must be resumable. Keep the same verified backup, approved
tool, identities and empty destinations described above. Also approve a
separate permanent empty 0700 directory owned by the package user, outside
the backup, destination and installation trees. Record its decimal device
and inode as `JOURNAL_ID`. It need not be on a fourth device.

```sh
offline_pair() {
  /usr/bin/python3 -IBS "$REVIEWED_TOOL_COPY" "$@" \
    --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
    --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
    --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256" \
    --candidate-app "$EMPTY_APP" --candidate-app-id "$EMPTY_APP_ID" \
    --candidate-store "$EMPTY_STORE" --candidate-store-id "$EMPTY_STORE_ID" \
    --journal-dir "$JOURNAL" --journal-id "$JOURNAL_ID"
}
offline_pair stage-cold-v2 --confirm stage-private-plaintext
```

Staging writes and verifies both private copies without publishing either.
It then durably records the exact checkpoint in `inactive-v2.json`. Retain
the digest printed with `staged-inactive-v2` separately as `JOURNAL_SHA256`.
Do not infer approval from a local file. Previous unjournaled copies cannot
be adopted. If staging did not return this digest, stop unless you retained
the separate review record described below.

For a new pair, optionally add `--emit-pending-review` to the stage command
above. After syncing both copies and the pending checkpoint, but **before**
publishing the checkpoint, stderr prints `pending-review-v1 DEV:INO SHA256`.
Retain those two values independently. They are not a success receipt or a
substitute for `JOURNAL_SHA256`.

If interrupted with **only** `.inactive-v2.pending` in the journal directory
and both copies still under their original `.incomplete` names, review the
retained values and use the same tool, backup, paths and approved identities:

```sh
offline_pair finish-staged-checkpoint-v2 --confirm publish-checkpoint-only \
  --pending-id "$REVIEWED_PENDING_DEV_INO" \
  --pending-review-sha256 "$REVIEWED_PENDING_SHA256"
```

This publishes only the verified checkpoint. Keep the resulting
`staged-inactive-v2` digest separately as `JOURNAL_SHA256`. Neither copy
has been renamed. A missing original review record, changed contents,
different device or inode, or an already published checkpoint cannot be
handled by this command. Preserve all files on uncertainty.

Before deciding whether to finish, use the **same pinned tool that staged
the pair**, with the original checkpoint digest. Checkpoints created by a
tool without inspection support cannot be adopted by a newer tool.

```sh
offline_pair inspect-inactive-v2 --journal-sha256 "$JOURNAL_SHA256"
```

This rereads the exact backup, checkpoint and inactive files without
renaming or syncing either destination. The result after `inactive-v2` is
`both-staged`, `app-renamed` (store still staged), or `both-renamed`.
Even the last result only describes current names, not durable completion.
Use the original finish command to complete or retry the operation:

```sh
offline_pair finish-inactive-v2 --confirm finish-inactive-only \
  --journal-sha256 "$JOURNAL_SHA256"
```

Finish rereads both archives, the checkpoint and both inactive copies.
It renames the app directory first and store second, never overwriting
a destination. After interruption repeat **only finish**, with the same
trusted pins, paths and device identities, including when both names
already changed. A replaced file, missing copy, changed device identity
or ambiguous name requires private inspection; preserve all evidence.
There is no automatic cleanup or rollback. `prepared-inactive-cold-v2`
is a confirmed pair of offline copies, not active registration or recovery
of a running service.

### Replace just a lost inactive V2 media copy

If a journaled store candidate was lost but the original application
candidate is still named `happy-app.inactive`, do **not** rerun preparation
against that occupied directory. Keep Happy stopped and use the package
account outside callbacks. Use an independently reviewed source checkout
whose `backup-pair.py` is the exact reviewed tool that staged the pair.
Keep the original private backup, checkpoint and independent pins. Only
use a **new empty** 0700 parent on another filesystem, outside installed
data. Independently approve encryption, physical separation and custody
before allowing plaintext output. Pin the new parent by decimal
`DEV:INO:MOUNT_ID` in the same mount namespace, and the surviving app
child by `DEV:INO`. Supply the old store **parent** name as recorded, not
a mounted replacement. The tool does not open that path.

```sh
/usr/bin/python3 -IBS scripts/rebuild-dsm-inactive-store.py \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --pair "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --journal "$JOURNAL" --journal-id "$JOURNAL_ID" --journal-sha256 "$JOURNAL_SHA256" \
  --app "$APP_PARENT" --app-id "$APP_PARENT_ID" --app-child-id "$APP_CHILD_ID" \
  --lost-store "$OLD_STORE_PARENT" --new-store "$NEW_STORE_PARENT" \
  --new-store-id "$NEW_DEV_INO_MOUNT" --confirm owner-approved-encrypted-inactive-store-only
```

`rebuilt-inactive-store-only DEV:INO` identifies the new
`happy-store.inactive` child. The tool rereads the original private app
and both archives but copies only the V2 inventory from `media.tar`.
It cannot prove the lost copy was ever published. For byte comparison,
use `verify-cold-v2` with the surviving and new parents and their
`DEV:INO` IDs. The old journal does not apply to this pair. No catalog
validation, registration change, service restoration or launch approval.
On uncertainty preserve all evidence, including any
`.happy-store.incomplete` or final child. Never retry in place.

### Read-only restore preflight

Use only on the same stopped installation, after separately withdrawing its
manual launch grant. In addition to the same approved pins, supply the
independently recorded decimal device and inode (`stat -c '%d:%i'`) of the
private `happy` directory under the package var root and the registered
media root's `private-files-v1` directory. Never obtain new approvals by
simply reading an unverified replacement directory.

```sh
/usr/bin/python3 -IBS "$tool" restore-preflight --binary-sha256 "$APPROVED_ELF_SHA256" \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --lifecycle-sha256 "$APPROVED_LIFECYCLE_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$RECEIPT_SHA256" \
  --app-id "$APP_ID" --store-id "$STORE_ID"
```

Exit 0 requires a byte-identical pair, unchanged registration and mount
observation, and both approved receiving directories. A “recipient differs”
error means both archive hashes matched the retained receipt but the live
data did not match. Otherwise treat any error as unverified. Do not overwrite
the live data. This command neither extracts nor restores files, cannot be
used for a different binary, missing directories or a changed registration,
and does not reserve the installation after exit.

### Check whether both original directories still match (V2)

For an owner-approved check on the original installation, stop Happy and
withdraw manual launch separately. Use the installed tool as the package
user, outside DSM callbacks. Use the original independent app and store
device/inode records described above, not IDs taken from a replacement.
No spare destinations are required.

```sh
/usr/bin/python3 -IBS "$tool" check-retained-v2 --confirm check-original-roots-only \
  --binary-sha256 "$APPROVED_ELF_SHA256" --tool-sha256 "$APPROVED_TOOL_SHA256" \
  --lifecycle-sha256 "$APPROVED_LIFECYCLE_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256" \
  --app-id "$APP_ID" --store-id "$STORE_ID"
```

Only exit 0 and `retained-match-v2 no-launch-or-restore-authority` with
the approved V2 digest mean the original directories, active owner binding,
mount observation and archived contents matched while locked and the launch
grant was absent. Continue to a separate launch review without copying any
files. On any other result keep Happy stopped and preserve both disks and
the backup. The confirmation is not owner authentication. This check does
not change grants, transfer a library, roll back data or reserve the roots
after exit. It does not replace `compare-v2` in an upgrade handoff.

### Rehearse two empty destinations with a retained V2 backup

Use the same installed package and both original disks. Stop Happy and withdraw
manual launch first. Retain the original approved app and store IDs as above.
Independently approve two **empty** private 0700 package-owned writable mount
roots on separate ext4, f2fs or btrfs filesystems, distinct from both sources
and the backup. Neither may be a DSM package directory, contain a submount or
overlap the other paths. For each, record decimal `DEV:INO:MOUNT_ID`: the
device and inode followed by the numeric mount ID from the same Linux mount
namespace. Validate the actual storage independently; separate filesystem
identities do not establish separate physical disks or encryption. Do not
substitute newly observed IDs when an approval no longer matches.

```sh
/usr/bin/python3 -IBS "$tool" restore-preflight-v2 \
  --binary-sha256 "$APPROVED_ELF_SHA256" --tool-sha256 "$APPROVED_TOOL_SHA256" \
  --lifecycle-sha256 "$APPROVED_LIFECYCLE_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT_SHA256" \
  --app-id "$APP_ID" --store-id "$STORE_ID" \
  --candidate-app "$EMPTY_APP" --candidate-app-id "$APP_MOUNT_IDENTITY" \
  --candidate-store "$EMPTY_STORE" --candidate-store-id "$STORE_MOUNT_IDENTITY"
```

`matched-v2 no-restore-needed no-restore-authority` means the retained state
and library matched both archived byte streams and the V2 inventory. No
restore was needed for that comparison. The command also checked both empty
destinations under locks. It does not authenticate the old owner, write any
files, reserve the targets, grant recovery or activate data. A refusal is not
permission to overwrite anything. Keep Happy stopped for independent review.

### Prepare two inactive copies from intact originals (optional)

This is an offline copy rehearsal, **not** a command for switching service
roots. Both original filesystems, the current registration and live files
must still match the backup. This cannot recover lost or damaged disks.
First pass the V1 `restore-preflight` and keep Happy stopped with launch
authorization withdrawn. Provide two additional, empty, private (0700)
package-user-owned directories, each on its own protected encrypted
filesystem, separate from both live filesystems and the backup. Verify the
mounts and separately record each directory's decimal device and inode.
Encryption is your responsibility. The output includes plaintext secrets.

```sh
/usr/bin/python3 -IBS "$tool" prepare-restore --binary-sha256 "$APPROVED_ELF_SHA256" \
  --tool-sha256 "$APPROVED_TOOL_SHA256" --lifecycle-sha256 "$APPROVED_LIFECYCLE_SHA256" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --output "$PAIR" --parent-id "$VAULT_ID" --receipt-sha256 "$RECEIPT_SHA256" \
  --app-id "$APP_ID" --store-id "$STORE_ID" \
  --candidate-app "$EMPTY_APP" --candidate-app-id "$EMPTY_APP_ID" \
  --candidate-store "$EMPTY_STORE" --candidate-store-id "$EMPTY_STORE_ID" \
  --confirm prepare-private-plaintext
```

Only a successful `prepared-inactive-same-source` result confirms both copies were
read back. Keep its digest with the private record of the two destination
identities and original receipt. The command writes only fixed approved
members and does not recreate the live lock or launch grant. The retained
registration still names the original media root. To avoid confusing the
copies with service directories, every copied member has an added
`.inactive` suffix except the original `state.json.identity-required`
marker. The marker prevents treating a missing active state as a fresh
installation. Do not remove suffixes, point Happy at these copies or use
them as live configuration.

Each filesystem publishes its own inactive directory without replacement.
There is **no shared commit**. On interruption, keep Happy stopped; preserve
`.happy-app.incomplete` or `happy-app.inactive` on the first destination,
and `.happy-store.incomplete` or `happy-store.inactive` on the second.
Neither name indicates a usable pair. There is no automatic cleanup,
activation, restore, upgrade authorization or downgrade.

### Check both retained disks across an approved binary change

Use this optional check only when the reviewed old and new installations
both include these commands. It does not install, approve or authenticate
an upgrade. First verify the two package versions, both different ELF
digests and both sets of maintenance scripts independently. Prepare and
verify a V2 backup on its own private filesystem as above. Stop Happy and
withdraw manual launch under the old version. Keep it stopped throughout.
Use the same package user without callback variables and the installed
tool path above, never a copy from a backup.

While the **old** binary is still installed, run:

```sh
/usr/bin/python3 -IBS "$tool" seal-upgrade-v2 \
  --binary-sha256 "$OLD_ELF" --prior-binary-sha256 "$OLD_ELF" --next-binary-sha256 "$NEW_ELF" \
  --tool-sha256 "$OLD_TOOL" --lifecycle-sha256 "$OLD_LIFECYCLE" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" --output "$PAIR" \
  --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT"
```

Retain the digest after `sealed-upgrade-v2` in an independent trusted record
**before** changing packages. It is not signed or timestamped. If this
step was missed, do not reconstruct the record after the fact.
After an independently authorized package change, verify the new installed
scripts first. Before enabling or starting Happy, use the original record:

```sh
/usr/bin/python3 -IBS "$tool" compare-upgrade-v2 \
  --binary-sha256 "$NEW_ELF" --prior-binary-sha256 "$OLD_ELF" --next-binary-sha256 "$NEW_ELF" \
  --tool-sha256 "$NEW_TOOL" --lifecycle-sha256 "$NEW_LIFECYCLE" \
  --registration-sha256 "$APPROVED_REGISTRATION_SHA256" --output "$PAIR" \
  --parent-id "$VAULT_ID" --receipt-sha256 "$V2_RECEIPT" --upgrade-sha256 "$PRE_CHANGE_DIGEST"
```

`unchanged-upgrade-v2` means the retained app and media roots, backup
files, original mounted-library observation and complete archived contents
matched under those two reviewed binaries. A remount or a replacement
archive can invalidate the check even with identical bytes. Keep both
disks and the original backup if it fails. Neither command grants launch,
performs migration, proves version compatibility or authorizes rollback.

### Recover an interrupted status check without stopping the worker

Use this only when the status caller has exited after the monitor published
one private `active/running-<nonce>` or `active/unbound-<nonce>` reply and
the worker lease is still busy.
Use a separately authorized Happy package-user session **outside** all DSM
callbacks, with the reviewed installed binary and the package environment
described above. Do not delete files by hand. No launch grant is changed.

```sh
tool=/var/packages/Happy/target/share/happy/maintenance/configure-launch.py
/usr/bin/python3 -IBS "$tool" --binary-sha256 "$APPROVED_ELF_SHA256" --confirm inspect-status-reply
```

Inspect does not consume the reply. Independently review this installation
and the interrupted request before approving the printed digest. For that
specific reply only, use:

```sh
/usr/bin/python3 -IBS "$tool" --binary-sha256 "$APPROVED_ELF_SHA256" \
  --confirm retire-status-reply --status-sha256 "$APPROVED_STATUS_SHA256"
```

This retires just the reviewed reply, not a pending request or a stop
record. A changed reply or package, busy callback or missing worker lease
requires a fresh investigation. Neither command sends a service command or
proves health. Request **status** separately in Package Center afterward.

### Service and upgrade behavior

The service callback accepts `start`, `status` and `stop`. Status 0 requires
the live retained child to own the exact loopback listener both before and
after the reviewed Happy binary's HTTPS `-healthcheck` against the private
`management-ca.pem`. An HTTPS reply on the right port from another process
does not make Happy ready.
Status 3 means stopped; 4 means unknown, unhealthy or refused. A fresh
start waits up to five seconds for the probe and requests shutdown of its
new child on probe failure. An unhealthy status or repeated start does not
replace or terminate a running child. Stop does not depend on TLS health.
Only the monitor can stop its own child. If the monitor reaps its child before
acknowledging launch and DSM reports it stopped (status 3), correct the startup
failure before requesting another start. A lost monitor, an inconsistent lease
or an unconfirmed handshake still needs investigation. Do not remove the
active marker to force restart. Stop before upgrading or uninstalling.

Follow DSM's [script order](https://help.synology.com/developer-guide/synology_package/scripts.html)
and [package phases](https://help.synology.com/developer-guide/synology_package/script_env_var.html).
Before removing the old package, the incoming `preupgrade` requires
`SYNOPKG_PKGVER` to equal the reviewed INFO version. Compared with
`SYNOPKG_OLD_PKGVER`, the numeric feature version must not decrease and the
[build number](https://help.synology.com/developer-guide/synology_package/INFO_necessary_fields.html)
must increase, even for a rebuild of the same feature version. Leading
zeroes do not increase a build number. This upgrade path does not accept
a same-build reinstall or an in-place downgrade.

The pre-hooks check for a stopped worker without sending it commands or
withdrawing the existing grant. Pending first-owner enrollment, staged first
password policy or management TLS, and pending folder enrollment block both
upgrade pre-hooks. Keep Happy stopped and reconcile the pending work with
the installed package; do not delete the staged files to force an upgrade. If the upgrade is abandoned before removal,
the old installation can still be started once the pending enrollment is
resolved. The old package's `postuninst`
withdraws its grant when removing the old payload. The new package refuses
an upgrade if the retained application directory is missing or the old
grant survives into `preinst`. Only a fresh install may create that directory.
Fresh installation refuses any existing application directory, even an empty
one left by interruption; an absent launch grant is not permission to adopt
it. Keep the directory and separate file library unchanged. Verify the prior
installation before choosing a reviewed upgrade or recovery, rather than
retrying a fresh install over it.
Automatic start requests during installation or upgrade are refused;
re-enable only after verifying the new payload and retained state.
The hooks do not migrate or delete owner data,
back it up, implement schema rollback or control DSM's data-removal policy.
Keep a separate verified backup. This profile does not establish Package
Center compatibility, manager retention of the monitor, or device acceptance.
