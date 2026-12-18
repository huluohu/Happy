# Happy native QNAP QDK project

Use the project generator to prepare one native architecture for QDK 2.5.4.
This is distinct from the [Container Station route](../../../docs/nas-qnap-compose.md).
For a dedicated account without App Center, use the
[manual foreground directory](#manual-foreground-directory) instead.

```sh
python3 -IB packaging/native/qnap/prepare-qdk-project.py \
  --input "$ABSOLUTE_REVIEWED_INPUT" --review "$REVIEW_JSON" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" \
  --output "$NEW_ABSOLUTE_QDK_PROJECT" --qbuild-output "$NEW_ABSOLUTE_BUILD_DIRECTORY"
```

The input directory contains exactly these regular files:

- `happy`: the approved static, loadable Linux ELF for the selected QDK target.
  The assembler preserves its exact bytes and does not strip it.
- `Happy.sh`: the reviewed native service script. QDK expects the installed
  script to implement `start`, `stop`, and `remove`. Do not use a script that
  returns success without starting, stopping, or settling the intended service.
- `package_routines`: reviewed QDK routines including `pkg_pre_install`,
  `pkg_post_install` and the explicit `PKG_PRE_REMOVE` block. The assembler
  checks syntax only, without sourcing or executing either script.
- `THIRD_PARTY_NOTICES.md`: the reviewed notice document, including the license
  texts required for the exact binary being packaged.

The review is a JSON object with exactly these keys:

| Key | Value |
| --- | --- |
| `format` | `happy-qdk-project-input-v1` |
| `revision`, `tree` | Full independently reviewed Git commit and tree IDs |
| `qdkArch` | Vendor selector `x86_64` or `arm_64`, not a Go architecture name |
| `version` | Numeric dotted package version, at most 10 characters |
| `minimumQTS` | Explicit reviewed minimum QTS in three-part numeric form |
| `storage` | `application-state-and-user-files-outside-package-root` |
| `files` | Object mapping the four input file names to their exact SHA-256 values |

Use independent absolute directories for the input, new project and future
build. No spaces or shell punctuation in QDK output paths. The generator
creates `qpkg.cfg`, `package_routines`, `shared/`, and exactly one platform
payload subtree. It reads back all files and prints their SHA-256 values
and the vendor argument vector, but **does not run qbuild**. Do not run the
argument vector with the unguarded vendor installer.

QDK 2.5.4 can replace the install-tree `.list` before it loads
`package_routines`; checking only `pkg_pre_install` is too late. First
generate Happy's fresh-only installer source from the exact vendor
`/usr/share/QDK/scripts/qinstall.sh` supplied by the reviewed [QDK 2.5.4
amd64 toolset](https://github.com/qnap-dev/QDK/releases/tag/v2.5.4). The output
must be a new absolute path named `qinstall.sh`, outside the project.

```sh
python3 -IB packaging/native/qnap/prepare-fresh-qinstall.py \
  --vendor-installer "$REVIEWED_VENDOR_QINSTALL" --output "$NEW_GUARDED_QINSTALL"
```

After verifying the prepared script's digest, on a separately reviewed
isolated Linux build host with the verified QDK dependencies use:

```sh
QDK_INSTALL_SCRIPT="$NEW_GUARDED_QINSTALL" \
qbuild --root "$NEW_ABSOLUTE_QDK_PROJECT" --build-arch "$QDK_ARCH" \
  --build-dir "$NEW_ABSOLUTE_BUILD_DIRECTORY"
```

Use a clean build environment without any other inherited `QDK_*` overrides. Review the
resulting QPKG non-executably before use. The project receipt pins the expected
vendor amd64 Debian asset digest for tooling review, not a publisher signature
or proof that a tool found on PATH came from that asset. It does not claim a
built, signed, installable, or runtime-qualified QPKG.

## Prepare both native targets for separate review

From a clean checkout containing both verified Linux products and their
build records, use a non-root Linux account and a private directory with
exactly the reviewed vendor `Happy.sh`, `package_routines` and
`THIRD_PARTY_NOTICES.md` covering both targets. Use a new, absolute,
QDK-safe output directory outside the checkout.

```sh
python3 -IB packaging/native/qnap/prepare-native-pair.py \
  --native-version "$NATIVE_VERSION" --version "$QPKG_VERSION" \
  --minimum-qts "$MINIMUM_QTS" --vendor-dir "$VENDOR_FILES" \
  --x86_64-sha256 "$APPROVED_AMD64_ELF_SHA256" \
  --arm_64-sha256 "$APPROVED_ARM64_ELF_SHA256" --output "$REVIEW_DIR"
```

On a separate Linux review host, add the following options to the command
above to use original Linux release-candidate inputs instead of the local
`bin/packages` build. In `NATIVE_INPUTS`, keep the two unchanged systemd
archives from the same run and its original
`native-evidence/happy-NATIVE_VERSION/` directory (inventory, product and
helper JSON for both architectures). Use the run's exact label for
`NATIVE_VERSION` and the separately selected package version for
`QPKG_VERSION`. Keep the independent ELF pins, and obtain the archive and
inventory pins independently of the received files.

```sh
--native-archives "$NATIVE_INPUTS" \
--amd64-native-pins "$APPROVED_AMD64_ARCHIVE_SHA256" "$APPROVED_AMD64_INVENTORY_SHA256" \
--arm64-native-pins "$APPROVED_ARM64_ARCHIVE_SHA256" "$APPROVED_ARM64_INVENTORY_SHA256"
```

Use the exact clean source checkout, pinned offline Go toolchain, and
independently reviewed vendor files; include `--include-runtime-notices`
when preparing the formal release workflow's input profile. The archive
path is for the vendor pair only; it cannot be combined with `--target`
or `--with-local-actor`. It writes unapproved review inputs, not a QPKG.
Review both complete trees and approve their review digests separately.

To append the tracked Vue and ip2region texts and all retained Go runtime
notices to your supplied `THIRD_PARTY_NOTICES.md`, add
`--include-runtime-notices` during preparation. This checks the selected
products and any local actors against the source inventory and leaves the
vendor directory unchanged. Review the combined document (1 MiB maximum)
and approve the new input digests separately. Without this option, supply
the complete document yourself as before.

For two local targets, use the same reviewed web build for both products.
Preparation and pair packaging compare the two product records' web input
hashes. Mixed v1/v2 records or differing hashes are refused. Two historical
v1 records remain usable without proof of common web inputs. Keep the
original products, records and approved review inputs in place until the
operation returns. After an unconfirmed publication, preserve any output
for independent inspection; do not treat its presence as success.

Only add `--with-local-actor` for the separate foreground launcher below.
This needs the pinned Go toolchain and cached dependencies of the
`owned-start` module. Include its notices. The option never switches the
vendor service, supplies a package user or grants access to a folder.

For a Linux review workstation without a checkout, add `--with-start-tools`
alongside `--with-local-actor`. Transfer the separate `$REVIEW_DIR/workstation`
directory and verify its contents independently against the reviewed source
before running any script. From inside that directory use Python 3.11+
and the relative paths in [the start review instructions](#render-an-owner-or-actor-candidate-offline).
It contains this guide, the two Python files for owner/actor review and
handoff, and guides for [initialization](../../../docs/local-identity.md),
[password policy](../../../docs/password-policy.md) and
[HTTPS](../../../docs/native-management-https.md). Supply the selected
project review, observations and approvals separately. These tools are not
installed in the QPKG and do not include the checkout needed for builds
or, by default, the optional `stage-media` operation.

For a detached [offline file library](#stage-just-the-offline-file-library)
workstation, use all three flags: `--with-local-actor --with-start-tools
--with-media-tools`. This also stages the six tracked Python dependencies
under `workstation/scripts/` and `workstation/docker/`. Preserve this layout;
the latter are shared cold-copy libraries and do not require Docker.
Run only the QNAP `stage-media` command below from `workstation/`. Supply
the separately approved native reader for this workstation, records, pins
and offline copy. No binaries, approvals or user data are added to the
tool bundle. Staging files does not restore the application or enroll them.

Review `input/` and independently approve `review.json` under each of
`$REVIEW_DIR/x86_64` and `$REVIEW_DIR/arm_64`. Use each matching pair and
its **review** pin, not the ELF pin, with the corresponding QDK selector
below. Preparation does not run qbuild, issue approval or sign a package.

## Build both fresh-only QPKGs for one cohort

On the same clean checkout and Linux build host described below, after
independent review of **both** proposals, use a new private output path
outside the review and checkout directories. Atomic publication requires
Linux libc and filesystem support for `renameat2(RENAME_NOREPLACE)`.

```sh
python3 -IB packaging/native/qnap/build-pair.py \
  --native-version "$NATIVE_VERSION" --review-dir "$REVIEW_DIR" \
  --x86_64-review-sha256 "$APPROVED_X86_64_REVIEW_SHA256" \
  --arm_64-review-sha256 "$APPROVED_ARM_64_REVIEW_SHA256" \
  --qdk-deb "$QDK_AMD64_DEB" --output "$QNAP_OUTPUT"
```

If the original flat inputs are offline, add
`--prepared-projects "$ARCHIVED_PROJECTS"` to the same command. Place the
intact outputs from `prepare-qdk-project.py` under
`$ARCHIVED_PROJECTS/x86_64/` and `$ARCHIVED_PROJECTS/arm_64/`. Retain both
original `$REVIEW_DIR/<selector>/review.json` files, their separately
approved digests and both verified native products. Keep the new output
outside the archive. Both projects are reconstructed and checked before
the first vendor build; a missing or altered project never falls back to
a flat input.

On a second clean checkout of that same commit you can instead use the
two archived projects without recovering the original build machine's
`bin/` tree. Copy only `amd64-product.json` and `arm64-product.json` from
`bin/packages/native-evidence/happy-$NATIVE_VERSION/` into a separate
private directory. Add the following options together to the build command
above, keeping both original review digests. Obtain both original project
digests and both record digests independently of the received copies.

```sh
  --prepared-projects "$ARCHIVED_PROJECTS" \
  --x86_64-project-sha256 "$APPROVED_X86_PROJECT_SHA256" \
  --arm_64-project-sha256 "$APPROVED_ARM_PROJECT_SHA256" \
  --received-evidence "$PRODUCT_RECORDS" \
  --x86_64-product-record-sha256 "$APPROVED_AMD64_RECORD_SHA256" \
  --arm_64-product-record-sha256 "$APPROVED_ARM64_RECORD_SHA256"
```

Use absolute paths and a new output outside all inputs. For both single and paired transfers,
put the exact Go version from `.go-version` first on PATH. The receiver
inspects the product and any actor with this local Go binary only; it
does not switch toolchains or download an alternative. The old
build paths are labels only. No received executable is run. The output
is still two unsigned fresh-install packages, not an in-place upgrade.

For a local-actor pair, both input forms require the pinned Go toolchain
to read each reviewed helper's embedded build information from a private
staged copy. Neither helper is executed. Before the first vendor build,
the pair builder requires the exact owned-start main package, clean Git
revision matching both native products, matching compiler, target and ISA,
CGO disabled and no custom build tags. An independently approved digest
does not replace this source check. This does not verify a running manager
or apply automatically to a single-package build.

Pass `--qnap-pair "$QNAP_OUTPUT/qnap-pair.json"` to
`scripts/join-platform-cohort.py` instead of both single-package options.
Both rows use `native-fresh-pair-v1`: join and detached verification
compare the actual package version, minimum QTS, installer, routines,
service script, notices and optional local actor hook across architectures.
To assemble the cohort on another Linux workstation, copy the original
`qnap-pair.json` and both unchanged QPKGs into an otherwise empty directory
you own (0700). Do not rewrite the original paths or rename the packages.
Pass `--qnap-pair "$RECEIVED/qnap-pair.json"` and
`--qnap-pair-sha256 "$APPROVED_QNAP_PAIR_SHA256"` to the join command.
Use the independently reviewed digest from the producer, not a value
computed from the received copy. Write the draft outside this directory.
Keep all three files together and repeat the same `--qnap-pair-sha256`
option when independently verifying the draft with
`scripts/verify-platform-cohort.py`. The original machine paths are not
accessed. This option does not accept two separate single-package receipts.

The pair is unsigned and fresh-only. A reviewed optional local actor is
not a QTS service integration. Nothing is installed or started.

### Check a transferred unsigned pair without other platforms

On a receiving workstation with the Happy source tools, keep the three files
above in their own private directory (0700). Use independently approved
values for the receipt, source, both Linux Happy executables, QPKG version
and minimum QTS. No QDK distribution, Go toolchain, signed copy or six-platform
cohort is required.

```sh
python3 -IBS packaging/native/qnap/build-pair.py --verify \
  --pair "$RECEIVED/qnap-pair.json" --receipt-sha256 "$APPROVED_QNAP_PAIR_SHA256" \
  --revision "$SOURCE_COMMIT" --tree "$SOURCE_TREE" \
  --amd64-sha256 "$AMD64_SHA256" --arm64-sha256 "$ARM64_SHA256" \
  --version "$QPKG_VERSION" --minimum-qts "$MINIMUM_QTS"
```

Only a zero exit with `unsigned-pair-content-only` confirms the local bytes
and shared configuration. It does not approve installer behavior, signing,
release, startup or an upgrade.

### Check just one QPKG before manual installation

For an ordinary QPKG selected from a **formal GitHub Release**, copy only
the selected `.qpkg` and the original `qnap-pair.json` into one owned private
directory (0700). In a separate owned private directory keep the original
`SHA256SUMS.release` and `release.json`. Obtain the approved SHA-256 of
`SHA256SUMS.release` separately through a trusted channel, not from the
untrusted download page or by hashing the received copy. Confirm the
device's architecture and exact QTS version independently.

```sh
python3 -IBS packaging/native/qnap/verify-release-package.py \
  --package-directory "$RECEIVED" --release-directory "$RELEASE_PROOF" \
  --release-tag "$TAG" --release-seal-sha256 "$APPROVED_RELEASE_SEAL" \
  --arch "$ARCH" --target-qts "$OBSERVED_QTS_VERSION"
```

Use `amd64` for x86-64 or `arm64` for ARM64. Success confirms only the exact
selected **unsigned fresh-only** package, original pair receipt, current
guarded installer, and QTS minimum comparison for the specified version.
It does not require the other QPKG locally, install anything, verify vendor
signing, establish a device's actual state or authorize App Center startup.
The [ordinary lifecycle requirements](#app-center-installation-is-not-a-separate-start-approval)
and independently reviewed nonroot vendor launcher still apply. Never use
this for an upgrade or to change the device's unsigned-package policy.

## Compare externally signed offline packages to the fresh pair

Use this optional Linux command **only** for the [QDK 2.5.4 offline
`--add-code-signing` format](https://github.com/qnap-dev/QDK/blob/b4defae2a49fb61a1d2eb8705114e65694281ef5/shared/bin/qbuild#L1705-L1848).
Keep the complete original unsigned pair in its private directory as described above.
In a second directory put only the two signed files, with unchanged basenames.
Supply absolute paths and independent approvals for the original receipt, the
source, both Happy executables, both complete signed packages, version and
minimum QTS. Supply the independently approved **public** root and publisher
certificates in separate canonical PEM files, each with the SHA-256 of its DER.
Do not supply a private key. This narrowly supports a directly issued single
code-signing certificate, attached S/MIME, no extra certificates or signers,
and a trusted `/usr/bin/openssl` with the [`codesign` verification
purpose](https://docs.openssl.org/3.5/man1/openssl-verification-options/).

```sh
python3 -IBS packaging/native/qnap/verify-offline-pair.py \
  --pair "$RECEIVED/qnap-pair.json" --receipt-sha256 "$APPROVED_QNAP_PAIR_SHA256" \
  --signed-dir "$SIGNED_PAIR" --revision "$APPROVED_COMMIT" --tree "$APPROVED_TREE" \
  --version "$QPKG_VERSION" --minimum-qts "$MINIMUM_QTS" \
  --amd64-sha256 "$APPROVED_AMD64_ELF_SHA256" --arm64-sha256 "$APPROVED_ARM64_ELF_SHA256" \
  --amd64-signed-sha256 "$APPROVED_X86_QPKG_SHA256" --arm64-signed-sha256 "$APPROVED_ARM_QPKG_SHA256" \
  --root-ca "$PUBLIC_ROOT_PEM" --root-ca-der-sha256 "$APPROVED_ROOT_DER_SHA256" \
  --signer "$PUBLIC_PUBLISHER_PEM" --signer-der-sha256 "$APPROVED_PUBLISHER_DER_SHA256"
```

To check that the signed copies are for the **intended first-install
profile**, append all four options below to the same command on a trusted
Linux checkout. Use the two original review files under the corresponding
`$REVIEW_DIR/<selector>/review.json` paths and pins approved independently
of the transferred files. Select `local-actor` for the foreground launcher
or `ordinary` for the vendor service alone. Do not infer the selection
from a package or from a new digest of the received review.

```sh
  --review-dir "$REVIEW_DIR" \
  --x86_64-review-sha256 "$APPROVED_X86_64_REVIEW_SHA256" \
  --arm_64-review-sha256 "$APPROVED_ARM_64_REVIEW_SHA256" \
  --expected-profile local-actor
```

Require exit zero, the `happy-qdk-offline-cms-comparison-v2` receipt and the
requested `expectedProfile`. Its `reviewedProjects` binds each architecture
to its review SHA-256 and complete input digests, including the helper and
hook for a local actor. The receiver checks the actual unsigned controls
and payload against those inputs and compares both signed copies with the
same originals and publisher. This does not approve a package account, a
service start or the installer's behavior. Omitting all four options keeps
the original v1 CMS comparison without a project-profile check.

The legacy CMS covers a **SHA-1** digest, not a SHA-256 package binding.
The separate whole-file SHA-256 approvals and byte comparison are mandatory.
The JSON is an offline comparison only. It does not validate QNAP's proprietary
trailer checksum, revocation status, QNAP endorsement, release authorization,
App Center installation or upgrades. It is not a replacement for unsigned cohort inputs.
This command never runs QDK, a package script or an installer.

## Export a single reviewed QDK data archive without QDK

For a separate payload review before qbuild, use a new file under your
own 0700 directory outside the inputs. Match the approved QPKG version and
QDK architecture exactly. This produces the compressed inner data only,
not an installer. Never unpack it over a live installation.

```sh
python3 -IB packaging/native/qnap/build-qpkg.py --stage-data-only \
  --input "$ABSOLUTE_REVIEWED_INPUT" --review "$REVIEW_JSON" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" --qdk-arch "$QDK_ARCH" \
  --output "$OUTPUT_DIR/Happy_${QPKG_VERSION}_${QDK_ARCH}.data.tar.gz"
```

You can use the archived project and native product options below instead,
with their original pins. Require exit 0 and status `qdk-data-only`.
Independently review this archive, its SHA-256 and the separate controls;
the inner archive excludes installer scripts such as `qinstall.sh` and
`package_routines`. For the subsequent single-package build, keep the same
inputs and add `--data-sha256 "$APPROVED_DATA_SHA256"` to the ordinary
`--qdk-deb` command. Happy rebuilds the archive and checks its exact bytes
before invoking QDK. It never trusts a supplied tar file. A compression
difference also requires a fresh review.

For an atomic pair, run the data-only command separately for each target.
After independent review, append both options to the `build-pair.py` build
command (local inputs or transferred projects):

```sh
--x86_64-data-sha256 "$APPROVED_X86_64_DATA_SHA256" \
--arm_64-data-sha256 "$APPROVED_ARM_64_DATA_SHA256"
```

Both inner archives must match before the first vendor invocation, then
each must match again on the actual build. No partial pair is published
on a mismatch. These pins supplement, not replace, the reviews and any
required project and native build records. Omitting both retains the
original build without independent inner archive approval.

## Build one fresh-only native QPKG

On a non-root Linux x86-64 build host with Python 3.11+, Debian
`dpkg-deb`, Bash, GNU tar, gzip and coreutils, use the same approved
input directory and independently pinned review as above. Supply the
original QDK 2.5.4 amd64 Debian release file, not a PATH installation.
Use a new absolute output path under a private, executable build directory.

```sh
python3 -IB packaging/native/qnap/build-qpkg.py \
  --input "$ABSOLUTE_REVIEWED_INPUT" --review "$REVIEW_JSON" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" --qdk-arch "$QDK_ARCH" \
  --qdk-deb "$QDK_AMD64_DEB" --output "$NEW_ABSOLUTE_QPKG"
```

For a single source-checked build, add `--native-version "$NATIVE_VERSION"`
to either command. Use the clean checkout and native Linux build records
from `scripts/package.sh`, with the pinned Go toolchain already installed.
Keep the output outside that checkout. The builder verifies the reviewed
commit, tree and selected architecture's native product. A local actor also
requires its exact production package and matching build metadata. It
repeats those checks before publishing. It does not run either program,
build the other architecture, or issue a pair receipt. If omitted, only
the reviewed QDK inputs are required; no native build provenance is implied.

If the flat input directory is offline, use the intact project directory
written by `prepare-qdk-project.py` instead. Keep the original independent
review and its approved digest. Use a different output directory outside
the project.

```sh
python3 -IB packaging/native/qnap/build-qpkg.py \
  --prepared-project "$NEW_ABSOLUTE_QDK_PROJECT" --review "$REVIEW_JSON" \
  --review-sha256 "$APPROVED_REVIEW_SHA256" --qdk-arch "$QDK_ARCH" \
  --qdk-deb "$QDK_AMD64_DEB" --output "$NEW_ABSOLUTE_QPKG"
```

For a **single target on a second clean checkout** of the same revision,
you can build from its archived project and original native product record
without the producer's `bin/` directory or the other architecture. Keep the
selected `review.json`, the intact project, and the matching record from
`bin/packages/native-evidence/happy-$NATIVE_VERSION/`. Use
`amd64-product.json` for `x86_64` or `arm64-product.json` for `arm_64`. Keep
the pinned Go toolchain available for offline metadata inspection. Obtain
all three pins independently, including the original project preparation
report's `projectSHA256`. Do not regenerate them from received inputs.

```sh
python3 -IB packaging/native/qnap/build-qpkg.py \
  --native-version "$NATIVE_VERSION" --qdk-arch "$QDK_ARCH" \
  --prepared-project "$ARCHIVED_PROJECT" --project-sha256 "$APPROVED_PROJECT_SHA256" \
  --review "$REVIEW_JSON" --review-sha256 "$APPROVED_REVIEW_SHA256" \
  --received-product-record "$PRODUCT_RECORD" --product-record-sha256 "$APPROVED_RECORD_SHA256" \
  --qdk-deb "$QDK_AMD64_DEB" --output "$OUTPUT_DIR/Happy_${QPKG_VERSION}_${QDK_ARCH}.qpkg"
```

Use absolute paths, protected input directories and a separate private
output directory outside the checkout and all inputs. A missing or changed
record never falls back to a local product. This produces **one unsigned
fresh-only QPKG**, not a paired receipt or evidence for another target.

On the receiving workstation, keep only the selected QPKG and its original
`review.json` in a directory you own (0700). Use trusted source tools from
the package's reviewed source and obtain the two approved SHA-256 values and
the intended profile separately. They cannot come solely from the files
you just received.

```sh
python3 -IBS packaging/native/qnap/verify-reviewed-package.py \
  --directory "$RECEIVED" --package-name "$QPKG_BASENAME" \
  --sha256 "$APPROVED_QPKG_SHA256" --review-sha256 "$APPROVED_REVIEW_SHA256" \
  --arch "$QDK_ARCH" --expected-profile ordinary
```

Use `local-actor` only if you independently requested that disabled
foreground profile. A zero exit and `unsigned_reviewed_qpkg_content_only`
check the exact current guarded QDK installer and selected architecture,
original reviewed inputs and included payload. This requires neither QDK,
both architectures nor a GitHub Release. It does not sign, install,
approve an App Center service, or provide permission to start it.

Do not combine `--input` with `--prepared-project`. The builder reads only
the reviewed layout and reconstructs the project privately, including
`qpkg.cfg` and the source marker, before calling QDK. It does not run the
archived project's hooks. Preserve the original modes and do not add build
outputs to the archived directory.

Select `x86_64` or `arm_64` exactly as reviewed. This command prepares
the project, verifies the Debian digest, extracts the required vendor
tools privately without installing them, and uses QDK's pre-packed
`QDK_DATA_FILE` input with the guarded `QDK_INSTALL_SCRIPT`. Both
the ordinary and opt-in local actor rosters keep the reviewed vendor
service script. The local actor is not automatically enrolled or launched.
The build does not inherit user QDK settings or request signing.

Before creating the output, the builder checks the embedded installer,
routines, package configuration and complete compressed payload against
the reviewed project. It does not execute package hooks or install the
QPKG. This is an **unsigned fresh-install candidate**, not evidence of QTS
acceptance, registration, process supervision or working upgrades.

Before activation, the guarded installer stages the removal script in a new
private directory inside the package root, checks its complete write and
shell syntax, and publishes it without replacing an existing file. The
package filesystem must support hard links. A failure can leave registration,
a partial stage or a complete script in place. Keep the package stopped and
review the installation before any retry. Do not use the stage as a
removal command. This does not enable upgrades.

The guarded installer requires a successful System Version read before QDK's
minimum firmware check. QDK compares the first three numeric components;
additional dotted numeric components do not change that comparison.

For a new ordinary build, `qpkg.cfg` binds the reviewed architecture,
Happy binary, source marker and vendor service. The fresh installer checks
their installed bytes, ownership and modes before linking the service and
again after the post-install hook before activation. Do not modify these
files in the hook. If a check fails, inspect the partial installation
before retrying. A previously prepared ordinary project with the exact
old configuration and matching approved files can still be rebuilt; the
new configuration is generated privately without changing that archive.

For an ordinary fresh install, the guarded installer reads back Happy's name,
version, minimum firmware, install path, service path and priority before the post-install
hook and again before setting the enabled flag. Startup also requires a
matching enabled record. If the final readback fails, the service may
already be running. Review App Center and the service state before any
retry; do not reinstall over a partial registration. These field checks
do not lock App Center or confirm HTTPS readiness.

### App Center installation is not a separate start approval

For a new ordinary package, a missing Enable value now selects **disabled**.
The guarded installer must write and read back `Enable=FALSE` before linking
the service, recheck it after registration and after the reviewed post-install
hook, and refuse a changed startup decision. It does not call the vendor start
hook on this path. An explicit, successfully read Enable value keeps its
meaning, but neither that value nor App Center visibility authorizes running
Happy. The reviewed vendor launcher must enforce authorization separately.
The fresh-only guard still refuses any existing Happy registration or package;
this does not modify installed services, earlier packages or upgrades.

For a separately approved ordinary QPKG, use the target device's App Center
manual installation, not an extracted installer or service script. After
verifying disabled/stopped state, use the registered App Center start control
only with a separate approval and a verified vendor launcher that actually
runs Happy under the approved nonroot account. To stop it, use its App Center
stop control and verify the previous owned process and its listener have
exited. A button state or a registry bit is not a process check. Confirm that
the two previously reviewed app-state and user-file mounts still point to
the original locations and preserve their data. Stop and investigate any
unconfirmed result; do not enable a parallel launcher or reinstall.

An explicitly selected `--with-local-actor` project instead leaves the vendor
service **disabled**. Its generated `qpkg.cfg` binds the architecture, product,
source marker, vendor service, local hook and retained helper. Before linking
the service, the guarded installer compares the installed files, writes
`Enable=FALSE` and requires matching readback. The setting must still match
after registration and after the reviewed post-install hook. Keep both vendor
hooks and package routines free of independent start or enable actions.
If checks fail, treat the installation as incomplete; do not switch to the
ordinary profile or enable a second manager as a workaround. Regenerate old
local actor projects from approved inputs rather than editing their controls.

For this disabled profile only, review
[`disabled-install/package_routines`](disabled-install/package_routines) and
supply its exact bytes as the vendor directory's `package_routines` input
before running `prepare-native-pair.py --with-local-actor`. Verify its digest
in both review records. It requires Happy’s guarded QDK 2.5.4 installer:
`pkg_init` checks the unused target and records the parent directory identity,
`pkg_pre_install` checks the newly claimed empty leaf, and `pkg_post_install`
checks both identities, the reviewed payload and disabled registration.
The removal fragment only rechecks the guarded uninstall conditions after
successful vendor stop and remove; it does not delete files. Use exclusive
maintenance. A refusal can leave a partial installation for inspection.

You still need an independently reviewed vendor `Happy.sh` implementing
the actual service lifecycle. Neither these routines nor the repository's
private `Happy.sh` supplies that service. Do not use this file for the
ordinary profile, unmodified QDK installation or an upgrade.

The disabled flag does not prove a process has exited. Before using the
explicit launcher below, verify sole custody, obtain both independent start
approvals and check the package account and both persistent roots. The
installer does not enroll a user, grant access or start the local actor.

## Persistent roots and removal

QDK removes the installed package tree during uninstall. Keep immutable
package files under that tree and place both application state and user
files outside it, in two distinct authorized persistent roots. Never default
either root to the package directory. The ordinary build's storage layout
value does not configure or verify those two roots; the reviewed vendor
service must enforce them before starting or writing data. A missing,
changed, read-only, or overlapping root is not a reason to create, adopt,
or repermission a share. Routine stop and package removal must leave both
persistent roots untouched. A separate approved operation is required for
any data deletion.

Fresh installation refuses retained numeric Happy startup or shutdown
entries, even if the priority has changed. Do not remove another package's
entries to force an installation.

The guarded QDK 2.5.4 uninstaller requires the exact service, startup and
shutdown links registered by this build. Before each service callback and
before package cleanup it checks those link targets. Newly generated
uninstallers also check the physical package path, its original device
and inode, and the current mount table. An unreadable or ambiguous table,
a mount on the package directory or below it (including a bind mount),
or a changed directory identity blocks further cleanup. A mount on a
parent volume is normal. Even a device number change after reboot can
require manual review; do not edit the guard to force removal. These
checks cover this script only, not separate manager actions, vendor hooks
or a mount introduced after a check. Cleanup errors can leave a partial
installation and must not be treated as rollback.

New uninstallers also retain the reviewed vendor `Happy.sh` digest from
`qpkg.cfg` and the installed file's device, inode, owner, permissions and
link count. They check these before and after each successful callback.
Do not replace the script, even with identical bytes. A mismatch stops
further actions; preserve the installation and investigate. An action
already taken is not rolled back.

The script is still invoked by pathname. These checks cannot exclude a
concurrent change between verification and execution. Keep other writers
out throughout maintenance. A match does not prove worker shutdown or
authorize removal.

A missing or changed link, failed stop or failed remove blocks cleanup. Service deregistration
addresses only `QS101Happy`, `QK899Happy` and `Happy.sh`, not other
packages with a similar suffix. This requires exclusive maintenance;
it is not a transaction or protection against concurrent changes. On
failure preserve the remaining installation and both persistent roots.

The storage review value records that this layout is required. It is not
evidence that a particular QTS/QuTS installation exposes the roots, that a
hook preserves them, or that the vendor manager reports callback failure
accurately. Qualify those behaviors separately.

## Fresh-install refusal

The guard refuses if the selected package path already exists (including a
dangling link), the package is listed in QTS's registry, or the installer
cannot establish a usable package directory and readable registry. This
applies even if the existing package lives on a different volume. It leaves
both persistent roots untouched and does not start, stop, or remove a service.
There is no in-place upgrade path with this guard.

An interrupted install is not an upgrade. The guarded installer refuses
a retained `.list` or `.oldlist` before extraction, including dangling
links. After extraction it accepts the new inventory but refuses any
`.oldlist` before registration. It does not prune files from an older
inventory. Preserve the partial package and both external directories
for review rather than deleting a list and retrying.

Neither fresh profile uses QDK configuration migration. Installation stops
if it finds a nonempty `QPKG_CONFIG`, a `conf.tar.gz` in the control directory
or a `Happy_<installer-pid>.tar` in the package parent. Do not delete or
restore a leftover archive to force a retry. New package defaults and
build metadata still come from the reviewed package.

This check runs inside the generated `qinstall.sh`, before its
package-tree mutations. It does not lock the QTS manager or establish
package identity across concurrent installs. The outer vendor wrapper may
normalize the inner exit status; do not interpret the wrapper's exit code as
proof of registration or of refusal. Device and manager behavior remain
unverified. In any package readback, independently verify the exact guarded
installer bytes; a project-preparation receipt alone is not sufficient.

## Manual foreground directory

This is a private directory for a **trusted local operator**, not a QPKG.
It provides no installer, App Center callbacks, automatic startup, upgrade
or uninstall. Do not combine it with a managed service or reuse live data.

**Prepare one target.** From a clean Linux checkout with its original
verified native product and build record, use a non-root account, the pinned
Go toolchain and cached helper dependencies. Set `QDK_ARCH` to `x86_64`
or `arm_64`. Choose a new absolute path outside the checkout in a private
directory, without spaces or shell punctuation.

```sh
python3 -IB packaging/native/qnap/prepare-foreground.py \
  --native-version "$NATIVE_VERSION" --target "$QDK_ARCH" \
  --product-sha256 "$APPROVED_ELF_SHA256" --output "$NEW_DIRECTORY"
```

For a Linux review workstation without a checkout, optionally add
`--with-start-tools` to this command. This creates a separate
`$NEW_DIRECTORY/workstation/` next to `Happy/` and `foreground.json`;
the default still emits only those latter two entries. Transfer the
workstation directory separately. Before using it, compare its full roster
and each file byte for byte against an independently trusted copy of
the approved source commit, **not** a checksum supplied by the transfer.
Expect only `packaging/native/qnap/{prepare-start-review.py,prepare-qdk-project.py,README.md}`
and `docs/{local-identity,password-policy,native-management-https}.md`,
regular 0644 files under private 0700 directories. Reject missing, extra
or different files. Run the review commands from that directory with
Python 3.11+. It is not part of the runtime, does not include media staging
tools and grants no approval. On failure leave all existing outputs alone
and use a new output name for any subsequent attempt.

**Verify before executing anything.** Independently review
`foreground.json` against the source commit and tree, native build record,
both executables, notices and source marker. Keep its approved SHA-256
separate. Transfer only `Happy/` as the package directory; keep the review
outside all three roles. Using trusted review scripts on Linux, check the
received directory as its non-root owner:

```sh
python3 -IB packaging/native/qnap/prepare-start-review.py check-foreground \
  --package "$PACKAGE_ROOT" --project-review "$REVIEW_JSON" \
  --project-review-sha256 "$APPROVED_REVIEW_SHA256" --qdk-arch "$QDK_ARCH"
```

Require exit 0 and no output. Use canonical absolute paths, private 0700
directories, 0755 binaries and 0644 files in `share/`. This checks content,
not launch permission. Do not rely on the helper to authenticate itself.

**Prepare the local account and approval pair.** A trusted launcher must
already enforce the [non-root account restrictions](#check-the-explicitly-approved-package-actor).
Use that same account throughout on the target. Keep the package on a
separate mount from the two private 0700 writable mount roots. For a fresh
deployment [initialize the owner](../../../docs/local-identity.md), then
[enroll only a new empty library](#folder-enrollment-for-reviewed-local-starts)
on an independent device. Preserve the exact output of:

```sh
"$PACKAGE_ROOT/bin/happy-qnap-owned-start" --observe "$PACKAGE_ROOT" "$APP_ROOT" "$FILES_ROOT"
```

Follow the [offline review](#render-an-owner-or-actor-candidate-offline)
using `foreground.json` and a copy of `Happy/share/source.json`. Add
`--project-kind foreground` to the shared `set --` arguments **before**
running `owner`. Approve its exact bytes separately before `actor`, then
approve the actor separately. Keep the same option for
[handoff](#keep-the-two-approved-records-together), [check-handoff](#verify-the-received-pair-before-a-local-maintenance-review)
and any `after-reboot` review. Do not use `stage-media` with this profile.

**Start only with separate authorization.** Verify the received package
again, run the pair's `--check-start-as` and the
[loopback TLS check](#check-loopback-https-before-the-first-local-start).
Only then use the [local retained supervisor](#local-retained-supervisor)
via the exact `"$PACKAGE_ROOT/bin/happy-qnap-owned-start"` path. Wait for
`ready`, send `start` and check HTTPS separately. Keep the session open;
confirm `stop` and stopped status before `quit`. A lost session or an idle
lock never authorizes cleanup.

## Check the explicitly approved package actor

QDK's service template does not establish a dedicated application account.
Run this check only via a separately trusted local launcher that has already
set the exact non-root UID and GID, removed unapproved groups and
capabilities, and enabled Linux `no_new_privs`. There is no root fallback
and no authority derived from App Center's enabled flag.

Store the independently reviewed actor record as one compact JSON line
terminated by LF in a `0600` file, under an actor-owned `0700` directory.
In field order, the record contains `format` (literal
`happy-qnap-package-actor-v1`), `uid`, `gid`, and `reviewSHA256` (the
SHA-256 of the existing exact owner/start review record). Obtain both SHA-256
pins separately from the approving operator; do not compute substitute pins
from unexpected files when verification refuses.

```sh
happy-qnap-owned-start --check-start-as "$ACTOR_FILE" "$APPROVED_ACTOR_SHA256" \
  "$OWNER_REVIEW_FILE" "$APPROVED_OWNER_REVIEW_SHA256"
```

This first checks the actual kernel credentials and binds the private actor
record to that exact owner review, then invokes the existing read-only
start-precondition check. Success is not service startup and does not
approve package installation, attach either persistent root, activate a
worker, or establish vendor-to-package-user delegation. The installed
QTS/QuTS caller, account setup and App Center callbacks remain unverified.

### Render an owner or actor candidate offline

For a reviewed `--with-local-actor` package or a verified manual foreground
directory, obtain the exact output of
`happy-qnap-owned-start --observe PACKAGE APP USERFILES` under the package
account described above. Preserve the three roles in that order. Transfer
the unedited observation, the matching project review and a copy of the
package's `share/source.json` to a private Linux workstation. Do not copy
owner data or credentials. Review the source, product and current boot,
mount and account identities independently. Use the approved SHA-256 values
of `password-policy.json`, `state.json` and `state.json.identity-required`
from the application root, not the contents of these files.

```sh
set -- --observation "$OBSERVATION" --observation-sha256 "$OBSERVATION_SHA256" \
  --project-review "$REVIEW_JSON" --project-review-sha256 "$APPROVED_REVIEW_SHA256" \
  --source-marker "$SOURCE_JSON" --source-marker-sha256 "$SOURCE_JSON_SHA256" \
  --revision "$REVISION" --tree "$TREE" --qdk-arch "$QDK_ARCH" \
  --uid "$PACKAGE_UID" --gid "$PACKAGE_GID" --package "$PACKAGE_ROOT" \
  --app "$APP_ROOT" --user-files "$FILES_ROOT" --policy-sha256 "$POLICY_SHA256" \
  --state-sha256 "$STATE_SHA256" --marker-sha256 "$IDENTITY_MARKER_SHA256"
python3 -IB packaging/native/qnap/prepare-start-review.py owner "$@"
```

For `owner`, `actor` and `after-reboot`, keep every review input outside
all three target paths, including the source marker and prior records.
Use independent regular files and no symbolic links. Keep these files
and their parent directories unchanged throughout the review.

Capture stdout privately and exactly, including the final LF. Do not use
shell command substitution or accept a partial or failed result. Only
after independent approval of that owner record, in the same shell:

```sh
python3 -IB packaging/native/qnap/prepare-start-review.py actor "$@" \
  --owner-review "$OWNER_REVIEW_FILE" --owner-review-sha256 "$APPROVED_OWNER_REVIEW_SHA256"
```

Both outputs are **unapproved candidates**. Review the actor and obtain
its separate approval before using the checks above. The renderer never
opens the specified target roots, grants authority or starts Happy. It
cannot establish current target identity; any changed boot, roots, account
or owner state requires fresh observation and review.

### Keep the two approved records together

For a local actor, avoid mixing records from separate reviews when moving
them to the approved account. After **both** approvals, on a private Linux
workstation, reuse the original `"$@"` inputs above. Store the reviewed
files as 0600. Use a new directory name under an existing 0700 parent,
all owned by your current workstation user and primary group.

For a **new empty mounted library**, complete [folder enrollment](#folder-enrollment-for-reviewed-local-starts)
first. For this new library use the following command:

```sh
python3 -IB packaging/native/qnap/prepare-start-review.py handoff "$@" \
  --owner-review "$OWNER_REVIEW_FILE" --owner-review-sha256 "$APPROVED_OWNER_REVIEW_SHA256" \
  --actor-review "$ACTOR_FILE" --actor-review-sha256 "$APPROVED_ACTOR_SHA256" \
  --output "$NEW_PRIVATE_PAIR" --first-enrollment "$ENROLLMENT_OUTPUT" \
  --first-enrollment-sha256 "$APPROVED_ENROLLMENT_OUTPUT_SHA256" \
  --registration-sha256 "$APPROVED_APP_REGISTRATION_SHA256"
```

For an **existing** library only, use the original command below instead.
It omits the first-enrollment check. Never use it to bypass a failed new
library handoff, repeat enrollment or substitute a new registration.

```sh
python3 -IB packaging/native/qnap/prepare-start-review.py handoff "$@" \
  --owner-review "$OWNER_REVIEW_FILE" --owner-review-sha256 "$APPROVED_OWNER_REVIEW_SHA256" \
  --actor-review "$ACTOR_FILE" --actor-review-sha256 "$APPROVED_ACTOR_SHA256" \
  --output "$NEW_PRIVATE_PAIR"
```

Success is exit 0, with no stdout. Keep previous directories intact. On
failure do not use pending or unconfirmed output. The command copies only
the original approved bytes as `actor.json` and `owner.json`, never the
application or user files. Do not place the pair under any target root.
Keep the approval hashes separately; this does not issue new approvals.

After separately authorized private transfer, use a **new** 0700 directory
owned by the package account and group with both files 0600 under that same
identity. Do not change files used by an existing launcher. Set these paths
for the existing check and, only after successful checks and separate
authorization, the foreground launcher below:

```sh
ACTOR_FILE="$RECEIVED_PRIVATE_PAIR/actor.json"
OWNER_REVIEW_FILE="$RECEIVED_PRIVATE_PAIR/owner.json"
"$PACKAGE_ROOT/bin/happy-qnap-owned-start" --check-start-as \
  "$ACTOR_FILE" "$APPROVED_ACTOR_SHA256" \
  "$OWNER_REVIEW_FILE" "$APPROVED_OWNER_REVIEW_SHA256"
```

This does not transfer account authority or establish a stopped worker,
current mounts, installation, upgrade or recovery. If any input changed,
do not reuse a previous pair to start the service.

### Verify the received pair before a local maintenance review

On the receiving Linux workstation, use the same independently approved
inputs in `"$@"` and the original two approved digests, not values derived
from the received directory. Keep that directory and its parent private
(0700), with only the two original 0600 files. For a first enrollment also
supply all three enrollment arguments from the original handoff.

```sh
python3 -IB packaging/native/qnap/prepare-start-review.py check-handoff "$@" \
  --pair "$RECEIVED_PAIR" --owner-review-sha256 "$APPROVED_OWNER_REVIEW_SHA256" \
  --actor-review-sha256 "$APPROVED_ACTOR_SHA256"
```

Require exit 0 with no output. This rechecks the received records against
the approved installation observation and project without the producer's
owner and actor files. It never writes a new pair. It cannot prove a live
manager stopped or remained stopped, authorize a start or upgrade, or
replace a new review after a reboot.

For a manual foreground transfer, check the received `Happy/` directory
and both approved records together. Use the same `--project-kind foreground`
arguments in `"$@"`, including an independently retained copy of
`share/source.json`. Keep the directory separate from the pair, every review
input and all three target paths. Include the original enrollment arguments
as above when applicable.

```sh
python3 -IB packaging/native/qnap/prepare-start-review.py check-handoff "$@" \
  --pair "$RECEIVED_PAIR" --owner-review-sha256 "$APPROVED_OWNER_REVIEW_SHA256" \
  --actor-review-sha256 "$APPROVED_ACTOR_SHA256" \
  --foreground-directory "$RECEIVED_HAPPY_DIRECTORY"
```

Without that last option only the records are checked. A successful combined
check binds the received files, including the helper, to the same reviewed
project. It does not check live mounts or authorize launch. Still verify the
target copy, local account, existing folder registration and TLS before
starting. Do not repeat enrollment.

### Stage just the offline file library

Use this only on a separate non-root Linux workstation **without the NAS
mounts**, after explicit permission to inspect the private offline files.
Neither start approval grants that permission. This does not create a
backup, inspect a live worker, restore application state or migrate an
owner. Keep the original installation and both backups.

Reuse the original `"$@"` inputs from the owner review and the untouched
private pair above. The separate 0700 copy directory must contain just
the approved `file-folders-enrolled-v1.json` and `media.tgz` for the
original mounted-media-v1 library, as specified in
[the native copy verifier](../../../scripts/verify-native-folder-copy.py).
Obtain both digests independently. The explicit executable reader is a
separate trusted offline copy of the exact reviewed Happy product; use a
matching CPU. It will run only the existing sealed catalog check. Keep all
inputs quiescent. Reserve an empty, separate, encrypted 0700 destination
parent owned by your workstation account; approve its decimal device and
inode (`stat -c '%d:%i'`) independently.

```sh
python3 -IB packaging/native/qnap/prepare-start-review.py stage-media "$@" \
  --owner-review "$NEW_PRIVATE_PAIR/owner.json" --owner-review-sha256 "$APPROVED_OWNER_REVIEW_SHA256" \
  --actor-review "$NEW_PRIVATE_PAIR/actor.json" --actor-review-sha256 "$APPROVED_ACTOR_SHA256" \
  --copy "$OFFLINE_COPY" --registration-sha256 "$APPROVED_REGISTRATION_SHA256" \
  --media-sha256 "$APPROVED_MEDIA_ARCHIVE_SHA256" --reader "$REVIEWED_LOCAL_READER" \
  --reader-sha256 "$APPROVED_READER_SHA256" --private-parent "$NEW_PRIVATE_PARENT" \
  --private-parent-id "$APPROVED_PARENT_ID"
```

Alternatively replace both `--registration-sha256` and `--media-sha256`
with `--approved-manifest-sha256 "$REVIEWED_COPY_SHA256"` and redirect
stdin from the original private 0600 manifest emitted by
`verify-native-folder-copy.py --emit-import-manifest`. Approve the manifest
digest independently; keep all other inputs, including the separate reader
pin. Require the same `manifestSHA256` on success. Both modes require
separate device numbers (`Dev`) and mountinfo filesystem IDs (`FS`) for
app and files, as for new `mounted-media-v1` enrollment. A different
mount ID alone is not sufficient. Staging does not enroll or activate a store.

The original files path comes from the verified third role; the old
paths are labels, not inputs to open. Require exit 0 and
`offline_media_staged` with the new `stagedMediaId` after readback.
Only `staged-media/private-files-v1` is staged. A failure may leave an
unconfirmed directory; do not activate, overwrite or rely on it.
Matching catalog bytes do not prove freshness, physical disk identity
or permission to attach the copy to a new installation.

### Review an unchanged installation after a reboot

An old owner review contains the previous boot identity. Do not reuse it to
start Happy. For the **same installed release**, collect and independently
review fresh `--observe` output and the current pins as above. Rebuild
`"$@"` with the new observation, using the original approved project review
and source marker. On the offline workstation, supply both previously
approved records and their separately retained hashes:

```sh
python3 -IB packaging/native/qnap/prepare-start-review.py after-reboot "$@" \
  --prior-owner "$PRIOR_OWNER_FILE" --prior-owner-sha256 "$PRIOR_OWNER_SHA256" \
  --prior-actor "$PRIOR_ACTOR_FILE" --prior-actor-sha256 "$PRIOR_ACTOR_SHA256"
```

This produces only a new **unapproved owner candidate**. A different boot
is required. Only the boot ID and the three mount IDs may change in the
owner record. Even a legitimate device number change needs a full review.
Keep old records intact and save successful output to a new private file.
Obtain new owner approval, then use `actor` with that new owner record
and obtain fresh actor approval. Recheck locally before starting.
The records do not identify physical disks or prove which release is
installed. Verify both separately. This is not an upgrade, automatic boot
authorization, recovery of a lost worker slot or evidence of a clean stop.

## Native service control boundary

The QNAP owned-start helper includes a retained, package-owned Linux child
controller. Start obtains a pidfd at child creation. Stop sends TERM to that
descriptor, never to a rediscovered PID or a process group, and reports
success only after reaping the exact child. Lost custody is not a stopped
service. A timed-out stop may wait on the same child again without replaying
the signal. Restart requires confirmed stop; remove only settles process
custody and never deletes either persistent root.

The stock service template uses `start`, `stop`, `restart`, and `remove`.
The additional Happy `status` operation distinguishes running (0), confirmed
stopped (3) and unknown (1); this is not an asserted QTS status API. Child
liveness is not application readiness. The retained controller is available through the explicitly approved local
entry below, not as a stock `Happy.sh`. A separately verified
vendor-to-package-user adapter is still required for App Center integration. Do not substitute an arbitrary command or
create a fresh stopped slot after a supervisor loses its state.

### Folder enrollment for reviewed local starts

The local supervisor and local actor now require Happy's existing folder
enrollment to name **the exact user-files root** from the approved review.
On every start or restart the helper passes that path as
`--require-enrolled-media-root` to the pinned Happy service. This does not
change the ordinary QDK service or the offline recovery inspection.
A successful owner check or child launch is not proof of folder readiness.

**Compatibility:** a local deployment with no folder enrollment, a legacy
library without a separate media root, or a different registered path will
not serve. Before switching helpers, verify the registration and the two
approved mounts. Do not re-enroll an existing library, edit the registration
or point it at an empty disk to bypass a refusal. Retain the old installation
and backups until any migration is separately approved.

For a confirmed new, empty library only, after owner setup and with Happy
stopped, use the existing interactive command as the dedicated package user.
Use independently mounted application and file storage on different devices,
check both paths, and keep the owner input private. The command requires
terminal confirmation; it does not import existing files. The private
owner JSON contains only `username` and `password` (not the first-owner
initialization form). Select a new output name under an owner-only
directory outside the package and both roots. Inspect the first line
from another trusted terminal before confirming its plan ID.

```sh
(
  umask 077
  set -C
  "$PACKAGE_ROOT/bin/happy" folders-enroll --data="$APP_ROOT" \
    --media-root="$FILES_ROOT" --media-profile=mounted-media-v1 \
    --owner-input="$OWNER_INPUT" --registration-receipt=sha256 \
    > "$NEW_PRIVATE_ENROLLMENT_OUTPUT"
)
```

Require exit 0. Independently verify the SHA-256 of the new registration
`$APP_ROOT/file-folders-enrolled-v1.json` at the approved application
mount and compare it with `registrationSHA256` on the second line. Do not
use the printed digest as the independent approval. Stop if either line
is missing, a path or digest differs, or completion is uncertain. Keep
both roots and investigate; do **not** repeat enrollment.

Transfer only the original two-line output as a private 0600 file
(`$ENROLLMENT_OUTPUT`) to the review workstation, not the registration
or credentials. Obtain separate approval for its exact SHA-256 and for
the application registration digest. Review the resulting owner and actor
records, then use the [first-enrollment handoff](#keep-the-two-approved-records-together).
It checks the approved mounted-media path, distinct observed devices,
completed result and registration digest before staging the original two
records. It does not verify current disk hardware, read the live registration
or grant a start. Recheck the registration and both mounts locally before
any separately authorized launch.

### Check loopback HTTPS before the first local start

The reviewed local launcher requires `https://127.0.0.1:16666`. With Happy
stopped, have the owner supply two regular 0600 files owned by the package
account in the private 0700 application root, not the user-files mount:

- `management-tls.json`: use the [native HTTPS input format](../../../docs/native-management-https.md)
  with a server certificate whose IP SAN includes `127.0.0.1` and its matching key.
- `management-ca.pem`: the trusted public CA certificates for that chain, in PEM format.

As the package account, use the approved installed binary and absolute paths:

```sh
"$PACKAGE_ROOT/bin/happy" management-tls-check --data="$APP_ROOT" --listen=127.0.0.1:16666
```

Require exit 0. This offline check does not issue or install certificates,
initialize an owner, approve or enable the package, or start a listener.
`--check-start-as` does not check TLS.

### Local retained supervisor

Use the same independently approved actor and owner/start review, from an
already constrained package-user process. Only a trusted local caller may
supply the supervisor's standard input and read its standard output. Do not
attach this stream to a network listener or a vendor callback without a
separately reviewed caller-identity bridge.

```sh
happy-qnap-owned-start --supervise-local-as "$ACTOR_FILE" "$APPROVED_ACTOR_SHA256" \
  "$OWNER_REVIEW_FILE" "$APPROVED_OWNER_REVIEW_SHA256"
```

For this entry and the inherited-manager entry below, `restart` rejects a
changed approval, invalid loopback TLS, different enrolled user-files root, or
changed retained child before stopping the original worker. On refusal,
check `status` on the same private channel; do not assume it stopped.

The supervisor writes `ready` after taking an exclusive, durable worker slot
in the reviewed application-state directory. This means the local protocol
is ready, not Happy. Send one exact newline-terminated command at a time:
`start`, `status`, `stop`, `restart`, `remove`, or `quit`. Lifecycle
commands reply with `0` on success or `1` on refusal; for `status`, `0`
means its retained child is running, `3` means the supervised slot is confirmed
stopped, and `1` means unknown. The status is process-only, not HTTPS readiness
or a search for arbitrary processes. Only the approved Happy executable with
its private state, password policy and loopback HTTPS profile is selected;
there is no command or port override in the protocol.

After confirming stop, send `quit`; success releases that session's slot
without altering user files. Lost receipts, denied authorization, and
abnormal transport termination never allow another supervisor to assume the
old worker stopped. On failed transport the supervisor attempts bounded
cleanup only of its retained child and keeps the slot for review. Do not
delete a stale slot or start a parallel process over the same state as a
workaround. A later start rechecks the current approved owner state.

This entry has only a local ordinary Linux child-protocol witness. It is not
a QTS or QuTS install, lifecycle, boot, actor-switching, or vendor-compatibility
acceptance result.

### Local actor launcher and opt-in QDK project members

This is an optional foreground entry, not a stock App Center callback.
From an existing, authorized non-root package user with the exact approved
actor and owner reviews, run the package's fixed helper:

```sh
"$PACKAGE_ROOT/bin/happy-qnap-owned-start" --qdk-launch-local-as \
  "$ACTOR_FILE" "$APPROVED_ACTOR_SHA256" \
  "$OWNER_REVIEW_FILE" "$APPROVED_OWNER_REVIEW_SHA256"
```

The approved package root comes from the owner review, not a launcher option.
Wait for `ready`, then send one complete command line and read its receipt
before sending another. Use `start`, `status`, `stop`, `status`, then
`quit` for a complete clean session. The launcher controls the worker slot
and provides a private descriptor 3 to each serial invocation of its fixed
`Happy-local-actor.sh`; no peer can discover the socket by name. Running
status is 0, confirmed stopped is 3, and refusal/unknown is 1.

Before `start`, the launcher checks that the same retained slot is stopped
both before and after the read-only checks of the approved launch inputs.
An existing worker or a refused check replies `1` without dispatching
the start callback; the same session stays open. Use `status`. If it
confirms stopped, restore only the original approved inputs, then explicitly
request `start` again in that session. An initially unknown status or an
unconfirmed callback after dispatch ends the session. Do not retry it,
clear the slot or start a parallel process.

Before a foreground `restart` is dispatched, the launcher rechecks the
reviewed owner, package and storage and uses the pinned Happy executable
to inspect the fixed loopback TLS credentials and the exact enrolled
user-files root. If these checks refuse, `1` leaves the original worker
and session in place; use `status`. If the session ends after dispatch,
the result is unconfirmed: do not retry. Passing the checks does not
guarantee the replacement can start. This is not a vendor callback.

This foreground launcher also accepts the following local commands without adding
any vendor or wire actions. Send one line at a time and wait for its reply:

- `quiesce` checks status, requests stop once only if running and requires
  a final stopped status. It does not release the slot.
- `check-owner` requires the worker already stopped. It checks the existing
  approved actor, roots and offline owner state between two stopped status
  replies. It never requests stop, starts Happy or authenticates a login.

For either command, 0 means confirmed and 1 means refused or unconfirmed.
A refusal leaves the foreground session available for a manual status
check. Do not retry an uncertain stop, assume a backup exists, or treat
these replies as an exclusive hold or an upgrade approval. End the session
with `quit` only after confirmed stop and require a successful launcher exit.
For a separately approved cold copy in the **same foreground session**,
confirm the launcher version supports `backup-begin` before using it.
First obtain stopped status 3, exclude all external writers and arrange
a private, independent destination. Send `backup-begin` and wait for
`backup-held NONCE` (32 lowercase hexadecimal digits). On `backup-refused`
no window opened. A changed state needs fresh independent review; do not
edit approvals in place. The command never stops or starts a worker.

Keep this session open throughout your separately authorized read-only
copy of both approved roots. The launcher holds the existing
`state.json.lock` exclusively and blocks its own lifecycle dispatch.
This is advisory: other writers that ignore the lock are **not** excluded,
and changes inside arbitrary subdirectories are not tracked. Do not
restore the live worker-slot marker as application state. After the copy,
send exactly `backup-end NONCE` with the same nonce and LF. Require
`backup-released NONCE`, then recheck status before `quit`. Any other
input, lost channel or missing final receipt after a hold invalidates
the copy; preserve the slot for review and do not restart automatically.

The launcher rechecks owner files, all three approved mounts, the held package
root, the lock and both approvals before confirming release. It does not
create or verify a backup, authorize restore, or provide a QTS upgrade
handoff. Independently verify the copied data and destination.

Older launchers may not recognize these commands; check the approved
helper version before use. Do not probe support on a running session.

EOF, a broken receipt pipe or a failed ordinary lifecycle callback is not
a clean quit: the launcher attempts
bounded stop of only its retained child and keeps the slot for review.
Uncatchable process termination is not guaranteed to stop the child.
These receipts do not prove application HTTPS readiness.

For optional QDK source staging, use review format
`happy-qdk-project-local-actor-input-v1`. In addition to all inputs for the
ordinary profile, add the architecture-matched static
`happy-qnap-owned-start` built from this source and a byte-exact copy of this
directory's `Happy.sh` named `Happy-local-actor.sh`. Include both in the
independently approved files digest roster. The generator stages them at
`ARCH/bin/happy-qnap-owned-start` and `shared/Happy-local-actor.sh`, with
readback for both. Do not include actor or owner review records in the
package. The separately reviewed vendor `shared/Happy.sh` and registration
remain unchanged. Stock QDK 2.5.4 is not known to supply the required actor
or inherited descriptor to its independent callbacks; do not replace the
vendor hook with the local actor script. No QPKG installation, QTS/QuTS
lifecycle, or App Center compatibility is asserted by this profile.

### Inherited manager channel for independent callbacks

A separately reviewed, already non-root package-user manager may use the
same optional project members without driving the interactive launcher.
The manager must create a private anonymous Linux `AF_UNIX` /
`SOCK_SEQPACKET` socketpair with close-on-exec. Start this direct child
with only the server end inherited as descriptor 3:

```sh
"$PACKAGE_ROOT/bin/happy-qnap-owned-start" --qdk-serve-local-as \
  "$ACTOR_FILE" "$APPROVED_ACTOR_SHA256" \
  "$OWNER_REVIEW_FILE" "$APPROVED_OWNER_REVIEW_SHA256"
```

Close the manager's server copy. Wait for exactly `ready` on stdout before
issuing any callback. This means the reviewed slot and control channel are
available, not that Happy is running. The child checks the creator PID,
package identity and both reviews; a named socket is not supported.

Keep the client end private. Pass it as descriptor 3 to each serial
`$PACKAGE_ROOT/Happy-local-actor.sh` invocation with one of `start`, `status`,
`restart`, `stop`, `remove`, `quiesce`, or `check-owner`. Supply the same four arguments above, in order,
as `HAPPY_QDK_ACTOR_FILE`, `HAPPY_QDK_ACTOR_SHA256`, `HAPPY_QDK_OWNER_REVIEW`,
`HAPPY_QDK_OWNER_REVIEW_SHA256` in the callback environment. Wait for each
exit status before the next call.

To recheck a stopped session, use the approved installed hook from this
source, with the same private manager channel and review arguments:

```sh
"$PACKAGE_ROOT/Happy-local-actor.sh" check-owner
```

Require exit 0 and exactly `owner-checked` followed by LF. The hook requires
manager status 3 before and after the offline `--check-start-as` inspection.
That inspection receives no manager socket. It checks the approved package,
application-state and user-file root identities and the reviewed executable,
owner state, identity marker and policy. It requires a matching inspection
receipt and `sha256sum` on the fixed system path. Missing evidence or a
changed review means **do not start**; review the current installation and
obtain fresh approvals as necessary. Do not replace a reviewed hook in place.
This check neither changes service state nor grants access. It is not a login,
file-content audit, TLS probe, exclusive hold or permission to replace files.

For an explicit maintenance stop, only a manager retaining the original
private channel may call `"$PACKAGE_ROOT/Happy-local-actor.sh" quiesce`.
Use the existing installed helper and hook, never the candidate's files.
The hook checks status, requests stop once only if running, and checks
again for status 3. Require exit 0 and exactly `stopped` on stdout. If
either is missing, preserve the old installation and both data roots;
do not proceed with replacement, cleanup or a second stop. This operation
does not release the slot or prevent subsequent starts. Keep callbacks
serialized. The receipt is a point-in-time observation, **not** a backup,
exclusive hold or permission to overwrite an installation. Older actors
without this action refuse it. It is not a stock App Center callback.

After a confirmed maintenance stop or successful stop and status 3, use
the same client descriptor to end the session only when ready to release
the slot:

```sh
"$PACKAGE_ROOT/bin/happy-qnap-owned-start" --qdk-action-as "$PACKAGE_ROOT" \
  "$ACTOR_FILE" "$APPROVED_ACTOR_SHA256" \
  "$OWNER_REVIEW_FILE" "$APPROVED_OWNER_REVIEW_SHA256" quit
```

Require both the quit call and the serving child to exit successfully
before treating the slot as released. An unexpected disconnect requires
review. This protocol does not create a package user, switch identity,
enable automatic startup or register an App Center hook.
