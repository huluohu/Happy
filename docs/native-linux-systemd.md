# Native Linux candidate bundle

This unsigned local candidate contains the exact product binary from the matching legacy Linux archive plus the isolated `happy-native` helper and fixed systemd template. It is not an official trusted release or a native-qualified installer. Obtain and independently check the complete archive SHA256 and helper SHA256 through a trusted channel before a separately authorized installation.

Linux amd64 uses GOAMD64=v1; arm64 uses GOARM64=v8.0; CGO is disabled. The manifest records exact source commit/tree/compiler/ISA and all payload hashes. `upgradeFrom` is empty: this candidate has no demonstrated actual-Linux predecessor compatibility. Sequence 1 is a candidate identifier, not upgrade or recovery authority.

The helper's build-only command is `happy-native bundle --inventory FILE --release-id ID --release-sequence N --out FILE`. It consumes strict closed `happy-native-inventory-v1` JSON (16 MiB maximum), validates actual input bytes/ELF/Go build information, writes deterministic USTAR/gzip and strictly verifies its result. Existing output paths, including symlinks, are refused. No input binary is executed and no controller host is constructed. A failed final directory synchronization can leave a complete published output with exit 5; inspect it rather than blindly retrying or overwriting it.

Build inventory and verification JSON sidecars accompany the archives under `native-evidence/happy-VERSION/`. `verificationSHA256` binds an actual compile-and-metadata record. It does not prove test execution, provenance, binary compatibility, vulnerability-scan approval or native lifecycle qualification. Checksums establish consistency, not authenticity. Source commit time supplies tar mtime; gzip mtime is zero. Fixed identical input bytes produce identical native bundles.

## Hand off the verified installer helper

On the build machine, after `sh scripts/package.sh --linux-only "$VERSION"`,
run this in the same clean checkout with the original build records:

```sh
python3 -B scripts/verify-packages.py --native-handoff --linux-only "$VERSION"
```

For the single amd64 build, use `--linux-amd64` instead of `--linux-only`
on both commands. This reassembles the native archives from the existing
binaries and prints one JSON review record only after every target passes.
Review the exact commit, tree, architecture, archive name and both digests.
The record is **not** approval. Deliver the independently approved
`bundleSHA256` and `helperSHA256` by a trusted channel separate from
the archive, never by reading a receipt supplied alongside it.

### Check one GitHub Release bundle

A Release checksum list covers all downloads. When you download one Linux
systemd bundle, select and check just its row; do not treat errors for
undownloaded files as evidence about this bundle. In the download directory,
set `VERSION` to the exact Release tag (for example, `v1.2.3`), `ARCH` to
`amd64` or `arm64`, and `TRUSTED_RELEASE_CHECKSUMS_SHA256` to the independently
verified digest of `SHA256SUMS.release` for that tag. The Release description
lists this digest, but reading it alongside the download does not verify the
publisher or authorize an installation.

```bash
(
  set -eu
  [[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
  [[ "$ARCH" == amd64 || "$ARCH" == arm64 ]]
  [[ "$TRUSTED_RELEASE_CHECKSUMS_SHA256" =~ ^[0-9a-f]{64}$ ]]
  BUNDLE_NAME="happy-native-$VERSION-linux-$ARCH.tar.gz"
  test -f "$BUNDLE_NAME" && test ! -L "$BUNDLE_NAME" || exit 1
  printf '%s  SHA256SUMS.release\n' "$TRUSTED_RELEASE_CHECKSUMS_SHA256" |
    sha256sum --check --strict - >&2
  BUNDLE_SHA256=$(
    awk -v name="$BUNDLE_NAME" '
      $2 == name {
        count++
        if (length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " name)
          pin = $1
      }
      END {
        if (count != 1 || !length(pin)) exit 1
        print pin
      }
    ' SHA256SUMS.release
  )
  printf '%s  %s\n' "$BUNDLE_SHA256" "$BUNDLE_NAME" | sha256sum --check --strict - >&2
  printf 'BUNDLE_SHA256=%s\n' "$BUNDLE_SHA256"
)
```

Require success and a printed `BUNDLE_SHA256`; use the matching archive's
absolute path as `BUNDLE`. The published checksum list supplies only the
outer archive digest. Obtain `HELPER_SHA256` separately from the approved
review of that exact archive, source commit/tree and architecture.

The sealed `release.json` lists build evidence in
`linuxInstallerHelpers.artifacts`. First verify `release.json` against its row
in the independently checked `SHA256SUMS.release`. Select the row for the
same architecture and archive checksum, and compare its `helperSHA256` with
the independently approved `HELPER_SHA256`. The Release record and the
automatic Actions preview both have `approved: false`; neither that value nor
the hash inside the download replaces independent approval. If approval is
missing or a digest differs, stop rather than extracting or running the helper.

On the receiving Linux machine, use a trusted checkout of the matching
source, Python 3.11+, procfs and a filesystem supporting O_TMPFILE.
Select the approved `amd64` or `arm64` row for that machine. Provide an
absolute path to the matching archive and an existing empty, exclusive
0700 directory owned by the current user. No Go toolchain is needed here.

```sh
python3 -IB scripts/receive-native-helper.py --arch "$ARCH" \
  --bundle "$BUNDLE" --bundle-sha256 "$BUNDLE_SHA256" \
  --helper-sha256 "$HELPER_SHA256" --directory "$PRIVATE_DIR"
```

Only `$PRIVATE_DIR/happy-native` (0500) is staged. No service, installer
or additional archive member is run. Use that exact helper for any
separately authorized preflight below. A failure may follow publication;
inspect the directory before retrying. This does not verify a signature
or replace the controller's full bundle and host checks.

## Later authorized Linux installation

The intended scope is systemd >=255 on native Linux amd64/arm64, local persistent ext4/btrfs/xfs, unified cgroup v2 and a pre-existing dedicated nonroot account with no supplementary groups. The adapter never creates accounts or repairs unknown directories. Fixed paths are `/opt/happy/releases`, `/opt/happy/activation.json`, `/var/lib/happy`, `/var/lib/happy-native` and `/etc/systemd/system/happy.service`; management is `127.0.0.1:16666`.

As the separately authorized root operator, invoke the exact staged helper using
the approved archive path and digest, and the pre-existing nonroot service user:

```sh
"$PRIVATE_DIR/happy-native" preflight --operation install \
  --bundle "$BUNDLE" --bundle-sha256 "$BUNDLE_SHA256" --service-user "$SERVICE_USER"
```

Only after preflight succeeds and installation is authorized, use:

```sh
"$PRIVATE_DIR/happy-native" install \
  --bundle "$BUNDLE" --bundle-sha256 "$BUNDLE_SHA256" --service-user "$SERVICE_USER"
```

`--operation install` belongs only to `preflight`. A successful fresh install
reports `installed_initialization_required` and leaves Happy stopped with boot
disabled. The installer does not create a password policy, credentials or an
owner, nor grant restoration authority.

Before starting, identify the release selected by this installation, not the
newest name in `/opt/happy/releases` and not a command found on `PATH`. The
install command's result reports the transaction and status, not the
release directory. The release review provides the approved manifest for
the exact archive. If you need to read those fields from your copy, use
the same independently checksum-verified `$BUNDLE` that passed the helper
receiver and preflight above. Send only `manifest.json` to standard output;
do not extract archive paths:

```sh
tar --extract --to-stdout --gzip --file "$BUNDLE" -- manifest.json
```

Use the approved manifest's `releaseId` as `APPROVED_RELEASE_ID` and the
`sha256` from its single `files` entry whose `path` is exactly `happy`
as `PRODUCT_SHA256`. Neither is the archive checksum or the helper checksum.
Keep the independently approved `HELPER_SHA256`. If the manifest or the
approval is unavailable or inconsistent, stop. As the authorized
administrator, compare the approved values to the installed receipt and
selected activation:

```sh
/usr/bin/python3 -IBS - "$APPROVED_RELEASE_ID" "$PRODUCT_SHA256" "$HELPER_SHA256" <<'PY'
import hashlib, json, re, sys
from pathlib import Path

def load(name):
    with Path(name).open(encoding="utf-8") as file:
        return json.load(file)

try:
    name, product, helper = sys.argv[1:]
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name) or ".." in name
        or not all(re.fullmatch("[a-f0-9]{64}", pin) for pin in (product, helper))):
        raise ValueError()
    receipt = load("/var/lib/happy-native/receipt.json")
    selected = load("/opt/happy/activation.json")
    release = receipt["release"]
    directory = Path("/opt/happy/releases") / (name + "-" + product[:16])
    if (receipt["retainedData"] is not False or selected["state"] != "selected"
        or receipt["installID"] != selected["installID"]
        or release["releaseID"] != name or release["binarySHA256"] != product
        or release["helperSHA256"] != helper or Path(release["directory"]) != directory
        or any(release[key] != selected[key] for key in
               ("releaseID", "binarySHA256", "helperSHA256", "manifestSHA256"))
        or receipt["unitSHA256"] != selected["unitSHA256"]):
        raise ValueError()
    binary = directory / "happy"
    if not binary.is_file() or binary.resolve(strict=True) != binary:
        raise ValueError()
    with binary.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != product:
            raise ValueError()
except (OSError, KeyError, TypeError, ValueError):
    sys.exit("Selected Happy release is not the reviewed fresh installation.")
print(f"ABSOLUTE_RELEASE={directory}")
PY
```

Continue only on success. Carry just the printed absolute directory to the
dedicated service user's terminal as `ABSOLUTE_RELEASE`; do not copy the
private installation receipt or evaluate the output as shell code. This
check identifies the already selected build; it does not start or approve
anything. For a portable or already enrolled installation, keep its own
established executable and data paths rather than using these first-install
commands.

As the dedicated service user, while Happy remains stopped and boot disabled,
[import the independently approved first password policy](password-policy.md#import-a-first-policy-from-an-offline-linux-package)
into the empty private data directory `/var/lib/happy`. Set `EMPTY_DATA` in
that procedure to `/var/lib/happy`. Then use the same service user and a real
controlling terminal for this first enrollment:

```sh
"$ABSOLUTE_RELEASE/happy" -data /var/lib/happy -identity-action initialize-interactive \
  -password-policy /var/lib/happy/password-policy.json
```

Review and confirm the plan on that terminal. Do not add credentials to the
command line or use this procedure on already enrolled data. See [local
identity](local-identity.md) for existing-state and recovery boundaries.

If the command exits 3 with `account_source_not_exclusively_local`, this adapter cannot verify that the service account and its groups come only from local files. Do not change the host's account lookup configuration just to get past this check. Stop before installation and use a host that already satisfies the local-only account requirement, or select a supported distribution method for this system in the [platform installation matrix](platform-installation-matrix.md). An installed version of systemd alone does not make the host eligible.

For a **new** [mounted-media-v1 file library](files/owned-folders.md#在独立文件盘启用-dlna-大文件),
keep Happy stopped. As the same service user at a controlling terminal, use
the checked installed binary, the independently verified existing user-files
mount and the service user's private owner input:

```sh
"$ABSOLUTE_RELEASE/happy" folders-enroll --data /var/lib/happy \
  --owner-input "$PRIVATE_FOLDER_OWNER_INPUT" --media-root "$MEDIA_ROOT" \
  --media-profile mounted-media-v1 --registration-receipt sha256
```

This creates a new empty file library; it never moves an existing library.
Retain its `registrationSHA256` privately, separate from the installation and any copy.
On a later check, keep the established service stopped. An authorized root operator can run:

~~~sh
"$PRIVATE_DIR/happy-native" check-enrolled-media --registration-sha256 "$ORIGINAL_REGISTRATION_SHA256"
~~~

Require exit 0, `status: verified` and `registrationMatched: true`. Without the flag,
the check observes only the current registration. The returned `receipt` describes
that observation, not the original enrollment digest. If the original digest is
missing or differs, do not substitute the current file hash or enroll again.
This check does not prove disk identity, ownership of a copy, or authority to
restore or start the service. The ordinary HTTP unit allows regular management
but does not enable browser file access. For that access, use a separately
approved matching [Linux HTTPS profile](#在浏览器登录-linux-https-候选版);
do not edit the installed unit or present the HTTP listener as HTTPS.

Only after successful initialization may the authorized root operator explicitly
start Happy with `"$PRIVATE_DIR/happy-native" start`. Boot enablement requires
the separate `--enable-at-boot` option. `stop` preserves boot intent. `diagnose` and `reconcile --transaction ID` are read-only; settlement requires the exact transaction and an allowed explicit action. `uninstall` retains all data, backups, provenance and the account. Explicit retained reuse requires its complete original provenance and the existing product lock. There is no purge, downgrade, data restore, marker deletion, identity replay, automatic startup or vendor-NAS/router adapter.

A native managed-upgrade cold backup does not publish a verified receipt if the application data tree contains a non-UTF-8 filename. The service may already be stopped at this point. The check does not rename or delete source files; preserve them and resolve the naming issue before retrying.

Portable tests, FakeHost/owned temporary-tree tests, Linux cross-compilation and bundle construction are separate from actual Linux install/start/stop/boot/TTY/upgrade/uninstall qualification. The unsigned `6233836` amd64 sequence-1 candidate passed fresh install, controlling-terminal owner enrollment, systemd start, owner login and reboot retention in an isolated Ubuntu 24.04 guest. This does not qualify the current release, ARM64 native runtime, managed upgrade, backup recovery, or uninstall/reuse. Process failures do not establish physical power-loss behavior; no low-resource measurements are claimed.


## 在浏览器登录 Linux HTTPS 候选版

这只适用于独立的 **HTTPS ABI2** 新装包，不是默认 HTTP 包。首个 owner 已登记、服务已获准启动后，在服务器本机浏览器打开 [https://127.0.0.1:16666/](https://127.0.0.1:16666/)。不要改成服务器 IP、`localhost` 或其他端口。

无桌面的服务器可以使用已有、受你控制且允许本地端口转发的 SSH 服务。在浏览器所在的电脑执行（`SSH_TARGET` 为你已核验主机密钥的 SSH 目标）：

```sh
ssh -NT -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:16666:127.0.0.1:16666 "$SSH_TARGET"
```

保持连接，在同一台电脑打开上述地址。转发失败或本机端口已占用时，先停下来核对；不要改变 Happy 的监听或关闭证书校验。

浏览器端只使用签发服务器证书时独立托付的**公开 CA PEM**。核对其文件 SHA-256 与从可信渠道另取的 `PUBLIC_CA_SHA256` 一致，然后用浏览器已有的受信 CA 配置访问；若尚未信任该 CA，只在适用的专用浏览器信任配置中添加核准的 CA。不要复制服务端的 `management-tls.json`、私钥、应用数据或备份，也不要从待核验的网页取得 CA。可先在浏览器所在电脑核对连接：

```sh
printf '%s  %s\n' "$PUBLIC_CA_SHA256" "$PUBLIC_CA" | sha256sum --check --strict - &&
  curl --disable --noproxy '*' --fail --silent --show-error \
    --cacert "$PUBLIC_CA" 'https://127.0.0.1:16666/health/ready'
```

CA 或 TLS 校验失败时不要输入密码。探测通过只说明管理服务可达；回到浏览器用已登记的 owner 登录，才完成首登核对。

## Controlled WoL capability (Schema18)

New bundles keep CLI profile `happy-060bf561-v1` and declare ordered reads `[1,2,3,4,5,6,7,8,9,10,11,12,16,17,18]` with write ceiling18. The exact predecessor tuple `[1,2,3,4,5,6,7,8,9,10,11,12,16,17]`/ceiling17 remains recognized for compatibility validation. Hybrids, reordered/incomplete sets,13–15, unknown ceilings and changed profiles are refused.

The ceiling is capability, not a mandatory runtime migration. States with no WoL data retain existing schema selection; retained WoL configuration/history requires18. Inspection keys, CLI arguments, disposition and blocker vocabulary are unchanged. Retained running/unknown WoL contributes unresolvedJobs, allows the unchanged same-version restart gate, and refuses upgrade even after acknowledgment or later socket acceptance. No acknowledgment resolves an old unknown. `upgradeFrom` stays empty absent real byte-bound Linux predecessor evidence; synthetic tests and compilation cannot create that qualification.

## Private files capability (Schema19)

New bundles declare the exact ordered reads `[1,2,3,4,5,6,7,8,9,10,11,12,16,17,18,19]` with write ceiling19. Both exact17 and exact18 predecessor tuples remain recognized; hybrids, duplicates, reorderings and13–15 still fail. ABI1 and `happy-060bf561-v1` are unchanged. The prior WoL section describes the18 predecessor capability, not the new bundle ceiling.

Runtime19 is conditional on the private `privateFiles` guard. Without files, existing schema selection remains unchanged. A ready guard requires its matching companion and original succeeded initialization receipt. An initializing guard with absent, safely empty or exact initial companion is unresolved, never automatically adopted or promoted. Broken references, stray entries and missing ready companions are invalid custody. Whole-tree backup and verification retain/hash the guard, index, immutable blobs and all retained trash/intent evidence. A main-only candidate cannot establish companion custody.

Inspection reports the real combined unresolved count, rejects overflow, permits valid unresolved restart and blocks upgrade. Its keys, arguments, disposition and blockers are unchanged. Old product inspection rejects19 without opening listeners or saving state. Old normal startup may briefly bind its management socket before core validation, by existing design; it refuses before service restoration, bootstrap/state writes and HTTP serving. No native Linux compatibility is claimed and `upgradeFrom` remains empty without actual qualified byte-bound evidence.
