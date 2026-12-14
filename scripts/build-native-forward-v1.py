#!/usr/bin/env python3
"""Build one ABI1 forward candidate; never install, run the programs or change host state.

Use a clean full checkout after regular Linux packaging and verification. Supply
independently reviewed SHA-256 pins for the old manifest.json, new retained
<arch>-inventory.json and canonical native-forward-v1 evidence. --traces holds
the reviewed <sha256>.log files (up to 1 MiB each). These files become archive
members: use only public, release-approved records. Do not include secrets.
The sequence must be exactly the prior sequence plus one. The output is under
bin/native-forward/, separate from default archives. No ABI2 or rollback.

Instead of --manifest, pass --backup-metadata /private/BACKUP_ID and
--receipt-sha256 APPROVED_SHA256 plus the independent --manifest-sha256.
Use only an authorized offline metadata export named for the backup ID:
a private (0700) builder-owned directory with verified.json and the four
unchanged metadata files receipt.json, ownership.json, manifest.json and
happy.service, all flat, builder-owned and 0600. Never grant build access
to the backup root or export application data. This selects a predecessor;
it does not validate data, authorize restoration or publish private metadata.

Alternatively pass --previous-bundle /absolute/old.tar.gz with the original
independently approved --previous-bundle-sha256, --previous-helper-sha256
and --manifest-sha256. This accepts the ABI1 helper receiver's USTAR limits;
no extraction or access to the installed state is needed. This selects only
a build predecessor, not an installed version, volume or backup receipt.

To verify an existing candidate, repeat the same command with the independently
approved --verify-archive-sha256 SHA256. This requires the original clean build
inputs and Go toolchain. It reassembles a temporary bundle and compares its
verified digest; it never publishes, replaces or runs the candidate.

Add --native-handoff only to that verification command to obtain the
helper review record for this specific forward bundle, not the sequence-1
installer. Check upgradeFrom against the approved old release. Separately
approve the handoff row and transfer bundleSHA256 and helperSHA256 through a
trusted channel for scripts/receive-native-helper.py. This does not approve
execution, compatibility, installation or rollback.
"""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import tarfile
import zlib
import stat
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("native", Path(__file__).with_name("native-packages.py"))
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
build.PRIVATE_METADATA = True
require = build.require
PROFILE = "happy-060bf561-v1"
CASES = ("enrolled-roundtrip", "retained-snapshots", "schema-rejection-13-15",
         "identity-marker-pending", "sidefiles-preserved", "feature-semantics",
         "cold-start-write", "restart-unresolved-history")


def pinned(path, pin, limit):
    require(build.HASH.fullmatch(pin) and path.is_absolute() and path.resolve() == path,
            "Expected a reviewed pin and canonical absolute path")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as f:
        before = os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit and before.st_nlink == 1,
                "Expected one bounded regular input")
        raw = f.read(limit + 1)
        for after in (os.fstat(f.fileno()), path.lstat()):
            require(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns
                    and before.st_size == after.st_size == len(raw), "Reviewed input changed")
    require(hashlib.sha256(raw).hexdigest() == pin, "Reviewed hash mismatch")
    return raw


def verify_forward_unit(source, old, account, directory, unit):
    # As in Go validateManifest, the predecessor must use the same embedded
    # template as this ABI1 builder. Read its tracked blob, not a supplied path.
    record, = (f for f in old["files"] if f["path"] == "happy.service.in")
    template = build.require_tracked_native_unit_template(build.ROOT, source, record)
    # RenderUnit binds numeric service identity and the immutable release
    # directory. A self-consistent digest does not prove those settings.
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", old["releaseId"])
            and ".." not in old["releaseId"], "Invalid native release ID")
    expected = (template.replace(b"{{UID}}", str(account["UID"]).encode("ascii"))
                .replace(b"{{GID}}", str(account["GID"]).encode("ascii"))
                .replace(b"{{RELEASE}}", directory.encode("ascii")))
    require(unit == expected, "Installed unit differs from the reviewed ABI1 release")


def reviewed_predecessor(folder, receipt_pin, manifest_pin, *, forward_source=None):
    """Read only the five-file offline export; no backup data or installed tree."""
    require(folder.is_absolute() and folder.resolve() == folder
            and re.fullmatch("[a-f0-9]{32}", folder.name) and build.HASH.fullmatch(receipt_pin),
            "Expected an approved offline application metadata export")
    limits = {"verified.json": 16 << 10, "receipt.json": 64 << 10, "happy.service": 64 << 10,
              "manifest.json": 256 << 10, "ownership.json": 16 << 10}
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(folder, flags | os.O_DIRECTORY)
    raw = {}
    try:
        directory = os.fstat(fd)
        require(directory.st_uid == os.geteuid() and stat.S_IMODE(directory.st_mode) == 0o700
                and set(os.listdir(fd)) == set(limits), "Expected only private metadata")
        for name, limit in limits.items():
            with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as f:
                st = os.fstat(f.fileno())
                require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_dev == directory.st_dev
                        and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600
                        and 0 < st.st_size <= limit, "Expected a private metadata member")
                data = f.read(limit + 1)
                after = os.fstat(f.fileno())
                require(len(data) == st.st_size == after.st_size and st.st_ctime_ns == after.st_ctime_ns,
                        "Metadata changed")
                raw[name] = data
        final = folder.lstat()
        require(os.path.samestat(directory, final) and directory.st_ctime_ns == final.st_ctime_ns
                and folder.resolve() == folder, "Metadata directory changed")
    finally:
        os.close(fd)

    def sha(data):
        return hashlib.sha256(data).hexdigest()

    require(sha(raw["verified.json"]) == receipt_pin and sha(raw["manifest.json"]) == manifest_pin,
            "Reviewed offline pins differ")
    receipt = build.parse_closed_json(raw["verified.json"])
    require(set(receipt) == {"scope", "content"} and receipt["scope"] == "application-only-v1",
            "Expected an application-only receipt")
    content = receipt["content"]
    # Same concatenation order as native.copyBackup; the inventory and data
    # themselves are intentionally not inputs or verified by this command.
    require(set(content) == {"ID", "metadataSHA256", "inventorySHA256", "bytes", "entryCount"}
            and content["ID"] == folder.name and build.HASH.fullmatch(content["inventorySHA256"])
            and type(content["bytes"]) is int and 0 < content["bytes"] <= 16 << 30
            and type(content["entryCount"]) is int and 0 < content["entryCount"] <= 100000
            and content["metadataSHA256"] == sha(raw["receipt.json"] + raw["happy.service"]
                                                 + raw["manifest.json"] + raw["ownership.json"]),
            "Unmatched application backup metadata")
    installed, owner, old = (build.parse_closed_json(raw[name])
                             for name in ("receipt.json", "ownership.json", "manifest.json"))
    account = owner["owner"]
    require(owner["format"] == "happy-ownership-v1" and installed["format"] == "happy-installation-v1"
            and owner["installID"] == installed["installID"] and re.fullmatch("[0-9a-f]{32}", installed["installID"])
            and installed["retainedData"] is False and account == installed["owner"]
            and set(account) == {"name", "UID", "GID"} and isinstance(account["name"], str)
            and all(type(installed["owner"][k]) is int for k in ("UID", "GID"))
            and account["name"] and all(type(account[k]) is int and 0 < account[k] < 1 << 32 for k in ("UID", "GID"))
            and installed["unitSHA256"] == sha(raw["happy.service"]), "Installation identity differs")
    binary, = (f["sha256"] for f in old["files"] if f["path"] == "happy")
    helper, = (f["sha256"] for f in old["files"] if f["path"] == "happy-native")
    require(installed["release"] == dict(releaseID=old["releaseId"], manifestSHA256=manifest_pin,
                                         binarySHA256=binary, helperSHA256=helper,
                                         directory="/opt/happy/releases/" + old["releaseId"] + "-" + binary[:16]),
            "Installation release differs")
    # The isolated metadata exporter does not require the build checkout.
    if forward_source is not None:
        # copyBackup reads this closed record through native.validateRecord.
        # Match ProductionPaths without looking up any of the installed paths.
        require(owner.get("paths") == dict(releases="/opt/happy/releases",
                                           activation="/opt/happy/activation.json",
                                           data="/var/lib/happy", control="/var/lib/happy-native",
                                           unit="/etc/systemd/system/happy.service"),
                "Backup ownership differs from the ABI1 production layout")
        verify_forward_unit(forward_source, old, account, installed["release"]["directory"], raw["happy.service"])
    return old


def bind(args, source, old, inventory, proof):
    arch = args.arch
    ceiling = old["stateWriteCeiling"]
    require(old["format"] == "happy-native-linux-v1" and type(old["adapterABI"]) is int and old["adapterABI"] == 1
            and old["cliProfile"] == PROFILE and old["os"] == "linux" and old["arch"] == arch
            and ceiling in (17, 18, 19) and old["stateReadSchemas"] == [*range(1, 13), *range(16, ceiling+1)]
            and type(old["releaseSequence"]) is int and 0 < old["releaseSequence"] < (1 << 53)-1
            and args.sequence == old["releaseSequence"] + 1, "Expected an ABI1 predecessor and next sequence")
    old_commit = old["sourceCommit"]
    require(re.fullmatch("[a-f0-9]{40}", old_commit) and old_commit != args.source, "Distinct releases required")
    git = ["git", "--no-optional-locks", "--no-replace-objects"]
    opts = dict(cwd=build.ROOT, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}, text=True)
    require(build.metadata_output(git + ["rev-parse", old_commit + "^{tree}"], **opts).strip() == old["sourceTree"],
            "Predecessor tree differs")
    build.metadata_output(git + ["merge-base", "--is-ancestor", old_commit, args.source], **opts)
    old_hash, = (f["sha256"] for f in old["files"] if f["path"] == "happy")
    new_hash = inventory["product"]["sha256"]
    require(build.HASH.fullmatch(old_hash) and build.HASH.fullmatch(new_hash) and old_hash != new_hash,
            "Distinct products required")
    for name, identity, digest in (("old", old, old_hash), ("new", source, new_hash)):
        require(proof[name] == dict(sourceCommit=identity["sourceCommit"], sourceTree=identity["sourceTree"],
                                    binarySHA256=digest, cliProfile=PROFILE), "Evidence identity differs")
    cases = proof["cases"]
    require(proof["format"] == "happy-forward-evidence-v1" and proof["verdict"] == "pass"
            and proof["fixtureSuite"] == "native-forward-v1" and proof["executionKind"] == "actual-binaries"
            and proof["arch"] == proof["execution"]["arch"] == arch
            and proof["os"] == proof["execution"]["os"] == "linux"
            and sorted(case["name"] for case in cases) == sorted(CASES)
            and all(case["result"] == "pass" and build.HASH.fullmatch(case["traceSHA256"]) for case in cases),
            "Expected the complete reviewed suite")
    return f"compatibility/{old_hash}/{new_hash}.json"


def assemble(args, source, inventory, release, dest):
    # The existing build CLI validates both manifests, canonical evidence and
    # traces, then independently VerifyBundle-checks the actual archive.
    path = dest.with_name("inventory.json")
    path.write_bytes(build.json_bytes(inventory))
    cmd = ["sh", "scripts/go.sh", "run", "./" + build.ADAPTER + "/cmd/happy-native", "bundle",
           "--inventory", str(path), "--release-id", release, "--release-sequence", str(args.sequence),
           "--out", str(dest)]
    result = subprocess.run(cmd, cwd=build.ROOT, capture_output=True, check=True)
    receipt = build.parse_closed_json(result.stdout)
    require(receipt["operation"] == "bundle" and receipt["status"] == "built" and receipt["code"] == ""
            and build.HASH.fullmatch(receipt["manifestSHA256"]) and receipt["archiveSHA256"] == build.digest(dest)
            and build.source_identity() == source, "Bundle receipt or source differs")
    return dict(status="abi1-forward-candidate", architecture=args.arch, source=args.source, releaseId=release,
                releaseSequence=args.sequence, manifestSHA256=receipt["manifestSHA256"],
                archiveSHA256=receipt["archiveSHA256"], runtimeVerified=False, upgradeAuthorized=False)


@contextmanager
def forward_target(path, pin):
    if pin is None:
        require(not path.exists() and not path.is_symlink(), "Occupied output")
        yield
        return

    require(build.HASH.fullmatch(pin), "Expected a reviewed forward archive hash")
    named = path.lstat()
    require(stat.S_ISREG(named.st_mode) and named.st_uid == os.geteuid()
            and named.st_nlink == 1 and 0 < named.st_size <= 1 << 30,
            "Expected one bounded forward archive")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as file:
        def check_identity():
            for st in (os.fstat(file.fileno()), path.lstat()):
                require(os.path.samestat(named, st) and named.st_size == st.st_size
                        and named.st_ctime_ns == st.st_ctime_ns and named.st_mtime_ns == st.st_mtime_ns
                        and named.st_mode == st.st_mode and st.st_nlink == 1, "Forward archive changed")

        def verify():
            check_identity()
            file.seek(0)
            remaining = named.st_size
            h = hashlib.sha256()
            while remaining:
                chunk = file.read(min(remaining, 1 << 20))
                require(chunk, "Incomplete forward archive")
                h.update(chunk)
                remaining -= len(chunk)
            check_identity()
            require(h.hexdigest() == pin, "Forward archive hash differs")

        # Hold the same file across assembly. Even an identical replacement is
        # not an observation of the original reviewed candidate.
        verify()
        yield
        verify()


def forward_handoff(args, built, output, inventory, old, source, receipt):
    # The reviewed inventory has been reconstructed from the build records,
    # not read out of the received tar. Only parse the matching strict rebuild.
    helper = inventory["helper"]["sha256"]
    product = inventory["product"]["sha256"]
    previous, = (f["sha256"] for f in old["files"] if f["path"] == "happy")
    relation = dict(releaseId=old["releaseId"], binarySHA256=previous,
                    compatibilityEvidenceSHA256=args.evidence_sha256)
    receiver = runpy.run_path(str(Path(__file__).with_name("receive-native-helper.py")))
    with built.open("rb") as stream:
        receiver["read_helper"](stream, args.arch, args.verify_archive_sha256, helper)
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz", tarinfo=receiver["Regular"]) as archive:
            with receiver["check"]["select"](archive, "manifest.json", 256 << 10) as member:
                raw = member.read()
    require(hashlib.sha256(raw).hexdigest() == receipt["manifestSHA256"], "Different rebuilt manifest")
    manifest = build.parse_closed_json(raw)
    current, = (f["sha256"] for f in manifest["files"] if f["path"] == "happy")
    require(current == product and manifest["sourceCommit"] == args.source
            and manifest["sourceTree"] == source["sourceTree"]
            and manifest["releaseId"] == receipt["releaseId"]
            and type(manifest["releaseSequence"]) is int
            and manifest["releaseSequence"] == args.sequence == old["releaseSequence"] + 1
            and manifest["upgradeFrom"] == [relation], "Different forward relation")
    require(build.source_identity() == source, "Source changed during forward handoff")
    row = dict(arch=args.arch, bundle=output.name, bundleSHA256=args.verify_archive_sha256,
               helperSHA256=helper)
    return dict(handoff=dict(format="happy-native-review-v1", approved=False,
                             sourceCommit=args.source, sourceTree=source["sourceTree"], artifacts=[row]),
                upgradeFrom=dict(relation, releaseSequence=old["releaseSequence"],
                                 manifestSHA256=args.manifest_sha256))


def bundled_predecessor(args, stack):
    """Retain the original archive through assembly. Never extract paths."""
    receiver = runpy.run_path(str(Path(__file__).with_name("receive-native-helper.py")))
    held, identity = receiver["held"], receiver["identity"]
    fd = held(stack, args.previous_bundle, False)
    initial = identity(fd)
    stream = stack.enter_context(os.fdopen(fd, "rb", closefd=False))

    def unchanged():
        stream.seek(0)
        require(hashlib.file_digest(stream, "sha256").hexdigest() == args.previous_bundle_sha256,
                "Previous archive bytes changed")
        with ExitStack() as current:
            require(identity(fd) == initial == identity(held(current, args.previous_bundle, False)),
                    "Previous archive changed")

    # The shared receiver checks the independent archive and helper digests,
    # both executable byte streams and the complete physical member roster.
    receiver["read_helper"](stream, args.arch, args.previous_bundle_sha256, args.previous_helper_sha256)
    stream.seek(0)
    with tarfile.open(fileobj=stream, mode="r:gz", tarinfo=receiver["Regular"]) as archive:
        with receiver["check"]["select"](archive, "manifest.json", 256 << 10) as part:
            raw = part.read()
        require(hashlib.sha256(raw).hexdigest() == args.manifest_sha256, "Previous manifest differs")
        old = build.parse_closed_json(raw)
        rows = receiver["check"]["unique"]([(item["path"], item) for item in old["files"]])
        for item in archive:
            if item.name in ("happy", "happy-native", "manifest.json"):
                continue
            row = rows[item.name]
            with archive.extractfile(item) as payload:
                actual = hashlib.file_digest(payload, "sha256").hexdigest()
            require(type(row["size"]) is int and type(row["mode"]) is int and item.mode == 0o644
                    and row == dict(path=item.name, mode=item.mode, size=item.size, sha256=actual),
                    "Previous payload differs")
    unchanged()
    return old, unchanged


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate " + option_string)
        setattr(namespace, self.dest, value)


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("version")
    parser.add_argument("arch", choices=("amd64", "arm64"))
    parser.add_argument("--source", action=Once, required=True, help="reviewed full Git commit of the new build")
    parser.add_argument("--sequence", type=int, action=Once, required=True)
    previous = parser.add_mutually_exclusive_group(required=True)
    previous.add_argument("--manifest", action=Once, type=Path)
    previous.add_argument("--backup-metadata", action=Once, type=Path)
    previous.add_argument("--previous-bundle", action=Once, type=Path)
    parser.add_argument("--previous-bundle-sha256", action=Once)
    parser.add_argument("--previous-helper-sha256", action=Once)
    parser.add_argument("--receipt-sha256", action=Once)
    for name in ("evidence", "traces"):
        parser.add_argument("--" + name, action=Once, required=True, type=Path)
    for name in ("manifest", "evidence", "inventory"):
        parser.add_argument("--" + name + "-sha256", action=Once, required=True)
    parser.add_argument("--verify-archive-sha256", action=Once,
                        help="reassemble and compare an existing pinned candidate without publishing")
    parser.add_argument("--native-handoff", action="count", default=0,
                        help="include the independently verified ABI1 forward helper review row")
    args = parser.parse_args(argv)
    if args.native_handoff and (args.native_handoff != 1 or args.verify_archive_sha256 is None):
        parser.error("supply --native-handoff once with --verify-archive-sha256")
    if (args.backup_metadata is None) != (args.receipt_sha256 is None):
        parser.error("--backup-metadata and --receipt-sha256 must be supplied together")
    pins = (args.previous_bundle_sha256, args.previous_helper_sha256)
    if args.previous_bundle is None:
        if any(pin is not None for pin in pins):
            parser.error("previous bundle pins require --previous-bundle")
        return forward_build(args)
    if not all(pin and build.HASH.fullmatch(pin) for pin in (*pins, args.manifest_sha256)):
        parser.error("supply the approved previous bundle, helper and manifest SHA-256 pins")
    with ExitStack() as stack:
        old, unchanged = bundled_predecessor(args, stack)
        return forward_build(args, old, unchanged)


def forward_build(args, old=None, unchanged=None):
    verify = args.verify_archive_sha256 is not None
    build.package_request([args.version])
    source = build.source_identity()
    require(source["sourceCommit"] == args.source, "Wrong reviewed release")
    root = build.ROOT
    retained = build.evidence_dir(root, args.version) / (args.arch + "-inventory.json")
    original = build.parse_closed_json(pinned(retained, args.inventory_sha256, 16 << 20))
    # Verification derives the expected name from the pinned inventory. Do
    # not even inspect Go metadata until all supplied pins have been checked.
    inventory = original if verify else build.inventory(root, args.version, args.arch, source)
    require(inventory["format"] == "happy-native-inventory-v1" and not inventory["predecessors"]
            and not inventory["compatibilityFiles"] and build.json_bytes(original) == build.json_bytes(inventory), "Native inventory differs")
    if args.backup_metadata is not None:
        old = reviewed_predecessor(args.backup_metadata, args.receipt_sha256, args.manifest_sha256,
                                   forward_source=source)
    elif args.manifest is not None:
        old = build.parse_closed_json(pinned(args.manifest, args.manifest_sha256, 256 << 10))
    raw = pinned(args.evidence, args.evidence_sha256, 128 << 10)
    proof = build.parse_closed_json(raw)
    evidence_path = bind(args, source, old, inventory, proof)
    # Bind every release member, but not checkout paths or build-record
    # hashes (those records include absolute paths). Evidence pins its logs.
    fields = ("sha256", "sourceCommit", "sourceTree", "goVersion", "os", "arch", "isa", "cgoEnabled")
    programs = [[inventory[role][key] for key in fields] for role in ("product", "helper")]
    files = sorted((f["path"], f["sha256"], f["size"], f["mode"]) for f in inventory["payloadFiles"])
    identity = (PROFILE, args.source, source["sourceTree"], inventory["sourceDateEpoch"],
                args.arch, args.sequence, args.manifest_sha256, args.evidence_sha256, programs, files)
    release = "forward-v1-" + hashlib.sha256(build.json_bytes(identity)).hexdigest()[:48]
    require(old["releaseId"] != release, "Release ID reused")
    directory = root / "bin/native-forward"
    require(directory.resolve() == directory, "Expected a private output directory")
    if not verify:
        directory.mkdir(mode=0o700, exist_ok=True)
    st = directory.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "Expected a private output directory")
    output = directory / f"happy-{release}-linux-{args.arch}.tar.gz"
    with forward_target(output, args.verify_archive_sha256), tempfile.TemporaryDirectory(dir=directory) as tmp:
        files = []

        def stage(name, data):
            file = Path(tmp) / str(len(files))
            file.write_bytes(data)
            files.append(dict(path=name, sourcePath=str(file), sha256=hashlib.sha256(data).hexdigest(),
                              size=len(data), mode=0o644))

        stage(evidence_path, raw)
        for pin in sorted({case["traceSHA256"] for case in proof["cases"]}):
            stage("compatibility/traces/" + pin + ".log", pinned(args.traces / (pin + ".log"), pin, 1 << 20))
        if verify:
            inventory = build.inventory(root, args.version, args.arch, source)
            require(build.json_bytes(original) == build.json_bytes(inventory), "Native inventory differs")
        prepared = dict(inventory, compatibilityFiles=files, predecessors=[old])
        built = Path(tmp) / output.name
        receipt = assemble(args, source, prepared, release, built)
        require(os.path.samestat(st, directory.lstat()) and directory.resolve() == directory, "Output moved")
        if verify:
            require(receipt["archiveSHA256"] == args.verify_archive_sha256,
                    "Verified rebuild differs from reviewed forward archive")
            if args.native_handoff:
                receipt.update(forward_handoff(args, built, output, inventory, old, source, receipt))
            if unchanged is not None:
                unchanged()
            return dict(receipt, status="abi1-forward-reproduced", archive=output.name)
        if unchanged is not None:
            unchanged()
        build.publish_native_bundle(built, output)
        return dict(receipt, archive=output.name)


if __name__ == "__main__":
    try:
        print(json.dumps(cli(), sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, RecursionError, RuntimeError, subprocess.CalledProcessError,
            tarfile.TarError, EOFError, zlib.error):
        raise SystemExit("Forward build refused: check reviewed inputs, source, output and native validation") from None
