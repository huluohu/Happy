#!/usr/bin/env python3
"""Propose a DSM read-only check. This does NOT approve, install or migrate.

Run with python3 -IBS from a separately trusted Happy checkout, as the Happy
package account outside the lifecycle. Use the check-staged-media-v2 inputs
of export-dsm-folder-copy.py, replacing --confirm with propose-dsm-readback-v1.
Add --package /path/to/reviewed/stage/package.tgz and --package-sha256 from
the independently approved --stage-readback SPK review. The matching reader
may be an offline copy. --dsm-volume /volumeN fixes the runtime package path.
--installation-sha256 must be the independently verified target installation
identity, never a value inferred from the archive or a username.

Use an empty, quiescent 0700 --private-parent and its --private-parent-id
DEV:INO. Keep the proposal private. Independently review plan.json against
the backup, operator identity, exact package and intended target; review.json
is a summary, NOT an approval file. No login, key, /etc write or activation.
"""
import argparse
from contextlib import contextmanager
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import zlib

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
stage = runpy.run_path(str(ROOT/"packaging/native/synology/prepare-stage.py"))
bridge = runpy.run_path(str(ROOT/"scripts/export-dsm-folder-copy.py"))
spk, sources = stage["SPK"], stage["READBACK"]
backup, copy, verify = bridge["backup"], bridge["copy"], bridge["verify"]
need, sha = bridge["need"], backup["sha"]
FINAL = "dsm-readback-proposal"
PARTIAL = ".dsm-readback-proposal.incomplete"


def approved_sources(args):
    # Only data from the approved payload. No extraction, imports or execution.
    need(Path(args.package).resolve(strict=True) == Path(args.package))
    raw = spk.regular_at(Path(args.package), None, spk.MAX_TGZ)
    need(sha(raw) == args.package_sha256)
    roster = ["bin/happy", "share/source.json"]
    roster.extend("share/happy/maintenance/"+name for name in (
        "lifecycle.py", "backup-pair.py", "import-password-policy.py",
        "import-management-tls.py", "configure-launch.py"))
    prefix = "share/happy/readback-v1/"
    roster.extend(prefix+name for name in sources)
    pins = {}
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        for name in roster:
            header = stream.read(512)
            member = tarfile.TarInfo(name)
            member.size = int(header[124:136].rstrip(b"\0"), 8)
            member.mode = 0o755 if name == "bin/happy" else 0o644
            need(0 < member.size <= (64 << 20 if name == "bin/happy" else 65536)
                 and header == member.tobuf(format=tarfile.USTAR_FORMAT))
            digest = hashlib.sha256()
            left = member.size
            while left:
                chunk = stream.read(min(left, 1 << 20))
                need(chunk)
                digest.update(chunk)
                left -= len(chunk)
            need(stream.read(-member.size % 512) == bytes(-member.size % 512))
            if name.startswith(prefix):
                path = name[len(prefix):]
                need(sha(spk.regular_at(ROOT/path, None, 65536)) == digest.hexdigest())
                pins[path] = digest.hexdigest()
            elif name == "bin/happy":
                need(digest.hexdigest() == args.reader_sha256)
            elif name.endswith("/backup-pair.py"):
                need(digest.hexdigest() == args.tool_sha256)
        padding = 1024 + (-(stream.tell()+1024) % tarfile.RECORDSIZE)
        need(stream.read(padding+1) == bytes(padding))
    need(len(pins) == 7 and pins[sources[2]] == args.tool_sha256)
    return pins


def number(value):
    need(re.fullmatch(r"[1-9][0-9]{0,19}", value) and int(value) < 1 << 64)
    return int(value)


def encode_plan(args, pins, binding):
    def pin(value):
        return list(bytes.fromhex(value))

    dev, inode = map(number, args.parent_id.split(":"))
    target_dev, target_inode = map(number, args.staged_media_id.split(":"))
    install = args.dsm_volume+"/@appstore/Happy"
    plan = dict(ReadbackSHA256=[pin(pins[name]) for name in sources],
                Owner=binding["owner"], Epoch=binding["epoch"], Store=binding["store"],
                ToolRoot=install+"/share/happy/readback-v1", Pair=args.pair,
                OriginalRoot=args.original_media_root, Staged=args.staged_media, Reader=install+"/bin/happy",
                ParentDevice=dev, ParentInode=inode, BackupTool=pin(args.tool_sha256),
                Product=pin(args.binary_sha256), Receipt=pin(args.receipt_sha256),
                Registration=pin(args.registration_sha256), ReaderDigest=pin(args.reader_sha256),
                Target=dict(Installation=pin(args.installation_sha256), Directory=pin(sha(args.staged_media.encode())),
                            Device=target_dev, Inode=target_inode, MountID=number(args.staged_mount_id)))
    # Go json.Marshal preserves struct order, UTF-8 and HTML escaping.
    text = json.dumps(plan, ensure_ascii=False, separators=(",", ":"))
    for ch in "<>&\u2028\u2029":
        text = text.replace(ch, "\\u%04x" % ord(ch))
    raw = text.encode()
    need(len(raw) < 32 << 10)
    return raw+b"\n", sha(b"happy:dsm:native-plan:v1\0"+raw)


def publish(args, files, stable):
    path = Path(args.private_parent)
    backup["require_candidate_path"](path)
    need(path.parts[1:2] not in (("etc",), ("proc",), ("sys",), ("dev",)))
    for other in (Path(args.pair).parent, Path(args.original_media_root), Path(args.staged_media),
                  Path(args.package), Path(args.reader), ROOT):
        need(path != other and path not in other.parents and other not in path.parents)
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    with verify.open_parent("/", path.parts[1:]) as anchor:
        parent = os.open(".", flags, dir_fd=anchor)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = os.fstat(parent)
        mount = copy["mount_id"](parent)
        need(before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o700
             and f"{before.st_dev}:{before.st_ino}" == args.private_parent_id)

        def check(names):
            stable()
            with verify.open_parent("/", path.parts[1:]) as again:
                info = os.fstat(again)
                need(os.path.samestat(info, before) and info.st_uid == before.st_uid
                     and info.st_mode == before.st_mode and copy["mount_id"](again) == mount)
            copy["exact_names"](parent, names)

        check(set())
        os.mkdir(PARTIAL, 0o700, dir_fd=parent)
        child = os.open(PARTIAL, flags, dir_fd=parent)
        try:
            base = Path(f"/proc/self/fd/{parent}")
            directory = os.fstat(child)
            need(directory.st_uid == before.st_uid and stat.S_IMODE(directory.st_mode) == 0o700
                 and copy["mount_id"](child) == mount)
            for name, value in files.items():
                fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=child)
                try:
                    need(os.write(fd, value) == len(value))
                    os.fsync(fd)
                finally:
                    os.close(fd)
            os.fsync(child)

            def readback(name):
                check({name})
                current = (base/name).lstat()
                need(os.path.samestat(directory, current) and current.st_uid == directory.st_uid
                     and current.st_mode == directory.st_mode and copy["mount_id"](child) == mount)
                copy["exact_names"](child, set(files))
                for key, expected in files.items():
                    need(os.stat(key, dir_fd=child, follow_symlinks=False).st_uid == directory.st_uid
                         and spk.regular_at(key, child, 32 << 10, 0o600) == expected)
            readback(PARTIAL)
            backup["publish"](parent, base/PARTIAL, FINAL)
            readback(FINAL)
        finally:
            os.close(child)
    finally:
        os.close(parent)


@contextmanager
def hold_stage(args, stable):
    # The comparison closes its own descriptors before the proposal is written.
    # Keep both directory identities live through the final publication readback.
    parts = Path(args.staged_media).parts[1:]
    child = ["private-files-v1"]

    def identity(fd):
        return verify.fingerprint(os.fstat(fd)), copy["mount_id"](fd)

    with verify.open_parent("/", parts) as root, verify.open_parent(root, child) as store:
        expected = identity(root), identity(store)

        def recheck():
            stable()
            with verify.open_parent("/", parts) as current, verify.open_parent(current, child) as files:
                need((identity(root), identity(store)) == expected == (identity(current), identity(files)))

        yield recheck


def propose(args):
    need(args.confirm == "propose-dsm-readback-v1" and re.fullmatch(r"/volume[1-9][0-9]{0,8}", args.dsm_volume))
    for value in (args.package_sha256, args.binary_sha256, args.tool_sha256, args.receipt_sha256,
                  args.registration_sha256, args.installation_sha256, args.reader_sha256):
        need(re.fullmatch(r"[a-f0-9]{64}", value) and value != "0"*64)
    for value in (args.private_parent, args.pair, args.original_media_root, args.staged_media, args.package, args.reader):
        path = Path(value)
        need(path.anchor == "/" and path.name and ".." not in path.parts and str(path) == value
             and value.isprintable() and len(value.encode()) <= 4096)
    pins = approved_sources(args)
    cold = argparse.Namespace(mode="verify-cold-v2", output=[args.pair], parent_id=[args.parent_id],
                              registration_sha256=[args.registration_sha256], binary_sha256=[args.binary_sha256],
                              receipt_sha256=[args.receipt_sha256], tool_sha256=[args.tool_sha256], lifecycle_sha256=[])
    args.native_readback = False

    def observe(registration, source, entries, stable):
        binding = copy["registration"](registration, args.original_media_root)
        with hold_stage(args, stable) as recheck:
            result = bridge["check_staged"](args, registration, source, entries, recheck)
            plan, digest = encode_plan(args, pins, binding)
            summary = dict(authorized=False, candidateDigest=digest, sources=pins,
                           targetInstallation=dict(identitySHA256=args.installation_sha256, volume=args.dsm_volume,
                                                   source="independently supplied --installation-sha256; not inferred from media"),
                           stagedPathSHA256=sha(args.staged_media.encode()),
                           owner=binding["owner"], epoch=binding["epoch"], store=binding["store"],
                           files=result["files"], bytes=result["bytes"], inputs=vars(args))
            report = backup["canonical"](summary)
            need(len(report) <= 32 << 10)
            publish(args, {"plan.json":plan, "review.json":report}, recheck)

    backup["verify_cold"](cold, export_media=observe)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("pair", "parent-id", "binary-sha256", "tool-sha256", "receipt-sha256", "registration-sha256",
                 "original-media-root", "staged-media", "staged-media-id", "staged-mount-id", "reader",
                 "reader-sha256", "installation-sha256", "dsm-volume", "package", "package-sha256",
                 "private-parent", "private-parent-id", "confirm"):
        parser.add_argument("--"+name, required=True, action=bridge["Once"])
    try:
        propose(parser.parse_args())
    except (ValueError, TypeError, OSError, EOFError, KeyError, RecursionError, tarfile.TarError, zlib.error, subprocess.SubprocessError):
        print("readback proposal unconfirmed", file=sys.stderr)
        return 1
    print("private proposal only; independent review required; no migration authorized")
    return 0


if __name__ == "__main__":
    sys.exit(main())
