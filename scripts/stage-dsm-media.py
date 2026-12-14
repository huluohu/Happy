#!/usr/bin/env python3
"""Stage DSM V2 media directly, without an intermediate archive or application copy.

Run python3 -IBS from an independently reviewed checkout as the non-root
Happy account, in a private foreground terminal. Keep all mounts, the V2
pair and both roots quiescent. Use independently approved DEV:INO values
(stat -c '%d:%i') for --parent-id (pair parent), --original-root-id (still
mounted; identity only), --private-parent-id (new empty 0700 directory on
a separate private filesystem). Supply independently pinned receipt,
registration, backup tool, product and compatible offline reader hashes.
Linux statx unique mount IDs are mandatory. Review paths and IDs on the
terminal before typing the fresh challenge; anything else cancels.

The only output on disk is inactive-media-<id>/private-files-v1. Preserve
any leftovers as unverified; do not retry there. For independent readback
use export-dsm-folder-copy.py --confirm check-staged-media-v2 with the same
source pins, --staged-media (private parent + directory), --staged-media-id
(stagedMediaId), --staged-mount-id (mountId), reader and reader pin. These
are also inputs for prepare-dsm-readback-plan.py. No owner grant or startup.
"""
import argparse
from contextlib import ExitStack
import ctypes
import errno
import itertools
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import select
import stat
import subprocess
import sys
import tarfile
import termios
import time

HERE = Path(__file__).resolve().parent
bridge = runpy.run_path(str(HERE/"export-dsm-folder-copy.py"))
backup, copy, verify, need = (bridge[k] for k in ("backup", "copy", "verify", "need"))
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NOATIME


def unique(fd):
    # Linux struct statx: stx_mask at 0, stx_mnt_id at 144. No reuse fallback.
    record = ctypes.create_string_buffer(256)
    flag = 0x4000  # STATX_MNT_ID_UNIQUE
    need(ctypes.CDLL(None).statx(fd, b"", 0x1000, flag, record) == 0)
    value = int.from_bytes(record.raw[144:152], sys.byteorder)
    need(int.from_bytes(record.raw[:4], sys.byteorder) & flag and value > 0)
    return value


def identity(fd):
    info = os.fstat(fd)
    unique_id = unique(fd)
    need(unique_id > 0)
    return dict(id=f"{info.st_dev}:{info.st_ino}", mountId=copy["mount_id"](fd),
                mountUnique=str(unique_id))


def approve(scope):
    # Never accept a saved approval file, redirected challenge or unattended flag.
    fd, out = sys.stdin.fileno(), sys.stderr.fileno()
    need(os.isatty(fd) and os.isatty(out) and os.ttyname(fd) == os.ttyname(out)
         and os.tcgetpgrp(fd) == os.getpgrp() and termios.tcgetattr(fd)[3] & termios.ICANON)
    challenge = backup["sha"](secrets.token_bytes(32)+backup["canonical"](scope))
    response = "STAGE "+challenge[:32]
    line = backup["canonical"](dict(scope=scope, typeToStage=response))
    termios.tcflush(fd, termios.TCIFLUSH)
    need(os.write(out, line) == len(line))
    deadline = time.monotonic()+120
    return bool(select.select([fd], [], [], 120)[0] and os.read(fd, 80) == response.encode()+b"\n"
                and time.monotonic() < deadline and os.tcgetpgrp(fd) == os.getpgrp())


def private(fd, directory=True):
    st = os.fstat(fd)
    need(st.st_uid == os.geteuid() and not os.listxattr(fd))
    if directory:
        need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700)
    else:
        need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1)
    for key in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.getxattr(fd, key)
        except OSError as exc:
            need(exc.errno == errno.ENODATA)
        else:
            need(False)


def stage(args, registration, source, entries, stable):
    binding = copy["registration"](registration, args.original_media_root)
    original, dest, pair, reader = map(Path, (args.original_media_root, args.private_parent, args.pair, args.reader))
    backup["require_candidate_path"](dest)
    need(dest.parts[1] not in ("etc", "proc", "sys", "dev"))
    for path, other in itertools.combinations((original, dest, reader, pair.parent), 2):
        need(path != other and path not in other.parents and other not in path.parents)
    for path in (original, dest, reader):
        for other in (HERE, bridge["DSM"].parent):
            need(path != other and path not in other.parents and other not in path.parents)
    sizes = {k:(v["size"], v["sha256"]) for k,v in entries.items() if k != "index.json"}
    total = sum(n for n,_ in sizes.values())
    need(total <= copy["pair"].MOUNTED_TOTAL)
    index_entry = entries["index.json"]
    source.seek(sum(512+n+(-n % 512) for n,_ in sizes.values())+512)
    index = source.read(index_entry["size"])
    need(backup["sha"](index) == index_entry["sha256"])
    frame = copy["pair"].read_json(index)
    need(frame["format"] == "happy-owned-folders-v9" and frame["namespace"]["binding"] == binding)
    inspect = copy["pair"].trusted_catalog_inspector(args.reader, args.reader_sha256)
    need(inspect(binding, index) == sizes)
    source.seek(0)

    with ExitStack() as stack:
        def hold(fd):
            stack.callback(os.close, fd)
            return fd

        def anchor(path):
            return stack.enter_context(verify.open_parent("/", path.parts[1:]))

        old = anchor(original)
        parent = hold(os.open(".", DIR, dir_fd=anchor(dest)))
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        backup["catalog_filesystem"](parent)
        baseline = verify.fingerprint(os.fstat(parent))
        need(os.fstat(parent).st_dev not in (os.fstat(old).st_dev, os.fstat(source.fileno()).st_dev)
             and not os.fstatvfs(parent).f_flag & os.ST_RDONLY)
        # The source app and media paths must stay on the approved pair mount.
        roots = {original:old, dest:parent, pair.parent:anchor(pair.parent), pair:anchor(pair)}
        observed = {p:identity(fd) for p,fd in roots.items()}
        mount = observed[dest]["mountUnique"]
        need(observed[original]["id"] == args.original_root_id and observed[dest]["id"] == args.private_parent_id)
        source_mount = unique(source.fileno())
        need(source_mount == unique(roots[pair]) == unique(roots[pair.parent]))
        name = "inactive-media-"+secrets.token_hex(16)
        files = {}

        def check():
            stable()
            private(parent)
            for path,fd in roots.items():
                with verify.open_parent("/", path.parts[1:]) as now:
                    need(identity(now) == identity(fd) == observed[path])
            for leaf in ("receipt.json", "app.tar", "media.tar"):
                fd = os.open(leaf, os.O_PATH | os.O_NOFOLLOW, dir_fd=roots[pair])
                try:
                    need(unique(fd) == source_mount)
                finally:
                    os.close(fd)
            copy["exact_names"](parent, set() if dest/name not in roots else {name})
            if dest/name in roots:
                private(roots[dest/name])
            if dest/name/bridge["STORE"] in roots:
                private(roots[dest/name/bridge["STORE"]])

        check()
        scope = dict(action="stage-inactive-media-only", authorized=False, directory=name,
                     inputs=vars(args).copy(), roots={str(k):v for k,v in observed.items()},
                     files=len(sizes), bytes=total, indexSHA256=index_entry["sha256"])
        need(approve(scope))
        check()
        need(verify.fingerprint(os.fstat(parent)) == baseline)

        def create(base, leaf, path):
            os.mkdir(leaf, 0o700, dir_fd=base)
            fd = hold(os.open(leaf, DIR, dir_fd=base))
            private(fd)
            roots[path] = fd
            observed[path] = identity(fd)
            need(observed[path]["mountUnique"] == mount)
            os.fsync(base)
            check()
            return fd

        child = create(parent, name, dest/name)
        copy["exact_names"](child, set())
        store = create(child, bridge["STORE"], dest/name/bridge["STORE"])
        copy["exact_names"](store, set())
        for leaf in sorted(entries):
            check()
            item = entries[leaf]
            header = tarfile.TarInfo(bridge["STORE"]+"/"+leaf)
            header.mode, header.size = 0o600, item["size"]
            need(source.read(512) == header.tobuf(format=tarfile.USTAR_FORMAT))
            fd = hold(os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=store))
            private(fd, False)
            need(str(unique(fd)) == mount)
            digest = hashlib.sha256()
            left = header.size
            while left:
                block = source.read(min(left, 1 << 20))
                need(block and os.write(fd, block) == len(block))
                digest.update(block)
                left -= len(block)
            need(source.read(-header.size % 512) == bytes(-header.size % 512)
                 and digest.hexdigest() == item["sha256"])
            os.fsync(fd)
            files[leaf] = fd, verify.fingerprint(os.fstat(fd))
        need(source.read(1025) == bytes(1024))
        os.fsync(store)
        bound = {fd:verify.fingerprint(os.fstat(fd)) for fd in (parent,child,store)}

        def verify_output():
            check()
            for fd,pin in bound.items():
                private(fd)
                need(verify.fingerprint(os.fstat(fd)) == pin)
            copy["exact_names"](child, {bridge["STORE"]})
            copy["exact_names"](store, files)
            for leaf,(fd,pin) in files.items():
                private(fd, False)
                need(verify.fingerprint(os.fstat(fd)) == pin ==
                     verify.fingerprint(os.stat(leaf, dir_fd=store, follow_symlinks=False)))

        verify_output()
        target = observed[dest/name]
        staged = argparse.Namespace(**vars(args), staged_media=str(dest/name), staged_media_id=target["id"],
                                    staged_mount_id=target["mountId"], native_readback=False)
        report = bridge["check_staged"](staged, registration, source, entries, stable)
        need(report == dict(status="staged_media_matches_v2", files=len(sizes), bytes=total))
        verify_output()
        return dict(status="inactive_media_checked", authorized=False, directory=name,
                    stagedMediaId=target["id"], mountId=target["mountId"], mountUnique=mount,
                    receiptSHA256=args.receipt_sha256, files=len(sizes), bytes=total)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("pair", "parent-id", "tool-sha256", "binary-sha256", "receipt-sha256", "registration-sha256",
                 "original-media-root", "original-root-id", "reader", "reader-sha256",
                 "private-parent", "private-parent-id"):
        parser.add_argument("--"+name, required=True, action=bridge["Once"])
    args = parser.parse_args(argv)
    try:
        for raw in (args.pair, args.original_media_root, args.private_parent, args.reader):
            p = Path(raw)
            need(p.anchor == "/" and p.name and ".." not in p.parts and str(p) == raw
                 and raw.isprintable() and len(raw.encode()) <= 4096)
        cold = argparse.Namespace(mode="verify-cold-v2", output=[args.pair], parent_id=[args.parent_id],
                                  registration_sha256=[args.registration_sha256], binary_sha256=[args.binary_sha256],
                                  receipt_sha256=[args.receipt_sha256], tool_sha256=[args.tool_sha256], lifecycle_sha256=[])
        result = backup["verify_cold"](cold, export_media=lambda *held: stage(args, *held))
    except (ValueError, TypeError, OSError, EOFError, KeyError, AttributeError, RecursionError,
            KeyboardInterrupt, termios.error, tarfile.TarError, subprocess.SubprocessError):
        print(json.dumps(dict(status="inactive_stage_unconfirmed", authorized=False)))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
