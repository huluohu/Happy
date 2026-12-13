#!/usr/bin/env python3
"""Export just the approved Linux application-backup metadata for an ABI1 build.

Run offline as the authorized copy owner, not on an installed tree. Supply the
private offline backup directory named BACKUP_ID, the original backup-app
receipt pin and independently reviewed manifest pin. --destination is an
existing, separate private directory. Linux renameat2 publishes BACKUP_ID
there without replacement for build-native-forward-v1.py --backup-metadata.
Keep the result private. This does not transfer ownership, verify user data,
install a release or authorize recovery. Never grant builders backup access.
"""
import argparse
from contextlib import ExitStack
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import sys

forward = runpy.run_path(str(Path(__file__).with_name("build-native-forward-v1.py")))
require = forward["require"]
build = forward["build"]
LIMITS = {"receipt.json": 64 << 10, "happy.service": 64 << 10,
          "manifest.json": 256 << 10, "ownership.json": 16 << 10}
FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW


def private(st, mode):
    require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == mode,
            "Expected owner-private input or destination")


def directory(stack, name, parent=None):
    fd = os.open(name, FLAGS | os.O_DIRECTORY, dir_fd=parent)
    stack.callback(os.close, fd)
    private(os.fstat(fd), 0o700)
    return fd


def root(stack, path):
    require(path.is_absolute() and path.resolve() == path and path != Path("/"),
            "Expected a canonical offline path")
    for live in ("/var/lib/happy-native", "/var/lib/happy", "/opt/happy"):
        require(not path.is_relative_to(live), "Installed paths are not inputs")
    fd = os.open("/", FLAGS | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, FLAGS | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        private(os.fstat(fd), 0o700)
    except BaseException:
        os.close(fd)
        raise
    stack.callback(os.close, fd)
    return fd


def stamp(s):
    return s.st_dev, s.st_ino, s.st_ctime_ns, s.st_size, s.st_mode


def read_source(src, meta, backup_id, receipt_pin, manifest_pin):
    device = os.fstat(src).st_dev
    require(os.fstat(meta).st_dev == device and set(os.listdir(meta)) == set(LIMITS),
            "Unexpected metadata directory")
    records = []
    def read(fd, name, limit):
        with os.fdopen(os.open(name, FLAGS, dir_fd=fd), "rb") as f:
            s = os.fstat(f.fileno())
            private(s, 0o600)
            require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_dev == device and 0 < s.st_size <= limit,
                    "Expected bounded private source file")
            data = f.read(limit + 1)
            require(len(data) == s.st_size and stamp(os.fstat(f.fileno())) == stamp(s), "Source changed")
            records.append((fd, name, stamp(s)))
            return data

    receipt = read(src, "verified.json", 16 << 10)
    require(hashlib.sha256(receipt).hexdigest() == receipt_pin, "Unapproved receipt")
    envelope = build.parse_closed_json(receipt)
    require(envelope["scope"] == "application-only-v1" and envelope["content"]["ID"] == backup_id,
            "Unexpected scope or backup")
    members = {name: read(meta, name, limit) for name, limit in LIMITS.items()}
    require(hashlib.sha256(members["manifest.json"]).hexdigest() == manifest_pin
            and hashlib.sha256(b"".join(members.values())).hexdigest() == envelope["content"]["metadataSHA256"],
            "Unapproved metadata")
    members["verified.json"] = receipt
    return members, records


def check(records):
    for fd, name, expected in records:
        require(stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == expected, "Inputs changed")


def publish(args, rename):
    source, dest, key = args.offline_copy, args.destination, args.backup_id
    require(re.fullmatch("[a-f0-9]{32}", key) and source.name == key
            and build.HASH.fullmatch(args.receipt_sha256) and build.HASH.fullmatch(args.manifest_sha256)
            and not source.is_relative_to(dest) and not dest.is_relative_to(source),
            "Independent private paths and backup pins required")
    with ExitStack() as stack:
        src = root(stack, source)
        meta = directory(stack, "metadata", src)
        out = root(stack, dest)
        require(not any(os.path.samestat(os.fstat(out), os.fstat(fd)) for fd in (src, meta)),
                "Output aliases source")
        roots = [(None, source, stamp(os.fstat(src))), (src, "metadata", stamp(os.fstat(meta)))]
        raw, inputs = read_source(src, meta, key, args.receipt_sha256, args.manifest_sha256)
        check(roots + inputs)
        pending = ".metadata-" + secrets.token_hex(16)
        os.mkdir(pending, 0o700, dir_fd=out)
        tmp = directory(stack, pending, out)
        os.mkdir(key, 0o700, dir_fd=tmp)
        stage = directory(stack, key, tmp)
        created = {}
        unpublished = True

        def matches(parent, name, original):
            try:
                return os.path.samestat(original, os.stat(name, dir_fd=parent, follow_symlinks=False))
            except OSError:
                return False

        def owns_pending():
            return (dest.resolve() == dest and matches(None, dest, os.fstat(out))
                    and matches(out, pending, os.fstat(tmp)))

        def owns_stage():
            return owns_pending() and matches(tmp, key, os.fstat(stage))

        try:
            for name, data in raw.items():
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=stage)
                with os.fdopen(fd, "wb") as f:
                    created[name] = os.fstat(fd)
                    require(f.write(data) == len(data), "Incomplete metadata")
                    f.flush()
                    os.fsync(fd)
                    created[name] = os.fstat(fd)
            os.fsync(stage)
            records = [(out, pending, stamp(os.fstat(tmp))), (tmp, key, stamp(os.fstat(stage)))]
            records.extend((stage, name, stamp(s)) for name, s in created.items())
            old = forward["reviewed_predecessor"](dest / pending / key, args.receipt_sha256, args.manifest_sha256)
            require(old["format"] == "happy-native-linux-v1" and type(old["adapterABI"]) is int
                    and old["adapterABI"] == 1 and old["cliProfile"] == forward["PROFILE"]
                    and old["os"] == "linux" and old["arch"] in ("amd64", "arm64"), "Expected Linux ABI1")
            require(os.path.samestat(os.fstat(out), dest.lstat()) and dest.resolve() == dest
                    and source.resolve() == source, "Directory changed")
            check(roots + inputs + records)
            # From dispatch onward a lost reply cannot authorize unlinking
            # through stage: it may already refer to the published directory.
            unpublished = False
            if rename(tmp, key.encode(), out, key.encode(), 1) != 0:  # RENAME_NOREPLACE
                code = ctypes.get_errno()
                unpublished = code == errno.EEXIST
                raise OSError(code, "Metadata publication refused")
            os.fsync(tmp)
            os.fsync(out)
        finally:
            # Only remove a positively identified unpublished staging set.
            if (unpublished and owns_stage() and set(os.listdir(stage)) == set(created)
                    and all(matches(stage, name, s) for name, s in created.items())):
                for name, s in created.items():
                    if not owns_stage() or not matches(stage, name, s):
                        break
                    os.unlink(name, dir_fd=stage)
                if owns_stage() and not os.listdir(stage):
                    os.rmdir(key, dir_fd=tmp)
            if owns_pending() and not os.listdir(tmp):
                os.rmdir(pending, dir_fd=out)
        # The rename changes the directory ctime. Keep the original directory
        # open and recheck through that descriptor, never through a replacement.
        private(os.fstat(out), 0o700)
        published_root = os.fstat(stage)
        private(published_root, 0o700)
        final = [(out, key, stamp(published_root))]
        final.extend((stage, name, stamp(s)) for name, s in created.items())
        check(final)
        require(set(os.listdir(stage)) == set(raw), "Published metadata roster differs")
        for name, expected in raw.items():
            with os.fdopen(os.open(name, FLAGS, dir_fd=stage), "rb") as f:
                original = stamp(created[name])
                require(stamp(os.fstat(f.fileno())) == original and f.read(len(expected)+1) == expected
                        and stamp(os.fstat(f.fileno())) == original, "Published metadata differs")
        check(roots + inputs + final)
        require(os.path.samestat(os.fstat(out), dest.lstat()) and dest.resolve() == dest
                and source.resolve() == source, "Metadata handoff directory changed")
        private(os.fstat(out), 0o700)
        return dict(status="metadata-exported", backupID=key,
                    receiptSHA256=args.receipt_sha256, manifestSHA256=args.manifest_sha256)


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("offline-copy", "destination", "backup-id", "receipt-sha256", "manifest-sha256"):
        parser.add_argument("--" + name, required=True, action=forward["Once"],
                            type=Path if name in ("offline-copy", "destination") else str)
    args = parser.parse_args(argv)
    require(sys.platform == "linux", "Linux required")
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None, "Linux renameat2 required")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    return publish(args, rename)


if __name__ == "__main__":
    try:
        print(json.dumps(cli(), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, RecursionError):
        raise SystemExit("Metadata export unconfirmed. Inspect destination before retrying; never replace it.") from None
