#!/usr/bin/env python3
"""Stage only a verified Linux mounted-media-v1 offline copy. Never install or activate.

Use the same six independent inputs as verify-native-folder-copy.py, plus
--private-parent /absolute/offline/directory and --private-parent-id DEV:INO
(decimal stat -c '%d:%i' from independent review). The parent must be empty,
0700, owned by the nonroot operator and reserved exclusively for this task.
Keep it, its mounts and all inputs quiescent and separate from live data.
No application state is restored. The original media root is text only.

For a reviewed transfer replace --registration-sha256 and --media-sha256
with --approved-manifest-sha256 "$INDEPENDENT_PIN" < reviewed.json
from verify-native-folder-copy.py --emit-import-manifest. Keep the private
0600 file separate. Still supply the approved original root, reader path
and independent reader SHA-256, copy and destination arguments as above.

Optionally pass --emit-staged-id and separately retain the staged-media-id
line on stderr before publication. If the final reply is lost but staged-media
exists, use that saved DEV:INO as --staged-media-id for the same read-only
verification below. Keep the originally approved parent, reader and copy pins.
This is only a current byte comparison, not evidence of durable publication,
ownership or authorization. Do not infer the ID from an unconfirmed directory.

On success use the new staged-media child and stagedMediaId with the
read-only verifier. For a reviewed transfer give that verifier the same
--approved-manifest-sha256 "$INDEPENDENT_PIN" < reviewed.json instead of
the two copy pins. On any error retain unexpected files for inspection;
never activate leftovers or treat a directory alone as proof of success.
"""
import argparse
from contextlib import ExitStack
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("native_copy", Path(__file__).with_name("verify-native-folder-copy.py"))
copy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(copy)
need = copy.need
verify = copy.verify
FINAL = "staged-media"
STORE = "private-files-v1"
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NOATIME | os.O_RDONLY


def identity(st):
    return f"{st.st_dev}:{st.st_ino}"


def publish(parent, name):
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(name), parent, os.fsencode(FINAL), 1):  # RENAME_NOREPLACE
        raise OSError("offline publish refused")


def same(directory, name, fd):
    try:
        return os.path.samestat(os.stat(name, dir_fd=directory, follow_symlinks=False), os.fstat(fd))
    except OSError:
        return False


def stage(args, *, before_publish=None, manifest=None, emit_id=False):
    path = Path(args.private_parent)
    need(sys.platform == "linux" and os.geteuid() != 0 and path.anchor == "/" and path.name
         and str(path) == args.private_parent and ".." not in path.parts and str(path).isprintable())
    for other in (args.copy, args.original_media_root, args.reader):
        need(Path(other).anchor == "/" and ".." not in Path(other).parts and str(Path(other)) == other)
        other = Path(other)
        need(path != other and path not in other.parents and other not in path.parents)
    with verify.open_parent("/", path.parts[1:]) as anchor, ExitStack() as held:
        def hold(fd):
            held.callback(os.close, fd)
            return fd

        parent = hold(os.open(".", DIR, dir_fd=anchor))
        original = os.fstat(parent)
        mount = copy.mount_id(parent)
        need(original.st_uid == os.geteuid() and stat.S_IMODE(original.st_mode) == 0o700
             and identity(original) == args.private_parent_id)

        def recheck(names):
            with verify.open_parent("/", path.parts[1:]) as current:
                info = os.fstat(current)
                need(os.path.samestat(original, info) and copy.mount_id(current) == mount
                     and original.st_uid == info.st_uid and original.st_mode == info.st_mode)
            copy.exact_names(parent, names)

        recheck(set())
        report = copy.check(args)
        need(report["status"] == "copy_matches_catalog")
        if manifest is not None:
            need(copy.import_manifest(args, report) == manifest)
        recheck(set())
        name = ".stage-" + secrets.token_hex(16)
        owned = []
        committed = False

        def directory(base, entry):
            os.mkdir(entry, 0o700, dir_fd=base)
            fd = hold(os.open(entry, DIR, dir_fd=base))
            st = os.fstat(fd)
            need(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700
                 and copy.mount_id(fd) == mount and same(base, entry, fd))
            owned.append((base, entry, fd, True))
            return fd

        try:
            child = directory(parent, name)
            store = directory(child, STORE)
            records = {}

            def write(reader, item, parts):
                if parts == [STORE]:
                    need(item.type == b"5")
                    return
                need(len(parts) == 2 and parts[0] == STORE and item.type == b"0")
                leaf = parts[1]
                need(leaf == "index.json" or copy.pair.MOUNTED_BLOB.fullmatch(leaf))
                need(item.size <= (2 << 20 if leaf == "index.json" else copy.pair.MOUNTED_BLOB_LIMIT))
                fd = hold(os.open(leaf, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=store))
                owned.append((store, leaf, fd, False))
                remaining = item.size
                with os.fdopen(os.dup(fd), "wb") as out:
                    while remaining:
                        block = reader.read(min(remaining, verify.CHUNK_BYTES))
                        need(block)
                        out.write(block)
                        remaining -= len(block)
                os.fsync(fd)
                records[leaf] = verify.fingerprint(os.fstat(fd))

            digest, layout = verify.archive_checksum(
                str(Path(args.copy) / "media.tgz"), args.media_sha256, write,
                require_folder_index=True, max_layout_bytes=144 << 20, max_layout_entries=copy.pair.MOUNTED_FILES + 2)
            need(layout and digest == args.media_sha256 and len(records) == report["files"] + 1)
            os.fsync(store)
            os.fsync(child)
            args.staged_media = str(path / name)
            args.staged_media_id = identity(os.fstat(child))
            directories = {fd: verify.fingerprint(os.fstat(fd)) for fd in (store, child)}
            actual = copy.check(args)
            need(actual == dict(report, status="staged_media_matches_copy"))
            if before_publish is not None:
                before_publish()

            def verify_owned(entry, root_stamp):
                recheck({entry})
                copy.exact_names(child, {STORE})
                copy.exact_names(store, records)
                for base, leaf, fd, is_dir in owned:
                    if fd == child:
                        leaf = entry
                    need(same(base, leaf, fd) and copy.mount_id(fd) == mount)
                    expected = directories[fd] if is_dir else records[leaf]
                    if fd == child:
                        expected = root_stamp
                    need(verify.fingerprint(os.fstat(fd)) == expected)

            verify_owned(name, directories[child])
            if emit_id:
                line = "staged-media-id " + args.staged_media_id + "\n"
                need(sys.stderr.write(line) == len(line))
                sys.stderr.flush()
                # Output can block. Do not publish a staged copy if its
                # registration or media changed while waiting for delivery.
                verify_owned(name, directories[child])
                need(copy.check(args) == actual)
                verify_owned(name, directories[child])
            publish(parent, name)
            committed = True
            os.fsync(parent)
            # Only the top directory was renamed: its ctime may change.
            # Keep the original identities for the store and every file,
            # even if a replacement contains the exact same bytes.
            published = verify.fingerprint(os.fstat(child))
            need(published[:-1] == directories[child][:-1])
            verify_owned(FINAL, published)
            args.staged_media = str(path / FINAL)
            need(copy.check(args) == actual)
            verify_owned(FINAL, published)
            if manifest is not None:
                report["manifestSHA256"] = hashlib.sha256(manifest).hexdigest()
            return dict(report, status="offline_media_staged", directory=FINAL, stagedMediaId=args.staged_media_id)
        finally:
            # A failed return does not prove rename failed. Only clean up
            # while the original private staging name still holds our child.
            if not committed and owned and same(parent, name, owned[0][2]):
                for base, entry, fd, is_dir in reversed(owned):
                    if same(base, entry, fd):
                        try:
                            (os.rmdir if is_dir else os.unlink)(entry, dir_fd=base)
                        except OSError:
                            pass


def main(argv=None):
    parser = copy.Options(description=__doc__, allow_abbrev=False)
    parser.add_argument("--emit-staged-id", action="count", default=0)
    for option in ("copy", "original-media-root",
                   "reader", "reader-sha256", "private-parent", "private-parent-id"):
        parser.add_argument("--" + option, required=True, action="append")
    for option in ("registration-sha256", "media-sha256", "approved-manifest-sha256"):
        parser.add_argument("--" + option, action="append", default=argparse.SUPPRESS)
    try:
        args = parser.parse_args(argv)
        emit_id = vars(args).pop("emit_staged_id")
        need(emit_id <= 1)
        for field, values in vars(args).items():
            need(len(values) == 1)
            setattr(args, field, values[0])
        transfer = hasattr(args, "approved_manifest_sha256")
        need(hasattr(args, "registration_sha256") == hasattr(args, "media_sha256") == (not transfer))
        result = stage(args, emit_id=emit_id, manifest=copy.read_manifest(args) if transfer else None)
    except (ValueError, OSError, IndexError, KeyError, TypeError, RecursionError,
            AttributeError, subprocess.SubprocessError):
        print(json.dumps({"status": "stage_unconfirmed"}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
