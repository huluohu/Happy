#!/usr/bin/env python3
"""Check a Linux mounted-media-v1 offline copy, not a running store or a restore.

Supply a private 0700 copy directory containing file-folders-enrolled-v1.json
and media.tgz (one gzip member, ./ then ./private-files-v1; GNU/ustar).
Use independent trusted SHA-256 values for both files and the compatible
Happy reader outside the copy. The original media root is compared as text
only. Does not assess owner authority, freshness, app state or mount identity.
Optionally supply both --staged-media DIR and --staged-media-id DEV:INO
(decimal stat -c '%d:%i' of the independently approved, offline 0700 DIR).
DIR must contain only private-files-v1/ with the exact private index and
blobs. Keep it quiescent. This is a readback, not an activation or a backup
of the application. No original mount or service is needed.

For staged readback only, replace --registration-sha256 and --media-sha256
with --approved-manifest-sha256 "$INDEPENDENT_PIN" < reviewed.json (private
0600 original manifest). Still supply --copy, --original-media-root, --reader,
--reader-sha256 and both staged arguments. This does not enroll the folder.

Instead of staged readback, add --emit-import-manifest > reviewed.json
(umask 077; set -C) in a separate private directory. Use only after success.
Review the manifest independently and transfer its SHA-256 separately to
stage-native-folder-copy.py. It grants no live path, install or startup access.
"""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "storage_pair", Path(__file__).resolve().parents[1] / "docker/cold-storage-pair.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
need = pair.need
verify = pair.verify


def registration(raw, root):
    marker = pair.read_json(raw)
    need(isinstance(marker, dict) and set(marker) == {
        "store", "owner", "epoch", "largeMediaProfile", "mediaRoot"})
    need(all(isinstance(value, str) for value in marker.values()))
    need(re.fullmatch(r"fs-[0-9a-f]{32}", marker["store"])
         and pair.IDS.fullmatch(marker["owner"]) and pair.IDS.fullmatch(marker["epoch"])
         and marker["largeMediaProfile"] == pair.MOUNTED_MEDIA and marker["mediaRoot"] == root)
    need(root.startswith("/") and all(part not in ("", ".", "..") for part in root[1:].split("/"))
         and not set(root).intersection("\\\r\n\t\x00"))
    binding = {k: marker[k] for k in ("store", "owner", "epoch", "largeMediaProfile")}
    # Go json.Marshal emits UTF-8 and escapes HTML and the JS line separators.
    canonical = json.dumps(dict(binding, mediaRoot=root), ensure_ascii=False, separators=(",", ":"))
    for char in "<>&\u2028\u2029":
        canonical = canonical.replace(char, "\\u%04x" % ord(char))
    need(raw == canonical.encode())
    return binding


def mount_id(fd):
    with open("/proc/self/fdinfo/" + str(fd), encoding="ascii") as data:
        ids = [line.split()[1] for line in data if line.startswith("mnt_id:")]
    need(len(ids) == 1 and re.fullmatch("[1-9][0-9]*", ids[0]))
    return ids[0]


def exact_names(fd, names):
    remaining = set(names)
    with os.scandir(fd) as entries:
        for entry in entries:
            need(entry.name in remaining)
            remaining.remove(entry.name)
    need(not remaining)


@contextmanager
def staged_root(args, copy, parent, *, approved_mount=None):
    path = Path(args.staged_media)
    need(path.is_absolute() and path.anchor == "/" and path.name and str(path) == args.staged_media
         and ".." not in path.parts and not set(str(path)).intersection("\\\r\n\t\x00"))
    for other in (copy, Path(args.original_media_root), Path(args.reader)):
        need(path != other and path not in other.parents and other not in path.parents)
    flags = os.O_NOATIME | os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        def opened(directory, name, mode):
            fd = os.open(name, mode, dir_fd=directory)
            stack.callback(os.close, fd)
            return fd

        anchor = stack.enter_context(verify.open_parent("/", path.parts[1:]))
        meta = os.fstat(anchor)
        need(f"{meta.st_dev}:{meta.st_ino}" == args.staged_media_id and not os.path.samestat(meta, os.fstat(parent)))
        mount = mount_id(anchor)
        if approved_mount is not None:
            need(mount == approved_mount and meta.st_dev != os.fstat(parent).st_dev)
        root = opened(anchor, ".", flags)
        store = opened(root, "private-files-v1", flags)
        for fd in (root, store):
            info = os.fstat(fd)
            need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
                 and info.st_dev == meta.st_dev and mount_id(fd) == mount)
        exact_names(root, {"private-files-v1"})
        root_stamp = verify.fingerprint(meta)
        stamp = verify.fingerprint(os.fstat(store))

        def compare(expected):
            need(verify.fingerprint(os.fstat(root)) == root_stamp and verify.fingerprint(os.fstat(store)) == stamp)
            exact_names(store, expected)
            observed = {}
            for name, (size, digest) in expected.items():
                need(name == "index.json" or pair.MOUNTED_BLOB.fullmatch(name))
                info = os.stat(name, dir_fd=store, follow_symlinks=False)
                need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                     and info.st_dev == meta.st_dev and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == size)
                fingerprint = verify.fingerprint(info)
                fd = opened(store, name, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME | os.O_RDONLY)
                need(verify.fingerprint(os.fstat(fd)) == fingerprint and mount_id(fd) == mount)
                actual = hashlib.sha256()
                left = size
                while left:
                    block = os.read(fd, min(left, verify.CHUNK_BYTES))
                    need(block)
                    actual.update(block)
                    left -= len(block)
                need(not os.read(fd, 1) and hmac.compare_digest(actual.hexdigest(), digest))
                observed[name] = (fd, fingerprint)
            for name, (fd, fingerprint) in observed.items():
                current_fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=store)
                try:
                    need(mount_id(current_fd) == mount and verify.fingerprint(os.fstat(fd)) == fingerprint
                         == verify.fingerprint(os.fstat(current_fd)))
                finally:
                    os.close(current_fd)
            with verify.open_parent("/", path.parts[1:]) as current:
                need(verify.fingerprint(os.fstat(current)) == root_stamp and mount_id(current) == mount)
                with verify.open_parent(current, ["private-files-v1"]) as child:
                    need(verify.fingerprint(os.fstat(child)) == stamp and mount_id(child) == mount)

        yield compare


def check(args):
    need(sys.platform == "linux" and os.geteuid() != 0)
    need(all(pair.IDS.fullmatch(pin) for pin in
             (args.registration_sha256, args.media_sha256, args.reader_sha256)))
    root = Path(args.copy)
    need(root.is_absolute() and root.name and str(root) == args.copy and ".." not in root.parts)
    need(root not in Path(args.reader).parents)
    staged = hasattr(args, "staged_media")
    need(staged == hasattr(args, "staged_media_id") and (not staged or root.anchor == "/"))
    inspect = pair.trusted_catalog_inspector(args.reader, args.reader_sha256)
    with verify.open_parent("/", root.parts[1:]) as parent, ExitStack() as scope:
        directory = os.fstat(parent)
        need(directory.st_uid == os.geteuid() and directory.st_mode & 0o7777 == 0o700)

        def identity(name, limit):
            meta = os.stat(name, dir_fd=parent, follow_symlinks=False)
            verify.require_private_regular(meta)
            need(meta.st_size <= limit)
            return verify.fingerprint(meta)

        def snapshot():
            return (verify.fingerprint(os.fstat(parent)), identity(pair.APP_REGISTRATION, 4096),
                    identity("media.tgz", 144 << 20))

        original = snapshot()
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
        with os.fdopen(os.open(pair.APP_REGISTRATION, flags, dir_fd=parent), "rb") as src:
            need(verify.fingerprint(os.fstat(src.fileno())) == original[1])
            raw = src.read(4097)
            need(verify.fingerprint(os.fstat(src.fileno())) == original[1])
        need(hmac.compare_digest(hashlib.sha256(raw).hexdigest(), args.registration_sha256))
        binding = registration(raw, args.original_media_root)
        inventory = {}
        compare = scope.enter_context(staged_root(args, root, parent)) if staged else None
        original_index = {}

        def checked_catalog(key, index):
            original_index["index.json"] = (len(index), hashlib.sha256(index).hexdigest())
            return inspect(key, index)

        pair.validate_archive(root / "media.tgz", args.media_sha256, "media", frame={},
                              mounted_catalog=checked_catalog, mounted=binding, inventory=inventory)
        if compare is not None:
            need(len(original_index) == 1)
            compare({**original_index, **inventory})
        with verify.open_parent("/", root.parts[1:]) as current:
            need(verify.fingerprint(os.fstat(current)) == original[0] and snapshot() == original)
    return dict(status="staged_media_matches_copy" if staged else "copy_matches_catalog", files=len(inventory),
                bytes=sum(size for size, _ in inventory.values()))


def import_manifest(args, result):
    need(type(result["files"]) is int and 0 <= result["files"] <= pair.MOUNTED_FILES
         and type(result["bytes"]) is int and 0 <= result["bytes"] <= 144 << 20)
    record = dict(format="happy-offline-mounted-media-v1",
                  originalRootSHA256=hashlib.sha256(args.original_media_root.encode()).hexdigest(),
                  registrationSHA256=args.registration_sha256, mediaSHA256=args.media_sha256,
                  readerSHA256=args.reader_sha256, files=result["files"], bytes=result["bytes"])
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def read_manifest(args):
    # The caller approves the original root and executable separately. No
    # filename, path or command comes from the received manifest.
    pin = args.approved_manifest_sha256
    need(pair.IDS.fullmatch(pin))
    source = sys.stdin.buffer
    info = os.fstat(source.fileno())
    verify.require_private_regular(info)
    need(stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 4096 and source.tell() == 0)
    raw = source.read(4097)
    need(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == pin and
         verify.fingerprint(os.fstat(source.fileno())) == verify.fingerprint(info))
    record = pair.read_json(raw)
    args.registration_sha256 = record["registrationSHA256"]
    args.media_sha256 = record["mediaSHA256"]
    need(import_manifest(args, record) == raw)
    return raw


class Options(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid_arguments")


def main(argv=None):
    # Reserve stdout for the artifact even on malformed flags. argparse
    # otherwise prints help and exits successfully before validating inputs.
    argv = sys.argv[1:] if argv is None else argv
    emit = any(arg.partition("=")[0] == "--emit-import-manifest" for arg in argv)
    parser = Options(description=__doc__, allow_abbrev=False, add_help=not emit)
    for option in ("copy", "original-media-root", "reader", "reader-sha256"):
        parser.add_argument("--" + option, required=True, action="append")
    for option in ("staged-media", "staged-media-id", "registration-sha256", "media-sha256",
                   "approved-manifest-sha256"):
        parser.add_argument("--" + option, action="append", default=argparse.SUPPRESS)
    parser.add_argument("--emit-import-manifest", action="count", default=0)
    try:
        args = parser.parse_args(argv)
        emit = vars(args).pop("emit_import_manifest")
        need(not emit or (emit == 1 and not hasattr(args, "staged_media")))
        for field, values in vars(args).items():
            need(len(values) == 1)
            setattr(args, field, values[0])
        transfer = hasattr(args, "approved_manifest_sha256")
        need(hasattr(args, "registration_sha256") == hasattr(args, "media_sha256") == (not transfer))
        if transfer:
            need(not emit and hasattr(args, "staged_media") and hasattr(args, "staged_media_id"))
            approved = read_manifest(args)
        result = check(args)
        if transfer:
            need(result["status"] == "staged_media_matches_copy" and import_manifest(args, result) == approved)
            result["manifestSHA256"] = args.approved_manifest_sha256
        if emit:
            data = import_manifest(args, result)
            output = sys.stdout.buffer
            info = os.fstat(output.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)
            need(info.st_size == 0 and output.tell() == 0 and output.write(data) == len(data))
            output.flush()
            os.fsync(output.fileno())
            final = os.fstat(output.fileno())
            verify.require_private_regular(final)
            need(final.st_size == len(data) and stat.S_IMODE(final.st_mode) == 0o600)
            return 0
    except (ValueError, OSError, IndexError, KeyError, TypeError, RecursionError,
            AttributeError, subprocess.SubprocessError):
        print(json.dumps({"status": "not_verified"}), file=sys.stderr if emit else sys.stdout)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
