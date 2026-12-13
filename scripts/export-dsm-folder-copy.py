#!/usr/bin/env python3
"""Convert reviewed DSM V2 media only to a private offline Happy folder-copy pair."""
import argparse
from contextlib import ExitStack
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tarfile

HERE = Path(__file__).resolve().parent
DSM = HERE.parent/"packaging/native/synology/backup-pair.py"
backup = runpy.run_path(str(DSM))
copy = runpy.run_path(str(HERE/"verify-native-folder-copy.py"))
need, verify = backup["need"], copy["verify"]
STORE, REG = backup["STORE"], backup["REG"]
FINAL, PARTIAL = "offline-media", ".offline-media.incomplete"


def pack(source, output, entries, binding):
    # Never extract or follow a name supplied by a tar header. Only the
    # bounded, validated DSM roster selects bytes; emit canonical ./ paths.
    with gzip.GzipFile(filename="", mode="wb", fileobj=output, compresslevel=9, mtime=0) as compressed, \
            tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
        for name in (".", "./"+STORE):
            folder = tarfile.TarInfo(name)
            folder.type, folder.mode = tarfile.DIRTYPE, 0o700
            archive.addfile(folder)
        for name in sorted(entries):
            info = tarfile.TarInfo(STORE+"/"+name)
            info.mode, info.size = 0o600, entries[name]["size"]
            need(source.read(512) == info.tobuf(format=tarfile.USTAR_FORMAT))
            raw = source.read(info.size)
            need(len(raw) == info.size and backup["sha"](raw) == entries[name]["sha256"]
                 and source.read(-info.size % 512) == bytes(-info.size % 512))
            if name == "index.json":
                need(copy["pair"].read_json(raw)["namespace"]["binding"] == binding)
            info.name = "./"+info.name
            archive.addfile(info, io.BytesIO(raw))
            del raw
        need(source.read(1025) == bytes(1024))


def export(args, registration, source, entries, stable):
    binding = copy["registration"](registration, args.original_media_root)
    need(sum(item["size"] for k,item in entries.items() if k != "index.json") <= copy["pair"].MOUNTED_TOTAL)
    path = Path(args.private_parent)
    backup["require_candidate_path"](path)
    need(path.name and str(path) == args.private_parent)
    for other in (Path(args.pair).parent, Path(args.original_media_root), HERE, DSM.parent):
        need(path != other and path not in other.parents and other not in path.parents)
    need(path.resolve(strict=True) == path)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    with ExitStack() as stack:
        def hold(fd):
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd

        parent = hold(os.open(path, flags))
        st = os.fstat(parent)
        mount = copy["mount_id"](parent)
        need(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700 and
             st.st_dev != os.fstat(source.fileno()).st_dev and f"{st.st_dev}:{st.st_ino}" == args.private_parent_id)

        def check(names):
            stable()
            with verify.open_parent("/", path.parts[1:]) as current:
                info = os.fstat(current)
                need(os.path.samestat(info, st) and info.st_mode == st.st_mode and info.st_uid == st.st_uid
                     and copy["mount_id"](current) == mount)
            copy["exact_names"](parent, names)

        check(set())
        os.mkdir(PARTIAL, 0o700, dir_fd=parent)
        pending = Path(f"/proc/self/fd/{parent}")/PARTIAL
        child = hold(os.open(PARTIAL, flags, dir_fd=parent))
        need(copy["mount_id"](child) == mount and os.path.samestat(os.fstat(child), pending.lstat()))
        pins = {}
        for name in (REG, "media.tgz"):
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_EXCL, 0o600, dir_fd=child)
            with os.fdopen(fd, "w+b") as out:
                if name == REG:
                    need(out.write(registration) == len(registration))
                else:
                    pack(source, out, entries, binding)
                out.flush()
                os.fsync(fd)
                pins[name] = verify.fingerprint(os.fstat(fd))
                out.seek(0)
                if name == REG:
                    need(out.read(4097) == registration)
                else:
                    digest = hashlib.file_digest(out, "sha256").hexdigest()
        os.fsync(child)
        remaining = dict(entries)

        def compare(reader, item, parts):
            if parts == [STORE]:
                need(item.isdir() and item.mode == 0o700)
                return
            need(len(parts) == 2 and parts[0] == STORE and parts[1] in remaining
                 and item.isreg() and item.mode == 0o600)
            entry = remaining.pop(parts[1])
            need(item.size == entry["size"] and backup["sha"](reader.read(item.size)) == entry["sha256"])

        actual, layout = verify.archive_checksum(str(path/PARTIAL/"media.tgz"), digest, compare,
                                                 require_folder_index=True, **copy["pair"].limits("media"))
        need(actual == digest and layout and not remaining)

        def checked(name):
            check({name})
            info = os.fstat(child)
            need(os.path.samestat(info, os.stat(name, dir_fd=parent, follow_symlinks=False))
                 and info.st_uid == st.st_uid and stat.S_IMODE(info.st_mode) == 0o700)
            with verify.open_parent(parent, [name]) as current:
                need(copy["mount_id"](current) == mount and os.path.samestat(info, os.fstat(current)))
            copy["exact_names"](child, pins)
            for leaf, pin in pins.items():
                current = os.stat(leaf, dir_fd=child, follow_symlinks=False)
                need(verify.fingerprint(current) == pin and stat.S_IMODE(current.st_mode) == 0o600)
        checked(PARTIAL)
        backup["publish"](parent, pending, FINAL)
        checked(FINAL)
    return dict(status="offline_media_exported", registrationSHA256=args.registration_sha256,
                mediaSHA256=digest, sourceReceiptSHA256=args.receipt_sha256)


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if not value or getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide exactly once")
        setattr(namespace, self.dest, value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("pair", "parent-id", "tool-sha256", "binary-sha256", "receipt-sha256", "registration-sha256",
                 "original-media-root", "private-parent", "private-parent-id", "confirm"):
        parser.add_argument("--"+name, action=Once, required=True)
    args = parser.parse_args(argv)
    try:
        need(args.confirm == "export-private-media-v2" and str(Path(args.pair)) == args.pair)
        cold = argparse.Namespace(mode="verify-cold-v2", output=[args.pair], parent_id=[args.parent_id],
                                  registration_sha256=[args.registration_sha256], binary_sha256=[args.binary_sha256],
                                  receipt_sha256=[args.receipt_sha256], tool_sha256=[args.tool_sha256],
                                  lifecycle_sha256=[])
        result = backup["verify_cold"](cold, export_media=lambda *held: export(args, *held))
    except (ValueError, TypeError, OSError, EOFError, KeyError, RecursionError, tarfile.TarError):
        print(json.dumps(dict(status="export_unconfirmed")))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
