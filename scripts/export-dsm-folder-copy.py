#!/usr/bin/env python3
"""Convert reviewed DSM media only to a private offline Happy folder-copy pair.

Use --confirm export-private-media-v1 for an original approved V1 pair.
V1 supports new exports only, not the V2 interrupted or staged-review modes.

For interrupted exports, opt in to --emit-pending-review before exporting;
keep its stderr directory ID and digest independently. If only the complete
private pending copy remains, review those values and repeat the same source
and destination approvals with --confirm finish-private-media-v2 --pending-id
DEV:INO --pending-review-sha256 PIN, without --emit-pending-review. This only
publishes the unchanged pair and never activates a library.
If offline-media already exists but the final reply was lost, use the same
approvals with --confirm inspect-final-media-v2 --expected-final-id DEV:INO
from the separately retained pre-publication directory ID, not the received
copy. Checks current bytes against the approved source only; not evidence
of the earlier action, continuity, receipt delivery or activation authority.

To compare a stage-native-folder-copy.py result directly against the pinned
V2 pair, replace --private-parent and --private-parent-id with --staged-media
/absolute/staged-media --staged-media-id DEV:INO --staged-mount-id MOUNT_ID
--reader /absolute/happy --reader-sha256 PIN --confirm check-staged-media-v2
(use only this confirmation). Independently approve the original registration,
staged directory and compatible reader outside the backup and stage. Keep
both filesystems separate and quiescent. This is repeatable readback only:
no intermediate copy, owner authorization, rollback, or activation.

--native-readback is only for Happy's local review adapter. Its anonymous
pipes carry a fresh challenge and one binary comparison digest, never an
owner credential or an authorization. It accepts no file or named FIFO.
"""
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
import subprocess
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


class DigestSink:
    """Reproduce the exact gzip stream in memory without creating another archive."""

    def __init__(self):
        self.hash = hashlib.sha256()

    def write(self, data):
        self.hash.update(data)
        return len(data)


def export(args, registration, source, entries, stable):
    finish = args.confirm == "finish-private-media-v2"
    inspect = args.confirm == "inspect-final-media-v2"
    selected = FINAL if inspect else PARTIAL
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

        check({selected} if finish or inspect else set())
        if not (finish or inspect):
            os.mkdir(PARTIAL, 0o700, dir_fd=parent)
        pending = Path(f"/proc/self/fd/{parent}")/selected
        child = hold(os.open(selected, flags, dir_fd=parent))
        need(copy["mount_id"](child) == mount and os.path.samestat(os.fstat(child), pending.lstat()))
        pins = {}
        if finish or inspect:
            directory = os.fstat(child)
            need(directory.st_uid == st.st_uid and stat.S_IMODE(directory.st_mode) == 0o700
                 and f"{directory.st_dev}:{directory.st_ino}" == (args.expected_final_id if inspect else args.pending_id))
            copy["exact_names"](child, {REG, "media.tgz"})
            for name in (REG, "media.tgz"):
                before = os.stat(name, dir_fd=child, follow_symlinks=False)
                verify.require_private_regular(before)
                fd = hold(os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=child))
                info = os.fstat(fd)
                verify.require_private_regular(info)
                need(copy["mount_id"](fd) == mount and stat.S_IMODE(info.st_mode) == 0o600
                     and verify.fingerprint(info) == verify.fingerprint(before))
                pins[name] = verify.fingerprint(info)
                if name == REG:
                    need(os.read(fd, 4097) == registration)
            sink = DigestSink()
            pack(source, sink, entries, binding)
            digest = sink.hash.hexdigest()
        else:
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
        if not inspect:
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

        actual, layout = verify.archive_checksum(str(path/selected/"media.tgz"), digest, compare,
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
        checked(selected)
        if inspect:
            need(verify.fingerprint(os.fstat(child)) == verify.fingerprint(directory)
                 and verify.fingerprint(os.fstat(parent)) == verify.fingerprint(st))
            return dict(status="offline_media_bytes_matched", registrationSHA256=args.registration_sha256,
                        mediaSHA256=digest, sourceReceiptSHA256=args.receipt_sha256)
        if finish or args.emit_pending_review:
            os.fsync(parent)
            original = Path(args.pair)
            def review():
                directory = os.fstat(child)
                record = dict(format="happy-offline-media-review-v2",
                              source=[verify.fingerprint(p.lstat()) for p in
                                      (original.parent, original, original/"receipt.json",
                                       original/"app.tar", original/"media.tar")],
                              approvals=[args.tool_sha256, args.binary_sha256, args.receipt_sha256,
                                         args.registration_sha256, args.original_media_root, args.pair],
                              target=args.private_parent, parent=verify.fingerprint(os.fstat(parent)),
                              child=verify.fingerprint(directory), mount=mount, files=pins, archive=digest)
                return f"{directory.st_dev}:{directory.st_ino}", backup["sha"](backup["canonical"](record))

            expected = review()
            if finish:
                need(expected == (args.pending_id, args.pending_review_sha256))
            else:
                print("pending-offline-media-v2", *expected, file=sys.stderr, flush=True)
            checked(PARTIAL)
            need(review() == expected)
        backup["publish"](parent, pending, FINAL)
        checked(FINAL)
    return dict(status="offline_media_exported", registrationSHA256=args.registration_sha256,
                mediaSHA256=digest, sourceReceiptSHA256=args.receipt_sha256)


def check_staged(args, registration, source, entries, stable):
    binding = copy["registration"](registration, args.original_media_root)
    root, vault, reader = Path(args.staged_media), Path(args.pair).parent, Path(args.reader)
    backup["require_candidate_path"](root)
    need(root.name and str(root) == args.staged_media and str(root).isprintable())
    for other in (vault, Path(args.original_media_root), HERE, DSM.parent):
        for path in (root, reader):
            need(path != other and path not in other.parents and other not in path.parents)
    need(reader != root and root not in reader.parents and reader not in root.parents)
    expected = {name:(item["size"], item["sha256"]) for name,item in entries.items()}
    index_size, index_digest = expected.pop("index.json")
    total = sum(size for size, _ in expected.values())
    need(total <= copy["pair"].MOUNTED_TOTAL)
    # verify_cold checked the canonical sorted USTAR stream on a held pair.
    # All b-* entries precede index.json; never interpret a header as a path.
    offset = sum(512 + size + (-size % 512) for size, _ in expected.values())
    source.seek(offset + 512)
    index = source.read(index_size)
    need(len(index) == index_size and backup["sha"](index) == index_digest)
    frame = copy["pair"].read_json(index)
    need(frame["format"] == "happy-owned-folders-v9" and frame["namespace"]["binding"] == binding)
    inspect = copy["pair"].trusted_catalog_inspector(args.reader, args.reader_sha256)
    with copy["staged_root"](args, vault, source.fileno(), approved_mount=args.staged_mount_id) as compare:
        stable()
        need(inspect(binding, index) == expected)
        stable()
        compare({**expected, "index.json":(index_size, index_digest)})
        stable()
    if args.native_readback:
        return binding["store"]
    return dict(status="staged_media_matches_v2", files=len(expected), bytes=total)


def native_readback():
    for fd in (0, 1):
        link = os.readlink(f"/proc/self/fd/{fd}")
        need(stat.S_ISFIFO(os.fstat(fd).st_mode) and link.startswith("pipe:[") and link.endswith("]"))
    challenge = sys.stdin.buffer.read(33)
    need(len(challenge) == 32)
    return challenge


def readback_digest(args, challenge, store):
    digest = hashlib.sha256(b"happy:dsm:readback:v1\0"+challenge)
    for field in (args.pair, args.parent_id, args.tool_sha256, args.binary_sha256,
                  args.receipt_sha256, args.registration_sha256, args.original_media_root,
                  args.staged_media, args.staged_media_id, args.staged_mount_id, args.reader,
                  args.reader_sha256, store):
        digest.update(field.encode("utf-8")+b"\0")
    return digest.digest()


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if not value or getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide exactly once")
        setattr(namespace, self.dest, value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("pair", "parent-id", "tool-sha256", "binary-sha256", "receipt-sha256", "registration-sha256",
                 "original-media-root", "confirm"):
        parser.add_argument("--"+name, action=Once, required=True)
    parser.add_argument("--emit-pending-review", action="count", default=0)
    parser.add_argument("--native-readback", action="count", default=0)
    for name in ("pending-id", "pending-review-sha256", "expected-final-id", "private-parent", "private-parent-id",
                 "staged-media", "staged-media-id", "staged-mount-id", "reader", "reader-sha256"):
        parser.add_argument("--"+name, action=Once)
    args = parser.parse_args(argv)
    try:
        finish = args.confirm == "finish-private-media-v2"
        inspect = args.confirm == "inspect-final-media-v2"
        staged = args.confirm == "check-staged-media-v2"
        legacy = args.confirm == "export-private-media-v1"
        need(all((v is not None) == staged for v in (args.staged_media, args.staged_media_id,
                  args.staged_mount_id, args.reader, args.reader_sha256)))
        need((args.private_parent is None) == (args.private_parent_id is None) == staged)
        need((finish or inspect or staged or legacy or args.confirm == "export-private-media-v2")
             and str(Path(args.pair)) == args.pair
             and (args.pending_id is not None) == (args.pending_review_sha256 is not None) == finish
             and (args.expected_final_id is not None) == inspect
             and args.emit_pending_review <= int(not (finish or inspect or staged or legacy)))
        need(args.native_readback <= int(staged))
        if args.native_readback:
            challenge = native_readback()
        cold = argparse.Namespace(mode="verify-cold-v1" if legacy else "verify-cold-v2",
                                  output=[args.pair], parent_id=[args.parent_id],
                                  registration_sha256=[args.registration_sha256], binary_sha256=[args.binary_sha256],
                                  receipt_sha256=[args.receipt_sha256], tool_sha256=[args.tool_sha256],
                                  lifecycle_sha256=[])
        operation = check_staged if staged else export
        result = backup["verify_cold"](cold, export_media=lambda *held: operation(args, *held))
        if args.native_readback:
            need(os.write(1, readback_digest(args, challenge, result)) == 32)
            return 0
    except (ValueError, TypeError, OSError, EOFError, KeyError, RecursionError, tarfile.TarError, subprocess.SubprocessError):
        if not args.native_readback:
            print(json.dumps(dict(status="staged_media_not_verified" if staged else "export_unconfirmed")))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
