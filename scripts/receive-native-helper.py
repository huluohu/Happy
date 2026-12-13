"""Receive only the externally pinned ABI1 Linux helper. Never run it or install a release."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tarfile
import zlib

check = runpy.run_path(str(Path(__file__).with_name("verify-platform-cohort.py")))
need = check["need"]
NAME = "happy-native"


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        value, = (x.split()[1] for x in info if x.startswith(b"mnt_id:"))
    need(value.isdigit(), "unknown mount")
    return value


def held(stack, path, directory):
    need(path.is_absolute() and path.anchor == "/" and ".." not in path.parts, "absolute path required")
    parent = None
    for part in path.parts:
        fd = os.open(part, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, fd)
        need(not stat.S_ISLNK(os.fstat(fd).st_mode), "alias")
        parent = fd
    info = os.fstat(parent)
    if directory:
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o700, "private destination required")
    else:
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 1 << 30,
             "single bounded archive required")
    fd = os.open(f"/proc/self/fd/{parent}", os.O_RDONLY | (os.O_DIRECTORY if directory else 0))
    stack.callback(os.close, fd)
    need(os.path.samestat(os.fstat(fd), info), "path changed")
    return fd


def identity(fd):
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_nlink,
            st.st_mtime_ns, st.st_ctime_ns, mount_id(fd))


class Regular(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        info = super().frombuf(buf, encoding, errors)
        need(buf[257:265] == tarfile.POSIX_MAGIC and info.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
             and not info.linkname and 0 <= info.size <= 2 << 30, "expected ordinary USTAR member")
        return info


def read_helper(stream, arch, archive_pin, helper_pin):
    need(arch in ("amd64", "arm64") and check["H"].fullmatch(archive_pin)
         and check["H"].fullmatch(helper_pin) and archive_pin != helper_pin, "two separate pins required")
    need(hashlib.file_digest(stream, "sha256").hexdigest() == archive_pin, "different archive")
    stream.seek(0)
    with tarfile.open(fileobj=stream, mode="r:gz", tarinfo=Regular) as outer:
        for n, member in enumerate(outer, 1):
            need(n <= 4096 and member.offset_data + member.size <= 2 << 30, "archive exceeds budget")
        # TarFile normally stops at the first zero block and can quietly
        # ignore a second (possibly conflicting) archive after that point.
        outer.fileobj.seek(outer.offset)
        end = outer.fileobj.read(10241)
        need(1024 <= len(end) <= 10240 and not end.strip(b"\0"), "invalid USTAR end")
        with check["select"](outer, "manifest.json", 256 << 10) as f:
            doc = check["obj"](f.read())
        need(outer.getmember("manifest.json").mode == 0o644 and doc["format"] == "happy-native-linux-v1"
             and type(doc["adapterABI"]) is int and doc["adapterABI"] == 1
             and doc["os"] == "linux" and doc["arch"] == arch
             and check["REV"].fullmatch(doc["sourceCommit"]) and check["REV"].fullmatch(doc["sourceTree"]),
             "expected matching native Linux ABI1 manifest")
        product, = (item["sha256"] for item in doc["files"] if item["path"] == "happy")
        row = check["linux_programs"](outer, doc, {"architecture": arch}, product)
        need(row["helperSHA256"] == helper_pin, "different helper")
        with check["select"](outer, NAME, 64 << 20) as f:
            raw = f.read()
    need(hashlib.sha256(raw).hexdigest() == helper_pin, "helper readback changed")
    return raw


def receive(args):
    need(sys.platform == "linux" and hasattr(os, "O_TMPFILE"), "unsupported host")
    with ExitStack() as stack:
        source = held(stack, args.bundle, False)
        dest = held(stack, args.directory, True)
        before, target = identity(source), identity(dest)
        need(not os.listdir(dest), "destination occupied")
        with os.fdopen(os.dup(source), "rb") as stream:
            raw = read_helper(stream, args.arch, args.bundle_sha256, args.helper_sha256)

        def recheck():
            with ExitStack() as again:
                need(identity(source) == before == identity(held(again, args.bundle, False))
                     and identity(dest) == target == identity(held(again, args.directory, True))
                     and not os.listdir(dest), "input or output changed")

        recheck()
        # No staging name and no extraction of other files. Linking the
        # reviewed inode cannot replace an intervening file or symlink.
        tmp = os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=dest)
        with os.fdopen(tmp, "w+b") as f:
            need(f.write(raw) == len(raw), "short write")
            f.flush()
            f.seek(0)
            need(hashlib.file_digest(f, "sha256").hexdigest() == args.helper_sha256, "readback differs")
            os.fchmod(tmp, 0o500)
            os.fsync(tmp)
            recheck()
            os.link(f"/proc/self/fd/{tmp}", NAME, dst_dir_fd=dest, follow_symlinks=True)
            os.fsync(dest)
            with ExitStack() as again:
                current = held(again, args.directory, True)
                final = os.fstat(tmp)
                need(os.path.samestat(os.fstat(current), os.fstat(dest)) and mount_id(current) == target[-1]
                     and os.listdir(current) == [NAME] and final.st_nlink == 1
                     and stat.S_IMODE(final.st_mode) == 0o500
                     and os.path.samestat(final, os.stat(NAME, dir_fd=current, follow_symlinks=False)),
                     "publication uncertain")
    return dict(architecture=args.arch, helperSHA256=args.helper_sha256, bundleSHA256=args.bundle_sha256,
                status="helper_staged_not_executed")


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("duplicate option")
        setattr(namespace, self.dest, values)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        epilog="Use an exclusive private Linux directory supporting O_TMPFILE and procfs. "
               "Both SHA-256 values must come from independently trusted records, not the received archive. "
               "This does not replace the controller's full bundle verification or authorize install.")
    parser.add_argument("--arch", required=True, choices=("amd64", "arm64"), action=Once)
    parser.add_argument("--bundle", required=True, type=Path, action=Once)
    parser.add_argument("--bundle-sha256", required=True, action=Once)
    parser.add_argument("--helper-sha256", required=True, action=Once)
    parser.add_argument("--directory", required=True, type=Path, action=Once,
                        help="absolute existing empty owned 0700 directory for happy-native (0500)")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(receive(args), sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError, tarfile.TarError, EOFError, zlib.error):
        print("Helper handoff refused or unconfirmed; inspect the destination before retrying.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
