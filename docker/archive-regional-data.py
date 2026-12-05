#!/usr/bin/env python3
"""Bounded Docker cp tar adapter. Only files from the pinned data volume."""
import gzip
import re
import signal
import subprocess
import sys
import tarfile

BLOCK = 512
RECORD = 20 * BLOCK
MAX_DATA = 1024 ** 3
MAX_ENTRIES = 16384
MAX_SECONDS = 900
MAGICS = (b"ustar  \0", b"ustar\0" + b"00")
NORMAL_TYPES = (tarfile.DIRTYPE, tarfile.REGTYPE)


def read_exact(src, count):
    data = src.read(count)
    if len(data) != count:
        raise ValueError
    return data


def normalized_cp_archive(src, dest):
    """Consume exactly one bounded cp archive and emit the existing restore format."""
    count = 0
    seen = {}
    total = 0
    root = None
    zeros = bytes(BLOCK)
    with gzip.GzipFile(fileobj=dest, mode="wb", compresslevel=6, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            while True:
                block = read_exact(src, BLOCK)
                if block == zeros:
                    if read_exact(src, BLOCK) != zeros or root is None:
                        raise ValueError
                    tail = src.read(RECORD)
                    if len(tail) >= RECORD or len(tail) % BLOCK or any(tail):
                        raise ValueError
                    return
                if block[257:265] not in MAGICS:
                    raise ValueError
                info = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
                raw_type = block[156:157]
                count += 1
                if (count > MAX_ENTRIES or raw_type not in NORMAL_TYPES
                        or info.type not in NORMAL_TYPES or not 0 <= info.size <= MAX_DATA
                        or (info.type == tarfile.DIRTYPE and info.size != 0)
                        or info.mode & ~0o777 or not 0 <= info.uid < 2 ** 21
                        or not 0 <= info.gid < 2 ** 21 or not 0 <= info.mtime < 2 ** 33):
                    raise ValueError
                total += info.size
                if total > MAX_DATA:
                    raise ValueError
                if root is None:
                    if info.name not in ("happy", "./happy") or info.type != tarfile.DIRTYPE:
                        raise ValueError
                    root = info.name
                    name = ""
                else:
                    prefix = root + "/"
                    if not info.name.startswith(prefix):
                        raise ValueError
                    name = info.name[len(prefix):]
                    if (name in seen or not name.isprintable() or chr(92) in name
                            or any(x in ("", ".", "..") for x in name.split("/"))
                            or name.count("/") >= 32
                            or seen.get(name.rpartition("/")[0]) != tarfile.DIRTYPE):
                        raise ValueError
                seen[name] = info.type
                output = tarfile.TarInfo("./" + name)
                output.mode, output.uid, output.gid = info.mode, info.uid, info.gid
                output.size, output.type, output.mtime = info.size, info.type, info.mtime
                archive.addfile(output, src if info.type == tarfile.REGTYPE else None)
                if read_exact(src, -info.size % BLOCK) != bytes(-info.size % BLOCK):
                    raise ValueError


def copy(container, dest):
    if sys.platform != "linux" or not re.fullmatch(r"[a-f0-9]{64}", container):
        raise ValueError
    # Read the volume path on the exact named container. The separate TLS /
    # cloud bind is never inherited, and Docker must not dereference symlinks.
    proc = subprocess.Popen(
        ["docker", "container", "cp", "--archive", container + ":/var/lib/happy", "-"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    def expired(_number, _frame):
        raise TimeoutError
    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(MAX_SECONDS)
    try:
        with proc.stdout as source:
            normalized_cp_archive(source, dest)
        if proc.wait(timeout=5) != 0:
            raise ValueError
        dest.flush()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def main():
    if len(sys.argv) != 2:
        return 2
    try:
        copy(sys.argv[1], sys.stdout.buffer)
    except (OSError, ValueError, tarfile.TarError, UnicodeError, subprocess.SubprocessError):
        print("backup_regional_archive_refused", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
