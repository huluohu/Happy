"""Prepare only the approved native ELF from a fresh OpenWrt procd stage."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import tarfile
import zlib

SPEC = importlib.util.spec_from_file_location("stage", Path(__file__).with_name("stage-openwrt.py"))
STAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGE)


def binary_from_stage(packed, target, approved, *, return_rows=False):
    # One bounded gzip stream. Compare canonical USTAR headers instead of
    # extracting any member by name, following links or accepting extensions.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = memoryview(decoder.decompress(packed, STAGE.MAX_ARCHIVE + 1))
    if not decoder.eof or decoder.unused_data or len(raw) > STAGE.MAX_ARCHIVE:
        raise ValueError("expected one bounded stage")
    block = tarfile.BLOCKSIZE
    cursor = 0

    def member(name, mode, limit):
        nonlocal cursor
        header = bytes(raw[cursor:cursor + block])
        size = tarfile.TarInfo.frombuf(header, "utf-8", "strict").size
        if (not 0 < size <= limit or
                header != STAGE.archive_member(name, mode, size).tobuf(format=tarfile.USTAR_FORMAT)):
            raise ValueError("unexpected staging member")
        start = cursor + block
        stop = start + size
        cursor = stop + (-size) % block
        if cursor > len(raw) or any(raw[stop:cursor]):
            raise ValueError("invalid staging bounds")
        return raw[start:stop]

    rows = []
    payload = None
    for name, mode, expected in STAGE.fresh_install_rows(None):
        if name == "usr/sbin/happy":
            payload = member(name, mode, STAGE.MAX_BINARY)
            if hashlib.sha256(payload).hexdigest() != approved:
                raise ValueError("unapproved ELF")
            STAGE.check_elf(payload, target)
            rows.append((name, mode, payload))
        else:
            if member(name, mode, len(expected)) != expected:
                raise ValueError("stage differs from the current package sources")
            rows.append((name, mode, expected))
    manifest = member("manifest.json", 0o644, STAGE.MAX_MANIFEST)
    kind = {"format": "happy-openwrt-procd-staging-v1"}
    if payload is None or manifest != STAGE.manifest_bytes(kind, target, rows):
        raise ValueError("invalid first-install manifest")
    tail = 2 * block + (-(cursor + 2 * block)) % tarfile.RECORDSIZE
    if len(raw) != cursor + tail or any(raw[cursor:]):
        raise ValueError("invalid terminator or extra content")
    return rows if return_rows else payload


def prepare(args):
    src, dst = args.archive, args.output
    if (not STAGE.SHA256.fullmatch(args.archive_sha256) or not STAGE.SHA256.fullmatch(args.sha256)
            or src.resolve(strict=True) != src or dst.parent.resolve(strict=True) != dst.parent):
        raise ValueError("canonical absolute paths and approved hashes required")
    observed = []
    packed = STAGE.read_input(src, STAGE.MAX_ARCHIVE, observed=observed)
    if hashlib.sha256(packed).hexdigest() != args.archive_sha256:
        raise ValueError("archive not approved")
    payload = binary_from_stage(packed, args.target, args.sha256)
    directory = os.open(dst.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(directory)
        if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            raise ValueError("private 0700 output directory required")
        tmp = ".happy-input-" + os.urandom(16).hex()
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as stream:
            try:
                if stream.write(payload) != len(payload):
                    raise OSError("short write")
                stream.flush()
                os.fchmod(fd, 0o400)
                os.fsync(fd)
                current = os.stat(tmp, dir_fd=directory, follow_symlinks=False)
                owner = os.fstat(directory)
                if (not os.path.samestat(current, os.fstat(fd)) or current.st_nlink != 1
                        or current.st_size != len(payload) or stat.S_IMODE(current.st_mode) != 0o400
                        or owner.st_uid != os.geteuid() or stat.S_IMODE(owner.st_mode) != 0o700
                        or not os.path.samestat(parent, dst.parent.lstat())
                        or dst.parent.resolve(strict=True) != dst.parent
                        or src.resolve(strict=True) != src
                        or STAGE.input_stamp(src.lstat()) != observed[0][1]):
                    raise ValueError("staging material changed")
                os.link(tmp, dst.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            finally:
                if os.path.samestat(os.stat(tmp, dir_fd=directory, follow_symlinks=False), os.fstat(fd)):
                    os.unlink(tmp, dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False, epilog=(
        "Linux workstation only. Use the same approved source as stage-openwrt.py. "
        "Provide independently approved SHA-256 values for the fresh archive and ELF. "
        "Choose a new absolute output in a private 0700 directory. On success, use it as "
        "--binary with the same approved --sha256 and target in build-signed-apk.py "
        "(25.12), or build-signed-ipk-feed.py (24.10 x86-64 or ARM64 generic). "
        "This neither signs a package nor authorizes installation."))
    parser.add_argument("--archive", type=Path, action="append", required=True)
    parser.add_argument("--archive-sha256", action="append", required=True)
    parser.add_argument("--sha256", action="append", required=True, help="approved native ELF SHA-256")
    parser.add_argument("--target", choices=sorted(STAGE.MACHINES), action="append", required=True)
    parser.add_argument("--output", type=Path, action="append", required=True)
    args = parser.parse_args()
    for name, values in vars(args).items():
        if len(values) != 1:
            parser.error("each approved input must appear exactly once")
        setattr(args, name, values[0])
    try:
        prepare(args)
    except (ValueError, OSError, zlib.error, tarfile.TarError) as exc:
        parser.exit(1, f"OpenWrt package input refused ({type(exc).__name__}).\n")


if __name__ == "__main__":
    main()
