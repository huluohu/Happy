#!/usr/bin/env python3
"""Stream the optional native FRP payload; never install, start or fetch."""

import argparse
import hashlib
import io
import json
import os
import stat
import struct
import sys
import tarfile

VERSION = "0.72.0"
LICENSE_SHA256 = "c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08"
LIMIT = 20 << 20
PINS = {
    "amd64": (
        "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804",
        62,
        "522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e",
        "4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89",
    ),
    "arm64": (
        "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf",
        183,
        "b92f35651f25c45a414542d72150474688b6320af03192febcb418e0b4cf2644",
        "07d0a010dc60ba759d857365307a89dce1df215c5cdddee92ce355140461bf18",
    ),
}
HELPERS = "usr/local/libexec/happy"
LICENSES = "usr/local/share/licenses/happy-frp"


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def read_archive(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= LIMIT:
            raise ValueError("unsupported input")
        raw = source.read(LIMIT + 1)
        if not 0 < len(raw) == info.st_size <= LIMIT:
            raise ValueError("incomplete input")
        return raw


def checked_members(arch, archive):
    archive_digest, machine, client, server = PINS[arch]
    # Authenticate the exact archive bytes before reading any TAR metadata.
    if sha256(archive) != archive_digest:
        raise ValueError("archive fingerprint")
    prefix = f"frp_{VERSION}_linux_{arch}"
    digest = {"frpc": client, "frps": server, "LICENSE": LICENSE_SHA256}
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
        entries = source.getmembers()
        for name, expected in digest.items():
            matches = [entry for entry in entries if entry.name == prefix + "/" + name]
            if len(matches) != 1 or matches[0].type != tarfile.REGTYPE:
                raise ValueError("unexpected archive members")
            entry = matches[0]
            limit = 32 << 20 if name != "LICENSE" else 64 << 10
            if not 0 < entry.size <= limit:
                raise ValueError("archive member size")
            part = source.extractfile(entry)
            if part is None:
                raise ValueError("archive member unavailable")
            with part:
                raw = part.read(limit + 1)
            if len(raw) != entry.size or sha256(raw) != expected:
                raise ValueError("archive member fingerprint")
            if name != "LICENSE" and (
                len(raw) < 64 or raw[:6] != b"\x7fELF\x02\x01"
                or struct.unpack_from("<H", raw, 18)[0] != machine
            ):
                raise ValueError("unexpected ELF machine")
            files[name] = raw
    return files


def emit_payload(output, files, *, client_only=False):
    with tarfile.open(fileobj=output, mode="w|", format=tarfile.USTAR_FORMAT) as result:
        for name in (HELPERS, LICENSES):
            entry = tarfile.TarInfo(name)
            entry.type, entry.mode = tarfile.DIRTYPE, 0o755
            entry.uid, entry.gid = 0, 0
            entry.uname, entry.gname = "root", "root"
            result.addfile(entry)
        payload = []
        for role in (("frpc",) if client_only else ("frpc", "frps")):
            path = HELPERS + "/" + role
            payload.append((path, files[role], 0o755))
            payload.append((path + ".sha256", (sha256(files[role]) + "\n").encode("ascii"), 0o644))
        payload.append((LICENSES + "/LICENSE", files["LICENSE"], 0o644))
        for name, raw, mode in payload:
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size = mode, len(raw)
            entry.uid, entry.gid = 0, 0
            entry.uname, entry.gname = "root", "root"
            result.addfile(entry, io.BytesIO(raw))


def payload_identity(path):
    # Read only a private, single-link staging file, never an installed role.
    directory = os.path.dirname(path)
    if (not os.path.isabs(path) or os.path.realpath(path) != path or
            os.path.basename(path) in ("", ".", "..")):
        raise ValueError("noncanonical stage")
    parent = os.lstat(directory)
    info = os.lstat(path)
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or
            stat.S_IMODE(parent.st_mode) != 0o700 or not stat.S_ISREG(info.st_mode) or
            info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or
            info.st_nlink != 1 or not 0 < info.st_size <= 65 << 20):
        raise ValueError("unsafe stage")
    return parent, info


def check_payload(path, files, arch, client_only):
    parent, before = payload_identity(path)
    digest = hashlib.sha256()

    def unchanged(info):
        return os.path.samestat(before, info) and before.st_ctime_ns == info.st_ctime_ns

    # Stream the canonical USTAR into a comparator. Never parse or extract
    # the received tar, or accept extra members, padding or alternate modes.
    class Compare:
        def write(self, expected):
            if source.read(len(expected)) != expected:
                raise ValueError("payload differs")
            digest.update(expected)
            return len(expected)

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        if not unchanged(os.fstat(fd)):
            raise ValueError("stage replaced")
        emit_payload(Compare(), files, client_only=client_only)
        if source.read(1) or not unchanged(os.fstat(fd)):
            raise ValueError("unexpected payload length or change")
        again, after = payload_identity(path)
        if not os.path.samestat(parent, again) or not unchanged(after):
            raise ValueError("stage replaced")

    archive, _, client, server = PINS[arch]
    return {"arch": arch, "version": VERSION, "archiveSHA256": archive,
            "frpcSHA256": client, "frpsSHA256": None if client_only else server,
            "licenseSHA256": LICENSE_SHA256, "payloadSHA256": digest.hexdigest()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--arch", choices=sorted(PINS), required=True)
    parser.add_argument("--archive", required=True, help="already obtained exact upstream release archive")
    parser.add_argument("--client-only", action="store_true",
                        help="include only frpc, its digest and license, after verifying both original binaries")
    parser.add_argument("--check-payload", metavar="ABSOLUTE_TAR",
                        help="compare an existing 0600 payload in a private 0700 directory, output JSON only")
    args = parser.parse_args(argv)
    if args.check_payload is None and sys.stdout.isatty():
        parser.error("redirect the verified payload to a staging artifact, not a terminal")
    try:
        files = checked_members(args.arch, read_archive(args.archive))
        # The client-only output uses the same fully authenticated archive.
        if args.check_payload is not None:
            receipt = check_payload(args.check_payload, files, args.arch, args.client_only)
            raw = (json.dumps(receipt, sort_keys=True) + "\n").encode("ascii")
            if sys.stdout.buffer.write(raw) != len(raw):
                raise OSError
            sys.stdout.buffer.flush()
        else:
            emit_payload(sys.stdout.buffer, files, client_only=args.client_only)
    except (OSError, ValueError, tarfile.TarError):
        print("native FRP supplement refused or output incomplete", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
