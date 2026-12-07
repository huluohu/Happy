#!/usr/bin/env python3
"""Check a private archive digest, optionally inspecting its layout without extracting."""
import hashlib
import hmac
import json
import os
import posixpath
import re
import stat
import subprocess
import sys
import tarfile
import zlib
from contextlib import contextmanager

MAX_BYTES = 16 * (1024 ** 3)
CHUNK_BYTES = 1024 ** 2
MAX_LAYOUT_BYTES = 1024 ** 3
MAX_LAYOUT_ENTRIES = 16384
TAR_BLOCK = 512
TAR_RECORD = 20 * TAR_BLOCK
TAR_MAGICS = (b"ustar  \0", b"ustar\0" + b"00")
USAGE = "usage: verify-cold-backup.py ARCHIVE --sha256 EXPECTED"


@contextmanager
def open_parent(root, components):
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.dup(root) if isinstance(root, int) else os.open(root, flags)
    try:
        for component in components:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def require_private_regular(metadata):
    mode = metadata.st_mode
    if (not stat.S_ISREG(mode) or metadata.st_uid != os.geteuid()
            or metadata.st_nlink != 1 or stat.S_IMODE(mode) not in (0o400, 0o600)
            or not 0 < metadata.st_size <= MAX_BYTES):
        raise ValueError


def fingerprint(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_mode,
            metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns)



class LayoutUnavailable(ValueError):
    pass


class DurabilityUnconfirmed(OSError):
    pass


def gzip_chunks(archive, max_bytes=MAX_LAYOUT_BYTES):
    """One gzip member, bounded aggregate and per-step decoded bytes."""
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    total = 0
    while not decoder.eof:
        source = archive.read(CHUNK_BYTES)
        while True:
            output = decoder.decompress(source, CHUNK_BYTES)
            total += len(output)
            if total > max_bytes or decoder.unused_data:
                raise LayoutUnavailable
            if output:
                yield output
            if decoder.eof:
                break
            if not decoder.unconsumed_tail:
                break
            source = decoder.unconsumed_tail
        if not source and not decoder.eof and not output:
            raise LayoutUnavailable
    if archive.read(1):
        raise LayoutUnavailable


class TarLayoutReader:
    def __init__(self, archive, max_bytes=MAX_LAYOUT_BYTES):
        self.chunks = iter(gzip_chunks(archive, max_bytes))
        self.pending = memoryview(b"")

    def read(self, size):
        result = bytearray()
        while size:
            if not self.pending:
                self.pending = memoryview(next(self.chunks, b""))
                if not self.pending:
                    break
            part = self.pending[:size]
            result.extend(part)
            self.pending = self.pending[len(part):]
            size -= len(part)
        return bytes(result)

    def discard(self, size):
        while size:
            length = min(size, CHUNK_BYTES)
            if len(self.read(length)) != length:
                raise LayoutUnavailable
            size -= length


def cold_volume_layout(archive, consume=None, *, max_bytes=MAX_LAYOUT_BYTES, max_entries=MAX_LAYOUT_ENTRIES, require_folder_index=False):
    # GNU tar in the release image emits the root "./" followed by ordinary
    # directory/file members. For this optional subset never interpret any
    # extension metadata (PAX, long names, sparse or link members).
    reader = TarLayoutReader(archive, max_bytes)
    seen = {}
    counts = {tarfile.REGTYPE: 0, tarfile.DIRTYPE: 0}
    end_block = bytes(TAR_BLOCK)
    while True:
        block = reader.read(TAR_BLOCK)
        if block == end_block:
            if reader.read(TAR_BLOCK) != end_block:
                raise LayoutUnavailable
            # Consume every last decoded byte, including the gzip trailer.
            tail = reader.read(TAR_RECORD)
            if (len(tail) >= TAR_RECORD or len(tail) % TAR_BLOCK or any(tail)
                    or not seen):
                raise LayoutUnavailable
            break
        if len(block) != TAR_BLOCK or block[257:265] not in TAR_MAGICS:
            raise LayoutUnavailable
        item = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
        if (block[156:157] not in counts or item.type not in counts
                or not 0 <= item.size <= max_bytes):
            raise LayoutUnavailable
        if item.type == tarfile.DIRTYPE and item.size:
            raise LayoutUnavailable
        if not seen:
            # TarInfo removes the canonical trailing slash from "./".
            if item.name != "." or item.type != tarfile.DIRTYPE:
                raise LayoutUnavailable
            seen[""] = item.type
            continue
        if not item.name.startswith("./"):
            raise LayoutUnavailable
        name = item.name[2:]
        pieces = name.split("/")
        if (len(seen) > max_entries or name in seen or len(pieces) > 32
                or any(part in ("", ".", "..") for part in pieces)
                or not name.isprintable() or chr(92) in name
                or seen.get(name.rpartition("/")[0]) != tarfile.DIRTYPE):
            raise LayoutUnavailable
        seen[name] = item.type
        counts[item.type] += 1
        if consume is None:
            reader.discard(item.size)
        else:
            consume(reader, item, pieces)
        padding = -item.size % TAR_BLOCK
        if reader.read(padding) != bytes(padding):
            raise LayoutUnavailable

    def label(name):
        kind = seen.get(name)
        return "present" if kind == tarfile.REGTYPE else "absent" if kind is None else "not_regular"

    if require_folder_index and (label("private-files-v1/index.json") != "present"
                                 or label("state.json") != "absent"):
        raise LayoutUnavailable
    return (f"backup_layout_inspected files={counts[tarfile.REGTYPE]} "
            f"directories={counts[tarfile.DIRTYPE]} state_entry={label('state.json')} "
            f"identity_marker_entry={label('state.json.identity-required')} "
            f"pending_journal_entry={label('state.json.identity-pending')}")


def sync_created_archive(archive, parent):
    # The containing directory may have just been created by the backup script.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        os.fsync(archive.fileno())
        directory = os.open(".", flags, dir_fd=parent)
        try:
            os.fsync(directory)
            project = os.open("..", flags, dir_fd=directory)
            try:
                os.fsync(project)
            finally:
                os.close(project)
        finally:
            os.close(directory)
    except OSError as error:
        raise DurabilityUnconfirmed from error


def archive_checksum(selected, expected_layout_checksum=None, consume=None, *, sync_created=False,
                     max_layout_bytes=MAX_LAYOUT_BYTES, max_layout_entries=MAX_LAYOUT_ENTRIES, require_folder_index=False):
    if sys.platform != "linux" or not selected or selected.endswith("/"):
        raise ValueError
    components = [name for name in selected.split("/") if name not in ("", ".")]
    if not components or ".." in components or selected.endswith("/."):
        raise ValueError
    *parents, name = components
    root = "/" if selected.startswith("/") else "."
    with open_parent(root, parents) as parent:
        def inspect(directory):
            return os.stat(name, dir_fd=directory, follow_symlinks=False)

        before = inspect(parent)
        require_private_regular(before)
        expected = fingerprint(before)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
        with os.fdopen(os.open(name, flags, dir_fd=parent), "rb", buffering=0) as archive:
            if fingerprint(os.fstat(archive.fileno())) != expected:
                raise ValueError
            digest = hashlib.sha256()
            remaining = before.st_size
            while remaining:
                chunk = archive.read(min(remaining, CHUNK_BYTES))
                if not chunk:
                    raise ValueError
                digest.update(chunk)
                remaining -= len(chunk)
            if fingerprint(os.fstat(archive.fileno())) != expected:
                raise ValueError
            actual = digest.hexdigest()
            layout = None
            if (expected_layout_checksum is not None
                    and hmac.compare_digest(actual, expected_layout_checksum)):
                # Never pass unpinned input to the format reader.
                archive.seek(0)
                try:
                    layout = cold_volume_layout(archive, consume, max_bytes=max_layout_bytes,
                                                max_entries=max_layout_entries,
                                                require_folder_index=require_folder_index)
                except (tarfile.HeaderError, UnicodeError, zlib.error) as error:
                    raise LayoutUnavailable from error
                if fingerprint(os.fstat(archive.fileno())) != expected:
                    raise ValueError
            if sync_created and layout is not None and " state_entry=present " in layout:
                sync_created_archive(archive, parent)
                if fingerprint(os.fstat(archive.fileno())) != expected:
                    raise DurabilityUnconfirmed
        with open_parent(root, parents) as current_parent:
            if fingerprint(inspect(current_parent)) != expected:
                raise ValueError
        return actual, layout


def docker_names_and_mounts(source, volume, *, read_docker=None, regional=False, google=False):
    """Read daemon metadata only; reject another attachment to the source volume."""
    if (not re.fullmatch(r"[a-f0-9]{64}", source)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}", volume)):
        raise ValueError

    def run(*args):
        if read_docker is not None:
            data = read_docker(["docker", *args])
            if len(data.encode("utf-8", "strict")) > 1024 ** 2:
                raise ValueError
            return data
        raw = subprocess.run(["docker", *args], check=True, timeout=15,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
        if len(raw) > 1024 ** 2:
            raise ValueError
        return raw.decode("utf-8", "strict")

    def local_path(value):
        if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//")
                or any(c in value for c in ("\0", "\n", "\r")) or posixpath.normpath(value) != value):
            raise ValueError
        return value

    ids = run("container", "ls", "--all", "--quiet", "--no-trunc").split()
    if (not 1 <= len(ids) <= 256 or len(set(ids)) != len(ids) or source not in ids
            or not all(re.fullmatch(r"[a-f0-9]{64}", cid) for cid in ids)):
        raise ValueError
    mount_format = "[{{json .Id}},{{json .Mounts}}]"
    output = run("container", "inspect", "--format", mount_format, *ids).splitlines()
    records = [json.loads(line) for line in output]
    if (len(records) != len(ids) or any(not isinstance(row, list) or len(row) != 2
                                        for row in records)
            or [row[0] for row in records] != ids):
        raise ValueError
    mounts = {}
    for cid, entries in records:
        if entries is None:
            entries = []
        if not isinstance(entries, list) or len(entries) > 256:
            raise ValueError
        selected = []
        for mount in entries:
            kind = mount["Type"]
            host_path = mount.get("Source")
            if kind == "tmpfs" and host_path in (None, "") and not mount.get("Name"):
                continue
            if kind not in ("volume", "bind"):
                raise ValueError
            name = mount.get("Name")
            if kind == "volume" and (not isinstance(name, str) or not name):
                raise ValueError
            selected.append((kind, name, local_path(host_path), mount.get("Destination"), mount.get("RW")))
        mounts[cid] = selected

    original = mounts.pop(source)
    primary = [entry for entry in original if entry[:2] == ("volume", volume) and entry[3] == "/var/lib/happy"]
    if len(primary) != 1 or primary[0][2] == "/":
        raise ValueError
    root = primary[0][2]
    protected = [root]
    if regional:
        side = [entry for entry in original if entry[0] == "bind" and not entry[1]
                and entry[3] == "/run/happy-cloud" and entry[4] is False]
        if (len(original) != (3 if google else 2) or len(side) != 1 or primary[0][4] is not True
                or posixpath.commonpath((root, side[0][2])) in (root, side[0][2])):
            raise ValueError
        if google:
            journal = [entry for entry in original if entry[0] == "bind" and not entry[1]
                       and entry[3] == "/run/happy-google-journal" and entry[4] is True]
            if len(journal) != 1 or any(posixpath.commonpath((journal[0][2], path))
                                        in (journal[0][2], path) for path in (root, side[0][2])):
                raise ValueError
            protected.append(journal[0][2])
    elif len(original) != 1 or google:
        raise ValueError
    for foreign in mounts.values():
        for kind, name, host_path, _, _ in foreign:
            if ((kind == "volume" and name == volume)
                    or any(posixpath.commonpath((path, host_path)) in (path, host_path)
                           for path in protected)):
                raise ValueError
    return json.dumps(protected, ensure_ascii=True) if google else root


def main(args):
    if len(args) == 3 and args[0] in ("--exclusive-volume", "--exclusive-regional-volume", "--exclusive-regional-google-volume"):
        try:
            print(docker_names_and_mounts(args[1], args[2], regional=args[0] != "--exclusive-volume",
                                          google=args[0] == "--exclusive-regional-google-volume"))
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            print("backup_volume_exclusivity_unconfirmed", file=sys.stderr)
            return 1
        return 0
    sync_created = len(args) == 4 and args[3] == "--sync-created-archive"
    layout_requested = sync_created or len(args) == 4 and args[3] == "--inspect-layout"
    if ((len(args) != 3 and not layout_requested) or args[1] != "--sha256"
            or not re.fullmatch(r"[0-9a-fA-F]{64}", args[2])):
        print(USAGE, file=sys.stderr)
        return 2
    try:
        expected = args[2].lower()
        actual, layout = archive_checksum(args[0], expected if layout_requested else None,
                                          sync_created=sync_created)
    except DurabilityUnconfirmed:
        print("backup_archive_durability_unconfirmed", file=sys.stderr)
        return 2
    except LayoutUnavailable:
        print("backup_layout_unavailable", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("backup_checksum_unavailable", file=sys.stderr)
        return 2
    if not hmac.compare_digest(actual, expected):
        print("backup_checksum_mismatch", file=sys.stderr)
        return 1
    print(layout if layout_requested else "backup_checksum_match")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
