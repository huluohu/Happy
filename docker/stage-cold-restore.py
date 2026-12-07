#!/usr/bin/env python3
"""Materialize a verified Happy archive in a new private directory; no Docker effects."""
import hashlib
import hmac
import importlib.util
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import sys
import tarfile

# Reuse the no-follow archive handle and narrow streaming tar rules from the
# existing verifier. Never reopen the source with a second parser.
sys.dont_write_bytecode = True
MODULE = importlib.util.spec_from_file_location(
    "happy_cold_backup_verifier", Path(__file__).with_name("verify-cold-backup.py")
)
verifier = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(verifier)


def stage(archive, expected, target, with_inventory=False, *, role='app',
          max_layout_bytes=verifier.MAX_LAYOUT_BYTES, max_layout_entries=verifier.MAX_LAYOUT_ENTRIES):
    if role not in ('app', 'media'):
        raise ValueError
    parent = Path(target)
    if (sys.platform != "linux" or not parent.is_absolute()
            or str(parent) != target or ".." in parent.parts
            or not parent.name or not target.isprintable()):
        raise ValueError
    # Hold the selected directory descriptor; parent path aliases are refused.
    with verifier.open_parent("/", parent.parts[1:]) as root:
        chosen = os.fstat(root)
        if (stat.S_IMODE(chosen.st_mode) != 0o700 or chosen.st_uid != os.geteuid()):
            raise ValueError
        name = "happy-restore." + secrets.token_hex(16)
        os.mkdir(name, 0o700, dir_fd=root)
        identity = os.stat(name, dir_fd=root, follow_symlinks=False)
        published = False
        try:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
            try:
                created = os.fstat(fd)
                if not os.path.samestat(identity, created):
                    raise ValueError

                staged_items = {}

                def copy_member(reader, item, components):
                    member_name = "/".join(components)
                    with verifier.open_parent(fd, components[:-1]) as directory:
                        file = components[-1]
                        if item.type == tarfile.DIRTYPE:
                            os.mkdir(file, 0o700, dir_fd=directory)
                            staged_items[member_name] = ("dir", 0, "")
                            return
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                        f = os.open(file, flags, 0o600, dir_fd=directory)
                        digest = hashlib.sha256() if with_inventory else None
                        with os.fdopen(f, "wb") as dest:
                            remaining = item.size
                            while remaining:
                                n = min(remaining, verifier.CHUNK_BYTES)
                                data = reader.read(n)
                                if len(data) != n:
                                    raise verifier.LayoutUnavailable
                                dest.write(data)
                                if digest is not None:
                                    digest.update(data)
                                remaining -= n
                            dest.flush()
                            os.fsync(dest.fileno())
                        if digest is not None:
                            staged_items[member_name] = ("file", item.size, digest.hexdigest())

                actual, layout = verifier.archive_checksum(archive, expected, copy_member,
                        max_layout_bytes=max_layout_bytes, max_layout_entries=max_layout_entries, require_folder_index=role == "media")
                if not hmac.compare_digest(actual, expected):
                    raise ValueError
                # Product identity/schema and content validity are separately
                # inspected on first startup. Refuse empty/snapshotless restores.
                if not layout or (role == "app" and " state_entry=present " not in layout):
                    raise verifier.LayoutUnavailable
                with verifier.open_parent("/", parent.parts[1:]) as again:
                    if not os.path.samestat(chosen, os.fstat(again)):
                        raise ValueError
                if not os.path.samestat(created, os.stat(name, dir_fd=root, follow_symlinks=False)):
                    raise ValueError
                os.fsync(fd)
            finally:
                os.close(fd)
            published = True
            path = parent / name
            return (path, staged_items) if with_inventory else path
        finally:
            if not published:
                try:
                    current = os.stat(name, dir_fd=root, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    if os.path.samestat(identity, current):
                        shutil.rmtree(name, dir_fd=root)


def main(args):
    if (len(args) != 5 or args[1] != "--sha256" or args[3] != "--private-parent"
            or not re.fullmatch(r"[a-fA-F0-9]{64}", args[2])):
        print("usage: stage-cold-restore.py ARCHIVE --sha256 EXPECTED --private-parent /private/recovery", file=sys.stderr)
        return 2
    try:
        result = stage(args[0], args[2].lower(), args[4])
    except (OSError, ValueError):
        print("restore_stage_refused", file=sys.stderr)
        return 1
    print("restore_stage_ready", result)
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
