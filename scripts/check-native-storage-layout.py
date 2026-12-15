#!/usr/bin/env python3
"""Read-only Linux layout check before happy folders-enroll, as the service user.

Use --data APP_DATA --media-root FILES_MOUNT for ordinary folders. Pass
--media-profile mounted-media-v1 for the large media layout, which requires
different filesystems. For portable Linux use --require-data-mount when
APP_DATA must itself be mounted, not a directory on its parent filesystem.
A match is not proof of distinct physical disks,
registration, usable ancestor ACLs, write authorization or successful I/O.
The product still checks ancestor ACLs when opening the private state.
This tool never enrolls, mounts, starts Happy or opens application or user files.
"""
import argparse
import errno
from contextlib import contextmanager
import json
import os
import re
import stat
import sys
from typing import NamedTuple


class Refused(ValueError):
    pass


class Mount(NamedTuple):
    number: int
    device: tuple
    root: str
    point: str


def require(condition, reason="layout_unverified"):
    if not condition:
        raise Refused(reason)


def canonical(path):
    return path.startswith("/") and not path.startswith("//") and os.path.normpath(path) == path


def contains(parent, path):
    return parent == path or path.startswith(parent.rstrip("/") + "/")


def separate(a, b):
    require(not contains(a, b) and not contains(b, a), "overlap")


def mount_path(value):
    # Linux mountinfo escapes these bytes once, including literal backslashes.
    escapes = {"040": " ", "011": "\t", "012": "\n", "134": "\\"}
    require(not re.search(r"\\(?!040|011|012|134)", value))
    decoded = re.sub(r"\\(...)", lambda m: escapes[m[1]], value)
    require(canonical(decoded))
    return decoded


def check_storage(fields, role):
    for options in (fields[5], fields[-1]):
        require(set(options.split(",")) & {"ro", "rw"} == {"rw"}, role + "_not_writable")
    require(fields[-3] not in {"tmpfs", "ramfs", "devtmpfs", "proc", "sysfs"},
            role + "_not_durable")


def select(data, media, profile, records):
    """Resolve both roles from one mountinfo snapshot, not st_dev alone."""
    points = set()
    app = files = app_fields = None
    for line in records:
        fields = line.rstrip("\n").split(" ")
        require(len(line) < 256 * 1024 and len(fields) >= 10 and all(fields))
        point = mount_path(fields[4])
        for target in (data, media):
            require(point == target or not contains(target, point), "nested_mount")
        if not (contains(point, data) or contains(point, media)):
            continue
        require(point not in points, "stacked_mount")
        points.add(point)
        require(fields[-4] == "-" and "-" not in fields[6:-4])
        require(re.fullmatch(r"[1-9][0-9]{0,19}", fields[0]))
        require(re.fullmatch(r"[0-9]{1,10}:[0-9]{1,10}", fields[2]))
        row = Mount(int(fields[0]), tuple(map(int, fields[2].split(":"))),
                    mount_path(fields[3]), point)
        require(row.number < 2**64 and max(row.device) < 2**32)
        if contains(point, data) and (not app or len(point) > len(app.point)):
            app, app_fields = row, fields
        if point == media:
            check_storage(fields, "media")
            files = row
    require(app and files and app.number != files.number, "separate_media_mount_required")
    # A persistent child can cover a volatile or read-only ancestor.
    # Validate only the effective app mount after resolving the full snapshot.
    check_storage(app_fields, "app")
    if app.device == files.device:
        physical = os.path.normpath(os.path.join(app.root, os.path.relpath(data, app.point)))
        separate(physical, files.root)
        require(profile == "ordinary", "separate_filesystem_required")
    return app, files


def check_ancestor(fd):
    # The product also checks ancestor ACLs at enrollment. Here mirror only
    # its owner/mode gate, avoiding an ACL-support guess for covering mounts.
    info = os.fstat(fd)
    require(info.st_uid in (0, os.geteuid()) and
            (not (info.st_mode & 0o022) or info.st_mode & stat.S_ISVTX), "unsafe_ancestry")


@contextmanager
def open_root(path):
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags | os.O_PATH)
    try:
        # fgetxattr requires a readable leaf descriptor, not O_PATH.
        names = path[1:].split("/")
        for index, name in enumerate(names):
            check_ancestor(fd)
            access = os.O_RDONLY if index == len(names) - 1 else os.O_PATH
            nxt = os.open(name, flags | access, dir_fd=fd)
            os.close(fd)
            fd = nxt
        yield fd
    finally:
        os.close(fd)


def check_private_acl(fd):
    # Mirror Linux enrollment on durable roots. The product's special
    # tmpfs exception cannot apply: check_storage already rejected tmpfs.
    for key in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.getxattr(fd, key)
        except OSError as exc:
            if exc.errno == errno.ENODATA:
                continue
        raise Refused("private_acl_unverified")


def observe(fd, row):
    info = os.fstat(fd)
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "private_service_directory_required")
    require((os.major(info.st_dev), os.minor(info.st_dev)) == row.device, "mount_changed")
    with open("/proc/self/fdinfo/" + str(fd), encoding="ascii") as source:
        numbers = [line.split()[1] for line in source if line.startswith("mnt_id:")]
    require(numbers == [str(row.number)], "mount_changed")
    require(not (os.fstatvfs(fd).f_flag & os.ST_RDONLY), "read_only")
    check_private_acl(fd)
    return info


def check(data, media, profile, *, require_data_mount=False):
    for path in (data, media):
        require(canonical(path) and path != "/" and not set(path).intersection("\\\r\n\t\x00"),
                "absolute_directory_required")
    separate(data, media)
    require(sys.platform == "linux" and os.geteuid() != 0, "linux_service_user_required")
    require(profile in ("ordinary", "mounted-media-v1"))

    def snapshot():
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape",
                  newline="\n") as source:
            selected = select(data, media, profile, source)
        if require_data_mount:
            require(selected[0].point == data, "separate_data_mount_required")
        return selected

    with open_root(data) as app, open_root(media) as files:
        roles = snapshot()
        originals = [observe(app, roles[0]), observe(files, roles[1])]
        require(not os.path.samestat(*originals), "overlap")
        for path, row, original in zip((data, media), roles, originals):
            with open_root(path) as current:
                require(os.path.samestat(original, observe(current, row)), "mount_changed")
        # Reopening the roots alone cannot reveal a new mount beneath
        # either tree, even when the app uses its parent's filesystem.
        require(snapshot() == roles, "mount_changed")
        return roles[0].device == roles[1].device


class Once(argparse.Action):
    # Never replace the operator's chosen roots or downgrade a mounted-media
    # check to ordinary mode because another argument came later.
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide each input only once")
        setattr(namespace, self.dest, True if self.nargs == 0 else value)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--data", required=True, action=Once)
    parser.add_argument("--media-root", required=True, action=Once)
    parser.add_argument("--media-profile", choices=("ordinary", "mounted-media-v1"), action=Once,
                        help="ordinary is this check's default; omit --media-profile during ordinary enrollment")
    parser.add_argument("--require-data-mount", nargs=0, action=Once,
                        help="portable layout only: require both exact mount points, including --data; "
                             "not an option to pass to happy folders-enroll")
    args = parser.parse_args()
    if args.media_profile is None:
        args.media_profile = "ordinary"
    args.require_data_mount = bool(args.require_data_mount)
    try:
        shared = check(args.data, args.media_root, args.media_profile, require_data_mount=args.require_data_mount)
    except (OSError, ValueError, IndexError, AttributeError) as exc:
        print(json.dumps({"status": "not_verified", "reason":
                          str(exc) if isinstance(exc, Refused) else "layout_unverified"}))
        return 1
    result = {"status": "layout_only", "profile": args.media_profile,
              "sharedFilesystem": shared, "enrollmentChecked": False}
    if args.require_data_mount:
        result["dataMountChecked"] = True
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
