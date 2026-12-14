"""Prepare a disabled copy of an approved, previously committed Happy UCI file."""
import argparse
import hashlib
import re
import sys


def publish_disabled(destination, data):
    """Publish only the validated main() output in a private Linux workspace."""
    import ctypes
    from contextlib import ExitStack
    import fcntl
    import os
    from pathlib import Path
    import secrets
    import stat

    def need(value):
        if not value:
            raise ValueError("private disabled handoff refused")

    target = Path(destination)
    need(sys.platform == "linux" and os.getuid() == os.geteuid() > 0
         and target.is_absolute() and target.name not in ("", ".", "..")
         and target.resolve(strict=False) == target and str(target) == destination
         and not os.path.lexists(target))
    need(data.count(b"\toption enabled '0'\n") == 1 and data.count(b"\toption enabled ") == 1)
    checksum = hashlib.sha256(data).hexdigest()
    files = {"disabled-happy": data, "disabled-happy.sha256": (checksum+"\n").encode("ascii")}
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(rename is not None)
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as stack:
        parent = os.open(target.parent, flags)
        stack.callback(os.close, parent)
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def private(fd, path):
            meta = os.fstat(fd)
            need(meta.st_uid == os.getuid() and stat.S_IMODE(meta.st_mode) == 0o700
                 and path.resolve(strict=True) == path and os.path.samestat(path.lstat(), meta))

        private(parent, target.parent)
        pending = ".happy-disabled-"+secrets.token_hex(16)
        os.mkdir(pending, mode=0o700, dir_fd=parent)
        folder = os.open(pending, flags, dir_fd=parent)
        stack.callback(os.close, folder)
        private(folder, target.parent/pending)
        held = {}
        for name, raw in files.items():
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
            stack.callback(os.close, fd)
            os.fchmod(fd, 0o600)
            need(os.write(fd, raw) == len(raw))
            os.fsync(fd)
            held[name] = (fd, os.fstat(fd))

        def verify(path):
            private(parent, target.parent)
            private(folder, path)
            need(set(os.listdir(folder)) == set(files))
            for name, (fd, original) in held.items():
                current = os.stat(name, dir_fd=folder, follow_symlinks=False)
                need(stat.S_ISREG(current.st_mode) and current.st_uid == os.getuid()
                     and current.st_nlink == 1 and stat.S_IMODE(current.st_mode) == 0o600
                     and os.path.samestat(current, original) and current.st_ctime_ns == original.st_ctime_ns
                     and os.pread(fd, len(files[name])+1, 0) == files[name])
            private(folder, path)

        os.fsync(folder)
        verify(target.parent/pending)
        # No cleanup by pathname after an uncertain result. A changed entry
        # may not be ours. Preserve the private staging directory for review.
        if rename(parent, os.fsencode(pending), parent, os.fsencode(target.name), 1):
            raise OSError(ctypes.get_errno(), "cannot publish disabled copy without replacement")
        os.fsync(parent)
        verify(target)
        return checksum


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Workstation only, in a private directory (umask 077; set -C):
  python3 prepare-disabled-restore.py --backup-sha256 "$APPROVED_BACKUP_SHA256" \\
    --approved-app-uuid "$APP_UUID" --approved-files-uuid "$FILES_UUID" \\
    --approved-port "$PORT" < saved-happy > disabled-happy

Use an independently approved byte copy of /etc/config/happy, not uci export
or a live lookup. Use a new output name; discard incomplete output on error.
Default: six-option dual-mount HTTPS, both UUIDs mandatory.
For an existing single app mount, use --legacy-layout mounted with only
--approved-app-uuid. For internal storage use --legacy-layout overlay with
neither UUID. Never remove a user-files binding to fit a legacy layout.
Legacy layouts also default to HTTPS. Only for an existing explicit http
setting with this version's fixed loopback listener, add
--legacy-http-origin "http://127.0.0.1:$PORT". This never converts HTTPS.
Review as data, never shell. This does not install, stop or disable a service.
Keep boot registration off and verify the original accounts, package and disks
before restoring. After a separately authorized restore, check_storage and,
for HTTPS, check_https while disabled. For dual mounts also run check-first-install.sh
--verify-split-recovery with both original UUIDs.
This copy proves neither a successful restore nor working TLS.""",
    )
    parser.add_argument("--output-dir", action="append", metavar="NEW_ABSOLUTE_DIRECTORY",
                        help="Linux non-root only: publish disabled-happy and disabled-happy.sha256 together "
                             "under a private 0700 parent. stdout becomes only the SHA-256; do not redirect "
                             "to a configuration file. On error preserve staging and output for review.")
    parser.add_argument("--legacy-layout", choices=("overlay", "mounted"), action="append")
    parser.add_argument("--legacy-http-origin", action="append")
    for flag in ("backup-sha256", "approved-app-uuid", "approved-files-uuid", "approved-port"):
        parser.add_argument("--" + flag, required=flag in ("backup-sha256", "approved-port"), action="append")
    args = parser.parse_args()
    if any(value is not None and len(value) != 1 for value in vars(args).values()):
        parser.error("supply each approval exactly once")
    layout = args.legacy_layout[0] if args.legacy_layout else "split"
    if (bool(args.approved_app_uuid) != (layout != "overlay") or
            bool(args.approved_files_uuid) != (layout == "split")):
        parser.error("supply the exact UUID approvals for the selected storage layout")
    disks = {}
    if args.approved_app_uuid:
        disks[b"mount_uuid"] = args.approved_app_uuid[0]
    if args.approved_files_uuid:
        disks[b"user_files_uuid"] = args.approved_files_uuid[0]
    port = args.approved_port[0]
    pattern = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
    for uuid in disks.values():
        if not pattern.fullmatch(uuid) or not int(uuid.replace("-", ""), 16):
            parser.error("expected nonzero filesystem UUIDs")
    if len({uuid.lower() for uuid in disks.values()}) != len(disks):
        parser.error("expected distinct app and file disks")
    if not re.fullmatch("[1-9][0-9]{3,4}", port) or not 1024 <= int(port) <= 65535:
        parser.error("expected a port from 1024 to 65535")
    transport = b"https"
    if args.legacy_http_origin is not None:
        if layout == "split" or args.legacy_http_origin[0] != f"http://127.0.0.1:{port}":
            parser.error("legacy HTTP requires the fixed IPv4 loopback origin and approved port")
        transport = b"http"
    data = sys.stdin.buffer.read(1025)
    if len(data) > 1024 or hashlib.sha256(data).hexdigest() != args.backup_sha256[0]:
        parser.error("backup size or digest mismatch")

    # libuci file.c: uci_export_package(..., header=false), one named section.
    # This is intentionally not a parser for hand-edited UCI or arbitrary exports.
    lines = data.split(b"\n")
    if not 8 <= len(lines) <= 10 or lines[:2] != [b"", b"config happy 'main'"] or lines[-2:] != [b"", b""]:
        parser.error("expected one committed Happy main section")
    options = {}
    for line in lines[2:-2]:
        field = re.fullmatch(rb"\toption ([a-z_]+) '([a-zA-Z0-9-]*)'", line)
        if not field or field[1] in options:
            parser.error("unexpected or duplicate option")
        options[field[1]] = field[2]
    expected = {
        b"storage": b"overlay" if layout == "overlay" else b"mounted",
        b"management_transport": transport, b"port": port.encode(),
    }
    if options.pop(b"enabled", None) not in (b"0", b"1"):
        parser.error("explicit enabled state required")
    # For overlay, allow an absent mount_uuid or the factory empty value.
    # A user-files field (including an empty one) is never a legacy layout.
    if layout == "overlay" and b"mount_uuid" in options:
        expected[b"mount_uuid"] = b""
    for key, value in disks.items():
        expected[key] = value.lower().encode()
        if key in options:
            options[key] = options[key].lower()
    if options != expected:
        parser.error("expected the approved storage layout and transport")
    disabled = data.replace(b"\toption enabled '1'\n", b"\toption enabled '0'\n")
    if args.output_dir:
        try:
            print(publish_disabled(args.output_dir[0], disabled), flush=True)
        except (ValueError, OSError, RuntimeError):
            parser.error("disabled copy not confirmed; preserve private staging and output for review")
        return
    try:
        if sys.stdout.buffer.write(disabled) != len(disabled):
            raise SystemExit("incomplete disabled copy; discard output")
        sys.stdout.buffer.flush()
    except OSError:
        raise SystemExit("incomplete disabled copy; discard output") from None


if __name__ == "__main__":
    main()
