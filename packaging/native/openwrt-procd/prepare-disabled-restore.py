"""Prepare a disabled copy of an approved, previously committed split Happy UCI file."""
import argparse
import hashlib
import re
import sys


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
Only the six-option, committed dual-mount HTTPS layout is accepted.
Review as data, never shell. This does not install, stop or disable a service.
Keep boot registration off and verify the original accounts, package and disks
before restoring. Once separately restored, run check-first-install.sh
--verify-split-recovery with both original UUIDs and check_storage while disabled.
This copy proves neither a successful restore nor working TLS.""",
    )
    for flag in ("backup-sha256", "approved-app-uuid", "approved-files-uuid", "approved-port"):
        parser.add_argument("--" + flag, required=True, action="append")
    args = parser.parse_args()
    if any(len(value) != 1 for value in vars(args).values()):
        parser.error("supply each approval exactly once")
    app, files = args.approved_app_uuid[0], args.approved_files_uuid[0]
    port = args.approved_port[0]
    pattern = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
    for uuid in (app, files):
        if not pattern.fullmatch(uuid) or not int(uuid.replace("-", ""), 16):
            parser.error("expected nonzero filesystem UUIDs")
    if app.lower() == files.lower():
        parser.error("expected distinct app and file disks")
    if not re.fullmatch("[1-9][0-9]{3,4}", port) or not 1024 <= int(port) <= 65535:
        parser.error("expected a port from 1024 to 65535")
    data = sys.stdin.buffer.read(1025)
    if len(data) > 1024 or hashlib.sha256(data).hexdigest() != args.backup_sha256[0]:
        parser.error("backup size or digest mismatch")

    # libuci file.c: uci_export_package(..., header=false), one named section.
    # This is intentionally not a parser for hand-edited UCI or arbitrary exports.
    lines = data.split(b"\n")
    if len(lines) != 10 or lines[:2] != [b"", b"config happy 'main'"] or lines[-2:] != [b"", b""]:
        parser.error("expected one committed Happy main section")
    options = {}
    for line in lines[2:-2]:
        field = re.fullmatch(rb"\toption ([a-z_]+) '([a-zA-Z0-9-]+)'", line)
        if not field or field[1] in options:
            parser.error("unexpected or duplicate option")
        options[field[1]] = field[2]
    expected = {
        b"storage": b"mounted", b"management_transport": b"https", b"port": port.encode(),
        b"mount_uuid": app.lower().encode(), b"user_files_uuid": files.lower().encode(),
    }
    if options.pop(b"enabled", None) not in (b"0", b"1"):
        parser.error("explicit enabled state required")
    for key in (b"mount_uuid", b"user_files_uuid"):
        options[key] = options.get(key, b"").lower()
    if options != expected:
        parser.error("expected the approved split HTTPS layout")
    sys.stdout.buffer.write(data.replace(b"\toption enabled '1'\n", b"\toption enabled '0'\n"))


if __name__ == "__main__":
    main()
