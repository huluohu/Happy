"""Render a disabled, first-install split UCI plan on the admin workstation."""
import argparse
import hashlib
import re
import sys

# Exact packaged files/happy.config, not a re-export, overlay or live lookup.
DEFAULT_SHA256 = "ebd4733e5d39f69839fd6e53a65a14c52bffac31beef1cadd00e95784fbd8108"
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ZERO = "00000000-0000-0000-0000-000000000000"


def matches_factory(config):
    return hashlib.sha256(config).hexdigest() == DEFAULT_SHA256


def main():
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description=__doc__,
        epilog="""Read a byte-for-byte copy of the untouched /etc/config/happy on stdin.
Use ONLY after independently approving both mounted ext4 filesystem UUIDs,
enrolling the owner and file library and preparing management TLS.
Example on your workstation (private working directory):
  python3 prepare-split-uci.py --approved-app-uuid "$APP_UUID" \\
    --approved-files-uuid "$FILES_UUID" --approved-port 16666 \\
    < untouched-happy > proposed.uci
Review the full six-line output as data, not shell. Never pipe it to a device.
It proves nothing about live mounts, approvals or pending UCI changes.
Before any separate administrator action, verify the same stopped, disabled
fresh install still has that exact file and no pending changes (uci changes happy).
Only then consider the reviewed input for uci batch. Batch is not atomic:
check all six effective values, section and changes before any separate commit.
If anything differs, stop. After committing, use /etc/init.d/happy check_storage
with the two approved UUIDs while still disabled. No migration or upgrade.""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    for field in ("app-uuid", "files-uuid", "port"):
        parser.add_argument("--approved-" + field, action="append", required=True)
    args = parser.parse_args()
    if any(len(values) != 1 for values in vars(args).values()):
        parser.error("each approved input is required exactly once")
    app, files = args.approved_app_uuid[0].lower(), args.approved_files_uuid[0].lower()
    if app == files or any(not UUID.fullmatch(value) or value == ZERO for value in (app, files)):
        parser.error("expected two distinct, nonzero ext4 filesystem UUIDs")
    port = args.approved_port[0]
    if not re.fullmatch(r"[1-9][0-9]{3,4}", port) or not 1024 <= int(port) <= 65535:
        parser.error("expected a canonical port from 1024 to 65535")
    if sys.stdin.isatty() or not matches_factory(sys.stdin.buffer.read(4097)):
        parser.error("expected the untouched packaged happy.config on stdin")

    # Only unquoted, strictly bounded UCI atoms. Never emit commit or activate.
    fields = (
        ("enabled", "0"), ("management_transport", "https"), ("port", port),
        ("mount_uuid", app), ("user_files_uuid", files), ("storage", "mounted"),
    )
    output = "".join(f"set happy.main.{key}={value}\n" for key, value in fields).encode("ascii")
    if sys.stdout.buffer.write(output) != len(output):
        raise SystemExit("incomplete batch output")
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
