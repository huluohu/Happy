#!/usr/bin/env python3
"""Add Happy's fresh-only guard to the exact QDK 2.5.4 amd64 installer source."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("qdk_project", HERE/"prepare-qdk-project.py")
QDK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QDK)
INSTALLER_SHA256 = "273f0f46fc18620680e67d6096c59fc8cbe81359877147045a424d7d79dd86b1"
INIT = b"\ninit(){\n"
BEFORE_LIST = b"\n\tassign_arch\n\n\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"
PRE_INSTALL = b"\npre_install(){\n"

# QDK expands this here-document when it creates .uninstall.sh. Escape
# command substitution and exit codes for the later service calls.
REMOVE_CALLBACKS = b"""
if [ -x $SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM ]; then
	$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM stop
	$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM remove
	$CMD_SLEEP 5
	$CMD_SYNC
fi
"""
CHECKED_CALLBACKS = rb"""
(
    happy_hook="$SYS_QPKG_DIR/$QPKG_SERVICE_PROGRAM"
    happy_alias="$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM"
    for action in stop remove; do
        [ -L "\$happy_alias" ] && [ -f "\$happy_hook" ] &&
            [ ! -L "\$happy_hook" ] && [ -x "\$happy_hook" ] || exit 1
        target=\$(PATH=/bin:/usr/bin readlink -f "\$happy_alias") || exit 1
        [ -n "\$target" ] && [ "\$target" = "\$happy_hook" ] || exit 1
        "\$happy_hook" "\$action" || exit \$?
    done
) || exit \$?
$CMD_SLEEP 5
$CMD_SYNC
"""


# QDK expands the reviewed fragment in this same here-document. Start
# with a successful no-op for empty or comment-only hooks. Preserve shell
# scope and check the final status at removal time, not generation time.
PRE_REMOVE = b"\n$PKG_PRE_REMOVE\n"
CHECKED_PRE_REMOVE = rb"""
:
$PKG_PRE_REMOVE
case \$? in
    0) ;;
    *) exit \$? ;;
esac
"""


def insert_guard(vendor, guard):
    pairs = (
        (REMOVE_CALLBACKS, CHECKED_CALLBACKS),
        (PRE_REMOVE, CHECKED_PRE_REMOVE),
        (INIT, b"\n" + guard.rstrip() + b"\n" + INIT
         + b"\tassign_base\n\thappy_qdk_require_fresh_target\n"),
        (BEFORE_LIST, b"\n\tassign_arch\n\n\thappy_qdk_require_fresh_target\n\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"),
        (PRE_INSTALL, PRE_INSTALL + b"\thappy_qdk_require_fresh_target\n"),
    )
    for old, new in pairs:
        QDK.need(vendor.count(old) == 1, "unexpected vendor installer structure")
        vendor = vendor.replace(old, new, 1)
    return vendor


def patch_approved(vendor, guard):
    QDK.need(QDK.digest(vendor) == INSTALLER_SHA256, "vendor installer is not the exact QDK 2.5.4 input")
    return insert_guard(vendor, guard)


def write_output(output, raw):
    QDK.output_path(output)
    QDK.need(output.name == "qinstall.sh", "output must be named qinstall.sh")
    with tempfile.TemporaryDirectory(prefix=".happy-qinstall-", dir=output.parent) as private:
        path = Path(private)/"validated"
        with path.open("xb") as f:
            f.write(raw)
            os.fchmod(f.fileno(), 0o755)
        with path.open("rb") as f:
            QDK.need(hashlib.file_digest(f, "sha256").hexdigest() == QDK.digest(raw), "output bytes differ")
        os.link(path, output)


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--vendor-installer", required=True)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    try:
        vendor = QDK.read_regular(args.vendor_installer, None, 128 << 10)
        guard = QDK.read_regular(str(HERE/"fresh-install-guard.sh"), None, 16 << 10)
        cooked = patch_approved(vendor, guard)
        checked = subprocess.run(["/bin/sh", "-n"], input=cooked, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, env={"PATH":"/bin:/usr/bin","LC_ALL":"C"}, timeout=5)
        QDK.need(checked.returncode == 0, "guarded installer shell syntax invalid")
        write_output(args.output, cooked)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        p.exit(1, f"QDK guard preparation refused: {error}\n")
    print(json.dumps({"status":"guarded-qinstall-source-only","vendorInstallerSHA256":INSTALLER_SHA256,
                      "guardSHA256":QDK.digest(guard),"outputSHA256":QDK.digest(cooked),
                      "buildEnvironment":{"QDK_INSTALL_SCRIPT":str(args.output)},
                      "qbuildExecuted":False,"vendorInstallerExecuted":False,"runtimeVerified":False},sort_keys=True))


if __name__ == "__main__":
    main()
