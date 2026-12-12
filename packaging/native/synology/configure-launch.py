#!/usr/bin/env python3
"""Grant manual start to an independently approved Happy binary. Never start a service."""
import argparse
import ctypes
import fcntl
import os
from pathlib import Path
import pwd
import re
import runpy
import subprocess
import tempfile

hooks = runpy.run_path(str(Path(__file__).with_name("lifecycle.py")))
require = hooks["require"]


class PendingInputs:
    """Run the unchanged private-input checks before exposing the new enable file."""

    def __init__(self, app, pending):
        self.app, self.pending = app, pending

    def __truediv__(self, name):
        return self.pending if name == "enable" else self.app/name


def publish(pending, directory):
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None)
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    # RENAME_NOREPLACE also protects a late competing file or dangling link.
    if rename(-100, os.fsencode(pending), directory, b"enable", 1):
        raise OSError(ctypes.get_errno(), "cannot publish without replacement")


def configure(pin):
    require(re.fullmatch("[a-f0-9]{64}", pin))
    actor = pwd.getpwnam("Happy")
    require(os.getuid() == os.geteuid() == actor.pw_uid > 0
            and os.getgid() == os.getegid() == actor.pw_gid > 0 and 0 not in os.getgroups()
            and os.environ["SYNOPKG_PKGNAME"] == "Happy" and not os.environ.get("SYNOPKG_PKG_STATUS"))
    target = Path(os.environ["SYNOPKG_PKGDEST"]).resolve(strict=True)
    var = Path(os.environ["SYNOPKG_PKGVAR"]).resolve(strict=True)
    require(re.fullmatch(r"/volume[1-9][0-9]*/@appstore/Happy", str(target))
            and re.fullmatch(r"/volume[1-9][0-9]*/@appdata/Happy", str(var)))
    app = var/"happy"
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    lock = os.open(var, flags)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        directory = os.open("happy", flags, dir_fd=lock)
        try:
            def stopped():
                hooks["folder"](var, {actor.pw_uid})
                hooks["folder"](app, {actor.pw_uid}, 0o700)
                require(os.path.samestat(os.fstat(lock), var.lstat())
                        and os.path.samestat(os.fstat(directory), app.lstat())
                        and not os.path.lexists(app/"enable")
                        and hooks["service"](app, "check-stopped") == 3)

            stopped()
            with hooks["product"](target, pin) as exe, tempfile.TemporaryDirectory(
                    prefix=".launch-", dir=f"/proc/self/fd/{directory}") as tmp:
                pending = Path(tmp)/"grant"
                with pending.open("xb") as out:
                    os.fchmod(out.fileno(), 0o600)
                    out.write((pin+"\n").encode("ascii"))
                    out.flush()
                    os.fsync(out.fileno())
                inputs = PendingInputs(app, pending)
                snapshot = hooks["private_inputs"](inputs, pin)
                hooks["check_start_inputs"](app, exe)
                hooks["enrolled_media"](app, target, exe)
                stopped()
                with hooks["product"](target, pin) as current:
                    require(os.path.samestat(os.fstat(exe.fileno()), os.fstat(current.fileno())))
                require(hooks["private_inputs"](inputs, pin) == snapshot)
                publish(pending, directory)
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.close(lock)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--binary-sha256", action="append", required=True, help="approved installed Happy ELF digest")
    parser.add_argument("--confirm", action="append", choices=["allow-manual-start"], required=True)
    args = parser.parse_args(argv)
    if len(args.binary_sha256) != 1 or len(args.confirm) != 1:
        parser.error("supply each grant argument exactly once")
    try:
        configure(args.binary_sha256[0])
    except (OSError, KeyError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        parser.exit(1, "Manual grant not confirmed. Check package identity, stopped state, deployment and existing enable file before retrying.\n")
    print("Manual start granted. Happy was not started.")


if __name__ == "__main__":
    os.umask(0o077)
    main()
