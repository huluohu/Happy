#!/usr/bin/env python3
"""Provision the first DSM password policy before enrolling the first owner.

As the stopped Happy package user outside package callbacks, run with -IBS.
Use independently reviewed SHA-256 pins and a 0600 policy in a private 0700
directory outside the package. This neither enrolls an owner nor grants start.
"""
import argparse
from contextlib import ExitStack
import ctypes
import fcntl
import hashlib
import os
from pathlib import Path
import pwd
import re
import runpy
import secrets
import subprocess

hooks = runpy.run_path(str(Path(__file__).with_name("lifecycle.py")))
require = hooks["require"]
LIMIT = 2 << 20  # DSM launch profile, stricter than the standalone loader.
DEST = "password-policy.json"


def install(binary_pin, source, policy_pin):
    require(all(re.fullmatch("[0-9a-f]{64}", pin) for pin in (binary_pin, policy_pin)))
    actor = pwd.getpwnam("Happy")
    require(os.getuid() == os.geteuid() == actor.pw_uid > 0
            and os.getgid() == os.getegid() == actor.pw_gid > 0 and 0 not in os.getgroups()
            and os.environ["SYNOPKG_PKGNAME"] == "Happy" and not os.environ.get("SYNOPKG_PKG_STATUS"))
    target = Path(os.environ["SYNOPKG_PKGDEST"]).resolve(strict=True)
    var = Path(os.environ["SYNOPKG_PKGVAR"]).resolve(strict=True)
    require(re.fullmatch(r"/volume[1-9][0-9]*/@appstore/Happy", str(target))
            and re.fullmatch(r"/volume[1-9][0-9]*/@appdata/Happy", str(var)))
    app = var/"happy"
    require(source.is_absolute() and source.resolve(strict=True) == source
            and var not in source.parents and target not in source.parents)
    owners = {actor.pw_uid}
    with ExitStack() as stack:
        flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
        lock = os.open(var, flags)
        stack.callback(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        directory = os.open("happy", flags, dir_fd=lock)
        stack.callback(os.close, directory)
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def fresh(names):
            hooks["folder"](var, owners)
            hooks["folder"](app, owners, 0o700)
            require(os.path.samestat(os.fstat(lock), var.lstat())
                    and os.path.samestat(os.fstat(directory), app.lstat())
                    and os.listdir(directory) == names)

        # A fresh install has no owner, pending setup, grant or worker marker.
        fresh([])
        exe = stack.enter_context(hooks["product"](target, binary_pin))
        hooks["folder"](source.parent, owners, 0o700)
        with hooks["regular"](source, owners, 0o600, LIMIT) as policy:
            data = policy.read(LIMIT+1)
            require(0 < len(data) <= LIMIT and hashlib.sha256(data).hexdigest() == policy_pin)
        name = ".policy-"+secrets.token_hex(16)
        raw = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        pending = stack.enter_context(os.fdopen(raw, "w+b"))
        try:
            pending.write(data)
            pending.flush()
            os.fsync(raw)
            before = os.fstat(raw)
            fd = exe.fileno()
            check = subprocess.run(
                [f"/proc/self/fd/{fd}", "password-policy-check", "--file", str(app/name)],
                pass_fds=(fd,), cwd="/", env={"LANG":"C", "PATH":"/usr/bin:/bin", "HOME":"/nonexistent"},
                stdin=subprocess.DEVNULL, capture_output=True, timeout=3, check=True)
            receipt = re.fullmatch(rb'\{"status":"valid","entryCount":([1-9][0-9]{0,4})\}\n', check.stdout)
            require(not check.stderr and receipt and int(receipt[1]) <= 50000)
            with hooks["product"](target, binary_pin) as current:
                require(os.path.samestat(os.fstat(fd), os.fstat(current.fileno())))
            with hooks["regular"](app/name, owners, 0o600, LIMIT) as verified:
                require(verified.read(LIMIT+1) == data)
            rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
            require(rename is not None)
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            rename.restype = ctypes.c_int
            fresh([name])
            seen = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(os.path.samestat(before, seen) and before.st_ctime_ns == seen.st_ctime_ns)
            require(rename(directory, os.fsencode(name), directory, os.fsencode(DEST), 1) == 0)
            os.fsync(directory)
            fresh([DEST])
            require(os.path.samestat(before, os.stat(DEST, dir_fd=directory, follow_symlinks=False)))
        finally:
            try:
                seen = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if os.path.samestat(os.fstat(raw), seen):
                    os.unlink(name, dir_fd=directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--binary-sha256", action="append", required=True)
    parser.add_argument("--policy", type=Path, action="append", required=True, help="absolute policy path, up to 2 MiB")
    parser.add_argument("--policy-sha256", action="append", required=True)
    parser.add_argument("--confirm", choices=["import-first-policy"], action="append", required=True)
    args = parser.parse_args()
    if any(len(values) != 1 for values in vars(args).values()):
        parser.error("supply each argument exactly once")
    try:
        install(args.binary_sha256[0], args.policy[0], args.policy_sha256[0])
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        parser.exit(1, "Policy import not confirmed. Keep Happy stopped and inspect the installation before retrying.\n")
    print("Initial password policy installed. No owner enrolled or launch authorized.")


if __name__ == "__main__":
    os.umask(0o077)
    main()
