#!/usr/bin/env python3
"""Provision the first DSM password policy before enrolling the first owner.

As the stopped Happy package user outside package callbacks, run with -IBS.
Use independently reviewed SHA-256 pins and a 0600 policy in a private 0700
directory outside the package. Use --policy for import-first-policy.
If interrupted with exactly one complete .policy-<32 hex> file, use the
original arguments with --confirm finish-staged-policy instead, adding
--staged-policy-id DEV:INO for that independently approved regular file.
For enroll-first-owner, use the same pins on a dedicated local package-user
terminal after import. Happy prompts and requires its own plan confirmation;
no file-based credential input, recovery, service start or launch grant.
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
import stat
import subprocess

hooks = runpy.run_path(str(Path(__file__).with_name("lifecycle.py")))
require = hooks["require"]
LIMIT = 2 << 20  # DSM launch profile, stricter than the standalone loader.
DEST = "password-policy.json"


def enroll(app, target, binary_pin, policy_pin, lock, directory, fresh):
    # All prompts, secret input, approval, state locking and the result
    # belong to Happy itself, not to Python or the package callback.
    tty = os.fstat(0)
    for fd in (0, 1, 2):
        require(os.isatty(fd) and os.path.samestat(tty, os.fstat(fd))
                and os.tcgetpgrp(fd) == os.getpgrp())
    require(tty.st_uid == os.getuid() and stat.S_ISCHR(tty.st_mode))
    names = os.listdir(directory)
    require(set(names) in ({DEST}, {DEST, "state.json.lock"}))
    fresh(names)
    if "state.json.lock" in names:
        info = os.stat("state.json.lock", dir_fd=directory, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and info.st_size == 0)

    policy = app/DEST
    with hooks["product"](target, binary_pin) as exe:
        binary = os.fstat(exe.fileno())
        with hooks["regular"](policy, {os.getuid()}, 0o600, LIMIT) as file:
            original = os.fstat(file.fileno())
            require(hashlib.sha256(file.read(LIMIT+1)).hexdigest() == policy_pin)
        fresh(names)
        for path, expected in ((policy, original), (target/"bin"/"happy", binary)):
            current = path.lstat()
            require(os.path.samestat(expected, current) and expected.st_ctime_ns == current.st_ctime_ns)

        # Preserve the two package leases through exec. Do not take or
        # pass a state lock: OpenLocalIdentity owns that lock exclusively.
        os.chdir("/")
        for fd in (exe.fileno(), lock, directory):
            os.set_inheritable(fd, True)
        os.execve(f"/proc/self/fd/{exe.fileno()}",
                  ["happy", "-identity-action=initialize-interactive", "-data="+str(app),
                   "-password-policy="+str(policy)],
                  {"LANG":"C", "PATH":"/usr/bin:/bin", "HOME":"/nonexistent"})
        raise ValueError("handoff failed")


def install(binary_pin, source, policy_pin, *, interactive=False, staged_id=None):
    finish = staged_id is not None
    require(not finish or not interactive and re.fullmatch(r"(?:0|[1-9][0-9]*):[1-9][0-9]*", staged_id))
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
    if interactive:
        require(source is None)
    else:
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
                    and set(os.listdir(directory)) == set(names))

        if interactive:
            return enroll(app, target, binary_pin, policy_pin, lock, directory, fresh)

        # Only an explicitly reviewed, otherwise empty interrupted install
        # may resume. No owner, launch grant or other setup can be present.
        if finish:
            name, = os.listdir(directory)
            require(re.fullmatch(r"\.policy-[0-9a-f]{32}", name))
            fresh([name])
        else:
            fresh([])
        exe = stack.enter_context(hooks["product"](target, binary_pin))
        hooks["folder"](source.parent, owners, 0o700)
        with hooks["regular"](source, owners, 0o600, LIMIT) as policy:
            data = policy.read(LIMIT+1)
            require(0 < len(data) <= LIMIT and hashlib.sha256(data).hexdigest() == policy_pin)
        if finish:
            pending = stack.enter_context(hooks["regular"](app/name, owners, 0o600, LIMIT))
            raw = pending.fileno()
            before = os.fstat(raw)
            require(f"{before.st_dev}:{before.st_ino}" == staged_id
                    and before.st_dev == os.fstat(directory).st_dev and pending.read(LIMIT+1) == data)
            fresh([name])
        else:
            name = ".policy-"+secrets.token_hex(16)
            raw = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            pending = stack.enter_context(os.fdopen(raw, "w+b"))
        try:
            if not finish:
                pending.write(data)
                pending.flush()
            os.fsync(raw)
            if finish:
                seen = os.stat(name, dir_fd=directory, follow_symlinks=False)
                require(os.path.samestat(before, seen) and before.st_ctime_ns == seen.st_ctime_ns)
            else:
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
            if not finish:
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
    parser.add_argument("--policy", type=Path, action="append", default=[], help="absolute policy path, up to 2 MiB")
    parser.add_argument("--policy-sha256", action="append", required=True)
    parser.add_argument("--staged-policy-id", action="append", default=[], metavar="DEV:INO")
    parser.add_argument("--confirm", choices=["import-first-policy", "finish-staged-policy", "enroll-first-owner"],
                        action="append", required=True)
    args = parser.parse_args()
    interactive = args.confirm == ["enroll-first-owner"]
    finish = args.confirm == ["finish-staged-policy"]
    if (len(args.policy) != int(not interactive) or len(args.staged_policy_id) != int(finish)
            or any(len(v) != 1 for v in (args.binary_sha256, args.policy_sha256, args.confirm))):
        parser.error("supply each argument exactly once")
    try:
        install(args.binary_sha256[0], None if interactive else args.policy[0],
                args.policy_sha256[0], interactive=interactive,
                staged_id=args.staged_policy_id[0] if finish else None)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        if interactive:
            parser.exit(1, "Cannot hand off first owner setup. Check the private terminal, pins and stopped first-install state.\n")
        parser.exit(1, "Policy import not confirmed. Keep Happy stopped and inspect the installation before retrying.\n")
    print("Initial password policy installed. No owner enrolled or launch authorized.")


if __name__ == "__main__":
    os.umask(0o077)
    main()
