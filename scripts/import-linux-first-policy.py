#!/usr/bin/env python3
"""Import only an independently approved first password policy on a stopped Linux installation.

Run as the dedicated unprivileged service user. Keep the executable, source
and empty data directory under exclusive control. No owner input or startup.
"""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

NAME = "password-policy.json"
LIMIT = 4 << 20
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def require(value):
    if not value:
        raise ValueError("first policy unavailable")


def mount(fd):
    mid, = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
            if line.startswith("mnt_id:")]
    require(mid.isdigit())
    return mid


def identity(fd):
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino, mount(fd), st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def safe_dir(stack, path, private):
    fd = None
    for name in path.parts:
        fd = os.open(name, DIR, dir_fd=fd)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        require(st.st_uid in (0, os.getuid()) and
                (not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX))
    if private:
        require(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700
                and not {"system.posix_acl_access", "system.posix_acl_default"}.intersection(os.listxattr(fd)))
    return fd


def file_at(stack, parent, name, program):
    ref = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    stack.callback(os.close, ref)
    st = os.fstat(ref)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and mount(ref) == mount(parent))
    if program:
        require(st.st_uid in (0, os.getuid()) and stat.S_IMODE(st.st_mode) == 0o755
                and 20 < st.st_size <= 64 << 20)
    else:
        require(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o600 and 0 < st.st_size <= LIMIT)
    fd = os.open(f"/proc/self/fd/{ref}", os.O_RDONLY)
    stack.callback(os.close, fd)
    require(identity(fd) == identity(ref) and "system.posix_acl_access" not in os.listxattr(fd))
    return fd


def digest(fd):
    with os.fdopen(os.dup(fd), "rb") as stream:
        stream.seek(0)
        return hashlib.file_digest(stream, "sha256").hexdigest()


def provision(args):
    require(sys.platform == "linux" and os.getuid() == os.geteuid() > 0
            and os.getgid() == os.getegid() > 0 and 0 not in os.getgroups()
            and args.confirm == "import-first-policy-only")
    require(args.binary_sha256 != args.policy_sha256 and
            all(re.fullmatch("[a-f0-9]{64}", pin) for pin in (args.binary_sha256, args.policy_sha256)))
    happy, source, dest = (Path(raw) for raw in (args.happy, args.policy, args.data))
    for path, raw in ((happy, args.happy), (source, args.policy), (dest, args.data)):
        require(path.anchor == "/" and path.name and str(path) == raw and ".." not in path.parts)
    require(happy.name == "happy" and source.name == NAME)
    for path in (happy, source):
        require(dest != path and dest not in path.parents and path not in dest.parents)
    require(source.parent not in happy.parents)

    def open_inputs(stack):
        program = safe_dir(stack, happy.parent, False)
        private = safe_dir(stack, source.parent, True)
        data = safe_dir(stack, dest, True)
        return (file_at(stack, program, happy.name, True), private,
                file_at(stack, private, NAME, False), data)

    with ExitStack() as stack:
        held = open_inputs(stack)
        exe, _, policy, directory = held
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = [identity(fd) for fd in held]
        expected = before[-1]
        require(args.data_id == ":".join(map(str, expected[:3]))
                and not os.fstatvfs(directory).f_flag & os.ST_RDONLY and not os.listdir(directory))
        require(os.pread(exe, 6, 0) == b"\x7fELF\x02\x01" and digest(exe) == args.binary_sha256)
        raw = os.pread(policy, LIMIT+1, 0)
        require(len(raw) == os.fstat(policy).st_size and hashlib.sha256(raw).hexdigest() == args.policy_sha256)

        def check(published=False):
            with ExitStack() as reread:
                paths = open_inputs(reread)
                now = [identity(fd) for fd in held]
                require(now == [identity(fd) for fd in paths] and now[:-1] == before[:-1])
                require(now[-1][:6] == expected[:6] and (published or now[-1] == expected)
                        and os.listdir(directory) == ([NAME] if published else []))

        check()
        # The actual product owns policy parsing. Its loader reopens the
        # source by path, so guard both that file and its private parent.
        result = subprocess.run([f"/proc/self/fd/{exe}", "password-policy-check", "--file", str(source)],
                                pass_fds=(exe,), stdin=subprocess.DEVNULL, capture_output=True, check=True,
                                cwd="/", env={"LANG": "C", "HOME": "/nonexistent", "PATH": "/usr/bin:/bin"},
                                timeout=10)
        receipt = re.fullmatch(rb'\{"status":"valid","entryCount":([1-9][0-9]{0,4})\}\n', result.stdout)
        require(not result.stderr and receipt and int(receipt[1]) <= 50000)
        check()
        tmp = os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=directory)
        stack.callback(os.close, tmp)
        require(os.write(tmp, raw) == len(raw))
        os.fsync(tmp)

        def verified(links):
            info = os.fstat(tmp)
            require(info.st_dev == expected[0] and mount(tmp) == expected[2]
                    and info.st_uid == os.getuid() and info.st_nlink == links
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == len(raw)
                    and digest(tmp) == args.policy_sha256)

        verified(0)
        check()
        os.link(f"/proc/self/fd/{tmp}", NAME, dst_dir_fd=directory, follow_symlinks=True)
        os.fsync(tmp)
        os.fsync(directory)
        verified(1)
        check(True)
        current = file_at(stack, directory, NAME, False)
        published = identity(tmp)
        require(published == identity(current) and digest(current) == args.policy_sha256)
        check(True)
        require(published == identity(tmp) == identity(file_at(stack, directory, NAME, False)))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("happy", "binary-sha256", "policy", "policy-sha256", "data", "data-id", "confirm"):
        parser.add_argument("--"+name, required=True, action="append")
    args = parser.parse_args()
    try:
        for name, items in vars(args).items():
            require(len(items) == 1)
            setattr(args, name, items[0])
        provision(args)
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
        parser.exit(1, "Policy import unconfirmed. Inspect the private directory; never retry over a file.\n")
    print("first-policy-imported", args.policy_sha256)


if __name__ == "__main__":
    main()
