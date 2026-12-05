#!/usr/bin/env python3
"""Enroll a new empty directory once, as the service UID, without copying secrets."""
import fcntl
import hashlib
import os
import re
import secrets
import stat
import sys

NAME = ".happy-google-journal-v1"


def enroll(path, app, folder):
    if (not os.path.isabs(path) or path.startswith("//") or path != os.path.realpath(path)
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,200}\.apps\.googleusercontent\.com", app)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", folder) or folder == "root"
            or os.geteuid() != 10001):
        raise ValueError
    with os.scandir(path) as entries:
        if next(entries, None) is not None:
            raise ValueError
    d = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(d, fcntl.LOCK_EX | fcntl.LOCK_NB)
        dst = os.fstat(d)
        if (not os.path.samestat(os.lstat(path), dst)
                or stat.S_IMODE(dst.st_mode) != 0o700 or dst.st_uid != 10001
                or os.listdir(d)):
            raise ValueError
        seed = secrets.token_hex(32)
        f = os.open(NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400, dir_fd=d)
        try:
            if os.write(f, seed.encode("ascii")) != 64:
                raise ValueError
            os.fsync(f)
            mark = os.fstat(f)
            if mark.st_dev != dst.st_dev or mark.st_nlink != 1 or stat.S_IMODE(mark.st_mode) != 0o400:
                raise ValueError
        finally:
            os.close(f)
        os.fsync(d)
        payload = "\0".join(("happy-google-journal-v1", str(dst.st_dev), str(dst.st_ino),
                             str(mark.st_ino), seed, app, folder))
        return hashlib.sha256(payload.encode("ascii")).hexdigest()
    finally:
        os.close(d)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 4:
            raise ValueError
        print(enroll(*sys.argv[1:]))
    except (OSError, ValueError):
        print("Google journal enrollment refused. Use a new private 0700 directory owned by UID 10001; never re-enroll as recovery.", file=sys.stderr)
        sys.exit(1)
