#!/usr/bin/env python3
"""Copy only an owner-approved plaintext DSM V2 backup to another private vault.

The owner must first independently verify encryption, physical separation and
custody. Device, inode and Linux mount ID do not establish any of these.
Use a reviewed source checkout as the stopped package user. No live roots,
installation, authorization, checkpoint transfer or automatic recovery.
"""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys

HERE = Path(__file__).resolve().parent
READER = HERE.parent/"packaging/native/synology/backup-pair.py"
NAMES = ("receipt.json", "app.tar", "media.tar")
PENDING, FINAL = ".cold-v2.incomplete", "cold-v2"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


def need(value):
    if not value:
        raise ValueError("cold pair not confirmed")


def mount(fd):
    value, = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
              if line.startswith("mnt_id:")]
    return value


def identity(info):
    return f"{info.st_dev}:{info.st_ino}"


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def retain(args):
    need(args.confirm == "owner-approved-encrypted-vault-v2")
    pair, dest = Path(args.pair), Path(args.vault)
    for path, raw in ((pair, args.pair), (dest, args.vault)):
        need(str(path) == raw and path.is_absolute() and path.name and path.resolve(strict=True) == path)
    need(hashlib.sha256(READER.read_bytes()).hexdigest() == args.tool_sha256)
    reader = runpy.run_path(str(READER))
    reader["require_candidate_path"](dest)
    cold = argparse.Namespace(mode="verify-cold-v2", output=[args.pair], parent_id=[args.parent_id],
                              registration_sha256=[args.registration_sha256], binary_sha256=[args.binary_sha256],
                              receipt_sha256=[args.receipt_sha256], tool_sha256=[args.tool_sha256],
                              lifecycle_sha256=[])
    # Bind the verified set before acquiring our own locks; no pathname reopen for copying.
    source = {p: stamp(p.lstat()) for p in (pair.parent, pair, *(pair/n for n in NAMES))}
    need(reader["verify_cold"](cold) == args.receipt_sha256)
    with ExitStack() as stack:
        def hold(fd):
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd

        base = hold(os.open(pair.parent, DIR))
        folder = hold(os.open(pair.name, DIR, dir_fd=base))
        held = {pair.parent: base, pair: folder}
        for name in NAMES:
            held[pair/name] = hold(os.open(name, FILE, dir_fd=folder))

        def stable():
            need(pair.resolve(strict=True) == pair and set(os.listdir(folder)) == set(NAMES))
            for path, fd in held.items():
                need(stamp(path.lstat()) == source[path] == stamp(os.fstat(fd))
                     and mount(fd) == mount(base))

        stable()
        raw = os.read(held[pair/"receipt.json"], (24 << 10)+1)
        need(hashlib.sha256(raw).hexdigest() == args.receipt_sha256)
        record = json.loads(raw)
        hashes = {"receipt.json": args.receipt_sha256, "app.tar": record["archives"]["app"],
                  "media.tar": record["archives"]["media"]}
        with os.fdopen(os.dup(held[pair/"app.tar"]), "rb") as app:
            registration = reader["verify_stream"](app, "app", record["members"]["app"],
                                                   hashes["app.tar"], args.registration_sha256)
        root = json.loads(registration)["mediaRoot"]
        old = Path(root)
        need(old.is_absolute() and old.anchor == "/" and old.name and ".." not in old.parts and str(old) == root)
        for other in (pair.parent, old, HERE, READER.parent):
            need(dest != other and dest not in other.parents and other not in dest.parents)

        vault = hold(os.open(dest, DIR))
        parent = os.fstat(vault)
        mount_id = mount(vault)
        need(parent.st_dev != os.fstat(base).st_dev and not os.fstatvfs(vault).f_flag & os.ST_RDONLY
             and identity(parent)+":"+mount_id == args.vault_id)

        def check(names):
            stable()
            need(dest.resolve(strict=True) == dest and set(os.listdir(vault)) == names)
            with ExitStack() as temporary:
                current = os.open(dest, DIR)
                temporary.callback(os.close, current)
                info = os.fstat(current)
                need(os.path.samestat(parent, info) and mount(current) == mount_id
                     and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)

        check(set())
        os.mkdir(PENDING, 0o700, dir_fd=vault)
        child = hold(os.open(PENDING, DIR, dir_fd=vault))
        child_info = os.fstat(child)
        need(mount(child) == mount_id and stat.S_IMODE(child_info.st_mode) == 0o700
             and child_info.st_uid == os.getuid() and not os.listdir(child))
        copies = {}

        def checked(name):
            check({name})
            current = os.open(name, DIR, dir_fd=vault)
            try:
                info = os.fstat(current)
                need(os.path.samestat(child_info, info) and mount(current) == mount_id
                     and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
                     and set(os.listdir(child)) == set(copies))
            finally:
                os.close(current)
            for entry, (fd, pin) in copies.items():
                current = os.open(entry, FILE, dir_fd=child)
                try:
                    need(mount(current) == mount_id and stamp(os.fstat(current)) == pin == stamp(os.fstat(fd)))
                finally:
                    os.close(current)

        for name in NAMES:
            checked(PENDING)
            src = held[pair/name]
            os.lseek(src, 0, os.SEEK_SET)
            out = hold(os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=child))
            need(mount(out) == mount_id)
            left = os.fstat(src).st_size
            while left:
                block = os.read(src, min(left, 1 << 20))
                need(block)
                # A positive short write advances this same file; never
                # replay its prefix or reopen a partial vault on failure.
                tail = memoryview(block)
                while tail:
                    count = os.write(out, tail)
                    need(0 < count <= len(tail))
                    tail = tail[count:]
                left -= len(block)
            os.fsync(out)
            info = os.fstat(out)
            need(info.st_uid == os.getuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                 and info.st_size == os.fstat(src).st_size)
            copies[name] = out, stamp(info)
            os.lseek(out, 0, os.SEEK_SET)
            digest = hashlib.sha256()
            left = info.st_size
            while left:
                block = os.read(out, min(left, 1 << 20))
                need(block)
                digest.update(block)
                left -= len(block)
            need(digest.hexdigest() == hashes[name])
        os.fsync(child)
        checked(PENDING)
        reader["publish"](vault, Path(f"/proc/self/fd/{vault}")/PENDING, FINAL)
        checked(FINAL)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("pair", "parent-id", "registration-sha256", "tool-sha256", "binary-sha256", "receipt-sha256",
                "vault", "vault-id", "confirm"):
        parser.add_argument("--"+key, action="append", required=True)
    args = parser.parse_args()
    try:
        for key, values in vars(args).items():
            need(len(values) == 1 and values[0])
            setattr(args, key, values[0])
        retain(args)
    except (ValueError, KeyError, TypeError, OSError, RecursionError, RuntimeError):
        parser.exit(1, "Copy unconfirmed; keep both vaults private, preserve all files and do not retry in place.\n")
    print("retained-cold-v2", args.receipt_sha256)


if __name__ == "__main__":
    main()
