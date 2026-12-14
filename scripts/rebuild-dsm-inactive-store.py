#!/usr/bin/env python3
"""Rebuild only a lost inactive DSM V2 store in a fresh approved private directory.

Use an independently reviewed checkout and the original journal and archive
pins as the stopped package account. This neither recovers a live disk nor
establishes owner identity, encryption, physical origin or launch authority.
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

HERE = Path(__file__).resolve().parent
READER = HERE.parent/"packaging/native/synology/backup-pair.py"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
PENDING, FINAL = ".happy-store.incomplete", "happy-store.inactive"
LOG = "inactive-v2.json"


def need(condition):
    if not condition:
        raise ValueError("rebuild refused")


def mount(fd):
    value, = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
              if line.startswith("mnt_id:")]
    return value


def base(fd):
    return Path(f"/proc/self/fd/{fd}")


def identity(st):
    return [st.st_dev, st.st_ino]


def key(st):
    return f"{st.st_dev}:{st.st_ino}"


def rebuild(args):
    need(args.confirm == "owner-approved-encrypted-inactive-store-only")
    need(hashlib.sha256(READER.read_bytes()).hexdigest() == args.tool_sha256)
    reader = runpy.run_path(str(READER))
    sha, canonical, stamp = (reader[n] for n in ("sha", "canonical", "stamp"))
    pair, app, log, lost, dest = map(Path, (args.pair, args.app, args.journal, args.lost_store, args.new_store))
    for p, raw in ((pair, args.pair), (app, args.app), (log, args.journal),
                   (lost, args.lost_store), (dest, args.new_store)):
        need(p.name and str(p) == raw)
        if p != pair:
            reader["require_candidate_path"](p)
    cold = argparse.Namespace(mode="verify-cold-v2", output=[args.pair], parent_id=[args.parent_id],
                              registration_sha256=[args.registration_sha256], binary_sha256=[args.binary_sha256],
                              receipt_sha256=[args.receipt_sha256], tool_sha256=[args.tool_sha256],
                              lifecycle_sha256=[])

    def copy(original, media, entries, stable):
        binding = json.loads(original)
        old = Path(binding["mediaRoot"])
        need(binding["largeMediaProfile"] == "mounted-media-v1" and old.is_absolute()
             and old.anchor == "/" and old.name and ".." not in old.parts and str(old) == binding["mediaRoot"])
        # Never resolve or open either the lost candidate or the registered media path.
        excluded = [pair.parent, old, HERE, READER.parent]
        for p in (lost, app, log, dest):
            for other in excluded:
                need(p != other and p not in other.parents and other not in p.parents)
            excluded.append(p)
        raw = reader["read"](pair, "receipt.json", 24 << 10)
        need(sha(raw) == args.receipt_sha256)
        record = json.loads(raw)
        custody = sha(canonical(dict(tool=args.tool_sha256, parent=args.parent_id,
                                     pairPath=sha(os.fsencode(pair)), logPath=sha(os.fsencode(log)),
                                     pair=identity(pair.lstat()),
                                     files={n: stamp((pair/n).lstat()) for n in ("receipt.json", "app.tar", "media.tar")})))
        stable()
        with ExitStack() as stack:
            def hold(path, parent=None):
                fd = os.open(path, DIR, dir_fd=parent)
                stack.callback(os.close, fd)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                st = os.fstat(fd)
                need(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700)
                if parent is not None:
                    need(mount(fd) == mount(parent) and st.st_dev == os.fstat(parent).st_dev)
                return fd

            held = {}
            for p, approved in ((log, args.journal_id), (app, args.app_id), (dest, args.new_store_id)):
                need(p.resolve(strict=True) == p)
                fd = hold(p)
                st = os.fstat(fd)
                mid = mount(fd)
                need(key(st)+(":"+mid if p == dest else "") == approved)
                held[p] = fd, stamp(st), mid
            j, a, d = (held[p][0] for p in (log, app, dest))
            need(not os.listdir(d) and not os.fstatvfs(d).f_flag & os.ST_RDONLY)
            need(os.listdir(j) == [LOG] and os.listdir(a) == ["happy-app.inactive"])
            child = hold("happy-app.inactive", a)
            app_id = stamp(os.fstat(child))
            need(key(os.fstat(child)) == args.app_child_id)
            data = reader["read"](base(j), LOG, 4096)
            need(sha(data) == args.journal_sha256)
            token = stamp((base(j)/LOG).lstat())
            need(token[0] == os.fstat(j).st_dev)
            prior = json.loads(data)["roles"]["store"]
            need(set(prior) == {"parent", "directory", "files", "path"}
                 and prior["path"] == sha(os.fsencode(lost))
                 and prior["parent"][0] == prior["directory"][0])
            devices = {pair.lstat().st_dev, os.fstat(a).st_dev, os.fstat(d).st_dev}
            need(len(devices) == 3 and prior["parent"][0] not in devices)

            def members(role):
                return {n: (item["size"], item["sha256"]) for n, item in record["members"][role].items()}

            def inventory(fd, roster):
                paths = {reader["inactive_name"](n) for n in roster}
                need(set(os.listdir(fd)) == paths)
                result = {n: stamp((base(fd)/n).lstat()) for n in paths}
                need(all(s[0] == os.fstat(fd).st_dev for s in result.values()))
                return result

            files = inventory(child, members("app"))
            survivor = dict(parent=identity(os.fstat(a)), directory=identity(os.fstat(child)),
                            path=sha(os.fsencode(app)), files=sha(canonical(files)))
            need(data == canonical(dict(format="happy-dsm-inactive-checkpoint-v1", receipt=args.receipt_sha256,
                                        custody=custody, journal=identity(os.fstat(j)), entry=token[:2],
                                        roles=dict(app=survivor, store=prior))))
            need(reader["archive"](pair, "app", base(child), members("app"), False,
                                   inactive=True) == record["archives"]["app"])

            def check():
                stable()
                for p, (fd, before, mid) in held.items():
                    now = p.lstat()
                    need(p.resolve(strict=True) == p and stamp(now) == stamp(os.fstat(fd))
                         and (stamp(now) == before if p != dest else stamp(now)[:2] == before[:2])
                         and stat.S_IMODE(now.st_mode) == 0o700 and now.st_uid == os.getuid())
                    path_fd = os.open(p, DIR)
                    try:
                        need(mount(path_fd) == mid and stamp(os.fstat(path_fd)) == stamp(os.fstat(fd)))
                    finally:
                        os.close(path_fd)
                need(os.listdir(j) == [LOG] and stamp((base(j)/LOG).lstat()) == token
                     and reader["read"](base(j), LOG, 4096) == data)
                need(os.listdir(a) == ["happy-app.inactive"]
                     and stamp((app/"happy-app.inactive").lstat()) == stamp(os.fstat(child)) == app_id
                     and inventory(child, members("app")) == files)

            check()
            need(not os.listdir(d))
            os.mkdir(PENDING, 0o700, dir_fd=d)
            out = hold(PENDING, d)
            need(not os.listdir(out))
            out_id = identity(os.fstat(out))

            def regular(*_):
                check()
                return os.fdopen(os.dup(media.fileno()), "rb")

            written = reader["materialize"](pair, "store", None, members("media"), out, {"regular": regular})
            os.fsync(d)

            def bound(name):
                check()
                need(os.listdir(d) == [name] and identity((base(d)/name).lstat()) == identity(os.fstat(out)) == out_id
                     and os.fstat(out).st_uid == os.getuid() and stat.S_IMODE(os.fstat(out).st_mode) == 0o700)
                need(inventory(out, entries) == written)

            def verify(name):
                bound(name)
                need(reader["archive"](
                    pair, "media", base(out), members("media"), False, inactive=True) == record["archives"]["media"])
                bound(name)

            verify(PENDING)
            reader["publish"](d, base(d)/PENDING, FINAL)
            verify(FINAL)
            return key(os.fstat(out))

    return reader["verify_cold"](cold, export_media=copy)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key_name in ("pair", "parent-id", "registration-sha256", "tool-sha256", "binary-sha256", "receipt-sha256",
                     "journal", "journal-id", "journal-sha256", "app", "app-id", "app-child-id",
                     "lost-store", "new-store", "new-store-id", "confirm"):
        parser.add_argument("--"+key_name, action="append", required=True)
    args = parser.parse_args()
    try:
        for name, values in vars(args).items():
            need(len(values) == 1 and values[0])
            setattr(args, name, values[0])
        result = rebuild(args)
    except (ValueError, KeyError, TypeError, IndexError, OSError, RecursionError, RuntimeError):
        parser.exit(1, "Store rebuild unconfirmed. Preserve all copies; do not retry in place or activate.\n")
    print("rebuilt-inactive-store-only", result)


if __name__ == "__main__":
    main()
