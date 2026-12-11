#!/usr/bin/env python3
"""Read-only Linux host/post-stage path custody check, not fnOS identity verification."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
import re
import stat
import sys

FORMAT = "happy-fnos-installer-path-input-v1"
LIMIT = 8192
ROLES = {"target": "TRIM_APPDEST", "app": "TRIM_PKGVAR", "etc": "TRIM_PKGETC", "files": None}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs), "duplicate review key")
    return obj


def components(path):
    need(isinstance(path, str) and 1 < len(path) <= 4096 and path.startswith("/")
         and not any(ord(c) < 32 or ord(c) == 127 or c == ":" for c in path),
         "invalid role or review path")
    result = path[1:].split("/")
    need(all(p not in ("", ".", "..") and len(os.fsencode(p)) <= 255 for p in result),
         "noncanonical role or review path")
    return tuple(result)


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def actor():
    need(sys.platform == "linux", "Linux host-side preflight required")
    uid, gid = os.geteuid(), os.getegid()
    need(uid > 0 and gid > 0 and os.getresuid() == (uid,) * 3
         and os.getresgid() == (gid,) * 3 and set(os.getgroups()) <= {gid},
         "expected exact non-root process credentials")
    return uid, gid


def held_path(stack, parts, uid, edges, *, regular=False):
    common = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    parent = os.open("/", common | os.O_DIRECTORY)
    stack.callback(os.close, parent)
    for i, part in enumerate(parts):
        before = os.fstat(parent)
        mode = stat.S_IMODE(before.st_mode)
        # Root-owned sticky parents such as /tmp are usable, but the selected
        # child must still be owned and path identity is checked at handoff.
        need(stat.S_ISDIR(before.st_mode) and before.st_uid in (0, uid)
             and (not mode & 0o022 or (before.st_uid == 0 and mode & 0o1000)),
             "unsafe path ancestor ownership or permissions")
        # Inspect the review leaf as a path handle before any data open.
        flags = (os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
                 if regular and i == len(parts)-1 else common | os.O_DIRECTORY)
        child = os.open(part, flags, dir_fd=parent)
        stack.callback(os.close, child)
        st = os.fstat(child)
        edges.append((parent,part,child,stamp(st)))
        parent = child
    return parent


def unchanged(edges):
    for parent, name, child, original in edges:
        need(stamp(os.fstat(child)) == original
             and stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == original,
             "path identity or shape changed during admission")


def run(review_path, digest, env):
    need(re.fullmatch("[a-f0-9]{64}", digest), "expected independent review SHA-256")
    uid, gid = actor()
    with ExitStack() as stack:
        edges = []
        fd = held_path(stack, components(review_path), uid, edges, regular=True)
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == uid and st.st_gid == gid
             and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and 0 < st.st_size <= LIMIT,
             "unsafe review file")
        # The only followed link is the kernel link to our own held, known
        # regular descriptor. Do not reopen the user-supplied name.
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(f"/proc/self/fd/{fd}", flags), "rb") as file:
            need(stamp(os.fstat(file.fileno())) == stamp(st), "review descriptor reopened a different object")
            raw = file.read(LIMIT + 1)
            need(stamp(os.fstat(file.fileno())) == stamp(st), "review descriptor changed during read")
        need(len(raw) == st.st_size and hashlib.sha256(raw).hexdigest() == digest,
             "review input differs from approved bytes")
        review = json.loads(raw, object_pairs_hook=unique)
        # TRIM labels are a caller-approved projection, not an authenticated
        # manager assertion or a platform account lookup.
        need(isinstance(review, dict) and set(review) == {"format","appname","uid","gid","roots"}
             and review["format"] == FORMAT and review["appname"] == env.get("TRIM_APPNAME") == "Happy"
             and type(review["uid"]) is int and type(review["gid"]) is int
             and (review["uid"], review["gid"]) == (uid, gid)
             and env.get("TRIM_UID") == env.get("TRIM_RUN_UID") == str(uid)
             and env.get("TRIM_GID") == env.get("TRIM_RUN_GID") == str(gid),
             "review, package and executing identities differ")
        roots = review["roots"]
        need(isinstance(roots, dict) and set(roots) == ROLES.keys(), "invalid role roster")
        names = {}
        for role, variable in ROLES.items():
            item = roots[role]
            need(isinstance(item, dict) and set(item) == {"path","dev","ino"}
                 and type(item["dev"]) is int and type(item["ino"]) is int and item["ino"] > 0,
                 "invalid pinned role identity")
            path = item["path"]
            names[role] = components(path)
            if variable:
                need(env.get(variable) == path, "manager path role differs from review")
            else:
                grant = env.get("TRIM_DATA_ACCESSIBLE_PATHS", "")
                need(len(grant) <= 4096 and grant.split(":").count(path) == 1,
                     "reviewed user path not uniquely present in designated authorization")
        pairs = list(names.values())
        for i, a in enumerate(pairs):
            need(not any(a[:len(b)] == b or b[:len(a)] == a for b in pairs[:i]), "overlapping path roles")
        identities = set()
        for role, parts in names.items():
            fd = held_path(stack, parts, uid, edges)
            st = os.fstat(fd)
            identity = (st.st_dev, st.st_ino)
            need(identity == (roots[role]["dev"], roots[role]["ino"]) and identity not in identities,
                 "missing, changed or aliased role identity")
            identities.add(identity)
            mode = stat.S_IMODE(st.st_mode)
            if role == "target":
                need((st.st_uid, st.st_gid, mode) in {(uid, gid, 0o700), (uid, gid, 0o755), (0, 0, 0o755)},
                     "unsafe target ownership or mode")
            else:
                need((st.st_uid, st.st_gid, mode) == (uid, gid, 0o700), "unsafe private role ownership or mode")
        unchanged(edges)
        need(actor() == (uid, gid), "process custody changed")
    return {"status":"path-input-custody-only", "managerIdentityVerified":False,
            "mountsVerified":False, "installationAuthorized":False}


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--review", required=True)
    p.add_argument("--review-sha256", required=True)
    args = p.parse_args()
    try:
        print(json.dumps(run(args.review, args.review_sha256, os.environ), sort_keys=True))
    except (OSError, ValueError, RecursionError) as error:
        p.exit(1, "fnOS preflight refused: " + str(error) + "\n")


if __name__ == "__main__":
    main()
