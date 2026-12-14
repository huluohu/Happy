#!/usr/bin/env python3
"""Read-only path custody check by default; explicit setup subcommands never start Happy."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
import re
import stat
import struct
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


def check_status_credentials(path, uid, gid, groups):
    limit = 32 << 10
    with open(path, "rb") as status:
        raw = status.read(limit + 1)
    need(len(raw) <= limit, "oversized Linux credential status")
    zero = b"0000000000000000"
    expected = {
        b"Uid": [str(uid).encode()] * 4,
        b"Gid": [str(gid).encode()] * 4,
        b"Groups": [str(group).encode() for group in groups],
        **dict.fromkeys((b"CapInh", b"CapPrm", b"CapEff", b"CapAmb"), [zero]),
    }
    seen = set()
    for line in raw.splitlines():
        key, sep, value = line.partition(b":")
        if sep and key in expected:
            need(key not in seen and value.split() == expected[key],
                 "unexpected Linux credential status")
            seen.add(key)
    need(seen == expected.keys(), "missing Linux credential status")


def actor():
    need(sys.platform == "linux", "Linux host-side preflight required")
    uid, gid = os.geteuid(), os.getegid()
    groups = os.getgroups()
    need(uid > 0 and gid > 0 and os.getresuid() == (uid,) * 3
         and os.getresgid() == (gid,) * 3 and set(groups) <= {gid},
         "expected exact non-root process credentials")
    # The fourth UID/GID columns govern filesystem access. Compare both
    # tasks with the same observed supplementary groups and reject capabilities
    # that can be used or made effective. CapBnd alone grants none.
    check_status_credentials("/proc/self/status", uid, gid, groups)
    check_status_credentials("/proc/thread-self/status", uid, gid, groups)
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


ELF_MAX_BYTES = 128 << 20
ELF_MACHINE = {"x86_64": 62, "aarch64": 183}


ELF_PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
ELF_MAX_PROGRAM_HEADERS = 128


def check_loadable_entry(stream, header, size):
    entry, table_offset = struct.unpack_from("<QQ", header, 24)
    item_size, count = struct.unpack_from("<HH", header, 54)
    need(item_size == ELF_PROGRAM_HEADER.size and 1 <= count <= ELF_MAX_PROGRAM_HEADERS
         and table_offset >= len(header) and table_offset <= size - item_size * count,
         "invalid ELF program header table")
    wanted = item_size * count
    table = (stream[table_offset:table_offset + wanted] if isinstance(stream, bytes)
             else os.pread(stream.fileno(), wanted, table_offset))
    need(len(table) == wanted, "truncated ELF program header table")
    executable = False
    for segment, flags, offset, vaddr, _, file_size, memory_size, align in ELF_PROGRAM_HEADER.iter_unpack(table):
        if segment != 1:  # PT_LOAD
            continue
        need(file_size <= memory_size and offset <= size - file_size
             and vaddr <= (1 << 64) - memory_size, "invalid ELF load segment")
        need(align in (0, 1) or (align & (align - 1) == 0 and vaddr % align == offset % align),
             "invalid ELF load alignment")
        # 4 KiB is the supported architectures' minimum, not a target page-size claim.
        need(not file_size or vaddr % 4096 == offset % 4096, "invalid ELF load page offset")
        if flags & 1 and vaddr <= entry < vaddr + file_size:  # PF_X
            executable = True
    need(executable, "ELF entry is not backed by an executable load segment")


def payload_input(args):
    digest, size, arch = args.payload_sha256, args.payload_size, args.payload_arch
    if digest is size is arch is None:
        return None
    need(digest is not None and re.fullmatch("[a-f0-9]{64}", digest)
         and type(size) is int and 64 <= size <= ELF_MAX_BYTES and arch in ELF_MACHINE,
         "expected complete independent payload SHA-256, size and architecture")
    return digest, size, arch


def held_payload(stack, target_fd, uid, gid, edges, payload, *, require_exec=False):
    digest, size, arch = payload
    directory = os.open("bin", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=target_fd)
    stack.callback(os.close, directory)
    info = os.fstat(directory)
    need((info.st_uid, info.st_gid) in {(uid, gid), (0, 0)}
         and stat.S_IMODE(info.st_mode) in {0o700, 0o755}, "unsafe payload parent")
    edges.append((target_fd, "bin", directory, stamp(info)))
    file_fd = os.open("happy", os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    stack.callback(os.close, file_fd)
    info = os.fstat(file_fd)
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size
         and (info.st_uid, info.st_gid) in {(uid, gid), (0, 0)}
         and stat.S_IMODE(info.st_mode) in {0o500, 0o555, 0o700, 0o755},
         "unsafe or unexpected payload file")
    original = stamp(info)
    edges.append((directory, "happy", file_fd, original))
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    hasher = hashlib.sha256()
    with os.fdopen(os.open(f"/proc/self/fd/{file_fd}", flags), "rb") as stream:
        need(stamp(os.fstat(stream.fileno())) == original, "payload descriptor changed before read")
        header = stream.read(64)
        need(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01" and
             struct.unpack_from("<HHI", header, 16) in {(2, ELF_MACHINE[arch], 1), (3, ELF_MACHINE[arch], 1)}
             and struct.unpack_from("<H", header, 52)[0] == 64, "unexpected ELF payload architecture")
        check_loadable_entry(stream, header, size)
        hasher.update(header)
        remaining = size - len(header)
        while remaining:
            chunk = stream.read(min(remaining, 256 << 10))
            need(bool(chunk), "payload truncated during read")
            hasher.update(chunk)
            remaining -= len(chunk)
        need(not stream.read(1) and stamp(os.fstat(stream.fileno())) == original
             and hasher.hexdigest() == digest, "payload differs from reviewed bytes")
        if require_exec:
            # The executable can be its own mount. Check the descriptor we
            # hashed, not its parent or the data and configuration volumes.
            need(not os.fstatvfs(stream.fileno()).f_flag & os.ST_NOEXEC,
                 "Happy executable is on a noexec mount")
    return {"member":"bin/happy", "sha256":digest, "bytes":size, "architecture":arch}


def fd_mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        raw = info.read(8193)
    need(len(raw) <= 8192, "unqualified role mount identity")
    ids = re.findall(rb"^mnt_id:[ \t]*([1-9][0-9]{0,19})$", raw, re.MULTILINE)
    need(len(ids) == 1, "unqualified role mount identity")
    return ids[0]


def mount_parts(raw):
    escapes = {b"040": b" ", b"011": b"\t", b"012": b"\n", b"134": b"\\"}
    need(re.fullmatch(rb"(?:[^\\]|\\(?:040|011|012|134))+", raw) is not None,
         "invalid kernel mount path")
    path = os.fsdecode(re.sub(rb"\\(040|011|012|134)", lambda m: escapes[m[1]], raw))
    return () if path == "/" else components(path)


def backing_coordinates(raw, roles):
    # Each input is (canonical path components, held fd mount ID, held st_dev).
    need(0 < len(raw) <= 2 << 20 and raw.endswith(b"\n"), "unqualified mount roster")
    rows = raw.splitlines()
    need(len(rows) <= 8192, "unqualified mount roster")
    expected = {mount for _, mount, _ in roles}
    selected = {}
    for line in rows:
        parts = line.split()
        if not parts or parts[0] not in expected:
            continue
        need(len(parts) >= 10 and parts.count(b"-") == 1 and parts.index(b"-") >= 6
             and len(parts) == parts.index(b"-") + 4
             and parts[0] not in selected and re.fullmatch(rb"[0-9]+:[0-9]+", parts[2]),
             "unqualified role mount row")
        selected[parts[0]] = (parts[2], mount_parts(parts[3]), mount_parts(parts[4]))
    result = []
    for path, mount, dev in roles:
        need(mount in selected, "unqualified role mount row")
        major_minor, backing, at = selected[mount]
        need(path[:len(at)] == at and major_minor == f"{os.major(dev)}:{os.minor(dev)}".encode(),
             "role does not match held mount coordinates")
        coordinate = backing + path[len(at):]
        need(not any(dev == other_dev and
                     (coordinate[:len(other)] == other or other[:len(coordinate)] == coordinate)
                     for _, other_dev, other in result), "overlapping backing role paths")
        result.append((mount, dev, coordinate))
    return tuple(result)


def held_backing(roles):
    with open("/proc/self/mountinfo", "rb") as info:
        raw = info.read((2 << 20) + 1)
    return backing_coordinates(raw, [(parts, fd_mount_id(fd), os.fstat(fd).st_dev)
                                    for parts, fd in roles])


def read_review(review_path, digest, uid, gid, stack, edges):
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
    return raw


def run(review_path, digest, env, payload=None):
    return _check(review_path, digest, env, payload, None)


def check_preview(raw, env, payload, *, require_exec=False):
    """Check unstored draft inputs; never substitute for run() at launch."""
    return _check(None, hashlib.sha256(raw).hexdigest(), env, payload, raw, require_exec=require_exec)


def _check(review_path, digest, env, payload, draft, *, require_exec=False):
    need(re.fullmatch("[a-f0-9]{64}", digest), "expected independent review SHA-256")
    uid, gid = actor()
    with ExitStack() as stack:
        edges = []
        if draft is None:
            raw = read_review(review_path, digest, uid, gid, stack, edges)
        else:
            need(review_path is None and isinstance(draft, bytes) and 0 < len(draft) <= LIMIT
                 and hashlib.sha256(draft).hexdigest() == digest, "invalid review preview")
            raw = draft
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
        held_roles = []
        target_fd = None
        for role, parts in names.items():
            fd = held_path(stack, parts, uid, edges)
            st = os.fstat(fd)
            identity = (st.st_dev, st.st_ino)
            need(identity == (roots[role]["dev"], roots[role]["ino"]) and identity not in identities,
                 "missing, changed or aliased role identity")
            identities.add(identity)
            held_roles.append((parts, fd))
            mode = stat.S_IMODE(st.st_mode)
            if role == "target":
                target_fd = fd
                need((st.st_uid, st.st_gid, mode) in {(uid, gid, 0o700), (uid, gid, 0o755), (0, 0, 0o755)},
                     "unsafe target ownership or mode")
            else:
                need((st.st_uid, st.st_gid, mode) == (uid, gid, 0o700), "unsafe private role ownership or mode")
        backing = held_backing(held_roles)
        payload_receipt = (held_payload(stack, target_fd, uid, gid, edges, payload, require_exec=require_exec)
                           if payload else None)
        unchanged(edges)
        need(held_backing(held_roles) == backing, "backing role paths changed during admission")
        need(actor() == (uid, gid), "process custody changed")
    result = {"status":"path-input-custody-only", "managerIdentityVerified":False,
              "mountsVerified":False, "installationAuthorized":False}
    if payload_receipt is not None:
        result["payload"] = payload_receipt
    return result


class StoreOnce(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} must not be repeated")
        setattr(namespace, self.dest, value)


def main():
    if sys.argv[1:2] == ["setup"]:
        from pathlib import Path
        import runpy
        command = runpy.run_path(str(Path(__file__).with_name("configure-launch.py")))
        return command["cli"](sys.argv[2:])
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                epilog="Private configuration: installer-input-preflight.py setup --help")
    p.add_argument("--review", action=StoreOnce, required=True)
    p.add_argument("--review-sha256", action=StoreOnce, required=True)
    p.add_argument("--payload-sha256", action=StoreOnce, help="independently reviewed installed bin/happy SHA-256")
    p.add_argument("--payload-size", action=StoreOnce, type=int, help="independently reviewed installed bin/happy bytes")
    p.add_argument("--payload-arch", action=StoreOnce, choices=sorted(ELF_MACHINE), help="independently reviewed ELF architecture")
    args = p.parse_args()
    try:
        print(json.dumps(run(args.review, args.review_sha256, os.environ, payload_input(args)), sort_keys=True))
    except (OSError, ValueError, RecursionError) as error:
        p.exit(1, "fnOS preflight refused: " + str(error) + "\n")


if __name__ == "__main__":
    main()
