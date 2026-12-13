#!/usr/bin/env python3
"""Private stopped DSM pair: create or compare with the same stopped sources.

For the installed tool, independently verify both scripts before execution.
Supply --tool-sha256 PIN --lifecycle-sha256 PIN without SYNOPKG_* variables
as the existing Happy user. Use an encrypted private 0700 backup parent
on a separate filesystem; parent IDs are decimal DEV:INO. App state and
TLS keys are confidential. Retain receipt pins independently.
For create, compare, restore-preflight and prepare-restore see README.md.
V1 inactive preparation requires both original healthy disks and is not
disaster recovery. No inactive copy authorizes a launch.
Use create-v2 instead of create for independent offline integrity checks.
With both original sources still present, compare-v2 takes the installed
compare arguments and verifies the V2 pair against the stopped installation.
seal-upgrade-v2 and compare-upgrade-v2 add --prior-binary-sha256 and
--next-binary-sha256 to compare-v2. Withdraw manual launch first and
retain the pre-change digest independently for --upgrade-sha256 on the
second command. This read-only check does not authorize a version change.
verify-cold-v2 uses compare arguments with an independently approved retained
copy of the tool and --tool-sha256 only (no --lifecycle-sha256).
To recheck both final inactive copies byte-for-byte without a journal, add
--candidate-app DIR --candidate-app-id DEV:INO --candidate-store DIR
--candidate-store-id DEV:INO to verify-cold-v2. Supply both original private
parent directories and independently retained IDs. This does not run Happy
or verify the catalog, ownership authority, upgrade suitability or readiness.
prepare-cold-v2 adds both candidate paths and IDs to verify-cold-v2 and
requires --confirm prepare-inactive-cold-v2. No live directory is switched.
For original V1 pairs only, prepare-cold-v1 uses the same independent pins and
destinations with --confirm prepare-inactive-cold-v1. It cannot resume, issue
V2 evidence, authorize a replacement, restore or activate.
For resumable publication, stage-cold-v2 then finish-inactive-v2 each
require --journal-dir DIR --journal-id DEV:INO. Finish additionally
requires the separately retained --journal-sha256 PIN.
stage-cold-v2 --emit-pending-review prints a pending token to stderr.
--emit-final-review instead prints both tokens before publication. Retain
separately. For finish-staged-checkpoint-v2 omit emit flags and confirm
--confirm publish-checkpoint-only. For pending only use --pending-id DEV:INO
--pending-review-sha256 PIN. For a lost reply after publication use only
--final-review-sha256 PIN from final-review-v1. Neither moves candidates.
inspect-inactive-v2 uses the finish arguments except --confirm. It only
reports which inactive names exist, not durability or activation.
To return only these offline copies to staged names, use return-inactive-v2
with finish inputs and --confirm return-inactive-to-staged-only. Keep the
same tool, paths, checkpoint and independent pins. Inspect after interruption.
Neither direction activates data. A past finish digest is not current status.
verify-inactive-v1 and verify-inactive-v2 take the corresponding prepare-cold
inputs without --confirm. Also supply --catalog-product /private/release/happy
--catalog-product-id DEV:INO for the original approved product on independent
read-only native media with fs-verity already enforced. For verify-inactive-v2
only, optionally add --next-catalog-product PATH DEV:INO SHA256 for another
independently approved Happy release on equivalent media. Both catalog readers
receive the same binding and index, never application state or filesystem paths.
This does not migrate data, transfer authority, approve an upgrade or restore.
"""
import argparse
from contextlib import ExitStack
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile

def need(value):
    if not value:
        raise ValueError("DSM backup refused")


MAINTENANCE = Path("share/happy/maintenance")

REG = "file-folders-enrolled-v1.json"
LOCK = "state.json.lock"
MARKER = "state.json.identity-required"
APP = {"state.json": 8 << 20, MARKER: 128, REG: 4096, "password-policy.json": 2 << 20,
       "management-tls.json": 2 << 20, "management-ca.pem": 1 << 20}
INDEX = "index.json"
STORE = "private-files-v1"
HEX = r"[0-9a-f]{64}"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(st):
    return st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode() + b"\n"


def read(root, name, limit):
    old = (root/name).lstat()
    need(stat.S_ISREG(old.st_mode) and old.st_uid == os.getuid() and old.st_nlink == 1
         and old.st_mode & 0o7777 == 0o600 and old.st_size <= limit)
    with os.fdopen(os.open(root/name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        need(stamp(old) == stamp(os.fstat(stream.fileno())))
        data = stream.read(old.st_size+1)
        need(len(data) == old.st_size and stamp(old) == stamp((root/name).lstat()))
        return data


def command(exe, *args, data=b""):
    fd = exe.fileno()
    result = subprocess.run([f"/proc/self/fd/{fd}", *args], pass_fds=(fd,), input=data,
                            capture_output=True, cwd="/", timeout=20, check=True,
                            env={"LANG": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
    need(not result.stderr)
    return result.stdout


def catalog(exe, registration, index):
    binding = {k: registration[k] for k in ("store", "owner", "epoch", "largeMediaProfile")}
    need(binding["largeMediaProfile"] == "mounted-media-v1")
    raw = json.dumps(binding, separators=(",", ":")).encode()
    response = command(exe, "folders-cold-catalog-check", data=len(raw).to_bytes(4, "big")+raw+index)
    doc = json.loads(response)
    need(type(doc) is dict and set(doc) == {"version", "blobs"} and type(doc["version"]) is int
         and doc["version"] == 1 and type(doc["blobs"]) is list and len(doc["blobs"]) <= 64
         and response == json.dumps(doc, separators=(",", ":")).encode()+b"\n")
    entries = {INDEX: (len(index), sha(index))}
    for row in doc["blobs"]:
        need(type(row) is dict and set(row) == {"id", "bytes", "sha256"}
             and re.fullmatch("b-[0-9a-f]{32}", row["id"]) and row["id"] not in entries
             and type(row["bytes"]) is int and 0 <= row["bytes"] <= 32 << 20
             and re.fullmatch(HEX, row["sha256"]))
        entries[row["id"]] = (row["bytes"], row["sha256"])
    return entries


def inactive_name(name):
    # Keep the authentic identity-required interlock. It refuses fresh
    # initialization in place of a missing state. Never expose the live
    # registration, identity, configuration or catalog under service names.
    return name if name == MARKER else name+".inactive"


def archive(pair, role, root, entries, create, *, inactive=False, inventory=None, capture=None):
    # Encode the same deterministic USTAR stream on compare; never parse or
    # extract an untrusted archive. Compare the whole on-disk file, padding too.
    path = pair/(role+".tar")
    digest = hashlib.sha256()
    prefix = "happy/" if role == "app" else STORE+"/"
    with ExitStack() as stack:
        if create:
            out = stack.enter_context(path.open("xb"))
            if capture is not None:
                capture(path.name, out)

        def emit(data):
            digest.update(data)
            if create:
                need(out.write(data) == len(data))
        for name in sorted(entries):
            limit, expected = entries[name]
            data = read(root, inactive_name(name) if inactive else name, limit)
            if expected is not None:
                need(len(data) == limit and sha(data) == expected)
            else:
                need(data)
            header = tarfile.TarInfo(prefix+name)
            header.mode, header.size = 0o600, len(data)
            if inventory is not None:
                inventory[name] = dict(mode=header.mode, size=len(data), sha256=sha(data))
            emit(header.tobuf(format=tarfile.USTAR_FORMAT))
            emit(data)
            emit(bytes(-len(data) % 512))
            del data
        emit(bytes(1024))
        if create:
            out.flush()
            os.fsync(out.fileno())
    return digest.hexdigest()


V2 = "happy-dsm-stopped-pair-v2"


def verify_stream(stream, role, entries, expected, registration_pin):
    # The manifest only selects strict bounded member IDs. It never supplies
    # a filesystem path. Validate the complete canonical USTAR encoding.
    need(type(entries) is dict)
    if role == "app":
        need(set(entries) == set(APP))
        prefix = "happy/"
    else:
        need(role == "media" and INDEX in entries and 1 <= len(entries) <= 65
             and all(n == INDEX or re.fullmatch(r"b-[0-9a-f]{32}", n) for n in entries))
        prefix = STORE+"/"
    registration = None
    digest = hashlib.sha256()

    def consume(n):
        chunk = stream.read(n)
        need(len(chunk) == n)
        digest.update(chunk)
        return chunk

    for name in sorted(entries):
        item = entries[name]
        limit = APP[name] if role == "app" else (2 << 20 if name == INDEX else 32 << 20)
        need(type(item) is dict and set(item) == {"size", "sha256", "mode"}
             and type(item["size"]) is int and 0 <= item["size"] <= limit
             and (item["size"] or (role == "media" and name != INDEX))
             and type(item["mode"]) is int and item["mode"] == 0o600
             and re.fullmatch(HEX, item["sha256"]))
        info = tarfile.TarInfo(prefix+name)
        info.mode, info.size = item["mode"], item["size"]
        need(consume(512) == info.tobuf(format=tarfile.USTAR_FORMAT))
        member = hashlib.sha256()
        remaining = info.size
        while remaining:
            block = consume(min(1 << 20, remaining))
            if name == REG:
                registration = block  # bounded to 4096 bytes
            member.update(block)
            remaining -= len(block)
        need(member.hexdigest() == item["sha256"])
        if name == REG:
            need(item["sha256"] == registration_pin)
        if name == MARKER:
            need(item["sha256"] == sha(b"happy-identity-required-v1\n"))
        padding = -info.size % 512
        need(consume(padding) == bytes(padding))
    need(consume(1024) == bytes(1024) and not stream.read(1) and digest.hexdigest() == expected)
    return registration


def v1_members(stream, role, expected):
    # V1 authenticated whole USTAR streams rather than individual rows. Read
    # only Happy's fixed headers, never extract or interpret a tar pathname.
    # The inventory is temporary, local to this operation, and never a V2 pin.
    digest = hashlib.sha256()
    entries = {}
    prefix = "happy/" if role == "app" else STORE+"/"
    previous = ""
    while True:
        header = stream.read(512)
        digest.update(header)
        if header == bytes(512):
            need(stream.read(513) == bytes(512))
            digest.update(bytes(512))
            break
        need(len(header) == 512 and len(entries) < (len(APP) if role == "app" else 65))
        label = header[:100].split(b"\x00", 1)[0].decode("ascii")
        name = label.removeprefix(prefix)
        need(label.startswith(prefix) and name > previous
             and (name in APP if role == "app" else name == INDEX or re.fullmatch(r"b-[0-9a-f]{32}", name)))
        previous = name
        need(re.fullmatch(rb"[0-7]{11}", header[124:135]))
        size = int(header[124:135], 8)
        limit = APP[name] if role == "app" else (2 << 20 if name == INDEX else 32 << 20)
        need(size <= limit and (size or (role == "media" and name != INDEX)))
        info = tarfile.TarInfo(prefix+name)
        info.size, info.mode = size, 0o600
        need(header == info.tobuf(format=tarfile.USTAR_FORMAT))
        member = hashlib.sha256()
        remaining = size
        while remaining:
            block = stream.read(min(remaining, 1 << 20))
            need(block)
            digest.update(block)
            member.update(block)
            remaining -= len(block)
        padding = stream.read(-size % 512)
        need(padding == bytes(-size % 512))
        digest.update(padding)
        entries[name] = dict(mode=0o600, size=size, sha256=member.hexdigest())
    need(digest.hexdigest() == expected)
    stream.seek(0)
    return entries


def verify_cold(args, candidates=None, journal=None, *, product=None, export_media=None):
    legacy = args.mode in ("prepare-cold-v1", "verify-inactive-v1")
    need((product is not None) == (args.mode in ("verify-inactive-v1", "verify-inactive-v2")))
    need(not legacy or (candidates is not None and journal is None))
    # Neither the original installation nor its registration path is opened.
    # Trust comes from the independently reviewed tool and retained pins.
    need(not any(k.startswith("SYNOPKG_") for k in os.environ)
         and not args.lifecycle_sha256 and len(args.tool_sha256) == 1)
    actor = pwd.getpwnam("Happy")
    need(os.getuid() == os.geteuid() == actor.pw_uid > 0
         and os.getgid() == os.getegid() == actor.pw_gid > 0 and 0 not in os.getgroups())
    tool = Path(__file__).resolve(strict=True)
    info = tool.lstat()
    need(info.st_uid in (0, actor.pw_uid) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
         and stat.S_IMODE(info.st_mode) == 0o644 and 0 < info.st_size <= 65536)
    with os.fdopen(os.open(tool, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as script:
        need(stamp(os.fstat(script.fileno())) == stamp(info) and sha(script.read(65537)) == args.tool_sha256[0])
    output = Path(args.output[0])
    parent = output.parent
    need(output.is_absolute() and output.resolve(strict=True) == output and output != parent)
    names = {"receipt.json", "app.tar", "media.tar"}
    with ExitStack() as stack:
        seen = {tool: stamp(info)}
        for path in (parent, output):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            st = os.fstat(fd)
            need(st.st_uid == actor.pw_uid and stat.S_IMODE(st.st_mode) == 0o700)
            if path == parent:
                need(f"{st.st_dev}:{st.st_ino}" == args.parent_id[0])
                device = st.st_dev
            else:
                need(st.st_dev == device and set(os.listdir(fd)) == names)
            seen[path] = stamp(st)
        base = Path(f"/proc/self/fd/{fd}")
        for name in names:
            st = (base/name).lstat()
            need(stat.S_ISREG(st.st_mode) and st.st_uid == actor.pw_uid and st.st_dev == device
                 and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600 and 0 < st.st_size <= 3 << 30)
            seen[output/name] = stamp(st)
        raw = read(base, "receipt.json", 24 << 10)
        need(sha(raw) == args.receipt_sha256[0])
        record = json.loads(raw)
        roles = {"app", "media"}
        if legacy:
            need(type(record) is dict)
            record = cold_record(base, args.receipt_sha256[0], dict(format="happy-dsm-stopped-pair-v1",
                                 binary=args.binary_sha256[0], registration=args.registration_sha256[0],
                                 observation=record["observation"]))
            record["members"] = {"app": {}, "media": {}}
        need(type(record) is dict and set(record) == {"format", "binary", "registration", "observation",
                                                       "archives", "members"}
             and (legacy or (canonical(record) == raw and record["format"] == V2))
             and record["binary"] == args.binary_sha256[0] and record["registration"] == args.registration_sha256[0]
             and all(re.fullmatch(HEX, record[k]) for k in ("binary", "registration", "observation"))
             and all(type(record[k]) is dict and set(record[k]) == roles for k in ("archives", "members")))
        for role in ("app", "media"):
            name = role+".tar"
            with os.fdopen(os.open(base/name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as cold:
                need(stamp(os.fstat(cold.fileno())) == seen[output/name])
                if legacy:
                    record["members"][role] = v1_members(cold, role, record["archives"][role])
                reg = verify_stream(cold, role, record["members"][role], record["archives"][role], record["registration"])
                if role == "app":
                    original = reg
                need(stamp(os.fstat(cold.fileno())) == seen[output/name])
        def check():
            need(output.resolve(strict=True) == output and set(os.listdir(fd)) == names
                 and all(stamp(p.lstat()) == value for p, value in seen.items()))
        check()
        if export_media is not None:
            need(args.mode == "verify-cold-v2" and candidates is None and journal is None)
            # Keep both original locks. Pass only registration and the held
            # media stream; no application archive or lifecycle authority.
            with os.fdopen(os.open(base/"media.tar", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as media:
                need(stamp(os.fstat(media.fileno())) == seen[output/"media.tar"])
                result = export_media(original, media, record["members"]["media"], check)
                check()
                return result
        if candidates is None:
            return sha(raw)
        if journal is not None:
            custody = sha(canonical(dict(tool=args.tool_sha256[0], parent=args.parent_id[0],
                                         pairPath=sha(os.fsencode(output)), logPath=sha(os.fsencode(journal[0])),
                                         pair=seen[output][:2], files={n:seen[output/n] for n in names})))
            journal = (*journal, custody)
        return prepare_cold(record, sha(raw), candidates, original, output, base, seen, device, check, stack, journal,
                            product=product, bytes_only=args.mode == "verify-cold-v2",
                            returning=args.mode == "return-inactive-v2",
                            inspect=args.mode == "inspect-inactive-v2", emit=args.emit_pending_review or 2*args.emit_final_review,
                            review=((args.pending_id[0], args.pending_review_sha256[0]) if args.pending_id
                                    else args.final_review_sha256[0] if args.final_review_sha256 else None))


def require_candidate_path(path):
    # Even a private directory on a separate volume with the approved inode
    # may belong to another DSM installation. Keep both copy modes outside it.
    need(path.is_absolute() and path.anchor == "/" and ".." not in path.parts
         and not any(p.startswith("@") for p in path.parts)
         and path != Path("/var/packages") and not str(path).startswith("/var/packages/"))


def catalog_filesystem(fd):
    # A mountpoint path alone cannot distinguish a different mount under
    # the same name. Identify the held executable's mount in our namespace.
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        mount, = [line.split()[1] for line in stream if re.fullmatch(rb"mnt_id:\s+[0-9]+\n", line)]
    with open("/proc/self/mountinfo", "rb") as stream:
        row, = [line for line in stream if line.startswith(mount+b" ")]
    _, separator, fs = row.partition(b" - ")
    need(separator and fs.split() and fs.split()[0] in (b"ext4", b"f2fs", b"btrfs"))
    return mount


def need_catalog_medium(fd):
    # A read-only bind mount may still have a writable alias. Require
    # pre-existing, inode-level fs-verity on a supported native filesystem.
    # FS_IOC_MEASURE_VERITY only reads the kernel's enforced Merkle digest;
    # it does not enable verity or replace our separately approved file hash.
    flags = os.fstatvfs(fd).f_flag
    need(os.uname().machine in ("x86_64", "aarch64") and sys.byteorder == "little"
         and flags & os.ST_RDONLY and not flags & os.ST_NOEXEC)
    mount = catalog_filesystem(fd)
    # Linux UAPI _IOWR('f', 134, struct fsverity_digest), header u16,u16.
    measurement = bytearray(4+64)
    measurement[2:4] = (64).to_bytes(2, "little")
    need(fcntl.ioctl(fd, 0xC0046686, measurement, True) == 0)
    algorithm = int.from_bytes(measurement[:2], "little")
    length = int.from_bytes(measurement[2:4], "little")
    need((algorithm, length) in ((1, 32), (2, 64)) and os.pread(fd, 6, 0) == b"\x7fELF\x02\x01")
    return mount, bytes(measurement[:4+length])


def verify_inactive_catalog(product, excluded, binding, pin, store, members, stable):
    path, identity = product
    root = path.parent
    require_candidate_path(path)
    need(path.name == "happy" and root != Path("/"))
    for other in excluded:
        need(root != other and other not in root.parents and root not in other.parents)
    need(root.resolve(strict=True) == root)
    with ExitStack() as scope:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        scope.callback(os.close, directory)
        folder = os.fstat(directory)
        need(folder.st_uid == os.getuid() and stat.S_IMODE(folder.st_mode) == 0o700
             and os.listdir(directory) == ["happy"])
        original = os.stat("happy", dir_fd=directory, follow_symlinks=False)
        need(stat.S_ISREG(original.st_mode) and original.st_nlink == 1 and original.st_uid == os.getuid()
             and stat.S_IMODE(original.st_mode) == 0o755 and 0 < original.st_size <= 64 << 20
             and f"{original.st_dev}:{original.st_ino}" == identity)
        exe = scope.enter_context(os.fdopen(os.open("happy", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                                                     dir_fd=directory), "rb"))

        def check():
            stable()
            need(path.resolve(strict=True) == path and stamp(root.lstat()) == stamp(folder) == stamp(os.fstat(directory))
                 and stamp(original) == stamp(os.fstat(exe.fileno())) == stamp(path.lstat()))
            return need_catalog_medium(exe.fileno())

        measured = check()
        product_hash = hashlib.sha256()
        for block in iter(lambda: exe.read(1 << 20), b""):
            product_hash.update(block)
        need(product_hash.hexdigest() == pin)
        exe.seek(0)
        index = read(store, inactive_name(INDEX), 2 << 20)
        need((len(index), sha(index)) == members[INDEX])
        need(check() == measured)
        # Only the approved product's bounded stdin catalog reader. It sees
        # neither a data path nor account files, and receives no write action.
        need(catalog(exe, binding, index) == members)
        need(check() == measured)


def prepare_cold(record, pin, candidates, original, output, base, seen, device, stable, stack, journal, *, inspect=False, emit=False, review=None, product=None, bytes_only=False, returning=False):
    # Read only the original media name, never inspect or follow it.
    binding = json.loads(original)
    need(type(binding) is dict and binding.get("largeMediaProfile") == "mounted-media-v1")
    old = Path(binding["mediaRoot"])
    need(old.is_absolute() and old != Path("/") and ".." not in old.parts and str(old) == binding["mediaRoot"])
    locations = list(candidates.values())
    if journal is not None:
        locations.append(journal[:2])
    for path, _ in locations:
        require_candidate_path(path)
        need(old != path and old not in path.parents and path not in old.parents)
    profiles = {}
    for role, archive_name in (("app", "app"), ("store", "media")):
        members = {k: (v["size"], v["sha256"]) for k, v in record["members"][archive_name].items()}
        profiles[role] = None, members, record["archives"][archive_name]
    held = {}

    def hold(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        held[path] = fd
        return fd

    def folder(path, owners, mode):
        st = path.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid in owners and stat.S_IMODE(st.st_mode) == mode)

    def check():
        stable()
        for path, fd in held.items():
            folder(path, {os.getuid()}, 0o700)
            need(path.resolve(strict=True) == path and os.path.samestat(os.fstat(fd), path.lstat()))

    def regular(path, owners, mode, limit):
        stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb")
        st = os.fstat(stream.fileno())
        if (stamp(st) != seen[output/path.name] or not stat.S_ISREG(st.st_mode)
                or st.st_uid not in owners or stat.S_IMODE(st.st_mode) != mode or st.st_size > limit):
            stream.close()
            raise ValueError("cold input changed")
        return stream

    def check_catalog(store, stable_copy):
        location, identity, extra = product
        excluded = (output.parent, old, *(p for p, _ in locations))
        members = profiles["store"][1]
        verify_inactive_catalog((location, identity), excluded, binding, record["binary"], store, members, stable_copy)
        if extra:
            need(re.fullmatch(r"fs-[0-9a-f]{32}", binding["store"])
                 and all(re.fullmatch(HEX, binding[k]) for k in ("owner", "epoch")))
            path, device_id, digest = extra[0]
            verify_inactive_catalog((Path(path), device_id), (*excluded, location.parent),
                                    binding, digest, store, members, stable_copy)

    verify, result = prepare_inactive(candidates, base, (output.parent, old), profiles,
                                      {"folder": folder, "regular": regular}, hold, stack,
                                      check, pin, cold_device=device, journal=journal, inspect=inspect,
                                      emit=emit, review=review, legacy=record["format"] != V2,
                                      audit=check_catalog if product is not None else None, bytes_only=bytes_only,
                                      returning=returning)
    verify()
    return result


def readback(pair, record, hooks):
    files = {role+".tar": digest for role, digest in record["archives"].items()}
    files["receipt.json"] = sha(canonical(record))
    names = set(os.listdir(pair))
    need(names == set(files))
    stamps = {}
    for name, expected in files.items():
        with hooks["regular"](pair/name, {os.getuid()}, 0o600, 3 << 30) as stream:
            before = stamp(os.fstat(stream.fileno()))
            if record["format"] == V2 and name.endswith(".tar"):
                role = name[:-4]
                verify_stream(stream, role, record["members"][role], expected, record["registration"])
            else:
                digest = hashlib.sha256()
                for block in iter(lambda: stream.read(1 << 20), b""):
                    digest.update(block)
                need(digest.hexdigest() == expected)
            stamps[name] = before
    def stable(current=pair):
        need(names == set(os.listdir(current)) and all(stamp((current/n).lstat()) == s for n, s in stamps.items()))
    stable()
    return stable


def publish(parent, pending, name):
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(rename is not None)
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    need(rename(-100, os.fsencode(pending), parent, os.fsencode(name), 1) == 0)
    os.fsync(parent)


def installed(tool_pin, lifecycle_pin):
    # Use DSM's volume-installed FHS links, never a caller-selected state
    # path. Recheck both links even when they still point at the same names.
    base = Path("/var/packages/Happy")
    script = Path(__file__).resolve(strict=True)
    code = script.with_name("lifecycle.py")
    require_owner = {0, os.getuid()}

    def inspect():
        links = (base/"target", base/"var")
        need(all(p.is_symlink() for p in links))
        target, var = (p.resolve(strict=True) for p in links)
        need(script == target/MAINTENANCE/"backup-pair.py"
             and Path(__file__).resolve(strict=True) == script)
        dirs = (base, target, var, target/"share", target/"share"/"happy", target/MAINTENANCE)
        for directory in dirs:
            info = directory.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid in require_owner and not info.st_mode & 0o022)
        return target, var, tuple(stamp(p.lstat()) for p in (*links, *dirs, script, code))

    target, var, initial = inspect()
    def check():
        need(inspect() == (target, var, initial))

    for path, pin in ((script, tool_pin), (code, lifecycle_pin)):
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid in require_owner and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o644 and 0 < info.st_size <= 65536)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            need(stamp(info) == stamp(os.fstat(stream.fileno())))
            raw = stream.read(65537)
            need(len(raw) == info.st_size and sha(raw) == pin)
    check()
    # Load only the already verified lifecycle bytes. Never execute a hook.
    hooks = {"__name__": "dsm_maintenance", "__file__": str(code)}
    exec(compile(raw, str(code), "exec"), hooks)
    return target, var, hooks, check


class RecipientDiffers(ValueError):
    pass


def cold_record(pair, expected, live):
    # The independently retained receipt authenticates the expected whole
    # streams. Never let a receipt choose a path or an archive member.
    raw = read(pair, "receipt.json", 1024)
    need(sha(raw) == expected)
    cold = json.loads(raw)
    need(type(cold) is dict and type(cold.get("archives")) is dict
         and set(cold["archives"]) == {"app", "media"}
         and all(re.fullmatch(HEX, d) for d in cold["archives"].values())
         and raw == canonical(dict(live, archives=cold["archives"])))
    return cold


def materialize(pair, role, source, members, fd, hooks):
    # Member names, sizes and order come from the live profile or V2 inventory, never
    # from a tar parser. No links, path interpretation or metadata replay.
    archive_name = "app" if role == "app" else "media"
    prefix = "happy/" if role == "app" else STORE+"/"
    created = {}
    with hooks["regular"](pair/(archive_name+".tar"), {os.getuid()}, 0o600, 3 << 30) as cold:
        for name in sorted(members):
            limit, member_pin = members[name]
            expected = read(source, name, limit) if source is not None else None
            header = tarfile.TarInfo(prefix+name)
            header.mode, header.size = 0o600, len(expected) if expected is not None else limit
            need(cold.read(512) == header.tobuf(format=tarfile.USTAR_FORMAT))
            data = cold.read(header.size)
            padding = -header.size % 512
            need(len(data) == header.size and cold.read(padding) == bytes(padding))
            if expected is None:
                need(sha(data) == member_pin)
            else:
                need(data == expected)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            entry = inactive_name(name)
            with os.fdopen(os.open(entry, flags, 0o600, dir_fd=fd), "wb") as out:
                need(out.write(data) == len(data))
                out.flush()
                os.fsync(out.fileno())
                created[entry] = stamp(os.fstat(out.fileno()))
            del expected, data
        need(cold.read(1025) == bytes(1024))
    os.fsync(fd)
    return created


def checkpoint(log_fd, expected, digest, parents, staged, source_id, *, emit=False, review=None):
    # Only this exact completed pair can resume. Directory ctime changes on
    # rename; member identity and timestamps must not. The independent pin
    # authenticates the evidence, not the mere presence of a marker.
    root = Path(f"/proc/self/fd/{log_fd}")
    name = "inactive-v2.json"

    def identity(fd):
        st = os.fstat(fd)
        return [st.st_dev, st.st_ino]

    def encode(log_id):
        roles = {key: dict(parent=identity(parents[key][1]), directory=identity(fd),
                           path=sha(os.fsencode(parents[key][0])),
                           files=sha(canonical(files)))
                 for key, (_, fd, files) in staged.items()}
        return canonical(dict(format="happy-dsm-inactive-checkpoint-v1", receipt=digest,
                              custody=source_id, journal=identity(log_fd), entry=log_id, roles=roles))

    pending = root/".inactive-v2.pending"

    def review_key(st, data):
        # A review token is NOT the digest accepted for renaming either copy.
        token = sha(canonical(dict(format="happy-dsm-pending-review-v1",
                                   entry=stamp(st), checkpoint=sha(data))))
        return f"{st.st_dev}:{st.st_ino}", token

    def final_key(data):
        return sha(canonical(["final-review-v1", sha(data),
                              [stamp(os.fstat(fd)) for k in ("app", "store")
                               for fd in (parents[k][1], staged[k][1])]]))

    final = isinstance(review, str)
    if review is not None:
        if not final:
            name = pending.name
    elif expected is None:
        need(not os.listdir(log_fd))
        with pending.open("xb") as out:
            data = encode(identity(out.fileno()))
            need(out.write(data) == len(data))
            out.flush()
            os.fsync(out.fileno())
            if emit:
                before = os.fstat(out.fileno())
                os.fsync(log_fd)
                need(stamp(before) == stamp(pending.lstat())
                     and read(root, pending.name, 4096) == data)
                print("pending-review-v1", *review_key(before, data), file=sys.stderr, flush=True)
                if emit == 2:
                    print("final-review-v1", final_key(data), file=sys.stderr, flush=True)
        publish(log_fd, pending, name)
        expected = sha(data)
    observed = (root/name).lstat()
    raw = encode([observed.st_dev, observed.st_ino])
    if review is not None:
        need(final or review_key(observed, raw) == review)
        expected = sha(raw)
    need(sha(raw) == expected)

    def verify():
        need(not final or final_key(raw) == review)
        need(os.listdir(log_fd) == [name] and read(root, name, 4096) == raw
             and stamp((root/name).lstat()) == stamp(observed))
    verify()
    return expected, verify


def prepare_inactive(candidates, pair, excluded, profiles, hooks, hold, stack, check, digest, *,
                     cold_device=None, journal=None, inspect=False, emit=False, review=None, legacy=False, audit=None, bytes_only=False, returning=False):
    need(not bytes_only or (cold_device is not None and journal is None and audit is None and not legacy))
    reviewing = audit is not None or bytes_only
    need(audit is None or (cold_device is not None and journal is None))
    need(not legacy or (cold_device is not None and journal is None))
    # The two volumes have no shared transaction. Neither pending nor final
    # names are install paths; no callback consumes them. Never remove either.
    parents = {}
    owners = {os.getuid()}
    resuming = journal is not None and (journal[2] is not None or review is not None)
    existing = resuming or reviewing
    need(not returning or (resuming and journal[2] is not None and not inspect and review is None))
    need(not emit or journal is not None and not resuming)
    need(review is None or resuming and journal[2] is None and not inspect)
    need(not inspect or (resuming and cold_device is not None))
    if journal is not None:
        log, approved, ticket, custody = journal
        need(cold_device is not None and log.resolve(strict=True) == log)
        for other in (*excluded, *(item[0] for item in candidates.values())):
            need(log != other and log not in other.parents and other not in log.parents)
        hooks["folder"](log, owners, 0o700)
        log_fd = hold(log)
        info = os.fstat(log_fd)
        need(f"{info.st_dev}:{info.st_ino}" == approved)
        if review is not None:
            name = "inactive-v2.json" if isinstance(review, str) else ".inactive-v2.pending"
            need(os.listdir(log_fd) == [name]
                 and not os.fstatvfs(log_fd).f_flag & os.ST_RDONLY)
        elif resuming:
            need(os.listdir(log_fd) == ["inactive-v2.json"]
                 and sha(read(Path(f"/proc/self/fd/{log_fd}"), "inactive-v2.json", 4096)) == ticket)
        else:
            need(not os.listdir(log_fd) and not os.fstatvfs(log_fd).f_flag & os.ST_RDONLY)
    devices = {p.stat().st_dev for p in excluded[:3]} if cold_device is None else {cold_device}
    for role, (parent, identity) in candidates.items():
        need(parent.is_absolute() and parent.resolve(strict=True) == parent)
        for other in (*excluded, *(entry[0] for entry in parents.values())):
            need(parent != other and parent not in other.parents and other not in parent.parents)
        hooks["folder"](parent, owners, 0o700)
        fd = hold(parent)
        st = os.fstat(fd)
        need(identity == f"{st.st_dev}:{st.st_ino}" and (existing or not os.listdir(fd))
             and (inspect or reviewing or not os.fstatvfs(fd).f_flag & os.ST_RDONLY))
        devices.add(st.st_dev)
        parents[role] = parent, fd
    if cold_device is None:
        need(len(devices) == 5)
        tag = "happy-dsm-inactive-same-source-v1"
    else:
        need(len(devices) == 3)
        tag = "happy-dsm-inactive-cold-v2"
    check()

    staged = {}
    for role, (parent, parent_fd) in parents.items():
        name = ".happy-"+role+".incomplete"
        if reviewing:
            name = "happy-"+role+".inactive"
            need(os.listdir(parent_fd) == [name])
        elif resuming:
            names = os.listdir(parent_fd)
            need(len(names) == 1 and names[0] in (name, "happy-"+role+".inactive"))
            need(review is None or names[0] == name)
            name = names[0]
            if role == "store" and name.endswith(".inactive"):
                need(staged["app"][0] == "happy-app.inactive")
        else:
            need(not os.listdir(parent_fd))
            os.mkdir(name, mode=0o700, dir_fd=parent_fd)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=parent_fd)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        st = os.fstat(fd)
        need(st.st_dev == os.fstat(parent_fd).st_dev and st.st_uid == os.getuid()
             and stat.S_IMODE(st.st_mode) == 0o700 and (existing or not os.listdir(fd)))
        source, members, _ = profiles[role]
        if existing:
            root = Path(f"/proc/self/fd/{fd}")
            created = {inactive_name(n):stamp((root/inactive_name(n)).lstat()) for n in members}
        else:
            created = materialize(pair, role, source, members, fd, hooks)
            os.fsync(parent_fd)
        staged[role] = name, fd, created

    verify_log = None
    def verify(contents):
        check()
        if verify_log is not None:
            verify_log()
        for role, (name, fd, created) in staged.items():
            parent, parent_fd = parents[role]
            hooks["folder"](parent, owners, 0o700)
            need(os.listdir(parent_fd) == [name] and os.path.samestat(os.fstat(fd), (parent/name).lstat()))
            root = Path(f"/proc/self/fd/{fd}")
            hooks["folder"](parent/name, owners, 0o700)
            need(set(os.listdir(fd)) == set(created))
            if contents:
                _, members, expected = profiles[role]
                kind = "app" if role == "app" else "media"
                need(archive(pair, kind, root, members, False, inactive=True) == expected)
            need(all(stamp((root/n).lstat()) == s for n, s in created.items()))

    verify(True)
    if bytes_only:
        return lambda: verify(False), None
    if audit is not None:
        audit(Path(f"/proc/self/fd/{staged['store'][1]}"), lambda: verify(False))
        return lambda: verify(False), None
    if journal is not None:
        ticket, verify_log = checkpoint(log_fd, ticket, digest, parents, staged, custody,
                                        emit=emit, review=review)
        verify(False)
        if isinstance(review, str):
            os.fsync(log_fd)
            return lambda: verify(False), ticket
        if review is not None:
            # Only recover publication of this one previously synced journal.
            # No destination is renamed or written by this operation.
            pending = Path(f"/proc/self/fd/{log_fd}")/".inactive-v2.pending"
            with os.fdopen(os.open(pending, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as file:
                meta = os.fstat(file.fileno())
                need(stat.S_ISREG(meta.st_mode) and stamp(meta) == stamp(pending.lstat())
                     and f"{meta.st_dev}:{meta.st_ino}" == review[0])
                verify(False)
                os.fsync(file.fileno())
                verify(False)
                publish(log_fd, pending, "inactive-v2.json")
                ticket, verify_log = checkpoint(log_fd, ticket, digest, parents, staged, custody)
                verify(False)
            return lambda: verify(False), ticket
        if inspect:
            # The full byte readback and pinned checkpoint above must match.
            # Do not enter either the fsync retry or the rename loop.
            names = (staged["app"][0], staged["store"][0])
            layout = {(".happy-app.incomplete", ".happy-store.incomplete"): "both-staged",
                      ("happy-app.inactive", ".happy-store.incomplete"): "app-renamed",
                      ("happy-app.inactive", "happy-store.inactive"): "both-renamed"}
            return lambda: verify(False), layout[names]
        if not resuming:
            return lambda: verify(False), ticket
    # Preserve all three checkpoint layouts even if either rename loses its reply.
    for role in (("store", "app") if returning else parents):
        parent, parent_fd = parents[role]
        verify(False)
        name, fd, created = staged[role]
        pending = Path(f"/proc/self/fd/{parent_fd}")/name
        final = ".happy-"+role+".incomplete" if returning else "happy-"+role+".inactive"
        if name == final:
            # A crash could have happened between rename and fsync.
            os.fsync(parent_fd)
            continue
        publish(parent_fd, pending, final)
        staged[role] = final, fd, created
    verify(False)
    if legacy or returning:
        return lambda: verify(False), None
    return lambda: verify(False), sha(canonical(dict(format=tag, receipt=digest,
                              parents={key: value[1] for key, value in candidates.items()})))


def backup(output, parent_id, binary_pin, registration_pin, previous, tool_pins, lifecycle_pins,
           recipients=None, candidates=None, *, v2=False, upgrade=None):
    if v2:
        need(recipients is None and candidates is None
             and not any(k.startswith("SYNOPKG_") for k in os.environ))
    need(candidates is None or (recipients is not None and set(candidates) == {"app", "store"}))
    if candidates is not None:
        for path, _ in candidates.values():
            require_candidate_path(path)
    if upgrade is not None:
        prior, upcoming, seal = upgrade
        need(v2 and previous is not None and prior != upcoming
             and re.fullmatch(HEX, prior) and re.fullmatch(HEX, upcoming)
             and binary_pin == (prior if seal is None else upcoming))
    create = previous is None
    need(re.fullmatch(HEX, binary_pin) and re.fullmatch(HEX, registration_pin)
         and (create or re.fullmatch(HEX, previous)))
    if recipients is not None:
        need(not create and not any(k.startswith("SYNOPKG_") for k in os.environ))
    actor = pwd.getpwnam("Happy")
    need(os.getuid() == os.geteuid() == actor.pw_uid > 0
         and os.getgid() == os.getegid() == actor.pw_gid > 0 and 0 not in os.getgroups()
         and not os.environ.get("SYNOPKG_PKG_STATUS"))
    if any(k.startswith("SYNOPKG_") for k in os.environ):
        need(not tool_pins and not lifecycle_pins and os.environ["SYNOPKG_PKGNAME"] == "Happy"
             and all(os.environ[k].startswith("/") for k in ("SYNOPKG_PKGDEST", "SYNOPKG_PKGVAR"))
             and not Path(__file__).resolve(strict=True).parent.match(str(MAINTENANCE)))
        target = Path(os.environ["SYNOPKG_PKGDEST"]).resolve(strict=True)
        var = Path(os.environ["SYNOPKG_PKGVAR"]).resolve(strict=True)
        hooks = runpy.run_path(str(Path(__file__).with_name("lifecycle.py")))
        check_layout = lambda: None
    else:
        need(len(tool_pins) == len(lifecycle_pins) == 1)
        target, var, hooks, check_layout = installed(tool_pins[0], lifecycle_pins[0])
    need(re.fullmatch(r"/volume[1-9][0-9]*/@appstore/Happy", str(target))
         and re.fullmatch(r"/volume[1-9][0-9]*/@appdata/Happy", str(var)))
    app, parent = var/"happy", output.parent
    need(output.is_absolute() and output.name not in ("", ".", "..") and parent.resolve(strict=True) == parent)
    owners = {actor.pw_uid}
    with ExitStack() as stack:
        held = {}

        def hold(path, directory=True):
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            fd = os.open(path, flags | (os.O_DIRECTORY if directory else 0))
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held[path] = fd
            return fd

        hooks["folder"](var, owners)
        hold(var)
        hooks["folder"](app, owners, 0o700)
        hold(app)
        state = (app/LOCK).lstat()
        need(read(app, LOCK, 0) == b"")
        need(stamp(os.fstat(hold(app/LOCK, False))) == stamp(state))
        exe = stack.enter_context(hooks["product"](target, binary_pin))
        held[target/"bin"/"happy"] = exe.fileno()
        product_stamp = stamp(os.fstat(exe.fileno()))

        def observe():
            response = command(exe, "folders-upgrade-media-check", "--data", str(app),
                               "--registration-sha256", registration_pin)
            match = re.fullmatch(rb'\{"status":"verified","receipt":"([a-f0-9]{64})"\}\n', response)
            need(match)
            return match[1].decode()

        witness = observe()
        raw = read(app, REG, 4096)
        need(sha(raw) == registration_pin)
        registration = json.loads(raw)
        media = Path(registration["mediaRoot"])
        need(media.is_absolute() and media.resolve(strict=True) == media)
        for other in (var, target):
            need(media != other and media not in other.parents and other not in media.parents)
        for other in (var, target, media):
            need(parent != other and other not in parent.parents and parent not in other.parents)
        hooks["check_media_mount"](app, media)
        store = media/STORE
        hooks["folder"](store, owners, 0o700)
        hold(store)
        hooks["folder"](parent, owners, 0o700)
        dest = hold(parent)
        st = os.fstat(dest)
        need(f"{st.st_dev}:{st.st_ino}" == parent_id and st.st_dev not in (app.stat().st_dev, media.stat().st_dev))
        need(os.path.lexists(output) != create)
        if create:
            pair = Path(tempfile.mkdtemp(prefix=".happy-pair-", dir=f"/proc/self/fd/{dest}"))
        else:
            pair = output
        hooks["folder"](pair, owners, 0o700)
        pair_fd = hold(pair)
        source_pair, capture = pair, None
        if create:
            source_pair = Path(f"/proc/self/fd/{pair_fd}")
            retained = stack.enter_context(ExitStack())
            originals = {}
            dispatched = False

            def capture(name, stream):
                fd = os.dup(stream.fileno())
                retained.callback(os.close, fd)
                originals[name] = fd

            def ours(name):
                return os.path.samestat(os.fstat(originals[name]), (source_pair/name).lstat())

            def private_stage():
                return (parent.resolve(strict=True) == parent and os.path.samestat(os.fstat(dest), parent.lstat())
                        and os.path.samestat(os.fstat(pair_fd), pair.lstat()))

            def cleanup():
                # Never recurse into a replaced or mixed directory. After
                # dispatch the held fd may already be the published pair.
                if (dispatched or not private_stage() or set(os.listdir(pair_fd)) != set(originals)
                        or not all(ours(n) for n in originals)):
                    return
                for name in originals:
                    if not private_stage() or not ours(name):
                        return
                    os.unlink(name, dir_fd=pair_fd)
                if private_stage() and not os.listdir(pair_fd):
                    os.rmdir(pair.name, dir_fd=dest)
            stack.callback(cleanup)

        def snapshot():
            check_layout()
            need(stamp(state) == stamp((app/LOCK).lstat()) and stamp(os.fstat(exe.fileno())) == product_stamp)
            hooks["folder"](parent, owners, 0o700)
            hooks["folder"](pair, owners, 0o700)
            hooks["check_media_mount"](app, media)
            need(all(os.path.samestat(os.fstat(fd), p.lstat()) for p, fd in held.items()))
            # A completed retry of stop keeps the monitor's evidence. It
            # belongs to this app inode, not the portable configuration.
            before = stamp(os.fstat(held[app]))
            names = set(os.listdir(held[app]))
            need(set(APP) | {LOCK} <= names)
            evidence = {}
            for name in names - set(APP) - {LOCK, "enable"}:
                match = re.fullmatch(r"\.retained-stopped-([0-9a-f]{32})", name)
                need(match)
                receipt = app/name
                hooks["folder"](receipt, owners, 0o700)
                command_name = "stop-"+match[1]
                for entry in (receipt, receipt/command_name, receipt/"reaped-v1"):
                    evidence[entry] = stamp(entry.lstat())
                    need(evidence[entry][0] == before[0])
                hooks["verify_reaped"](app, receipt, command_name)
            if upgrade is not None or recipients is not None:
                need("enable" not in names)
            if recipients is not None:
                for path, expected in zip((app, store), recipients):
                    hooks["folder"](path, owners, 0o700)
                    current = os.fstat(held[path])
                    need(f"{current.st_dev}:{current.st_ino}" == expected)
            if "enable" in names:
                need(read(app, "enable", 65) == (binary_pin+"\n").encode())
            need(read(app, MARKER, 128) == b"happy-identity-required-v1\n")
            current = {p: stamp(p.lstat()) for p in (var, app, store, media, target/"bin"/"happy",
                                                     *app.iterdir(), *store.iterdir())}
            need(before == current[app] and all(stamp(p.lstat()) == value for p, value in evidence.items()))
            if upgrade is not None:
                need(set(os.listdir(pair_fd)) == {"receipt.json", "app.tar", "media.tar"})
                for path in (pair, pair/"receipt.json", pair/"app.tar", pair/"media.tar"):
                    current[path] = stamp(path.lstat())
                    need(current[path][0] == st.st_dev)
            return current | evidence

        initial = snapshot()
        blobs = catalog(exe, registration, read(store, INDEX, 2 << 20))
        need(set(os.listdir(store)) == set(blobs))
        app_files = {k: (v, None) for k,v in APP.items()}
        app_files[REG] = len(raw), registration_pin
        members = {"app": {}, "media": {}} if v2 else {}
        archives = {"app": archive(source_pair, "app", app, app_files, create,
                                   inventory=members.get("app"), capture=capture),
                    "media": archive(source_pair, "media", store, blobs, create,
                                     inventory=members.get("media"), capture=capture)}
        record = dict(format="happy-dsm-stopped-pair-v1", binary=binary_pin, registration=registration_pin,
                      observation=witness, archives=archives)
        if v2:
            record.update(format=V2, members=members)
            need(len(canonical(record)) <= 24 << 10)
        if upgrade is not None:
            # The *installed* binary signed off by the operator performed the
            # checks. Compare its complete observations to the old receipt
            # under that receipt's original binary field. No other substitution.
            record["binary"] = prior
        digest = sha(canonical(record))
        if create:
            with (source_pair/"receipt.json").open("xb") as out:
                capture("receipt.json", out)
                out.write(canonical(record))
                out.flush()
                os.fsync(out.fileno())
            os.fsync(pair_fd)
        elif recipients is not None:
            # Verify both complete cold streams even when live state differs.
            # The live digest above uses the exact bounded USTAR layout and
            # the product-checked index and media bytes. A match therefore
            # verifies order, headers, padding, private modes and data too.
            record = cold_record(pair, previous, record)
        else:
            need(digest == previous)
        stable = readback(pair, record, hooks)
        need(observe() == witness and snapshot() == initial)
        stable()
        check_layout()
        if upgrade is not None:
            # Package replacement legitimately changes target and may touch
            # directory ctimes. Bind retained root identities, not those times.
            roots = [(sha(os.fsencode(p)), initial[p][:2]) for p in (app, media, store)]
            proof = sha(canonical(dict(format="happy-dsm-upgrade-continuity-v2",
                         uid=os.getuid(), gid=os.getgid(), roots=roots, prior=prior, upcoming=upcoming,
                         receipt=digest, parent=parent_id, path=sha(os.fsencode(pair)), pair=initial[pair],
                         files={n: initial[pair/n] for n in ("receipt.json", "app.tar", "media.tar")})))
            need(seal is None or seal == proof)
            return proof
        if recipients is not None and digest != previous:
            raise RecipientDiffers
        if candidates is not None:
            def check():
                stable()
                need(snapshot() == initial)
            profiles = {"app": (app, app_files, archives["app"]), "store": (store, blobs, archives["media"])}
            verify_prepared, prepared = prepare_inactive(candidates, pair, (app, media, parent, target, var), profiles,
                                        hooks, hold, stack, check, digest)
            need(observe() == witness)
            verify_prepared()
            return prepared
        if create:
            need(private_stage() and all(ours(n) for n in originals))
            dispatched = True
            publish(dest, pair, output.name)
            held[output] = held.pop(pair)
            pair = output
            need(snapshot() == initial)
            stable(output)
            need(private_stage() and all(ours(n) for n in originals))
        return digest


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=["create", "compare", "restore-preflight", "prepare-restore",
                                         "seal-upgrade-v2", "compare-upgrade-v2", "verify-inactive-v1", "verify-inactive-v2",
                                         "create-v2", "compare-v2", "verify-cold-v2", "prepare-cold-v2", "prepare-cold-v1",
                                         "stage-cold-v2", "finish-inactive-v2", "inspect-inactive-v2",
                                         "finish-staged-checkpoint-v2", "return-inactive-v2"])
    parser.add_argument("--emit-pending-review", action="count", default=0)
    parser.add_argument("--emit-final-review", action="count", default=0)
    parser.add_argument("--next-catalog-product", nargs=3, action="append", default=[],
                        metavar=("PATH", "DEV:INO", "SHA256"))
    for name in ("output", "parent-id", "binary-sha256", "registration-sha256", "confirm", "receipt-sha256",
                 "tool-sha256", "lifecycle-sha256", "app-id", "store-id",
                 "candidate-app", "candidate-store", "candidate-app-id", "candidate-store-id",
                 "catalog-product", "catalog-product-id", "prior-binary-sha256", "next-binary-sha256", "upgrade-sha256",
                 "journal-dir", "journal-id", "journal-sha256", "pending-id", "pending-review-sha256", "final-review-sha256"):
        parser.add_argument("--"+name, action="append", default=[])
    args = parser.parse_args()
    try:
        create = args.mode in ("create", "create-v2")
        staging = args.mode == "stage-cold-v2"
        finishing = args.mode == "finish-inactive-v2"
        inspecting = args.mode == "inspect-inactive-v2"
        recovery = args.mode == "finish-staged-checkpoint-v2"
        returning = args.mode == "return-inactive-v2"
        resume = finishing or inspecting or returning
        legacy = args.mode == "prepare-cold-v1"
        offline = legacy or args.mode == "prepare-cold-v2" or staging or resume or recovery
        auditing = args.mode in ("verify-inactive-v1", "verify-inactive-v2")
        preparing = args.mode == "prepare-restore" or offline or auditing
        need(len(args.catalog_product) == len(args.catalog_product_id) == int(auditing))
        extra = args.next_catalog_product
        if extra:
            need(args.mode == "verify-inactive-v2" and len(extra) == 1 and re.fullmatch(HEX, extra[0][2])
                 and args.binary_sha256 != [extra[0][2]] and args.catalog_product_id != [extra[0][1]])
        transition = args.mode in ("seal-upgrade-v2", "compare-upgrade-v2")
        need(len(args.prior_binary_sha256) == len(args.next_binary_sha256) == int(transition)
             and len(args.upgrade_sha256) == int(args.mode == "compare-upgrade-v2"))
        upgrade = None
        if transition:
            upgrade = (args.prior_binary_sha256[0], args.next_binary_sha256[0],
                       args.upgrade_sha256[0] if args.upgrade_sha256 else None)
        need(args.emit_pending_review + args.emit_final_review <= int(staging)
             and len(args.pending_id) == len(args.pending_review_sha256) == int(recovery)-len(args.final_review_sha256))
        need(len(args.journal_dir) == len(args.journal_id) == int(staging or resume or recovery)
             and len(args.journal_sha256) == int(resume))
        journal = None
        if staging or resume or recovery:
            journal = (Path(args.journal_dir[0]), args.journal_id[0], args.journal_sha256[0] if resume else None)
        options = (args.candidate_app, args.candidate_store, args.candidate_app_id, args.candidate_store_id)
        candidates = None
        bytes_only = args.mode == "verify-cold-v2" and any(options)
        if preparing or bytes_only:
            need(all(len(x) == 1 for x in options))
            candidates = {"app": (Path(args.candidate_app[0]), args.candidate_app_id[0]),
                          "store": (Path(args.candidate_store[0]), args.candidate_store_id[0])}
        else:
            need(not any(options))
        confirmation = ["prepare-inactive-cold-v2"] if offline else ["prepare-private-plaintext"]
        if legacy:
            confirmation = ["prepare-inactive-cold-v1"]
        elif inspecting or auditing:
            confirmation = []
        elif recovery:
            confirmation = ["publish-checkpoint-only"]
        elif returning:
            confirmation = ["return-inactive-to-staged-only"]
        elif staging or finishing:
            confirmation = ["stage-private-plaintext" if staging else "finish-inactive-only"]
        need(all(len(x) == 1 for x in (args.output, args.parent_id, args.binary_sha256, args.registration_sha256))
             and (args.confirm == ["private-plaintext"] and not args.receipt_sha256 if create else
                  args.confirm == (confirmation if preparing else [])
                  and len(args.receipt_sha256) == 1))
        recipients = None
        if args.mode in ("restore-preflight", "prepare-restore"):
            need(len(args.app_id) == len(args.store_id) == 1)
            recipients = (args.app_id[0], args.store_id[0])
        else:
            need(not args.app_id and not args.store_id)
        if auditing:
            verify_cold(args, candidates, product=(Path(args.catalog_product[0]), args.catalog_product_id[0], extra))
            print("inactive-both-catalogs-matched" if extra else "inactive-content-matched")
            return
        if inspecting:
            print("inactive-v2", verify_cold(args, candidates, journal))
            return
        if legacy:
            verify_cold(args, candidates)
            print("prepared-inactive-cold-v1")
            return
        if returning:
            verify_cold(args, candidates, journal)
            print("returned-to-staged-only")
            return
        if offline:
            print("staged-inactive-v2" if staging or recovery else "prepared-inactive-cold-v2",
                  verify_cold(args, candidates, journal))
            return
        if bytes_only:
            verify_cold(args, candidates)
            print("inactive-v2-bytes-only")
            return
        if args.mode == "verify-cold-v2":
            print("cold-verified-v2", verify_cold(args))
            return
        digest = backup(Path(args.output[0]), args.parent_id[0], args.binary_sha256[0],
                        args.registration_sha256[0], None if create else args.receipt_sha256[0],
                        args.tool_sha256, args.lifecycle_sha256, recipients, candidates,
                        v2=transition or args.mode in ("create-v2", "compare-v2"), upgrade=upgrade)
    except RecipientDiffers:
        parser.exit(2, "Pinned archive hashes match; recipient differs. No restore performed.\n")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, RecursionError):
        if auditing:
            parser.exit(1, "Inactive content not verified. No activation or ownership decision was made.\n")
        if inspecting:
            parser.exit(1, "Inactive layout not verified. Preserve the checkpoint and both copies.\n")
        if recovery:
            parser.exit(1, "Checkpoint publication not confirmed. Preserve both inactive copies and journal.\n")
        if returning:
            parser.exit(1, "Return unconfirmed. Preserve both copies and checkpoint; use inspect-inactive-v2.\n")
        if staging or finishing:
            parser.exit(1, "Both sides inactive, result unconfirmed. Preserve journal and both copies. "
                        "Retry finish only with the originally retained checkpoint digest.\n")
        if preparing:
            parser.exit(1, "Preparation unconfirmed. Both sides inactive; retain .happy-{app,store}.incomplete "
                        "and happy-{app,store}.inactive for private inspection. Keep Happy stopped.\n")
        if args.mode == "verify-cold-v2":
            parser.exit(1, "Cold backup not verified. Keep both private archives and the independent receipt.\n")
        parser.exit(1, "DSM pair not confirmed. Keep Happy stopped and inspect the private destination.\n")
    if transition:
        print("sealed-upgrade-v2" if upgrade[2] is None else "unchanged-upgrade-v2", digest)
        return
    if preparing:
        print("prepared-inactive-same-source", digest)
        return
    if args.mode in ("create-v2", "compare-v2"):
        print("created-v2" if create else "matched-v2", digest)
        return
    print("preflight-matched" if recipients else ("created" if create else "matched"), digest)


if __name__ == "__main__":
    main()
