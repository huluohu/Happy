#!/usr/bin/env python3
"""Private stopped DSM pair: create or compare with the same stopped sources.

For the installed tool, independently verify both scripts before execution.
Supply --tool-sha256 PIN --lifecycle-sha256 PIN in addition to the arguments
below, without SYNOPKG_* variables, as the existing package user.
Reviewed source in a complete private package environment:
python3 -IBS backup-pair.py create --binary-sha256 PIN --registration-sha256 PIN
--output /absolute/private/new-pair --parent-id DEV:INO --confirm private-plaintext.
Use an independently selected, encrypted, package-user-owned 0700 backup directory
on another filesystem. Parent ID is decimal stat -c '%d:%i' of that directory.
These tar files include confidential app state and TLS material, not just settings.
Keep the printed receipt SHA-256 separately. Use compare with the same arguments
except --receipt-sha256 PIN instead of --confirm. No archives are extracted.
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


def archive(pair, role, root, entries, create):
    # Encode the same deterministic USTAR stream on compare; never parse or
    # extract an untrusted archive. Compare the whole on-disk file, padding too.
    path = pair/(role+".tar")
    digest = hashlib.sha256()
    prefix = "happy/" if role == "app" else STORE+"/"
    with ExitStack() as stack:
        if create:
            out = stack.enter_context(path.open("xb"))

        def emit(data):
            digest.update(data)
            if create:
                need(out.write(data) == len(data))
        for name in sorted(entries):
            limit, expected = entries[name]
            data = read(root, name, limit)
            if expected is not None:
                need(len(data) == limit and sha(data) == expected)
            else:
                need(data)
            header = tarfile.TarInfo(prefix+name)
            header.mode, header.size = 0o600, len(data)
            emit(header.tobuf(format=tarfile.USTAR_FORMAT))
            emit(data)
            emit(bytes(-len(data) % 512))
            del data
        emit(bytes(1024))
        if create:
            out.flush()
            os.fsync(out.fileno())
    return digest.hexdigest()


def readback(pair, record, hooks):
    files = {role+".tar": digest for role, digest in record["archives"].items()}
    files["receipt.json"] = sha(canonical(record))
    names = set(os.listdir(pair))
    need(names == set(files))
    stamps = {}
    for name, expected in files.items():
        with hooks["regular"](pair/name, {os.getuid()}, 0o600, 3 << 30) as stream:
            before = stamp(os.fstat(stream.fileno()))
            digest = hashlib.sha256()
            for block in iter(lambda: stream.read(1 << 20), b""):
                digest.update(block)
            need(digest.hexdigest() == expected)
            stamps[name] = before
    def stable():
        need(names == set(os.listdir(pair)) and all(stamp((pair/n).lstat()) == s for n, s in stamps.items()))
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


def backup(output, parent_id, binary_pin, registration_pin, previous, tool_pins, lifecycle_pins):
    create = previous is None
    need(re.fullmatch(HEX, binary_pin) and re.fullmatch(HEX, registration_pin)
         and (create or re.fullmatch(HEX, previous)))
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
            tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix=".happy-pair-", dir=f"/proc/self/fd/{dest}"))
            pair = Path(tmp)/"pair"
            pair.mkdir(mode=0o700)
        else:
            pair = output
        hooks["folder"](pair, owners, 0o700)
        pair_fd = hold(pair)

        def snapshot():
            check_layout()
            need(stamp(state) == stamp((app/LOCK).lstat()) and stamp(os.fstat(exe.fileno())) == product_stamp)
            hooks["folder"](parent, owners, 0o700)
            hooks["folder"](pair, owners, 0o700)
            hooks["check_media_mount"](app, media)
            need(all(os.path.samestat(os.fstat(fd), p.lstat()) for p, fd in held.items()))
            need(set(os.listdir(app)) in (set(APP) | {LOCK}, set(APP) | {LOCK, "enable"}))
            if "enable" in os.listdir(app):
                need(read(app, "enable", 65) == (binary_pin+"\n").encode())
            need(read(app, MARKER, 128) == b"happy-identity-required-v1\n")
            return {p: stamp(p.lstat()) for p in (var, app, store, media, target/"bin"/"happy",
                                                  *app.iterdir(), *store.iterdir())}

        initial = snapshot()
        blobs = catalog(exe, registration, read(store, INDEX, 2 << 20))
        need(set(os.listdir(store)) == set(blobs))
        app_files = {k: (v, None) for k,v in APP.items()}
        app_files[REG] = len(raw), registration_pin
        archives = {"app": archive(pair, "app", app, app_files, create),
                    "media": archive(pair, "media", store, blobs, create)}
        record = dict(format="happy-dsm-stopped-pair-v1", binary=binary_pin, registration=registration_pin,
                      observation=witness, archives=archives)
        digest = sha(canonical(record))
        if create:
            with (pair/"receipt.json").open("xb") as out:
                out.write(canonical(record))
                out.flush()
                os.fsync(out.fileno())
            os.fsync(pair_fd)
        else:
            need(digest == previous)
        stable = readback(pair, record, hooks)
        need(observe() == witness and snapshot() == initial)
        stable()
        check_layout()
        if create:
            publish(dest, pair, output.name)
        return digest


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=["create", "compare"])
    for name in ("output", "parent-id", "binary-sha256", "registration-sha256", "confirm", "receipt-sha256",
                 "tool-sha256", "lifecycle-sha256"):
        parser.add_argument("--"+name, action="append", default=[])
    args = parser.parse_args()
    try:
        create = args.mode == "create"
        need(all(len(x) == 1 for x in (args.output, args.parent_id, args.binary_sha256, args.registration_sha256))
             and (args.confirm == ["private-plaintext"] and not args.receipt_sha256 if create else
                  not args.confirm and len(args.receipt_sha256) == 1))
        digest = backup(Path(args.output[0]), args.parent_id[0], args.binary_sha256[0],
                        args.registration_sha256[0], None if create else args.receipt_sha256[0],
                        args.tool_sha256, args.lifecycle_sha256)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, RecursionError):
        parser.exit(1, "DSM pair not confirmed. Keep Happy stopped and inspect the private destination.\n")
    print("created" if create else "matched", digest)


if __name__ == "__main__":
    main()
