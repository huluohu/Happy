#!/usr/bin/env python3
"""Prepare one unsigned-build QDK 2.5.4 project, without invoking the vendor tools."""
import argparse
from contextlib import ExitStack, suppress
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess

FORMAT = "happy-qdk-project-input-v1"
ACTOR_FORMAT = "happy-qdk-project-local-actor-input-v1"
ACTOR_HOOK = "Happy-local-actor.sh"
ACTOR_HELPER = "happy-qnap-owned-start"
STORAGE = "application-state-and-user-files-outside-package-root"
LIMITS = {"happy": 64 << 20, "Happy.sh": 65536, "package_routines": 65536, "THIRD_PARTY_NOTICES.md": 1 << 20}
MACHINES = {"x86_64": 62, "arm_64": 183}
HASH = r"[a-f0-9]{64}"
GIT = r"[a-f0-9]{40}"
VERSION = r"[0-9]+(?:\.[0-9]+){1,3}"
PATH = r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*"
PHDR = struct.Struct("<IIQQQQQQ")
QDK_ASSET_SHA256 = "b6c0b95b61c11e24b9b50d76a647a7d420fdd5d31d36176e411ab8d604ff55d3"


def need(ok, label):
    if not ok:
        raise ValueError(label)


def match(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(s):
    return s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def unique(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs), "duplicate review key")
    return obj


def read_regular(name, directory, limit):
    handle = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        st = os.fstat(handle)
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not st.st_mode & 0o022
             and 0 < st.st_size <= limit, "unsafe input member")
        held = stamp(st)
        with os.fdopen(os.open(f"/proc/self/fd/{handle}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
            need(stamp(os.fstat(f.fileno())) == held, "changed input member")
            raw = f.read(st.st_size + 1)
            need(len(raw) == st.st_size and stamp(os.fstat(f.fileno()))
                 == stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)) == held, "changed input member")
        return raw
    finally:
        os.close(handle)


def member_limits(profile):
    return LIMITS | {ACTOR_HELPER: 64 << 20, ACTOR_HOOK: LIMITS["Happy.sh"]} if profile == ACTOR_FORMAT else LIMITS


def review(path, pin):
    need(match(HASH, pin), "invalid independent review digest")
    return review_bytes(read_regular(path, None, 65536), pin)


def review_bytes(raw, pin):
    need(match(HASH, pin) and 0 < len(raw) <= 65536 and digest(raw) == pin, "review does not match independent digest")
    r = json.loads(raw, object_pairs_hook=unique)
    need(type(r) is dict and set(r) == {
        "format", "revision", "tree", "qdkArch", "version", "minimumQTS", "storage", "files"
    } and r["format"] in (FORMAT, ACTOR_FORMAT) and match(GIT, r["revision"]) and match(GIT, r["tree"]), "invalid review profile")
    need(type(r["qdkArch"]) is str and r["qdkArch"] in MACHINES, "invalid QDK architecture")
    need(match(VERSION, r["version"]) and len(r["version"]) <= 10, "invalid QDK version")
    need(match(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", r["minimumQTS"]), "invalid minimum QTS version")
    need(r["storage"] == STORAGE, "invalid reviewed storage separation")
    need(type(r["files"]) is dict and set(r["files"]) == member_limits(r["format"]).keys()
         and all(match(HASH, value) for value in r["files"].values()), "invalid reviewed input roster")
    return r


def directory_inputs(path, limits):
    initial = stamp(path.lstat())
    need(path.is_absolute() and path.resolve(strict=True) == path, "input must be a canonical absolute directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stamp(before) == initial, "input directory changed")
        need(not before.st_mode & 0o022 and set(os.listdir(fd)) == limits.keys(), "wrong input directory or roster")

        def members():
            return {name:stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) for name in limits}

        # An in-place edit of an earlier member may leave the directory
        # timestamp untouched. Keep both checks around the entire read.
        held = members()
        files = {key:read_regular(key,fd,limit) for key,limit in limits.items()}
        need(held == members(), "input member changed during snapshot")
        need(initial == stamp(os.fstat(fd)) == stamp(path.lstat())
             and path.resolve(strict=True) == path, "input directory changed")
        return files
    finally:
        os.close(fd)


def inputs(path, r):
    files = directory_inputs(path, member_limits(r["format"]))
    need(all(digest(raw) == r["files"][key] for key,raw in files.items()), "input differs from approved bytes")
    return files


def validate_elf(raw, selector):
    reason = "Happy must be the exact architecture's static, loadable ELF"
    need(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01"
         and struct.unpack_from("<HHI",raw,16) == (2,MACHINES[selector],1),reason)
    entry, table = struct.unpack_from("<QQ",raw,24)
    length,size,count = struct.unpack_from("<HHH",raw,52)
    need(length == 64 and size == PHDR.size and 1 <= count <= 128
         and 64 <= table <= len(raw) - count*size, reason)
    covered = False
    for kind, flags, offset, virtual, _, available, memory, align in PHDR.iter_unpack(raw[table:table+count*size]):
        need(kind not in (2,3), reason)  # No dynamic linker or interpreter.
        if kind != 1:
            continue
        need(available <= memory and offset <= len(raw)-available and virtual <= (1 << 64)-memory
             and (not available or offset % 4096 == virtual % 4096)
             and (align in (0,1) or align & (align-1) == 0 and offset % align == virtual % align), reason)
        covered |= bool(flags & 1 and virtual <= entry < virtual+available)
    need(covered, reason)


def validate_hooks(service, routines):
    need(service.startswith(b"#!/bin/sh\n") and b"\0" not in service+routines, "invalid lifecycle hook")
    body = [line.strip() for line in service.splitlines()[1:]
            if line.strip() and not line.lstrip().startswith(b"#")]
    need(body and not all(line in (b":", b"true", b"exit 0") for line in body), "unconditional-success service placeholder")
    for raw in (service,routines):
        result = subprocess.run(["/bin/sh","-n"], input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={"PATH":"/usr/bin:/bin","LC_ALL":"C"}, timeout=4)
        need(result.returncode == 0, "invalid lifecycle shell syntax")
    for name in (b"pkg_pre_install",b"pkg_post_install"):
        need(re.search(rb"(?m)^[ \t]*"+name+rb"[ \t]*\(\)[ \t]*(?:\n[ \t]*)?\{",routines) is not None,
             "missing reviewed install routine")
    need(re.search(rb"(?m)^[ \t]*PKG_PRE_REMOVE=",routines) is not None, "missing reviewed pre-remove routine")


def output_path(path):
    # Legacy QDK includes shell call sites that do not quote all paths.
    need(match(PATH,str(path)) and path.parent.resolve(strict=True) == path.parent
         and path.name not in (".","..") and not path.exists() and not path.is_symlink(),
         "output must be a new canonical QDK-safe path")
    need(not path.parent.stat().st_mode & 0o022, "unsafe output parent")


def project_digest(files):
    # The same portable pin can be reviewed from a retained preparation
    # report's files object. Never substitute a digest from the receiving host.
    return digest(json.dumps(files, sort_keys=True, separators=(",", ":")).encode("ascii"))


def source_marker(r):
    return (json.dumps({"revision":r["revision"],"tree":r["tree"],"sha256":r["files"]["happy"]},sort_keys=True)+"\n").encode()


def actor_config(selector, product, marker, service, hook, helper):
    need(selector in MACHINES and all(match(HASH, x) for x in (product, marker, service, hook, helper)),
         "invalid package actor marker")
    return f'happy_actor_v1="{selector}:{product}:{marker}:{service}:{hook}:{helper}"\n'.encode()


def vendor_config(selector, product, marker, service):
    need(selector in MACHINES and all(match(HASH, x) for x in (product, marker, service)),
         "invalid package vendor marker")
    return f'happy_vendor_v1="{selector}:{product}:{marker}:{service}"\n'.encode()


def config_bytes(r):
    base = ('QPKG_NAME="Happy"\nQPKG_DISPLAY_NAME="Happy"\n'
            f'QPKG_VER="{r["version"]}"\nQPKG_AUTHOR="Happy"\nQPKG_RC_NUM="101"\n'
            f'QTS_MINI_VERSION="{r["minimumQTS"]}"\nQPKG_SERVICE_PROGRAM="Happy.sh"\n').encode()
    if r.get("format") == ACTOR_FORMAT:
        files = r["files"]
        base += actor_config(r["qdkArch"], files["happy"], digest(source_marker(r)),
                             files["Happy.sh"], files[ACTOR_HOOK], files[ACTOR_HELPER])
    elif r.get("format") == FORMAT:
        base += vendor_config(r["qdkArch"], r["files"]["happy"], digest(source_marker(r)), r["files"]["Happy.sh"])
    return base


def write_project(project, qbuild_output, stage, files, r):
    output_path(project)
    output_path(qbuild_output)
    roots = (project,qbuild_output,stage)
    need(not any(a.is_relative_to(b) or b.is_relative_to(a) for i,a in enumerate(roots) for b in roots[i+1:]),
         "input, QDK project and future builds must be disjoint")
    selector = r["qdkArch"]
    config = config_bytes(r)
    marker = source_marker(r)
    roster = {"qpkg.cfg":(0o644,config),"package_routines":(0o644,files["package_routines"]),
              "shared/Happy.sh":(0o755,files["Happy.sh"]),
              "shared/share/happy/THIRD_PARTY_NOTICES.md":(0o644,files["THIRD_PARTY_NOTICES.md"]),
              f"{selector}/bin/happy":(0o755,files["happy"]),f"{selector}/share/source.json":(0o644,marker)}
    if r["format"] == ACTOR_FORMAT:
        roster.update({f"shared/{ACTOR_HOOK}": (0o755, files[ACTOR_HOOK]),
                       f"{selector}/bin/{ACTOR_HELPER}": (0o755, files[ACTOR_HELPER])})
    return publish_project(project, roster)


def publish_project(project, roster):
    # Keep the requested name absent while staging. Never clean up through
    # that name, including when a competing builder publishes there first.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise OSError("QDK project requires Linux renameat2(RENAME_NOREPLACE)")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as held:
        def keep(fd):
            held.callback(os.close, fd)
            return fd

        parent = keep(os.open(project.parent, flags))
        need(not os.fstat(parent).st_mode & 0o022, "unsafe output parent")
        draft = ".happy-qdk-" + secrets.token_hex(16)
        created = []

        def directory(base, name, mode):
            os.mkdir(name, mode, dir_fd=base)
            fd = keep(os.open(name, flags, dir_fd=base))
            created.append((base, name, fd, True))
            return fd

        def unchanged(base, name, fd):
            return os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=base, follow_symlinks=False))

        try:
            root = directory(parent, draft, 0o700)
            dirs = {Path("."):root}
            members = {}
            for name,(mode,raw) in sorted(roster.items()):
                path = Path(name)
                for d in reversed(path.parents):
                    if d not in dirs:
                        dirs[d] = directory(dirs[d.parent], d.name, 0o755)
                base = dirs[path.parent]
                fd = keep(os.open(path.name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC,
                                  0o600, dir_fd=base))
                created.append((base, path.name, fd, False))
                with os.fdopen(fd, "wb", closefd=False) as f:
                    f.write(raw)
                os.fchmod(fd, mode)
                os.fsync(fd)
                members[name] = fd, stamp(os.fstat(fd))

            output = {}
            for name,(mode,raw) in roster.items():
                fd, initial = members[name]
                os.lseek(fd, 0, os.SEEK_SET)
                with os.fdopen(fd, "rb", closefd=False) as f:
                    output[name] = hashlib.file_digest(f, "sha256").hexdigest()
                info = os.fstat(fd)
                need(stamp(info) == initial and info.st_nlink == 1
                     and stat.S_IMODE(info.st_mode) == mode and output[name] == digest(raw),
                     "staged project readback differs")
            directory_stamps = {fd: stamp(os.fstat(fd)) for fd in dirs.values()}
            for fd in reversed(dirs.values()):
                os.fsync(fd)

            def verify(root_name):
                for fd, initial in directory_stamps.items():
                    current = stamp(os.fstat(fd))
                    # Only the root's ctime may change on publication.
                    need((current[:-1] == initial[:-1] if fd == root else current == initial)
                         and set(os.listdir(fd)) == {name for base,name,_,_ in created if base == fd},
                         "QDK project directory changed")
                need(all(unchanged(base, name, fd) for base,name,fd,_ in created[1:])
                     and all(stamp(os.fstat(fd)) == initial for fd,initial in members.values())
                     and unchanged(parent, root_name, root)
                     and not os.fstat(parent).st_mode & 0o022
                     and os.path.samestat(os.fstat(parent), project.parent.lstat())
                     and project.parent.resolve(strict=True) == project.parent, "QDK project changed")

            verify(draft)
            if rename(parent, os.fsencode(draft), parent, os.fsencode(project.name), 1):
                raise OSError(ctypes.get_errno(), "QDK project requires new output and renameat2(RENAME_NOREPLACE)")
        except BaseException:
            # Preserve unrecognized entries and the original failure. Only
            # unwind matching private names, never nonempty directories.
            # A signal can arrive after renameat2 succeeds. Our descriptors
            # would then refer to the published files. Do nothing unless the
            # original private directory is still at its own staging name.
            with suppress(OSError):
                if created and unchanged(parent, draft, created[0][2]):
                    for base,name,fd,is_dir in reversed(created):
                        with suppress(OSError):
                            if unchanged(base, name, fd):
                                (os.rmdir if is_dir else os.unlink)(name, dir_fd=base)
            raise

        # After the rename even a failed sync or changed name is an
        # uncertain publication. Never roll back through either name.
        try:
            os.fsync(parent)
            verify(project.name)
        except (OSError, ValueError, RuntimeError) as exc:
            raise OSError("QDK project publication not confirmed; inspect output before retrying") from exc
        return output


def validate_vendor(files, profile):
    # Stock QDK 2.5.4 shared/init.sh (including qbuild --create-env)
    # reports success for these unimplemented actions. Detect the exact
    # placeholders, not arbitrary shell commands. Absence proves no behavior.
    actions = (b": ADD START ACTIONS HERE", b": ADD STOP ACTIONS HERE")
    need(not any(line.strip() in actions for line in files["Happy.sh"].splitlines()),
         "QDK service placeholder: implement both start and stop before review")
    validate_hooks(files["Happy.sh"],files["package_routines"])
    # Reject an accidental profile mismatch before qbuild. Independent
    # approval and the runtime profile checks remain mandatory.
    need(profile == ACTOR_FORMAT or
         not files["package_routines"].startswith(b"# happy-qdk-disabled-install-v1\n"),
         "disabled installation routines require the local actor profile")
    # Both profiles register Happy.sh with QTS. Only the separate local
    # actor entry can rely on a retained manager and its inherited FD 3.
    expected = read_regular(Path(__file__).parent/"Happy.sh",None,LIMITS["Happy.sh"])
    # Earlier packaged actors also require FD 3. Updating the local
    # hook must never make its predecessors valid vendor entries.
    prior_actors = {
        "fe861fac03434348a618d7ff09d32eabfdbe937fdc8383813ba8979994070ee0",
        "e1617d3057a3a887dc91c9aa0c5a0c16952cadfae435dc84347758928ea02622",
    }
    need(files["Happy.sh"] != expected and digest(files["Happy.sh"]) not in prior_actors,
         "local actor hook is not a vendor lifecycle hook")
    return expected


def vendor_inputs(path, profile):
    files = directory_inputs(path, {k:v for k,v in LIMITS.items() if k != "happy"})
    actor = validate_vendor(files, profile)
    return files, actor


def approved_inputs(stage, r):
    files = inputs(stage,r)
    validate_elf(files["happy"],r["qdkArch"])
    expected = validate_vendor(files, r["format"])
    if r["format"] == ACTOR_FORMAT:
        validate_elf(files[ACTOR_HELPER],r["qdkArch"])
        need(files[ACTOR_HELPER] != files["happy"], "local actor helper must be distinct from Happy")
        validate_hooks(files[ACTOR_HOOK],files["package_routines"])
        need(files[ACTOR_HOOK] == expected, "local actor hook differs from source")
    return files


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not self.default:
            parser.error(option_string + " supplied more than once")
        setattr(namespace, self.dest, True if self.nargs == 0 else value)


def main():
    p = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--input",required=True,action=Once,type=Path)
    p.add_argument("--review",required=True,action=Once)
    p.add_argument("--review-sha256",required=True,action=Once)
    p.add_argument("--output",required=True,action=Once,type=Path)
    p.add_argument("--qbuild-output",required=True,action=Once,type=Path)
    args = p.parse_args()
    try:
        r = review(args.review,args.review_sha256)
        files = approved_inputs(args.input, r)
        output = write_project(args.output,args.qbuild_output,args.input,files,r)
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError) as e:
        p.exit(1,f"QDK project refused: {e}\n")
    print(json.dumps({"status":"qdk-project-prepared-and-read-back","qdkVersion":"2.5.4",
                      "expectedVendorAmd64DebSHA256":QDK_ASSET_SHA256,
                      "qbuildArgv":["qbuild","--root",str(args.output),"--build-arch",r["qdkArch"],
                                    "--build-dir",str(args.qbuild_output)],
                      "projectSHA256":project_digest(output),"files":output,"freshGuardRequired":True,"qbuildExecuted":False,"packageBuilt":False,
                      "signed":False,"installationVerified":False,"runtimeVerified":False,
                      **({"localActorLauncherStaged":True,"appCenterVerified":False}
                         if r["format"] == ACTOR_FORMAT else {}),
                      "storage":r["storage"]},sort_keys=True))


if __name__ == "__main__":
    main()
