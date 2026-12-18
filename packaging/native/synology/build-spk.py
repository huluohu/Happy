#!/usr/bin/env python3
"""Assemble an unsigned DSM 7 SPK from independently reviewed staging inputs."""
import argparse
from contextlib import ExitStack
import ctypes
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys
import tarfile
import tempfile
import zlib

SPEC = importlib.util.spec_from_file_location("stage_metadata", Path(__file__).with_name("build-input-preflight.py"))
META = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(META)
HOOKS = {"preinst", "postinst", "preuninst", "postuninst", "preupgrade", "postupgrade", "start-stop-status"}
ICONS = {"PACKAGE_ICON.PNG": 64, "PACKAGE_ICON_256.PNG": 256}
TOP = {"INFO", "package.tgz", *ICONS}
FILES = {*TOP, "conf/privilege", *("scripts/" + name for name in HOOKS)}
FORMAT = "happy-synology-spk-input-v1"
DIGEST = re.compile(r"[a-f0-9]{64}")
GIT = re.compile(r"[a-f0-9]{40}")
MACHINES = {"amd64": 62, "arm64": 183}
MAX_TGZ = 96 << 20
MAX_EXPANDED = 192 << 20
CHUNK = 1 << 20


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def object_pairs(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def pinned(raw):
    return hashlib.sha256(raw).hexdigest()


def valid(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def regular_at(name, directory, maximum, mode=None):
    return META.read_bounded(directory, name, maximum=maximum, mode=mode)[0]


def review_input(path, expected):
    need(valid(DIGEST, expected), "invalid independent review digest")
    raw = regular_at(path, None, META.MAX_INPUT)
    need(pinned(raw) == expected, "review does not match approved digest")
    r = json.loads(raw, object_pairs_hook=object_pairs)
    need(type(r) is dict and set(r) == {
        "format", "package", "version", "dsmArch", "minimumDSM", "elfArch", "revision", "tree", "binarySHA256", "files"
    } and r["format"] == FORMAT and r["package"] == "Happy", "invalid review profile")
    need(all(isinstance(r[k], str) for k in ("version", "dsmArch", "minimumDSM", "elfArch"))
         and META.identifiers(r["package"], r["version"], r["dsmArch"], r["minimumDSM"])
         and r["elfArch"] in MACHINES and META.PAYLOAD_MACHINE.get(r["dsmArch"]) == MACHINES[r["elfArch"]]
         and valid(GIT, r["revision"]) and valid(GIT, r["tree"])
         and valid(DIGEST, r["binarySHA256"]), "invalid review target/source")
    need(type(r["files"]) is dict and set(r["files"]) == FILES
         and all(valid(DIGEST, digest) for digest in r["files"].values()), "invalid review file roster")
    return r


def file_profile(name):
    mode = 0o755 if name.startswith("scripts/") else 0o644
    limit = MAX_TGZ if name == "package.tgz" else CHUNK if name in ICONS else META.MAX_INPUT
    return mode, limit


def read_retained(path, pin, arch, r):
    need(valid(DIGEST, pin) and arch == r["dsmArch"], "independent retained digest and exact DSM target required")
    content = read_pinned_archive(path, pin)
    for name, (_, data) in content.items():
        need(pinned(data) == r["files"][name], "retained bytes differ from reviewed roster: "+name)
    return content


def read_pinned_archive(path, pin, *, generated=False):
    need(valid(DIGEST, pin), "independent retained digest required")
    need(path.is_absolute() and path.suffix == ".spk" and path.resolve(strict=True) == path,
         "expected canonical retained SPK")
    raw = regular_at(path, None, MAX_TGZ + (4 << 20))
    return decode_pinned_archive(raw, pin, generated=generated)


def decode_pinned_archive(raw, pin, *, generated=False):
    need(valid(DIGEST, pin) and 0 < len(raw) <= MAX_TGZ + (4 << 20)
         and pinned(raw) == pin, "retained SPK differs from approved digest")
    content, directories = {}, set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            name = member.name
            if name in ("conf", "scripts"):
                need(member.isdir() and member.mode == 0o755 and member.size == 0, "invalid retained directory")
                need(not generated or name not in directories, "duplicate pair directory")
                directories.add(name)
                continue
            need(name in FILES and name not in content and member.type == tarfile.REGTYPE
                 and not member.issparse() and not member.pax_headers, "unexpected retained SPK member")
            mode, limit = file_profile(name)
            need(member.mode == mode and 0 < member.size <= limit, "invalid retained metadata: "+name)
            with archive.extractfile(member) as stream:
                data = stream.read(member.size)
            need(len(data) == member.size, "incomplete retained member: "+name)
            content[name] = (mode, data)
    need(not generated or directories == {"conf", "scripts"}, "incomplete pair directories")
    need(content.keys() == FILES, "incomplete retained SPK")
    return content


def read_stage(path, r):
    need(path.is_absolute() and path.resolve(strict=True) == path, "stage must be a canonical absolute path")
    stage = META.open_directory(path)
    folders = {"": stage}
    try:
        folders["conf"] = META.open_directory("conf", stage)
        folders["scripts"] = META.open_directory("scripts", stage)
        expected = {"": TOP | {"conf", "scripts"}, "conf": {"privilege"}, "scripts": HOOKS}
        desc = {key: META.stamp(os.fstat(fd)) for key, fd in folders.items()}
        need(all(set(os.listdir(fd)) == expected[key] for key, fd in folders.items()), "unexpected stage roster")
        content = {}
        for name in sorted(FILES):
            folder, _, leaf = name.rpartition("/")
            mode, limit = file_profile(name)
            raw = regular_at(leaf, folders[folder], limit, mode)
            need(pinned(raw) == r["files"][name], "stage differs from approved bytes: " + name)
            content[name] = (mode, raw)
        need(all(desc[key] == META.stamp(os.fstat(fd)) for key, fd in folders.items())
             and desc[""] == META.stamp(path.lstat())
             and all(desc[key] == META.stamp(os.stat(key, dir_fd=stage, follow_symlinks=False))
                     for key in ("conf", "scripts")), "stage changed during read")
        return content
    finally:
        for fd in folders.values():
            os.close(fd)


def validate_stage(content, r):
    info = META.decode_info(content["INFO"][1])
    need(tuple(info[k] for k in ("package", "version", "arch", "os_min_ver"))
         == tuple(r[k] for k in ("package", "version", "dsmArch", "minimumDSM")), "INFO target differs")
    META.check_privilege(content["conf/privilege"][1])
    for name, pixels in ICONS.items():
        raw = content[name][1]
        need(len(raw) >= 33 and raw[:16] == b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
             and struct.unpack_from(">II", raw, 16) == (pixels, pixels), "invalid package icon: " + name)
    for hook in HOOKS:
        code = content["scripts/" + hook][1]
        first, sep, rest = code.partition(b"\n")
        need(first in (b"#!/bin/sh", b"#!/bin/bash") and sep and rest.strip() and b"\0" not in code,
             "invalid reviewed lifecycle hook: " + hook)
        if hook == "start-stop-status":
            commands = [line.strip() for line in rest.splitlines()
                        if line.strip() and not line.lstrip().startswith(b"#")]
            need(commands and not all(line in (b":", b"true", b"exit 0") for line in commands),
                 "start-stop-status must not be an unconditional-success placeholder")


class Expanded:
    def __init__(self, stream):
        self.stream = stream
        self.remaining = MAX_EXPANDED

    def read(self, size):
        block = self.stream.read(min(size, self.remaining + 1))
        self.remaining -= len(block)
        need(self.remaining >= 0, "payload expansion exceeds bound")
        return block


def payload_member(path):
    name = path.removeprefix("./")
    need(name and not name.startswith("/") and all(
        part not in ("", ".", "..") and len(part.encode()) <= 255
        and all(c.isprintable() and c != "\\" for c in part) for part in name.split("/"))
        and len(name.encode()) <= 1024, "unsafe payload member")
    return name


READBACK_ROOT = "share/happy/readback-v1"
READBACK_PROFILE = "staged-media-v2-read-only"
READBACK_SOURCES = ("scripts/export-dsm-folder-copy.py", "scripts/verify-native-folder-copy.py",
            "packaging/native/synology/backup-pair.py", "docker/cold-storage-pair.py",
            "docker/restore-cold-volume.py", "docker/stage-cold-restore.py", "docker/verify-cold-backup.py")

def sealed_readback_members(profile):
    need(type(profile) is dict and set(profile) == {"profile", "members"}
         and profile["profile"] == READBACK_PROFILE, "invalid sealed DSM readback profile")
    pins = profile["members"]
    need(type(pins) is dict and set(pins) == {READBACK_ROOT+"/"+name for name in READBACK_SOURCES}
         and all(valid(DIGEST, pin) and pin != "0"*64 for pin in pins.values()),
         "invalid sealed DSM readback member digests")
    return pins


def validate_payload(raw, r, *, generated_lifecycle=None, backup_pin=None, current_maintenance=None,
                     current_readback=None):
    backup = None
    if backup_pin is not None:
        need(generated_lifecycle is not None and valid(DIGEST, backup_pin),
             "expected generated lifecycle and independent backup tool digest")
    seen = {}
    required = {"bin/happy", "share/source.json"}
    maintenance = "share/happy/maintenance/"
    sibling = maintenance + "lifecycle.py"
    if current_maintenance is not None:
        need(generated_lifecycle is not None and current_maintenance.get(sibling) == generated_lifecycle
             and all(name.startswith(maintenance) and valid(DIGEST, pin)
                     for name, pin in current_maintenance.items()), "invalid generated maintenance approval")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gzip_stream:
        bounded = Expanded(gzip_stream)
        with tarfile.open(fileobj=bounded, mode="r|", bufsize=CHUNK) as archive:
            for count, member in enumerate(archive, 1):
                need(count <= 4096, "payload roster exceeds bound")
                name = "." if member.name == "." and member.isdir() else payload_member(member.name)
                need(name not in seen and (member.isdir() or member.isreg()) and not member.issparse() and not member.pax_headers
                     and member.mode in (0o644, 0o755) and (not member.isdir() or member.mode == 0o755),
                     "unsafe payload member: " + name)
                seen[name] = member.isdir()
                if current_readback is not None and (name == READBACK_ROOT or name.startswith(READBACK_ROOT+"/")):
                    need(name in current_readback and member.isreg() and member.mode == 0o644
                         and member.uid == member.gid == 0 and member.uname == member.gname == ""
                         and 0 < member.size <= META.MAX_INPUT, "unexpected DSM staged readback member")
                    with archive.extractfile(member) as stream:
                        data = stream.read(member.size)
                        need(len(data) == member.size and pinned(data) == current_readback[name],
                             "DSM staged readback tool differs from current source")
                    continue
                if current_maintenance is not None and name.startswith(maintenance):
                    need(name in current_maintenance and member.isreg() and member.mode == 0o644
                         and member.uid == member.gid == 0 and member.uname == member.gname == ""
                         and 0 < member.size <= META.MAX_INPUT, "invalid installed maintenance tool: " + name)
                    with archive.extractfile(member) as stream:
                        data = stream.read(member.size)
                        need(len(data) == member.size and pinned(data) == current_maintenance[name],
                             "installed maintenance tool differs from current source: " + name)
                    if backup_pin is not None and name == maintenance + "backup-pair.py":
                        need(pinned(data) == backup_pin, "installed backup tool differs from approval")
                        backup = data
                    continue
                if generated_lifecycle is not None and name == sibling:
                    need(member.isreg() and member.mode == 0o644 and 0 < member.size <= META.MAX_INPUT,
                         "invalid installed lifecycle file")
                    with archive.extractfile(member) as stream:
                        need(pinned(stream.read()) == generated_lifecycle,
                             "installed lifecycle differs from package callbacks")
                if backup_pin is not None and name == maintenance + "backup-pair.py":
                    need(member.isreg() and member.mode == 0o644 and 0 < member.size <= META.MAX_INPUT,
                         "invalid installed backup tool")
                    with archive.extractfile(member) as stream:
                        backup = stream.read(member.size)
                        need(len(backup) == member.size and pinned(backup) == backup_pin,
                             "installed backup tool differs from approval")
                if name not in required:
                    continue
                need(member.isreg() and 0 < member.size <= (64 << 20 if name == "bin/happy" else 4096),
                     "invalid required payload member: " + name)
                with archive.extractfile(member) as stream:
                    if name == "bin/happy":
                        binary = stream.read(member.size)
                        head = binary[:64]
                        need(len(binary) == member.size and len(head) == 64
                             and head[:7] == b"\x7fELF\x02\x01\x01" and member.mode == 0o755
                             and struct.unpack_from("<HHI", head, 16) == (2, MACHINES[r["elfArch"]], 1),
                             "Happy ELF does not match the reviewed target")
                        need(struct.unpack_from("<H", head, 52)[0] == len(head), "invalid Happy ELF header")
                        META.check_loadable_entry(head, member.size, lambda n, offset: binary[offset:offset+n])
                        need(pinned(binary) == r["binarySHA256"], "Happy bytes differ from approved SHA-256")
                        del binary
                    else:
                        marker = json.loads(stream.read(), object_pairs_hook=object_pairs)
                        need(marker == {"revision": r["revision"], "tree": r["tree"], "sha256": r["binarySHA256"]},
                             "payload source marker differs from approved review")
        while bounded.read(CHUNK):
            pass  # Check gzip CRC and enforce total expansion through the final byte.
    # Older generated SPKs had no maintenance tools. Any of these shipped
    # tools loads the sibling lifecycle, never the checkout's current copy.
    if generated_lifecycle is not None and any(maintenance + tool in seen for tool in (
            "backup-pair.py", "import-password-policy.py", "import-management-tls.py", "configure-launch.py")):
        need(sibling in seen, "missing installed lifecycle dependency")
    need(current_maintenance is None or current_maintenance.keys() <= seen.keys(),
         "missing current DSM maintenance tool")
    need(current_readback is None or current_readback.keys() <= seen.keys(),
         "missing approved DSM staged readback tools")
    need(required <= seen.keys(), "missing Happy payload or source marker")
    need(all(seen.get(str(parent), True) for name in seen for parent in PurePosixPath(name).parents),
         "payload path descends through a file")
    need(backup_pin is None or backup is not None, "missing approved backup tool")
    return backup


def publish_spk(candidate, output):
    # A transient second hard link would make an interrupted publication
    # unusable as a retained package. Move the sole name without clobbering.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(rename is not None, "SPK publication requires renameat2(RENAME_NOREPLACE)")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(candidate), -100, os.fsencode(output), 1):
        raise OSError(ctypes.get_errno(), "could not publish SPK without replacement")


def write_envelope(product, content):
    with tarfile.open(fileobj=product, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in ("conf", "scripts"):
            info = tarfile.TarInfo(name)
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(info)
        for name, (mode, raw) in sorted(content.items()):
            info = tarfile.TarInfo(name)
            info.mode, info.size = mode, len(raw)
            archive.addfile(info, io.BytesIO(raw))


def envelope_digest(content):
    # The handoff already decoded and verified the complete source members.
    # Hash their exact canonical outer encoding, including tar padding.
    class Sink:
        def __init__(self):
            self.digest = hashlib.sha256()
            self.size = 0

        def tell(self):
            return self.size

        def write(self, data):
            self.digest.update(data)
            self.size += len(data)
            return len(data)

    product = Sink()
    write_envelope(product, content)
    return product.digest.hexdigest()


def assemble(output, content, *, expected=None, preserve_failed=False):
    need(output.is_absolute() and output.suffix == ".spk" and output.parent.resolve(strict=True) == output.parent,
         "output must be an absolute .spk path in a canonical directory")
    need(not output.exists() and not output.is_symlink(), "output already exists")
    need(not output.parent.stat().st_mode & 0o022, "output parent is writable by other principals")
    with ExitStack() as stack:
        parent = META.open_directory(output.parent)
        stack.callback(os.close, parent)
        if preserve_failed:
            import secrets
            info = os.fstat(parent)
            need(expected is not None and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) == 0o700 and os.path.samestat(info, output.parent.lstat()),
                 "private retained handoff required")
            candidate = output.parent/(".happy-spk-"+secrets.token_hex(16))
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            product = stack.enter_context(os.fdopen(os.open(candidate.name, flags, 0o600, dir_fd=parent), "w+b"))
        else:
            work = stack.enter_context(tempfile.TemporaryDirectory(prefix=".happy-spk-", dir=output.parent))
            candidate = Path(work) / "candidate"
            product = stack.enter_context(candidate.open("x+b"))
        fd = product.fileno()
        os.fchmod(fd, 0o600)
        write_envelope(product, content)
        product.flush()
        os.fsync(fd)
        original = os.fstat(fd)
        product.seek(0)
        with tarfile.open(fileobj=product, mode="r:") as archive:
            seen = set()
            for member in archive:
                name = member.name
                need(name not in seen, "duplicate SPK member")
                seen.add(name)
                if name in ("conf", "scripts"):
                    need(member.isdir() and member.mode == 0o755 and member.size == 0, "invalid SPK directory")
                    continue
                need(name in content and member.isreg() and not member.issparse(), "invalid SPK member")
                mode, raw = content[name]
                need(member.mode == mode and member.size == len(raw), "SPK member metadata differs: " + name)
                with archive.extractfile(member) as stream:
                    need(hashlib.file_digest(stream, "sha256").hexdigest() == pinned(raw),
                         "SPK member readback differs: " + name)
            need(seen == FILES | {"conf", "scripts"}, "SPK readback roster differs")
        product.seek(0)
        digest = hashlib.file_digest(product, "sha256").hexdigest()
        need(META.stamp(original) == META.stamp(os.fstat(fd)) == META.stamp(candidate.lstat())
             and original.st_nlink == 1 and stat.S_IMODE(original.st_mode) == 0o600
             and os.path.samestat(os.fstat(parent), output.parent.lstat()), "SPK changed before publication")
        # A retained package must reproduce exactly, including the outer tar
        # header order and padding. Never publish a merely similar replacement.
        need(expected is None or digest == expected, "reconstructed SPK differs from retained release")
        publish_spk(candidate, output)
        # Re-read the held inode, not a potentially different output. A
        # failed acknowledgement never removes or replaces the final name.
        os.fsync(parent)
        published = os.fstat(fd)
        product.seek(0)
        need(published.st_size == original.st_size and published.st_mode == original.st_mode
             and published.st_nlink == 1 and published.st_uid == original.st_uid
             and published.st_gid == original.st_gid
             and hashlib.file_digest(product, "sha256").hexdigest() == digest
             and META.stamp(published) == META.stamp(os.fstat(fd)) == META.stamp(output.lstat())
             and os.path.samestat(os.fstat(parent), output.parent.lstat())
             and not os.fstat(parent).st_mode & 0o022 and output.parent.resolve(strict=True) == output.parent,
             "published SPK could not be confirmed")
        return digest


def predecessor_lifecycle(content, prior):
    # These pairs claim Happy-generated callbacks, not arbitrary reviewed
    # shell scripts. Compare their original bodies, never execute them or
    # substitute the lifecycle from the newer checkout.
    identity = set()
    for hook in HOOKS:
        raw = content["scripts/"+hook][1]
        prefix = ('#!/bin/sh\n[ -x /usr/bin/python3 ] || exit 4\n'
                  f'exec /usr/bin/python3 -IBS - {hook} {prior["binarySHA256"]} ').encode()
        header, sep, body = raw.partition(b'"$@" <<\'HAPPY_PY\'\n')
        versioned = prefix + prior["version"].encode() + b" "
        need(sep and header in (prefix, versioned) and body.endswith(b"\nHAPPY_PY\n"),
             "predecessor lifecycle invocation differs")
        code = body.removesuffix(b"HAPPY_PY\n")
        need(code.strip() and b"HAPPY_PY" not in code.splitlines(),
             "invalid predecessor lifecycle body")
        identity.add((header == versioned, pinned(code)))
    need(len(identity) == 1, "inconsistent predecessor lifecycle")
    return identity.pop()


def require_generated_minimum(minimum):
    # The versioned Happy hook reads SYNOPKG_PKGVAR before dispatch.
    need(int(minimum.split("-")[1]) >= 40314,
         "Happy package data requires DSM 7.0-40314 or later")


def validate_reviewed_payload(content, r, *, fresh=False):
    # A complete manual roster is still an independent review. If even one
    # hook uses Happy's generated wrapper, check all seven against this
    # package's own INFO and product, including the older versionless form.
    generated = b'#!/bin/sh\n[ -x /usr/bin/python3 ] || exit 4\nexec /usr/bin/python3 -IBS - '
    lifecycle = None
    if any(content["scripts/"+hook][1].startswith(generated)
           and b'"$@" <<\'HAPPY_PY\'\n' in content["scripts/"+hook][1] for hook in HOOKS):
        versioned, lifecycle = predecessor_lifecycle(content, r)
        if fresh and versioned:
            require_generated_minimum(r["minimumDSM"])
    validate_payload(content["package.tgz"][1], r, generated_lifecycle=lifecycle)


def export_cold_tool(args):
    # Workstation operation only. Never run scripts from a retained package
    # or extract paths selected by its tar headers.
    output = Path(args.output)
    need(os.getuid() == os.geteuid() > 0 and not any(k.startswith("SYNOPKG_") for k in os.environ)
         and output.is_absolute() and str(output) == args.output and not os.path.lexists(output)
         and output.parent.resolve(strict=True) == output.parent, "new offline destination required")
    sources = [Path(args.retained_spk), Path(args.review)]
    stamps = {path: META.stamp(path.lstat()) for path in sources}

    def unchanged():
        need(len(stamps) == 2 and all(path.resolve(strict=True) == path and META.stamp(path.lstat()) == old
                                      for path, old in stamps.items()), "retained material changed")

    unchanged()
    review = review_input(args.review, args.review_sha256)
    content = read_retained(sources[0], args.retained_sha256, args.retained_dsm_arch, review)
    need(envelope_digest(content) == args.retained_sha256, "expected a canonical retained SPK")
    validate_stage(content, review)
    _, lifecycle = predecessor_lifecycle(content, review)
    data = validate_payload(content["package.tgz"][1], review,
                            generated_lifecycle=lifecycle, backup_pin=args.tool_sha256)
    unchanged()
    name = "backup-pair.py"
    with ExitStack() as stack:
        parent = META.open_directory(output.parent)
        stack.callback(os.close, parent)

        def private(fd, path):
            info = os.fstat(fd)
            need(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
                 and path.resolve(strict=True) == path and os.path.samestat(info, path.lstat()),
                 "expected same private 0700 directory")

        private(parent, output.parent)
        tmp = stack.enter_context(tempfile.TemporaryDirectory(dir=output.parent, prefix=".happy-cold-"))
        candidate = Path(tmp)/"offline"
        candidate.mkdir(mode=0o700)
        folder = META.open_directory(candidate)
        stack.callback(os.close, folder)
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=folder)
        stream = stack.enter_context(os.fdopen(fd, "wb"))
        need(stream.write(data) == len(data), "incomplete tool")
        stream.flush()
        os.fchmod(fd, 0o644)
        os.fsync(fd)
        expected = META.stamp(os.fstat(fd))

        def confirm(path):
            private(parent, output.parent)
            private(folder, path)
            need(set(os.listdir(folder)) == {name} and META.stamp(os.fstat(fd)) == expected
                 and META.read_bounded(folder, name, mode=0o644) == (data, expected),
                 "offline tool changed")
            unchanged()

        os.fsync(folder)
        confirm(candidate)
        publish_spk(candidate, output)
        os.fsync(parent)
        confirm(output)


def cold_tool_main(argv):
    parser = argparse.ArgumentParser(prog="build-spk.py --export-cold-tool", allow_abbrev=False,
        description="Recover only the independently reviewed offline backup-pair.py from its original SPK. "
                    "No execution, installation, authorization or data restoration.")
    for key in ("retained-spk", "retained-sha256", "retained-dsm-arch", "review", "review-sha256",
                "tool-sha256", "output"):
        parser.add_argument("--"+key, action="append", required=True)
    args = parser.parse_args(argv)
    for name, values in vars(args).items():
        if len(values) != 1:
            parser.error("supply each input exactly once")
        setattr(args, name, values[0])
    try:
        export_cold_tool(args)
    except (OSError, ValueError, EOFError, tarfile.TarError, RecursionError, zlib.error):
        parser.exit(1, "Offline tool export unconfirmed; preserve any output without running it.\n")
    print(json.dumps({"status": "offline-tool-exported", "sha256": args.tool_sha256, "executed": False}))


def main():
    if sys.argv[1:2] == ["--export-cold-tool"]:
        cold_tool_main(sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--stage", type=Path)
    source.add_argument("--retained-spk", type=Path)
    parser.add_argument("--retained-sha256")
    parser.add_argument("--retained-dsm-arch")
    parser.add_argument("--review", required=True)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        r = review_input(args.review, args.review_sha256)
        if args.stage is not None:
            need(args.retained_sha256 is None and args.retained_dsm_arch is None, "unexpected retained options")
            need(not args.output.is_relative_to(args.stage), "output must be outside the stage")
            content = read_stage(args.stage, r)
        else:
            content = read_retained(args.retained_spk, args.retained_sha256, args.retained_dsm_arch, r)
        validate_stage(content, r)
        validate_reviewed_payload(content, r, fresh=args.stage is not None)
        digest = assemble(args.output, content, expected=args.retained_sha256)
    except (OSError, ValueError, EOFError, tarfile.TarError, RecursionError, zlib.error) as error:
        parser.exit(1, f"SPK assembly refused: {error}\n")
    print(json.dumps({"status": "unsigned-spk-assembled-and-read-back", "sha256": digest,
                      "signed": False, "installationVerified": False, "runtimeVerified": False,
                      "dsmCompatibilityVerified": False}, sort_keys=True))


if __name__ == "__main__":
    main()
