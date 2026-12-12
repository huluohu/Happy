#!/usr/bin/env python3
"""Check explicit DSM 7 stage metadata before SPK packing. Never installs/builds."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

MAX_INPUT = 65_536
MAX_PAYLOAD = 128 << 20
# Exact DSM SDK family labels plus the two selected device platform labels.
# Membership comes from Synology's Platform and Arch Value Mapping Table.
PAYLOAD_MACHINE = {"x86_64": 62, "geminilake": 62, "armv8": 183, "rtd1619b": 183}
FORMAT = "happy-dsm-stage-metadata-v1"
CORE = {"package", "version", "arch", "os_min_ver", "maintainer", "description"}
IDENT = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
ARCH = re.compile(r"[a-z][a-z0-9_]{0,31}")
VERSION = re.compile(r"[0-9]{1,10}(?:\.[0-9]{1,10}){0,2}-[0-9]{1,10}")
DSM = re.compile(r"7\.[0-9]{1,2}-[0-9]{5,10}")
VALUE = r'[^"$`\\]*'
PROPERTY = re.compile(rf'([A-Za-z][A-Za-z0-9_]*)[ 	]*=[ 	]*"({VALUE})"[ 	]*')
DESCRIPTION_START = re.compile(rf'description[ 	]*=[ 	]*"({VALUE})')
DESCRIPTION_END = re.compile(rf'({VALUE})"[ 	]*')
DESCRIPTION_LINE = re.compile(VALUE)


class Refusal(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Refusal(reason)


def identifiers(package, version, arch, minimum):
    return (
        IDENT.fullmatch(package) and VERSION.fullmatch(version)
        and all(int(number) <= 2**31 - 1 for number in re.split(r"[.-]", version))
        and ARCH.fullmatch(arch) and arch not in {"noarch", "all"}
        and DSM.fullmatch(minimum) and 40000 <= int(minimum.split("-")[1]) <= 2**31 - 1
    )


def info_lines(raw):
    for line in raw.decode("utf-8", errors="strict").split("\n"):
        need(all(c == "\t" or (32 <= ord(c) and ord(c) != 127 and c.isprintable()) for c in line), "info_invalid")
        yield line


def decode_info(raw):
    out = {}
    lines = info_lines(raw)
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = PROPERTY.fullmatch(stripped)
        if match is not None:
            name, value = match.groups()
        else:
            # DSM INFO permits a quoted description spanning several lines.
            # No other field, shell interpolation, or quoting syntax is added.
            start = DESCRIPTION_START.fullmatch(line.lstrip())
            need(start is not None, "info_invalid")
            pieces = [start[1]]
            for continuation in lines:
                end = DESCRIPTION_END.fullmatch(continuation)
                if end is not None:
                    pieces.append(end[1])
                    break
                need(DESCRIPTION_LINE.fullmatch(continuation) is not None, "info_invalid")
                pieces.append(continuation)
            else:
                raise Refusal("info_invalid")
            name, value = "description", "\n".join(pieces)
        need(name not in out and value, "info_invalid")
        out[name] = value
    need(CORE == out.keys(), "info_invalid")
    need(all(out[name].strip() for name in ("maintainer", "description")), "info_invalid")
    need(identifiers(out["package"], out["version"], out["arch"], out["os_min_ver"]), "info_invalid")
    return out


def unique_json(pairs):
    obj = dict(pairs)
    need(len(pairs) == len(obj), "privilege_invalid")
    return obj


def check_privilege(raw):
    try:
        obj = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=unique_json)
    except (ValueError, RecursionError) as exc:
        raise Refusal("privilege_invalid") from exc
    need(obj == {"defaults": {"run-as": "package"}}, "privilege_invalid")


def open_directory(path, fd=None):
    d = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    if os.fstat(d).st_mode & 0o022:
        os.close(d)
        raise Refusal("unsafe_input")
    return d


def stamp(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_nlink, s.st_mtime_ns, s.st_ctime_ns


def read_bounded(fd, name, *, maximum=MAX_INPUT, mode=None):
    # O_NONBLOCK alone doesn't keep an unexpected special file from being
    # opened for data. Inspect a path-only descriptor first, then read the
    # same inode through the kernel link without reopening its staging name.
    handle = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        state = os.fstat(handle)
        need(stat.S_ISREG(state.st_mode) and state.st_nlink == 1 and not state.st_mode & 0o022
             and 0 < state.st_size <= maximum and (mode is None or stat.S_IMODE(state.st_mode) == mode),
             "unsafe_input")
        original = stamp(state)
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(f"/proc/self/fd/{handle}", flags), "rb") as stream:
            need(stamp(os.fstat(stream.fileno())) == original, "unsafe_input")
            raw = stream.read(state.st_size + 1)
            need(len(raw) == state.st_size and stamp(os.fstat(stream.fileno())) == original
                 and stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == original, "unsafe_input")
        return raw, original
    finally:
        os.close(handle)



ELF_PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
ELF_MAX_PROGRAM_HEADERS = 128


def check_loadable_entry(header, size, read_at):
    reason = "payload_elf_layout_invalid"
    entry, table_offset = struct.unpack_from("<QQ", header, 24)
    item_size, count = struct.unpack_from("<HH", header, 54)
    need(item_size == ELF_PROGRAM_HEADER.size and 1 <= count <= ELF_MAX_PROGRAM_HEADERS
         and table_offset >= len(header) and table_offset <= size - item_size * count,
         reason)
    wanted = item_size * count
    table = read_at(wanted, table_offset)
    need(len(table) == wanted, reason)
    executable = False
    for segment, flags, offset, vaddr, _, file_size, memory_size, align in ELF_PROGRAM_HEADER.iter_unpack(table):
        if segment != 1:  # PT_LOAD
            continue
        need(file_size <= memory_size and offset <= size - file_size
             and vaddr <= (1 << 64) - memory_size, reason)
        need(align in (0, 1) or (align & (align - 1) == 0 and vaddr % align == offset % align),
             reason)
        # 4 KiB is the supported architectures' minimum, not a target page-size claim.
        need(not file_size or vaddr % 4096 == offset % 4096, reason)
        if flags & 1 and vaddr <= entry < vaddr + file_size:  # PF_X
            executable = True
    need(executable, reason)



def checked_payload(stack, stage, arch, digest):
    need(re.fullmatch(r"[a-f0-9]{64}", digest), "payload_pin_invalid")
    machine = PAYLOAD_MACHINE.get(arch)
    need(machine is not None, "payload_arch_unsupported")
    package = open_directory("package", stage)
    stack.callback(os.close, package)
    bin_dir = open_directory("bin", package)
    stack.callback(os.close, bin_dir)
    handle = os.open("happy", os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=bin_dir)
    stack.callback(os.close, handle)
    state = os.fstat(handle)
    # DSM assigns this tree to the package account for run-as=package.
    # That account selects the owner class; group/other execute is not enough.
    need(stat.S_ISREG(state.st_mode) and state.st_nlink == 1
         and not state.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
         and state.st_mode & stat.S_IXUSR and 64 <= state.st_size <= MAX_PAYLOAD, "unsafe_input")
    edges = [(stage, "package", package, stamp(os.fstat(package))),
             (package, "bin", bin_dir, stamp(os.fstat(bin_dir))),
             (bin_dir, "happy", handle, stamp(state))]
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(f"/proc/self/fd/{handle}", flags), "rb") as stream:
        need(stamp(os.fstat(stream.fileno())) == stamp(state), "unsafe_input")
        header = stream.read(64)
        need(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
             and struct.unpack_from("<HHI", header, 16) in {(2, machine, 1), (3, machine, 1)},
             "payload_arch_mismatch")
        need(struct.unpack_from("<H", header, 52)[0] == len(header), "payload_elf_layout_invalid")
        check_loadable_entry(header, state.st_size, lambda n, offset: os.pread(stream.fileno(), n, offset))
        h = hashlib.sha256(header)
        remaining = state.st_size - len(header)
        while remaining:
            chunk = stream.read(min(remaining, 256 << 10))
            need(bool(chunk), "unsafe_input")
            h.update(chunk)
            remaining -= len(chunk)
        need(not stream.read(1) and stamp(os.fstat(stream.fileno())) == stamp(state), "unsafe_input")
    need(h.hexdigest() == digest, "payload_sha_mismatch")
    return {"member": "package/bin/happy", "sha256": digest, "bytes": state.st_size}, edges


def check_stage(args):
    need(sys.platform == "linux" and hasattr(os, "O_PATH"), "unsupported_build_host")
    requested = (args.package, args.version, args.dsm_arch, args.minimum_dsm)
    need(identifiers(*requested), "target_invalid")
    path = Path(args.stage)
    need(path.is_absolute() and str(path) == args.stage and path.resolve(strict=True) == path, "unsafe_input")
    stage = open_directory(path)
    with ExitStack() as payload_stack:
        payload_stack.callback(os.close, stage)
        initial_stage = stamp(os.fstat(stage))
        conf = open_directory("conf", stage)
        try:
            initial_conf = stamp(os.fstat(conf))
            try:
                os.stat("resource", dir_fd=conf, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise Refusal("resource_not_supported")
            info, info_stamp = read_bounded(stage, "INFO")
            privilege, privilege_stamp = read_bounded(conf, "privilege")
            def recheck_metadata():
                need(stamp(os.fstat(stage)) == initial_stage
                     and stamp(os.fstat(conf)) == initial_conf
                     and path.resolve(strict=True) == path
                     and stamp(os.stat(path, follow_symlinks=False)) == initial_stage
                     and stamp(os.stat("conf", dir_fd=stage, follow_symlinks=False)) == initial_conf
                     and stamp(os.stat("INFO", dir_fd=stage, follow_symlinks=False)) == info_stamp
                     and stamp(os.stat("privilege", dir_fd=conf, follow_symlinks=False)) == privilege_stamp,
                     "unsafe_input")

            # Refuse an unrelated target or privilege profile before opening its payload.
            recheck_metadata()
            try:
                decoded = decode_info(info)
            except UnicodeError as exc:
                raise Refusal("info_invalid") from exc
            need(tuple(decoded[name] for name in ("package", "version", "arch", "os_min_ver")) == requested,
                 "target_mismatch")
            check_privilege(privilege)

            payload = None
            edges = []
            if getattr(args, "payload_sha256", None) is not None:
                payload, edges = checked_payload(payload_stack, stage, args.dsm_arch, args.payload_sha256)
                recheck_metadata()
            for parent, name, held, before in edges:
                need(stamp(os.fstat(held)) == before
                     and stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == before, "unsafe_input")
        finally:
            os.close(conf)
    result = {
        "target": dict(zip(("package", "version", "dsmArch", "minimumDSM"), requested)),
        "runAs": "package",
        "sha256": {name: hashlib.sha256(raw).hexdigest()
                   for name, raw in (("INFO", info), ("conf/privilege", privilege))},
    }
    if payload is not None:
        result.update(payload=payload, scope="staged_metadata_and_payload",
                      architectureValidation="staged_elf_machine_match")
    return result


class StoreOnce(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} must not be repeated")
        setattr(namespace, self.dest, value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("stage", help="absolute canonical path to the proposed SPK staging directory")
    for key in ("package", "version", "dsm-arch", "minimum-dsm"):
        parser.add_argument("--" + key, required=True, action=StoreOnce)
    parser.add_argument("--payload-sha256", action=StoreOnce, help="independent SHA-256 for staged package/bin/happy (x86_64, geminilake, armv8, rtd1619b)")
    args = parser.parse_args(argv)
    result = {"format": FORMAT, "scope": "staged_metadata_only", "packageBuilt": False,
              "installationVerified": False, "architectureValidation": "literal_match_only",
              "dsmCompatibilityVerified": False}
    try:
        result.update(check_stage(args), status="metadata_match")
        rc = 0
    except (OSError, RuntimeError, Refusal) as exc:
        reason = exc.args[0] if isinstance(exc, Refusal) else "unsafe_input"
        result.update(status="refused", reason=reason)
        rc = 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return rc


if __name__ == "__main__":
    sys.exit(main())
