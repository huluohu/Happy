#!/usr/bin/env python3
"""Check explicit DSM 7 stage metadata before SPK packing. Never installs/builds."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_INPUT = 65_536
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


def read_bounded(fd, name):
    # O_NONBLOCK alone doesn't keep an unexpected special file from being
    # opened for data. Inspect a path-only descriptor first, then read the
    # same inode through the kernel link without reopening its staging name.
    handle = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        state = os.fstat(handle)
        need(stat.S_ISREG(state.st_mode) and state.st_nlink == 1 and not state.st_mode & 0o022
             and 0 < state.st_size <= MAX_INPUT, "unsafe_input")
        original = stamp(state)
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(f"/proc/self/fd/{handle}", flags), "rb") as stream:
            need(stamp(os.fstat(stream.fileno())) == original, "unsafe_input")
            raw = stream.read(MAX_INPUT + 1)
            need(len(raw) == state.st_size and stamp(os.fstat(stream.fileno())) == original
                 and stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == original, "unsafe_input")
        return raw, original
    finally:
        os.close(handle)



def check_stage(args):
    need(sys.platform == "linux" and hasattr(os, "O_PATH"), "unsupported_build_host")
    requested = (args.package, args.version, args.dsm_arch, args.minimum_dsm)
    need(identifiers(*requested), "target_invalid")
    path = Path(args.stage)
    need(path.is_absolute() and str(path) == args.stage and path.resolve(strict=True) == path, "unsafe_input")
    stage = open_directory(path)
    try:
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
            # Compare path and descriptor identities again after both reads.
            need(stamp(os.fstat(stage)) == initial_stage
                 and stamp(os.fstat(conf)) == initial_conf
                 and path.resolve(strict=True) == path
                 and stamp(os.stat(path, follow_symlinks=False)) == initial_stage
                 and stamp(os.stat("conf", dir_fd=stage, follow_symlinks=False)) == initial_conf
                 and stamp(os.stat("INFO", dir_fd=stage, follow_symlinks=False)) == info_stamp
                 and stamp(os.stat("privilege", dir_fd=conf, follow_symlinks=False)) == privilege_stamp,
                 "unsafe_input")
        finally:
            os.close(conf)
    finally:
        os.close(stage)
    try:
        decoded = decode_info(info)
    except UnicodeError as exc:
        raise Refusal("info_invalid") from exc
    need(tuple(decoded[name] for name in ("package", "version", "arch", "os_min_ver")) == requested,
         "target_mismatch")
    check_privilege(privilege)
    return {
        "target": dict(zip(("package", "version", "dsmArch", "minimumDSM"), requested)),
        "runAs": "package",
        "sha256": {name: hashlib.sha256(raw).hexdigest()
                   for name, raw in (("INFO", info), ("conf/privilege", privilege))},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", help="absolute canonical path to the proposed SPK staging directory")
    for key in ("package", "version", "dsm-arch", "minimum-dsm"):
        parser.add_argument("--" + key, required=True)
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
