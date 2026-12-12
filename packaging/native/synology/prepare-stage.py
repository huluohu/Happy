#!/usr/bin/env python3
"""Generate private, deterministic DSM 7 inputs and an UNAPPROVED review."""
import argparse
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile

SPEC = importlib.util.spec_from_file_location("spk", Path(__file__).with_name("build-spk.py"))
SPK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPK)
need = SPK.need


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode()


def payload(product, review):
    source = encode(dict(revision=review["revision"], tree=review["tree"], sha256=review["binarySHA256"]))
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for name, mode, data in (("bin/happy", 0o755, product), ("share/source.json", 0o644, source)):
                entry = tarfile.TarInfo(name)
                entry.mode, entry.size = mode, len(data)
                archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def prepare(args):
    need(SPK.META.identifiers("Happy", args.version, args.dsm_arch, args.minimum_dsm)
         and args.dsm_arch in SPK.META.PAYLOAD_MACHINE
         and all(SPK.valid(SPK.GIT, oid) for oid in (args.revision, args.tree)), "invalid source or DSM target")
    # Every generated hook uses DSM's permanent var directory (SYNOPKG_PKGVAR).
    # The generic SPK metadata parser also accepts stages with different hooks.
    need(int(args.minimum_dsm.split("-")[1]) >= 40314,
         "Happy package data requires DSM 7.0-40314 or later")
    need(args.output.is_absolute() and args.output.parent.resolve(strict=True) == args.output.parent
         and not args.output.parent.stat().st_mode & 0o022, "private absolute destination required")
    arch = next(k for k, v in SPK.MACHINES.items() if v == SPK.META.PAYLOAD_MACHINE[args.dsm_arch])
    binary = SPK.regular_at(args.binary, None, 64 << 20, 0o755)
    need(SPK.pinned(binary) == args.binary_sha256, "binary differs from approved digest")
    review = dict(format=SPK.FORMAT, package="Happy", version=args.version,
                  dsmArch=args.dsm_arch, minimumDSM=args.minimum_dsm, elfArch=arch,
                  revision=args.revision, tree=args.tree, binarySHA256=args.binary_sha256)
    info = (f'package="Happy"\nversion="{args.version}"\narch="{args.dsm_arch}"\n'
            f'os_min_ver="{args.minimum_dsm}"\nmaintainer="Happy Team"\ndescription="Happy native service"\n')
    content = {"INFO": (0o644, info.encode()),
               "conf/privilege": (0o644, encode({"defaults": {"run-as": "package"}})),
               "package.tgz": (0o644, payload(binary, review))}
    for name in SPK.ICONS:
        content[name] = (0o644, SPK.regular_at(args.icons/name, None, SPK.CHUNK))
    code = SPK.regular_at(Path(__file__).with_name("lifecycle.py"), None, SPK.META.MAX_INPUT)
    need(b"\nHAPPY_PY\n" not in code and code.endswith(b"\n"), "invalid embedded callback")
    for hook in SPK.HOOKS:
        prefix = ('#!/bin/sh\n[ -x /usr/bin/python3 ] || exit 4\n'
                  f'exec /usr/bin/python3 -IBS - {hook} {args.binary_sha256} {args.version} "$@" <<\'HAPPY_PY\'\n')
        content["scripts/"+hook] = (0o755, prefix.encode()+code+b"HAPPY_PY\n")
    SPK.validate_stage(content, review)
    SPK.validate_payload(content["package.tgz"][1], review)
    review["files"] = {name: SPK.pinned(raw) for name, (_, raw) in content.items()}
    args.output.mkdir(mode=0o700)
    stage = args.output/"stage"
    stage.mkdir()
    for folder in ("scripts", "conf"):
        (stage/folder).mkdir()
    for name, (mode, raw) in content.items():
        with (stage/name).open("xb") as stream:
            stream.write(raw)
            os.fchmod(stream.fileno(), mode)
    need(SPK.read_stage(stage, review) == content, "stage readback differs")
    with (args.output/"review.json").open("xb") as stream:
        stream.write(encode(review))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("binary", "icons", "output"):
        parser.add_argument("--"+key, type=Path, required=True)
    for key in ("binary-sha256", "revision", "tree", "minimum-dsm", "version", "dsm-arch"):
        parser.add_argument("--"+key, required=True)
    try:
        prepare(parser.parse_args())
    except (ValueError, OSError, tarfile.TarError) as error:
        parser.exit(1, f"stage refused: {error}\n")
