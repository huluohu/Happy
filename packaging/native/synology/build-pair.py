#!/usr/bin/env python3
"""Package both verified native Linux products as independently reviewed unsigned DSM SPKs."""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import zlib

SPEC = importlib.util.spec_from_file_location("reviewed", Path(__file__).with_name("build-reviewed.py"))
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)
check = runpy.run_path(str(builder.ROOT/"scripts/verify-platform-cohort.py"))
need = builder.spk.need


def publish(stage, output):
    # On the Linux build host publish both architectures and their receipt
    # together. Never replace a concurrent publisher, even an empty directory.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(rename is not None, "DSM pair output requires renameat2(RENAME_NOREPLACE)")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    at_fdcwd, no_replace = -100, 1
    if rename(at_fdcwd, os.fsencode(stage), at_fdcwd, os.fsencode(output), no_replace):
        raise OSError(ctypes.get_errno(), "could not publish DSM pair without replacement")


def build(args):
    native = builder.native
    output = args.output
    need(output.is_absolute() and not os.path.lexists(output)
         and output.parent.resolve(strict=True) == output.parent and not output.parent.stat().st_mode & 0o022
         and not output.is_relative_to(builder.ROOT), "new private output outside checkout required")
    source = native.source_identity()
    revision, tree = source["sourceCommit"], source["sourceTree"]
    inputs, hashes = {}, {}
    version = None
    for arch in ("amd64", "arm64"):
        path, pin = getattr(args, arch)
        review = builder.spk.review_input(path, pin)
        need(review["elfArch"] == arch and (review["revision"],review["tree"]) == (revision,tree),
             "review source or architecture differs")
        need(version is None or version == review["version"], "DSM package versions differ")
        version = review["version"]
        product = native.verified_program(builder.ROOT, args.native_version, arch, "product", source)
        need(product["sha256"] == review["binarySHA256"], "native product differs from approved review")
        hashes[arch] = product["sha256"]
        inputs[arch] = argparse.Namespace(review=Path(path), review_sha256=pin, dsm_arch=review["dsmArch"],
                                          icons=args.icons, binary=Path(product["path"]))
    rows = []
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".dsm-pair-") as tmp:
        stage = Path(tmp)/"pair"
        stage.mkdir(mode=0o700)
        for arch, request in inputs.items():
            name = f"Happy-{version}-{request.dsm_arch}.spk"
            request.output = stage/name
            digest = builder.build(request)
            row = dict(platform="dsm", architecture=arch, path=str(request.output), sha256=digest)
            check["artifact"](row, revision, tree, hashes[arch], None)
            row["path"] = str(output/name)
            rows.append(row)
        need(native.source_identity() == source, "source changed during DSM build")
        receipt = stage/"dsm-pair.json"
        receipt.write_bytes(native.json_bytes(dict(source=revision, tree=tree, binaries=hashes, artifacts=rows)))
        receipt.chmod(0o600)
        for row in rows:
            need(check["sha"](stage/Path(row["path"]).name) == row["sha256"],
                 "DSM package changed before publication")
        publish(stage, output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--native-version", action=builder.PairInput, required=True)
    for arch in ("amd64","arm64"):
        parser.add_argument("--"+arch, nargs=2, action=builder.PairInput, required=True, metavar=("REVIEW_JSON","APPROVED_SHA256"))
    for name in ("icons","output"):
        parser.add_argument("--"+name, type=Path, action=builder.PairInput, required=True)
    args = parser.parse_args(argv)
    try:
        build(args)
        print("dsm_pair_sha256", check["sha"](args.output/"dsm-pair.json"))
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, RecursionError,
            zlib.error, subprocess.SubprocessError) as error:
        parser.exit(1, f"DSM pair refused: {error}\n")


if __name__ == "__main__":
    main()
