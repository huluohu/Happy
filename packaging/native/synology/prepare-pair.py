#!/usr/bin/env python3
"""Prepare both DSM 7 stages from verified Linux products for independent review.

Run in a clean native build checkout. Neither review is approved by this tool.
After reviewing each stage separately, pass amd64/review.json and arm64/review.json
with their independent review pins to build-pair.py. No DSM SDK, signing,
installation or hooks are invoked.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zlib

SPEC = importlib.util.spec_from_file_location("reviewed", Path(__file__).with_name("build-reviewed.py"))
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)
ARCHES = ("amd64", "arm64")


def prepare(args):
    native, spk = builder.native, builder.spk
    native.package_request([args.native_version])
    output = args.output
    spk.need(output.is_absolute() and not os.path.lexists(output)
             and output.parent.resolve(strict=True) == output.parent and not output.parent.stat().st_mode & 0o022
             and not output.is_relative_to(builder.ROOT), "new private directory outside the checkout required")
    source = native.source_identity()
    inputs = {}
    for arch in ARCHES:
        target, minimum, pin = getattr(args, arch)
        spk.need(spk.META.identifiers("Happy", args.version, target, minimum)
                 and spk.META.PAYLOAD_MACHINE.get(target) == spk.MACHINES[arch]
                 and spk.valid(spk.DIGEST, pin), "invalid approved product pin or DSM target")
        product = native.verified_program(builder.ROOT, args.native_version, arch, "product", source)
        spk.need(product["sha256"] == pin, "native product differs from approved ELF")
        inputs[arch] = argparse.Namespace(binary=Path(product["path"]), binary_sha256=pin,
            icons=args.icons, version=args.version, dsm_arch=target, minimum_dsm=minimum,
            revision=source["sourceCommit"], tree=source["sourceTree"])
    with tempfile.TemporaryDirectory(prefix=".happy-dsm-review-", dir=output.parent) as tmp:
        for arch, request in inputs.items():
            request.output = Path(tmp)/arch
            builder.stage.prepare(request)
        spk.need(native.source_identity() == source, "source changed during DSM preparation")
        output.mkdir(mode=0o700)
        for arch in ARCHES:
            (Path(tmp)/arch).rename(output/arch)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--native-version", action=builder.PairInput, required=True)
    parser.add_argument("--version", action=builder.PairInput, required=True, help="common DSM package version")
    for arch in ARCHES:
        parser.add_argument("--"+arch, nargs=3, action=builder.PairInput, required=True,
                            metavar=("DSM_ARCH", "MINIMUM_DSM", "APPROVED_ELF_SHA256"))
    for name in ("icons", "output"):
        parser.add_argument("--"+name, type=Path, action=builder.PairInput, required=True)
    args = parser.parse_args(argv)
    try:
        prepare(args)
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, RecursionError,
            zlib.error, subprocess.SubprocessError):
        parser.exit(1, "DSM pair preparation refused: check targets (DSM 7.0-40314 or later), ELF approvals, source, native build and output\n")
    print("Unapproved DSM inputs: amd64/review.json and arm64/review.json. Review both stages separately.")


if __name__ == "__main__":
    main()
