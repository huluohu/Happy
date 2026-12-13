#!/usr/bin/env python3
"""Prepare both DSM 7 stages from verified Linux products for independent review.

Run in a clean native build checkout. Neither review is approved by this tool.
After reviewing each stage separately, pass amd64/review.json and arm64/review.json
with their independent review pins to build-pair.py. No DSM SDK, signing,
installation or hooks are invoked. Publication requires Linux renameat2(RENAME_NOREPLACE).
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import zlib

SPEC = importlib.util.spec_from_file_location("dsm_pair", Path(__file__).with_name("build-pair.py"))
pair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pair)
builder = pair.builder
ARCHES = ("amd64", "arm64")


def next_release(previous, feature):
    # Share the installed preupgrade callback's numeric ordering, not lexical
    # ordering. Never execute anything supplied by the old SPK.
    parts = runpy.run_path(str(Path(__file__).with_name("lifecycle.py")))["version_parts"]
    old, serial = parts(previous)
    builder.spk.need(serial < 2**31-1, "DSM build number exhausted")
    if feature is None:
        feature = previous.rsplit("-", 1)[0]
    version = f"{feature}-{serial+1}"
    proposed, number = parts(version)
    builder.spk.need(proposed >= old and number > serial, "DSM upgrade version regressed")
    return version


def previous_release(args):
    spk = builder.spk
    path, pin = args.next_after
    receipt = Path(path)
    spk.need(spk.valid(spk.DIGEST, pin) and receipt.name == "dsm-pair.json"
             and receipt.is_absolute() and str(receipt) == path and receipt.resolve(strict=True) == receipt,
             "canonical predecessor pair and independent digest required")
    raw = spk.regular_at(receipt, None, spk.META.MAX_INPUT, 0o600)
    spk.need(spk.pinned(raw) == pin, "DSM predecessor receipt differs")
    pair_doc = json.loads(raw, object_pairs_hook=spk.object_pairs)
    spk.need(type(pair_doc) is dict and set(pair_doc) == {"source", "tree", "binaries", "artifacts"}
             and all(spk.valid(spk.GIT, pair_doc[key]) for key in ("source", "tree"))
             and type(pair_doc["binaries"]) is dict and set(pair_doc["binaries"]) == set(ARCHES)
             and all(spk.valid(spk.DIGEST, v) for v in pair_doc["binaries"].values())
             and len(set(pair_doc["binaries"].values())) == 2
             and type(pair_doc["artifacts"]) is list and len(pair_doc["artifacts"]) == 2,
             "invalid predecessor pair")
    versions, digests = set(), set()
    for arch, row in zip(ARCHES, pair_doc["artifacts"]):
        spk.need(type(row) is dict and set(row) == {"architecture", "platform", "path", "sha256"}
                 and row["platform"] == "dsm" and row["architecture"] == arch
                 and spk.valid(spk.DIGEST, row["sha256"]) and row["sha256"] not in digests
                 and isinstance(row["path"], str), "invalid predecessor artifact")
        digests.add(row["sha256"])
        path = Path(row["path"])
        spk.need(path.parent == receipt.parent and str(path) == row["path"],
                 "predecessor SPKs must be beside the receipt")
        content = spk.read_pinned_archive(path, row["sha256"], generated=True)
        info = spk.META.decode_info(content["INFO"][1])
        target = getattr(args, arch)[0]
        spk.need(info["arch"] == target and spk.META.PAYLOAD_MACHINE.get(target) == spk.MACHINES[arch]
                 and path.name == f'Happy-{info["version"]}-{target}.spk', "predecessor DSM target differs")
        prior = dict(package="Happy", version=info["version"], dsmArch=target, minimumDSM=info["os_min_ver"],
                     revision=pair_doc["source"], tree=pair_doc["tree"], elfArch=arch,
                     binarySHA256=pair_doc["binaries"][arch])
        spk.validate_stage(content, prior)
        spk.validate_payload(content["package.tgz"][1], prior)
        versions.add(info["version"])
        del content
    spk.need(len(versions) == 1, "predecessor DSM versions differ")
    return versions.pop()


def prepare(args):
    native, spk = builder.native, builder.spk
    native.package_request([args.native_version])
    output = args.output
    spk.need(output.is_absolute() and not os.path.lexists(output)
             and output.parent.resolve(strict=True) == output.parent and not output.parent.stat().st_mode & 0o022
             and not output.is_relative_to(builder.ROOT), "new private directory outside the checkout required")
    version = args.version
    feature = getattr(args, "next_feature", None)
    if getattr(args, "next_after", None) is not None:
        spk.need(version is None, "conflicting version inputs")
        version = next_release(previous_release(args), feature)
    else:
        spk.need(version is not None and feature is None, "explicit version required")
    source = native.source_identity()
    inputs = {}
    for arch in ARCHES:
        target, minimum, pin = getattr(args, arch)
        spk.need(spk.META.identifiers("Happy", version, target, minimum)
                 and spk.META.PAYLOAD_MACHINE.get(target) == spk.MACHINES[arch]
                 and spk.valid(spk.DIGEST, pin), "invalid approved product pin or DSM target")
        product = native.verified_program(builder.ROOT, args.native_version, arch, "product", source)
        spk.need(product["sha256"] == pin, "native product differs from approved ELF")
        inputs[arch] = argparse.Namespace(binary=Path(product["path"]), binary_sha256=pin,
            icons=args.icons, version=version, dsm_arch=target, minimum_dsm=minimum,
            revision=source["sourceCommit"], tree=source["sourceTree"])
    with tempfile.TemporaryDirectory(prefix=".happy-dsm-review-", dir=output.parent) as tmp:
        ready = Path(tmp)/"pair"
        ready.mkdir(mode=0o700)
        proposals = {}
        for arch, request in inputs.items():
            request.output = ready/arch
            builder.stage.prepare(request)
            proposals[arch] = spk.regular_at(request.output/"review.json", None, spk.META.MAX_INPUT)
        # The subsequent build accepts just one --icons directory. Both
        # proposals must be reproducible from that same set of files.
        icons = {name: spk.pinned(spk.regular_at(args.icons/name, None, spk.CHUNK))
                 for name in spk.ICONS}
        for arch, raw in proposals.items():
            directory = ready/arch
            spk.need(spk.regular_at(directory/"review.json", None, spk.META.MAX_INPUT) == raw,
                     "DSM proposal changed during preparation")
            # Compare generated bytes only; never turn these proposals into
            # review approvals. The builder still requires independent pins.
            review = json.loads(raw)
            spk.need(all(review["files"][name] == pin for name, pin in icons.items()),
                     "DSM icons changed during preparation")
            spk.read_stage(directory/"stage", review)
        spk.need(native.source_identity() == source, "source changed during DSM preparation")
        pair.publish(ready, output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--native-version", action=builder.PairInput, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--version", action=builder.PairInput, help="common DSM package version")
    group.add_argument("--next-after", nargs=2, action=builder.PairInput, metavar=("DSM_PAIR_JSON", "REVIEWED_SHA256"),
                       help="same two DSM targets, previous approved pair build number plus one")
    parser.add_argument("--next-feature", action=builder.PairInput, help="optional nondecreasing feature for --next-after")
    for arch in ARCHES:
        parser.add_argument("--"+arch, nargs=3, action=builder.PairInput, required=True,
                            metavar=("DSM_ARCH", "MINIMUM_DSM", "APPROVED_ELF_SHA256"))
    for name in ("icons", "output"):
        parser.add_argument("--"+name, type=Path, action=builder.PairInput, required=True)
    args = parser.parse_args(argv)
    if args.next_feature is not None and not args.next_after:
        parser.error("--next-feature requires --next-after")
    try:
        prepare(args)
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, RecursionError,
            zlib.error, subprocess.SubprocessError):
        parser.exit(1, "DSM pair preparation refused: check version, predecessor, targets (DSM 7.0-40314 or later), ELF approvals, source, native build and output\n")
    print("Unapproved DSM inputs: amd64/review.json and arm64/review.json. Review both stages separately.")


if __name__ == "__main__":
    main()
