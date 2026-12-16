#!/usr/bin/env python3
"""Read back one downloaded DSM release SPK without extracting or running it."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
import tarfile
import zlib

SPEC = importlib.util.spec_from_file_location("dsm_spk", Path(__file__).with_name("build-spk.py"))
SPK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPK)
TARGETS = {"x86_64": "amd64", "armv8": "arm64"}


def verify(args):
    spk, pair, version, target = args.spk, args.pair, args.version, args.dsm_arch
    arch = TARGETS[target]
    need, valid = SPK.need, SPK.valid
    need(all(valid(SPK.DIGEST, pin) and pin != "0"*64 for pin in (args.spk_sha256, args.pair_sha256))
         and SPK.META.identifiers("Happy", version, target, "7.0-40314"), "invalid release selection")
    need(spk.name == f"Happy-{version}-{target}.spk" and pair.name == "dsm-pair.json"
         and all(p.is_absolute() and p.resolve(strict=True) == p for p in (spk, pair)),
         "use the original release filenames at canonical absolute paths")
    raw = SPK.regular_at(pair, None, SPK.META.MAX_INPUT)
    need(SPK.pinned(raw) == args.pair_sha256, "release pair digest differs")
    doc = json.loads(raw, object_pairs_hook=SPK.object_pairs)
    need(type(doc) is dict and set(doc) == {"source", "tree", "binaries", "artifacts"}
         and all(valid(SPK.GIT, doc[key]) for key in ("source", "tree"))
         and type(doc["binaries"]) is dict and set(doc["binaries"]) == set(TARGETS.values())
         and all(valid(SPK.DIGEST, pin) and pin != "0"*64 for pin in doc["binaries"].values())
         and len(set(doc["binaries"].values())) == 2 and type(doc["artifacts"]) is list
         and len(doc["artifacts"]) == 2, "invalid release pair")
    builds, pins = dict(TARGETS), {}
    for row in doc["artifacts"]:
        need(type(row) is dict and set(row) == {"platform", "architecture", "path", "sha256"}
             and row["platform"] == "dsm" and isinstance(row["path"], str)
             and valid(SPK.DIGEST, row["sha256"]) and row["sha256"] != "0"*64, "invalid release package")
        # The original build host's path is metadata, never a lookup target.
        name = Path(row["path"]).name
        match = next((key for key in builds if name == f"Happy-{version}-{key}.spk"), None)
        need(match is not None and builds.pop(match) == row["architecture"], "wrong version or release architecture")
        pins[match] = row["sha256"]
    need(len(set(pins.values())) == 2 and pins[target] == args.spk_sha256, "selected package does not match the pair")
    content = SPK.read_pinned_archive(spk, args.spk_sha256, generated=True)
    need(SPK.envelope_digest(content) == args.spk_sha256, "noncanonical release SPK")
    minimum = SPK.META.decode_info(content["INFO"][1])["os_min_ver"]
    SPK.require_generated_minimum(minimum)
    review = dict(package="Happy", version=version, dsmArch=target, minimumDSM=minimum, elfArch=arch,
                  revision=doc["source"], tree=doc["tree"], binarySHA256=doc["binaries"][arch])
    SPK.validate_stage(content, review)
    versioned, lifecycle = SPK.predecessor_lifecycle(content, review)
    need(versioned, "expected source-bound release lifecycle")
    SPK.validate_payload(content["package.tgz"][1], review, generated_lifecycle=lifecycle)
    return dict(review, scope="offline_release_spk_readback", spkSHA256=args.spk_sha256,
                pairSHA256=args.pair_sha256, installationVerified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("spk", "pair"):
        parser.add_argument("--"+key, required=True, type=Path)
        parser.add_argument("--"+key+"-sha256", required=True)
    parser.add_argument("--dsm-arch", required=True, choices=TARGETS)
    parser.add_argument("--version", required=True, help="complete DSM package version, e.g. 1.2.3-7")
    try:
        report = verify(parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, RecursionError, EOFError, tarfile.TarError, zlib.error):
        parser.exit(1, "Release SPK refused. Verify the two independent SHA-256 values, target and version.\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
