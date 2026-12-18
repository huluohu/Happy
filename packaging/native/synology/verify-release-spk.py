#!/usr/bin/env python3
"""Read back one downloaded DSM release SPK without extracting or running it."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tarfile
from types import SimpleNamespace
import zlib

SPEC = importlib.util.spec_from_file_location("dsm_spk", Path(__file__).with_name("build-spk.py"))
SPK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPK)
TARGETS = {"x86_64": "amd64", "armv8": "arm64"}


def verify(args, *, release=None):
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
    if release is not None:
        need((doc["source"], doc["tree"], doc["binaries"]) ==
             (release["sourceCommit"], release["sourceTree"], release["products"])
             and all(release["files"][f"Happy-{version}-{key}.spk"] == pin for key, pin in pins.items()),
             "DSM pair differs from the formal Release")
    content = SPK.read_pinned_archive(spk, args.spk_sha256, generated=True)
    need(SPK.envelope_digest(content) == args.spk_sha256, "noncanonical release SPK")
    minimum = SPK.META.decode_info(content["INFO"][1])["os_min_ver"]
    SPK.require_generated_minimum(minimum)
    review = dict(package="Happy", version=version, dsmArch=target, minimumDSM=minimum, elfArch=arch,
                  revision=doc["source"], tree=doc["tree"], binarySHA256=doc["binaries"][arch])
    SPK.validate_stage(content, review)
    versioned, lifecycle = SPK.predecessor_lifecycle(content, review)
    need(versioned, "expected source-bound release lifecycle")
    readback = {}
    if release is not None and "dsmReadback" in release:
        pins = SPK.sealed_readback_members(release["dsmReadback"])
        readback["dsmReadback"] = SPK.READBACK_PROFILE
    else:
        # The older proof formats did not attest a readback profile.
        pins = None
    SPK.validate_payload(content["package.tgz"][1], review, generated_lifecycle=lifecycle, current_readback=pins)
    return dict(review, scope="offline_release_spk_readback", spkSHA256=args.spk_sha256,
                pairSHA256=args.pair_sha256, installationVerified=False, **readback)



def checksum_rows(raw):
    rows = {}
    for line in raw.splitlines(keepends=True):
        hit = re.fullmatch(rb"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,254})\n", line)
        SPK.need(hit is not None, "invalid release checksum row")
        pin, name = (x.decode("ascii") for x in hit.groups())
        SPK.need(name not in rows, "duplicate release checksum row")
        rows[name] = pin
    SPK.need("release.json" in rows and list(rows) == sorted(rows), "incomplete release checksum list")
    return rows


def verify_release(args):
    need = SPK.need
    tag, pin, root = args.release_tag, args.release_seal_sha256, args.release_directory
    need(re.fullmatch(r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", tag)
         and tag != "v0.0.0" and len(tag) <= 11
         and SPK.valid(SPK.DIGEST, pin) and pin != "0"*64, "invalid formal Release tag or independent seal")
    need(root.is_absolute() and root.resolve(strict=True) == root, "use a canonical absolute release directory")
    held = SPK.META.open_directory(root)
    try:
        initial = SPK.META.stamp(os.fstat(held))
        original = {}

        def read_proof(name, digest):
            raw, original[name] = SPK.META.read_bounded(held, name, maximum=128 << 10)
            need(SPK.pinned(raw) == digest, "Release proof digest differs")
            return raw

        rows = checksum_rows(read_proof("SHA256SUMS.release", pin))
        manifest = json.loads(read_proof("release.json", rows["release.json"]), object_pairs_hook=SPK.object_pairs)
        need(type(manifest) is dict and manifest.get("version") == tag and manifest.get("mode") == "release"
             and manifest.get("nasSigned") is False and manifest.get("openwrtSigned") is True
             and manifest.get("qnapFreshOnly") is True
             and all(SPK.valid(SPK.GIT, manifest[key]) for key in ("sourceCommit", "sourceTree")),
             "wrong formal Release identity or policy")
        build, files = manifest["dsmBuild"], manifest["files"]
        need(type(build) is int and 0 < build < 2**31
             and files == {name: digest for name, digest in rows.items() if name != "release.json"},
             "DSM build or Release assets differ")
        version = f"{tag[1:]}-{build}"
        name = f"Happy-{version}-{args.dsm_arch}.spk"
        pair = "dsm-pair.json"
        for entry in (name, pair):
            original[entry] = SPK.META.stamp(os.stat(entry, dir_fd=held, follow_symlinks=False))
        checked = verify(SimpleNamespace(spk=root/name, pair=root/pair, version=version, dsm_arch=args.dsm_arch,
                                        spk_sha256=files[name], pair_sha256=files[pair]), release=manifest)
        need(initial == SPK.META.stamp(os.fstat(held)) == SPK.META.stamp(root.lstat())
             and root.resolve(strict=True) == root
             and all(SPK.META.stamp(os.stat(n, dir_fd=held, follow_symlinks=False)) == stamp
                     for n, stamp in original.items()), "Release inputs changed during verification")
        return dict(checked, releaseTag=tag, releaseSealSHA256=pin, signatureVerified=False)
    finally:
        os.close(held)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("spk", "pair"):
        parser.add_argument("--"+key, type=Path)
        parser.add_argument("--"+key+"-sha256")
    parser.add_argument("--dsm-arch", required=True, choices=TARGETS)
    parser.add_argument("--version", help="complete DSM package version for direct verification, e.g. 1.2.3-7")
    parser.add_argument("--release-directory", type=Path, help="selected SPK, pair and both formal Release proof files")
    parser.add_argument("--release-tag", help="exact formal GitHub Release tag, e.g. v1.2.3")
    parser.add_argument("--release-seal-sha256", help="independently trusted SHA-256 of SHA256SUMS.release")
    args = parser.parse_args()
    direct = tuple(x is not None for x in (args.spk, args.spk_sha256, args.pair, args.pair_sha256, args.version))
    formal = tuple(x is not None for x in (args.release_directory, args.release_tag, args.release_seal_sha256))
    if not ((all(direct) and not any(formal)) or (all(formal) and not any(direct))):
        parser.error("use all direct SPK/pair/version options or all formal Release options, never both")
    try:
        report = verify_release(args) if all(formal) else verify(args)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, EOFError, tarfile.TarError, zlib.error):
        parser.exit(1, "Release SPK refused. Verify the independent SHA-256 values, target and version.\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
