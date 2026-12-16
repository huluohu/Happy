#!/usr/bin/env python3
"""Read back a privately received, independently reviewed single unsigned QPKG."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
receiving = runpy.run_path(str(HERE/"verify-release-package.py"))
pair, qdk, check = receiving["pair"], receiving["qdk"], receiving["check"]
private_directory = receiving["private_directory"]
ARCH = {"x86_64":"amd64", "arm_64":"arm64"}
PROFILES = {"ordinary":qdk.FORMAT, "local-actor":qdk.ACTOR_FORMAT}


def verify(directory, name, pin, review_pin, target, profile):
    qdk.need(qdk.match(qdk.HASH, pin) and qdk.match(qdk.HASH, review_pin)
             and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,240}\.qpkg", name),
             "expected independent pins and a .qpkg basename")
    arch = ARCH[target]
    current_guard = receiving["release"]["release_guard_pin"](pair)
    with private_directory(directory, {name, "review.json"}) as fd:
        members = {member:qdk.stamp(os.stat(member, dir_fd=fd, follow_symlinks=False))
                   for member in (name, "review.json")}
        snapshot = qdk.stamp(os.fstat(fd)), members
        review = qdk.review_bytes(qdk.read_regular("review.json", fd, 65536), review_pin)
        qdk.need(review["format"] == PROFILES[profile] and review["qdkArch"] == target,
                 "received review does not match the expected profile and architecture")
        raw = qdk.read_regular(name, fd, 142 << 20)
        qdk.need(qdk.digest(raw) == pin, "package differs from independent digest")
        package = directory/name
        proof = check["qdk_native"](package, arch, review["revision"], review["tree"], review["files"]["happy"],
                                    paired=True, received=raw, include_binary_digest=True)
        del raw
        proof["architecture"] = arch
        qdk.need(pair["reviewed_profile"]({arch:review}, [proof]) == (profile == "local-actor"),
                 "package profile differs from original review")
        # Reuse the collector's exact QDK header/guard/config check for this
        # one locally selected package. No path comes from the review.
        pair["verify_guard_pin"](current_guard, [{"path":str(package), "architecture":arch, "sha256":pin}],
                                 snapshot, {arch:review})
    return dict(status="unsigned_reviewed_qpkg_content_only", profile=profile, freshOnly=True,
                signatureVerified=False, installed=False, runtimeVerified=False, releaseApproved=False,
                qdkArch=target, filename=name, sha256=pin, source=review["revision"], tree=review["tree"],
                version=review["version"], minimumQTS=review["minimumQTS"], reviewSHA256=review_pin,
                installerSHA256=current_guard, happySHA256=proof["happySHA256"], reviewedFiles=review["files"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    once = pair["prepare"]["Once"]
    parser.add_argument("--directory", required=True, type=Path, action=once)
    parser.add_argument("--package-name", required=True, action=once)
    parser.add_argument("--sha256", required=True, action=once)
    parser.add_argument("--review-sha256", required=True, action=once)
    parser.add_argument("--arch", required=True, choices=ARCH, action=once)
    parser.add_argument("--expected-profile", required=True, choices=PROFILES, action=once)
    args = parser.parse_args(argv)
    try:
        report = verify(args.directory, args.package_name, args.sha256, args.review_sha256,
                        args.arch, args.expected_profile)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
            OverflowError, tarfile.TarError, EOFError, zlib.error):
        parser.exit(1, "QPKG not verified. Check the independently reviewed digests, source tools, profile and target.\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
