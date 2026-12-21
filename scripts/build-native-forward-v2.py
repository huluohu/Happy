#!/usr/bin/env python3
"""Assemble a plain-HTTP Linux ABI2 forward bundle from reviewed build inputs.

Build the new version's native inventory first. Supply the exact predecessor
manifest, the reviewed compatibility document, and its seven reviewed trace
files. Pass the SHA-256 pins from the independent build/review, not from a
received transfer. Only release-approved, nonsecret traces belong in a bundle.
This command assembles and verifies bytes; it does not run either program,
claim the traces are true, install the service or publish anything remotely.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import tempfile

common = runpy.run_path(str(Path(__file__).with_name("build-native-forward-v1.py")))
build = common["build"]
require = build.require
pinned = common["pinned"]
CASES = (
    "old-state-reopen", "candidate-state-reopen",
    "operator-config-and-user-files-preserved", "unresolved-jobs-refuse",
    "mount-identity-refuse", "pre-start-recover-old", "after-run-deny-old-selection",
)
PREDECESSOR_FORMATS = {"happy-native-linux-v2", "happy-native-linux-forward-v2"}


def candidate(base, old, evidence_path, evidence_pin, traces, stage, sequence, *, manifest_pin):
    require(base["format"] == "happy-native-inventory-v1"
            and base["predecessors"] == [] and base["compatibilityFiles"] == [],
            "Expected unextended native inventory")
    require(old["format"] in PREDECESSOR_FORMATS and old["adapterABI"] == 2
            and old["cliProfile"] == "happy-native-restart-v2" and old["os"] == "linux"
            and type(old["releaseSequence"]) is int and 1 <= old["releaseSequence"] < (1 << 53) - 1
            and type(sequence) is int and sequence == old["releaseSequence"] + 1,
            "Expected a matching plain-HTTP predecessor and next sequence")
    old_product, = (row["sha256"] for row in old["files"] if row["path"] == "happy")
    new_product = base["product"]["sha256"]
    require(all(build.HASH.fullmatch(pin) for pin in (old_product, new_product))
            and old_product != new_product, "Expected different product artifacts")
    data = pinned(evidence_path, evidence_pin, 128 << 10)
    proof = build.parse_closed_json(data)
    require(build.HASH.fullmatch(manifest_pin) and proof["oldManifestSHA256"] == manifest_pin,
            "Reviewed evidence refers to a different predecessor")
    cases = proof["cases"]
    require(type(cases) is list and sorted(case["name"] for case in cases) == sorted(CASES)
            and all(case["result"] == "pass" and build.HASH.fullmatch(case["traceSHA256"]) for case in cases)
            and len({case["traceSHA256"] for case in cases}) == len(CASES),
            "Expected the seven distinct reviewed cases")
    members = []

    def add(name, content):
        dest = stage / f"member-{len(members)}"
        with dest.open("xb") as out:
            out.write(content)
        members.append(dict(path=name, sourcePath=str(dest), size=len(content), mode=0o644,
                            sha256=hashlib.sha256(content).hexdigest()))

    add(f"compatibility/{old_product}/{new_product}.json", data)
    for pin in sorted(case["traceSHA256"] for case in cases):
        leaf = f"{pin}.log"
        add(f"compatibility/traces/{leaf}", pinned(traces / leaf, pin, 1 << 20))
    return dict(base, format="happy-native-forward-inventory-v2", predecessors=[old],
                compatibilityFiles=members)


def build_candidate(args):
    build.package_request([args.version])
    source = build.source_identity()
    root = build.ROOT
    require(source["sourceCommit"] == args.source, "Expected the reviewed, clean candidate source")
    retained = build.evidence_dir(root, args.version) / f"{args.arch}-inventory.json"
    supplied = build.parse_closed_json(pinned(retained, args.inventory_sha256, 16 << 20))
    base = build.inventory(root, args.version, args.arch, source)
    require(base == supplied, "Retained inventory differs from current build inputs")
    old = build.parse_closed_json(pinned(args.manifest, args.manifest_sha256, 256 << 10))
    require(old["arch"] == args.arch, "Predecessor architecture differs")
    old_commit = old["sourceCommit"]
    require(re.fullmatch(r"[a-f0-9]{40}", old_commit) and old_commit != args.source,
            "Predecessor source must differ")
    git = ["git", "--no-optional-locks", "--no-replace-objects"]
    opts = dict(cwd=root, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}, text=True)
    require(build.metadata_output(git + ["rev-parse", old_commit + "^{tree}"], **opts).strip()
            == old["sourceTree"], "Predecessor tree differs")
    build.metadata_output(git + ["merge-base", "--is-ancestor", old_commit, args.source], **opts)

    release = "forward-v2-" + args.source
    directory = root / "bin/native-forward-v2"
    require(directory.resolve() == directory, "Expected a private output directory")
    directory.mkdir(mode=0o700, exist_ok=True)
    st = directory.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "Expected a private output directory")
    output = directory / f"happy-{release}-linux-{args.arch}.tar.gz"
    with common["forward_target"](output, None), tempfile.TemporaryDirectory(dir=directory) as tmp:
        stage = Path(tmp)
        inv = candidate(base, old, args.evidence, args.evidence_sha256, args.traces, stage, args.sequence,
                        manifest_pin=args.manifest_sha256)
        inventory = stage / "inventory.json"
        with inventory.open("xb") as stream:
            stream.write(build.json_bytes(inv))
        bundle = stage / output.name
        command = ["sh", "scripts/go.sh", "run", "./" + build.ADAPTER + "/cmd/happy-native", "bundle",
                   "--inventory", str(inventory), "--release-id", release,
                   "--release-sequence", str(args.sequence), "--out", str(bundle)]
        result = subprocess.run(command, cwd=root, capture_output=True, check=True)
        receipt = build.parse_closed_json(result.stdout)
        require(receipt["operation"] == "bundle" and receipt["status"] == "built" and receipt["code"] == ""
                and build.HASH.fullmatch(receipt["manifestSHA256"])
                and receipt["archiveSHA256"] == build.digest(bundle), "Bundle receipt differs")
        require(build.source_identity() == source and os.path.samestat(st, directory.lstat())
                and directory.resolve() == directory, "Source or output directory changed")
        build.publish_native_bundle(bundle, output)
    return dict(status="abi2-forward-bundle-built", artifact=output.name,
                architecture=args.arch, releaseId=release, releaseSequence=args.sequence,
                source=args.source, manifestSHA256=receipt["manifestSHA256"], archiveSHA256=receipt["archiveSHA256"],
                runtimeVerified=False, upgradeAuthorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("version")
    parser.add_argument("arch", choices=("amd64", "arm64"))
    for name in ("source", "manifest-sha256", "inventory-sha256", "evidence-sha256"):
        parser.add_argument("--" + name, required=True, action=common["Once"])
    for name in ("manifest", "evidence", "traces"):
        parser.add_argument("--" + name, required=True, type=Path, action=common["Once"])
    parser.add_argument("--sequence", required=True, type=int, action=common["Once"])
    args = parser.parse_args()
    try:
        print(json.dumps(build_candidate(args), sort_keys=True))
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError, RuntimeError):
        parser.exit(1, "Forward build refused: check the reviewed inputs, source and native validation\n")


if __name__ == "__main__":
    main()
