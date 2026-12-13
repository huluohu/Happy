#!/usr/bin/env python3
"""Read back a transferred package.sh Linux ABI1 candidate pair. Source/build evidence only.

Use python3 -IBS scripts/verify-native-linux-pair.py with an absolute private
0700 --directory containing both happy-native-VERSION-linux-ARCH.tar.gz files
and native-evidence/happy-VERSION/{amd64,arm64}-{inventory,product,helper}.json.
Supply the Git commit, tree and eight independent SHA-256 approvals. Product
means happy; helper means happy-native. Never take approval from the transfer.
The version selects filenames; the release identity is candidate-COMMIT.
No program is extracted or executed. This does not permit Docker builds,
installation, upgrades, signing, publishing, or reuse of producer paths.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tarfile
import zlib

cohort = runpy.run_path(str(Path(__file__).with_name("verify-platform-cohort.py")))
need = cohort["need"]
ARCHES = ("amd64", "arm64")
ROLES = ("archive", "inventory", "product", "helper")


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide once")
        setattr(namespace, self.dest, value)


def add_inputs(p):
    p.add_argument("--directory", type=Path, required=True, action=Once)
    for name in ("version", "revision", "tree"):
        p.add_argument("--"+name, required=True, action=Once)
    for arch in ARCHES:
        for role in ROLES:
            p.add_argument(f"--{arch}-{role}-sha256", required=True, action=Once)


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    add_inputs(p)
    return p.parse_args(argv)


def inputs(args):
    native = runpy.run_path(str(Path(__file__).with_name("native-packages.py")))
    version, _ = native["package_request"]([args.version])
    need(all(cohort["REV"].fullmatch(x) for x in (args.revision, args.tree)), "invalid source")
    pins = {arch:{role:getattr(args, f"{arch}_{role}_sha256") for role in ROLES} for arch in ARCHES}
    need(all(cohort["H"].fullmatch(v) for row in pins.values() for v in row.values()),
         "invalid independent pin")
    root = args.directory
    evidence = root/"native-evidence"/("happy-"+version)
    archives = {a:root/f"happy-native-{version}-linux-{a}.tar.gz" for a in ARCHES}

    return version, pins, root, evidence, archives


def verify(args):
    native = runpy.run_path(str(Path(__file__).with_name("native-packages.py")))
    _, pins, root, evidence, archives = inputs(args)

    def snapshot():
        need(root.is_absolute() and root.resolve(strict=True) == root, "noncanonical directory")
        result = []
        for directory in (root, evidence.parent, evidence):
            st = directory.lstat()
            need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
                 (stat.S_IMODE(st.st_mode) == 0o700 if directory == root else not st.st_mode & 0o022),
                 "expected private transfer")
            result.append(st)
        for arch in ARCHES:
            for role in ROLES:
                path = archives[arch] if role == "archive" else evidence/f"{arch}-{role}.json"
                st = path.lstat()
                need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
                     and not st.st_mode & 0o022 and 0 < st.st_size <= (384 if role == "archive" else 16) << 20,
                     "invalid transfer member")
                result.append(st)
        return [(s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns) for s in result]

    initial = snapshot()
    shared = []
    for arch, path in archives.items():
        approved = pins[arch]
        row = dict(platform="linux", architecture=arch, path=str(path), sha256=approved["archive"],
                   nativeInventorySHA256=approved["inventory"])
        # The shared reader checks BOTH actual ELFs, the manifest, all payload
        # hashes and modes, plus each role's inventory-pinned compile record.
        proof = cohort["artifact"](row, args.revision, args.tree, approved["product"], None)
        need(proof["helperSHA256"] == approved["helper"] and snapshot() == initial, "different input")
        inv = native["closed_json"](evidence/f"{arch}-inventory.json")
        with tarfile.open(path, "r:gz") as archive:
            doc = cohort["metadata"](archive, "manifest.json")
        need(doc["format"] == "happy-native-linux-v1" and doc["cliProfile"] == "happy-060bf561-v1"
             and type(doc["adapterABI"]) is int and doc["adapterABI"] == 1
             and doc["releaseId"] == "candidate-"+args.revision
             and type(doc["releaseSequence"]) is int and doc["releaseSequence"] == 1
             and doc["upgradeFrom"] == [] and inv["predecessors"] == [] and inv["compatibilityFiles"] == [],
             "not an ordinary fresh native candidate")
        shared.append((proof["_linuxShared"], doc["goVersion"]))
    need(shared[0] == shared[1] and snapshot() == initial, "changed or inconsistent pair")
    return dict(status="linux-pair-content-only", source=args.revision, tree=args.tree,
                sourceDateEpoch=shared[0][0][0], products={a:pins[a]["product"] for a in ARCHES},
                signatureVerified=False, releaseApproved=False, installationApproved=False,
                upgradeApproved=False, dockerBuildAuthorized=False)


if __name__ == "__main__":
    try:
        print(json.dumps(verify(parse()), sort_keys=True))
    except (ValueError, KeyError, AttributeError, TypeError, OSError, RuntimeError, OverflowError,
            IndexError, EOFError, tarfile.TarError, zlib.error) as exc:
        sys.exit(f"Native Linux pair refused ({type(exc).__name__}).")
