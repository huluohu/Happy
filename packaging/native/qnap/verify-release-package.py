#!/usr/bin/env python3
"""Read back one ordinary fresh-only QPKG against an independently approved Release seal."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import runpy
import stat
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
pair = runpy.run_path(str(HERE/"build-pair.py"))
qdk, check = pair["qdk"], pair["check"]
release = runpy.run_path(str(HERE.parents[2]/"scripts/release-downloads.py"))
need = qdk.need
TARGETS = {"amd64": "x86_64", "arm64": "arm_64"}


@contextmanager
def private_directory(path, names=None):
    need(path.is_absolute() and path.resolve(strict=True) == path, "use a canonical directory")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        stamp = qdk.stamp(info)
        need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
             "use an owned private directory")
        observed = set(os.listdir(fd))
        if names is not None:
            need(observed == names, "expected only selected QPKG and original pair receipt")
        yield fd
        need(observed == set(os.listdir(fd)) and qdk.stamp(os.fstat(fd)) == stamp
             == qdk.stamp(path.lstat()) and path.resolve(strict=True) == path, "release inputs changed")
    finally:
        os.close(fd)


def sealed_manifest(directory, pin, tag):
    need(qdk.match(qdk.HASH, pin), "expected an independently approved release seal")
    version = release["numeric"](tag)
    with private_directory(directory) as fd:
        raw = qdk.read_regular("SHA256SUMS.release", fd, 128 << 10)
        need(qdk.digest(raw) == pin, "release seal differs")
        rows = {}
        for line in raw.decode("ascii").splitlines(keepends=True):
            found = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._+\-]{0,254})\n", line)
            need(found and found[2] not in rows, "invalid or duplicate checksum record")
            rows[found[2]] = found[1]
        need("release.json" in rows and list(rows) == sorted(rows), "invalid release checksum ordering")
        manifest_pin = rows.pop("release.json")
        raw = qdk.read_regular("release.json", fd, 128 << 10)
        need(qdk.digest(raw) == manifest_pin, "release manifest differs")
        manifest = check["obj"](raw)
        need(manifest.get("version") == tag and manifest.get("mode") == "release"
             and manifest.get("nasSigned") is False and manifest.get("openwrtSigned") is True
             and manifest.get("qnapFreshOnly") is True and manifest.get("files") == rows
             and qdk.match(qdk.GIT, manifest.get("sourceCommit"))
             and qdk.match(qdk.GIT, manifest.get("sourceTree")), "not the selected formal fresh-only release")
        products = manifest["products"]
        need(type(products) is dict and set(products) == set(TARGETS)
             and all(qdk.match(qdk.HASH, value) for value in products.values())
             and len(set(products.values())) == 2, "invalid approved release products")
    return version, manifest, manifest_pin


def pair_rows(raw, manifest, version):
    receipt = check["obj"](raw)
    need(set(receipt) == {"source", "tree", "binaries", "artifacts"}
         and receipt["source"] == manifest["sourceCommit"] and receipt["tree"] == manifest["sourceTree"]
         and receipt["binaries"] == manifest["products"], "pair receipt differs from formal source")
    records = receipt["artifacts"]
    need(type(records) is list and len(records) == 2, "expected original pair receipt")
    names, origins = {}, set()
    for row in records:
        need(type(row) is dict and set(row) == {"platform", "architecture", "qdkFormat", "path", "sha256"}
             and row["platform"] == "qnap" and row["qdkFormat"] == "native-fresh-pair-v1"
             and row["architecture"] in TARGETS and row["architecture"] not in names
             and qdk.match(qdk.PATH, row["path"]), "unexpected QNAP release row")
        arc = row["architecture"]
        name = f"Happy_{version}_{TARGETS[arc]}.qpkg"
        path = Path(row["path"])  # Producer metadata only. Never opened or resolved.
        need(str(path) == row["path"] and ".." not in path.parts and path.name == name
             and row["sha256"] == manifest["files"][name], "QNAP pair differs from sealed package")
        origins.add(path.parent)
        names[arc] = name
    need(len(origins) == 1, "QNAP producer paths differ")
    return names


def qts_version(value):
    need(type(value) is str and len(value) <= 64
         and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){2}(?:\.[0-9]{1,9})*", value),
         "expected exact observed target QTS version")
    # QDK 2.5.4 compares MAJOR.MINOR.BUILD, ignoring later components.
    return tuple(int(part) for part in value.split(".")[:3])


def verify(package, proof, tag, seal, arch, target_qts):
    target = qts_version(target_qts)
    version, manifest, manifest_pin = sealed_manifest(proof, seal, tag)
    name = f"Happy_{version}_{TARGETS[arch]}.qpkg"
    receipt_pin = manifest["files"]["qnap-pair.json"]
    installer = release["release_guard_pin"](pair)
    with private_directory(package, {name, "qnap-pair.json"}) as fd:
        raw = qdk.read_regular("qnap-pair.json", fd, 64 << 10)
        need(qdk.digest(raw) == receipt_pin and pair_rows(raw, manifest, version)[arch] == name,
             "original QNAP pair receipt differs")
        raw = qdk.read_regular(name, fd, 142 << 20)
        digest = qdk.digest(raw)
        need(digest == manifest["files"][name], "selected QPKG differs from release")
        product = manifest["products"][arch]
        meta = check["qdk_native"](package/name, arch, manifest["sourceCommit"], manifest["sourceTree"],
                                  product, paired=True, received=raw)
        need(meta["qpkgVersion"] == version and meta["installerSHA256"] == installer
             and not ({"actorHelperSHA256", "actorHookSHA256"} & meta.keys()), "not the current ordinary QPKG")
        need(target >= qts_version(meta["minimumQTS"]), "target QTS is older than this package requires")
    return dict(status="unsigned_release_qpkg_verified", signed=False, freshOnly=True, filename=name,
                architecture=arch, targetQTS=target_qts, minimumQTS=meta["minimumQTS"], releaseTag=tag,
                source=manifest["sourceCommit"], tree=manifest["sourceTree"], happySHA256=product,
                sha256=digest, receiptSHA256=receipt_pin, installerSHA256=installer,
                releaseSealSHA256=seal, releaseManifestSHA256=manifest_pin)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    once = pair["prepare"]["Once"]
    parser.add_argument("--package-directory", required=True, type=Path, action=once)
    parser.add_argument("--release-directory", required=True, type=Path, action=once)
    parser.add_argument("--release-tag", required=True, action=once)
    parser.add_argument("--release-seal-sha256", required=True, action=once)
    parser.add_argument("--arch", required=True, choices=sorted(TARGETS), action=once)
    parser.add_argument("--target-qts", required=True, action=once,
                        help="exact independently observed QTS version from the target device")
    args = parser.parse_args(argv)
    try:
        report = verify(args.package_directory, args.release_directory, args.release_tag,
                        args.release_seal_sha256, args.arch, args.target_qts)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
            OverflowError, tarfile.TarError, EOFError, zlib.error):
        parser.exit(1, "Selected ordinary QPKG not verified. Check the approved Release seal, tag, target and local files.\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
