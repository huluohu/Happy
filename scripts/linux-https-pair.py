#!/usr/bin/env python3
"""Opt-in Linux systemd HTTPS ABI2 pair. No release, installation or host operations."""
import argparse
import contextlib
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
restart = runpy.run_path(str(HERE / "verify-native-restart-v2.py"))
build = restart["build"]
build.PRIVATE_METADATA = True
downloads = runpy.run_path(str(HERE / "release-downloads.py"))
require, sha, record = build.require, downloads["sha"], downloads["record"]
ARCHES = ("amd64", "arm64")
PROFILE = "happy-native-restart-https-v2"
RECEIPT = "restart-https-v2.json"


def names(tag):
    return {arch: f"{PROFILE}-{tag}-linux-{arch}.tar.gz" for arch in ARCHES}


def identity(selection):
    tag, _, commit = selection.partition("@")
    downloads["numeric"](tag)
    require(re.fullmatch("[0-9a-f]{40}", commit), "Expected full commit")
    source = build.source_identity()
    require(source["sourceCommit"] == commit, "Different checkout")
    return dict(version=tag, sourceCommit=commit, sourceTree=source["sourceTree"])


def inputs(expected, pin):
    folder = build.ROOT / "bin/packages"
    tag = expected["version"]
    path = folder / "desktop.json"
    require(folder.resolve() == folder and sha(path) == pin, "Different desktop receipt")
    desktop = record(path)
    require(sha(path) == pin and all(desktop[k] == v for k, v in expected.items())
            and set(desktop["products"]) == set(ARCHES) and build.HASH.fullmatch(desktop["webDistSHA256"]),
            "Different desktop identity")
    stock = downloads["linux_names"](tag) | {"SHA256SUMS"}
    require(desktop["files"] == {name: sha(folder / name) for name in stock}, "Default files differ")
    helpers = {}
    evidence = build.evidence_dir(build.ROOT, tag)
    for arch in ARCHES:
        # The stock producer and verifier independently rebuild and compare
        # this full inventory. Here we additionally bind its frontend to CI.
        row = record(evidence / (arch + "-inventory.json"))
        require(row["product"]["sha256"] == desktop["products"][arch]
                and build.product_web_pin(build.ROOT, tag, arch, row["product"]) == desktop["webDistSHA256"],
                "Different product or frontend")
        helpers[arch] = row["helper"]["sha256"]
    return desktop, helpers


def produce(expected, desktop_pin):
    before = inputs(expected, desktop_pin)
    folder = build.ROOT / "bin/packages"
    for name in names(expected["version"]).values():
        require(not (folder / name).exists() and not (folder / name).is_symlink(), "Occupied archive")
    with contextlib.redirect_stdout(io.StringIO()):
        for arch in ARCHES:
            build.restart_bundle_v2([expected["version"], arch], https=True)
    require(before == inputs(expected, desktop_pin), "Inputs changed")
    return {arch: sha(folder / name) for arch, name in names(expected["version"]).items()}


def receipt(expected, desktop_pin, web, rows):
    return dict(**expected, profile=PROFILE, adapterABI=2, releaseSequence=1,
                enrolledSchemas=[*range(3, 13), *range(16, 29), *range(31, 37)],
                freshOnly=True, sameReleaseRestartOnly=True, upgradeAuthorized=False,
                rollbackAuthorized=False, runtimeVerified=False, signed=False, release=False,
                desktopSHA256=desktop_pin, webDistSHA256=web, archives=rows)


def receipt_files(expected, doc, pin):
    rows = doc["archives"]
    require(set(rows) == set(ARCHES) and build.HASH.fullmatch(doc["desktopSHA256"])
            and build.HASH.fullmatch(doc["webDistSHA256"])
            and build.json_bytes(doc) == build.json_bytes(receipt(
                expected, doc["desktopSHA256"], doc["webDistSHA256"], rows)), "Wrong restart profile")
    files = {RECEIPT: pin}
    for arch, name in names(expected["version"]).items():
        row = rows[arch]
        hashes = {"archiveSHA256", "manifestSHA256", "happySHA256", "helperSHA256"}
        require(set(row) == hashes | {"name"} and row["name"] == name
                and all(build.HASH.fullmatch(row[key]) for key in hashes), "Wrong architecture")
        files[name] = row["archiveSHA256"]
    return files


def check(expected, folder, pin):
    path = folder / RECEIPT
    require(folder.resolve() == folder and sha(path) == pin, "Different pair receipt")
    files = receipt_files(expected, record(path), pin)
    require(downloads["roster"](folder, set(files)) == files, "Transferred bytes changed")
    return {"receiptSHA256": pin, "profile": PROFILE, "release": False}


def collect(expected, desktop_pin, pins, folder):
    require(folder.resolve() == folder and not folder.exists() and not folder.is_relative_to(build.ROOT),
            "Expected a new directory outside the build checkout")
    require(set(pins) == set(ARCHES) and len(set(pins.values())) == 2
            and all(build.HASH.fullmatch(p) for p in pins.values()), "Expected distinct approved pins")
    return rebuild_and_copy(expected, desktop_pin, pins, folder)


def propose(expected, folder):
    """CI observations only. No independent pins or approval issued by this step."""
    require(folder.resolve() == folder and not folder.exists() and not folder.is_relative_to(build.ROOT),
            "Expected a new directory outside the build checkout")
    observed = sha(build.ROOT / "bin/packages/desktop.json")
    hashes = produce(expected, observed)
    rebuild_and_copy(expected, observed, hashes, folder)
    require(build.source_identity()["sourceCommit"] == expected["sourceCommit"], "Checkout changed")


def rebuild_and_copy(expected, desktop_pin, pins, folder):
    desktop, helpers = inputs(expected, desktop_pin)
    tag = expected["version"]
    packages = build.ROOT / "bin/packages"
    rows = {}
    for arch, name in names(tag).items():
        verified = restart["verify"](tag, arch, pins[arch], https=True)
        require(verified["source"] == expected["sourceCommit"] and verified["tree"] == expected["sourceTree"]
                and verified["architecture"] == arch and verified["archiveSHA256"] == pins[arch]
                and verified["status"] == "fresh-only-restart-https-v2-rebuilt"
                and verified["happySHA256"] == desktop["products"][arch]
                and verified["helperSHA256"] == helpers[arch], "Rebuild differs")
        rows[arch] = dict(name=name, **{k: verified[k] for k in (
            "archiveSHA256", "manifestSHA256", "happySHA256", "helperSHA256")})
    require(inputs(expected, desktop_pin) == (desktop, helpers), "Changed build evidence")
    # Reserve a private new directory. The receipt is the last file, never
    # written on a failed copy. Only a successful return supplies a seal.
    folder.mkdir(mode=0o700)
    for arch, name in names(tag).items():
        with (packages / name).open("rb") as src, (folder / name).open("xb") as dst:
            shutil.copyfileobj(src, dst)
        require(sha(folder / name) == pins[arch], "Archive changed during transfer")
    data = build.json_bytes(receipt(expected, desktop_pin, desktop["webDistSHA256"], rows))
    with (folder / RECEIPT).open("xb") as stream:
        stream.write(data)
    return check(expected, folder, sha256(data).hexdigest())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    for operation in ("build", "collect", "check"):
        command = commands.add_parser(operation)
        command.add_argument("selection", metavar="vX.Y.Z@COMMIT")
        command.add_argument("pin", metavar="PAIR_SHA256" if operation == "check" else "DESKTOP_SHA256")
        if operation == "collect":
            command.add_argument("amd64_sha256")
            command.add_argument("arm64_sha256")
        if operation != "build":
            command.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    expected = identity(args.selection)
    if args.operation == "build":
        result = produce(expected, args.pin)
    elif args.operation == "collect":
        result = collect(expected, args.pin, dict(amd64=args.amd64_sha256, arm64=args.arm64_sha256),
                         args.directory.absolute())
    else:
        result = check(expected, args.directory.absolute(), args.pin)
    require(identity(args.selection) == expected, "Checkout changed")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, EOFError, RecursionError,
            subprocess.CalledProcessError, tarfile.TarError):
        raise SystemExit("HTTPS restart pair refused; check pins, checkout, inputs and destination")
