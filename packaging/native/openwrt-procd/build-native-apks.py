#!/usr/bin/env python3
"""Build both OpenWrt 25.12 APKs from one verified Happy Linux product pair."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


native = load("openwrt_native", ROOT / "scripts/native-packages.py")
apk = load("openwrt_apk", HERE / "build-signed-apk.py")


def trusted_public(path, digest):
    native.require(path == path.resolve(strict=True) and path.suffix in {".pem", ".pub"} and
                   [p for p in path.parent.iterdir() if p.suffix in {".pem", ".pub"}] == [path],
                   "Use a dedicated trust directory containing one reviewed public key")
    data = apk.STAGE.read_input(path, 1 << 16)
    native.require(hashlib.sha256(data).hexdigest() == digest, "Operator public key digest differs")
    return data


def build(*, native_version, version, revision, amd64_host, arm64_host,
          signing_key, public_key, public_key_sha256, output):
    if os.path.lexists(output):
        raise FileExistsError("Output already exists")
    info = output.parent.stat()
    native.require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and
                   stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid(),
                   "Use a new output directory under a private canonical 0700 parent")
    native.require(apk.VERSION.fullmatch(version), "Expected OpenWrt package version X.Y.Z-rN")
    source = native.source_identity(ROOT)
    native.require(source["sourceCommit"] == revision, "Checkout differs from the approved revision")
    hosts = {"amd64": amd64_host, "arm64": arm64_host}
    # Require both matching product records before either signing request.
    products = {arch: native.verified_program(ROOT, native_version, arch, "product", source)
                for arch in hosts}
    public = trusted_public(public_key, public_key_sha256)
    rows = []
    with tempfile.TemporaryDirectory(prefix=".happy-apks-", dir=output.parent) as tmp:
        work = Path(tmp)
        pinned = work / "operator.pem"
        pinned.write_bytes(public)
        for arch, host in hosts.items():
            product = products[arch]
            name = f"happy-{version}-{apk.APK_ARCH['linux-' + arch]}.apk"
            digest = apk.build(Path(product["path"]), product["sha256"], version, host,
                               signing_key, pinned, work / name, "linux-" + arch)
            rows.append(dict(platform="openwrt", architecture=arch, path=str(output / name),
                             sha256=digest, key=str(public_key), key_sha256=public_key_sha256))
        receipt = dict(source=revision, tree=source["sourceTree"], artifacts=rows,
                       binaries={arch: product["sha256"] for arch, product in products.items()})
        native.require(native.source_identity(ROOT) == source, "Source changed during OpenWrt build")
        trusted_public(public_key, public_key_sha256)
        for arch, product in products.items():
            record = native.record_path(ROOT, native_version, arch, "product")
            native.require(native.digest(Path(product["path"])) == product["sha256"] and
                           native.digest(record) == product["verificationSHA256"],
                           "Native product or build evidence changed during pair assembly")
        for row in rows:
            native.require(native.digest(work / Path(row["path"]).name) == row["sha256"],
                           "APK changed during pair assembly")
        # Publish only after both stock verification calls, receipt last. Never
        # replace an existing path, including output created during the build.
        record = "openwrt-pair.json"
        (work / record).write_bytes(native.json_bytes(receipt))
        output.mkdir(mode=0o700)
        for row in rows:
            dest = Path(row["path"])
            os.link(work / dest.name, dest, follow_symlinks=False)
        os.link(work / record, output / record, follow_symlinks=False)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("native-version", "version", "revision", "public-key-sha256"):
        parser.add_argument("--" + name, required=True)
    for name in ("amd64-host", "arm64-host", "signing-key", "public-key", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        build(**vars(args))
        print("openwrt_pair_sha256", native.digest(args.output / "openwrt-pair.json"))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenWrt pair rejected ({type(error).__name__}); inspect output before retrying.\n")


if __name__ == "__main__":
    main()
