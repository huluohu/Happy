#!/usr/bin/env python3
"""Build two OpenWrt 24.10 signed feeds from one verified native pair. No APK tools or installation."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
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
ipk = load("openwrt_opkg", HERE / "build-signed-ipk-feed.py")
stage = ipk.STAGE


def checked_feed(feed, host, public_key, pin, target, version, approved, digest, pins):
    label = ipk.opkg_arch(target)
    filename = f"happy_{version}_{label}.ipk"
    artifacts = {filename: digest}
    native.require(feed.resolve(strict=True) == feed and
                   {p.name for p in feed.iterdir()} == {filename, "manifest.json", "Packages.gz", "Packages.sig"},
                   "Unexpected IPK feed layout")
    for name, limit in (("Packages.gz", 16384), ("Packages.sig", 4096)):
        artifacts[name] = hashlib.sha256(stage.read_input(feed/name, limit, observed=pins)).hexdigest()
    manifest = stage.read_input(feed/"manifest.json", 4096, observed=pins)
    expected = dict(format="happy-openwrt-24.10-signed-opkg-feed-v1", architecture=label, version=version,
                    binarySha256=approved, operatorPublicKeySha256=pin, deviceQualification="not-run",
                    artifacts=artifacts)
    native.require(manifest == (json.dumps(expected, sort_keys=True, indent=2) + "\n").encode(),
                   "IPK feed manifest changed")
    checked = ipk.verify(feed, host, public_key, pin, target=target)
    native.require(checked == dict(package=filename, packageSha256=digest, binarySha256=approved,
                                   operatorPublicKeySha256=pin), "Verified IPK selection differs")
    return dict(architecture=label, manifestSha256=hashlib.sha256(manifest).hexdigest(), **checked)


def build(*, native_version, version, revision, amd64_host, arm64_host, amd64_sha256, arm64_sha256,
          signing_key, public_key, public_key_sha256, output):
    parent, rename = ipk.publication_target(output)
    native.package_request([native_version])
    source = native.source_identity(ROOT)
    native.require(source["sourceCommit"] == revision and ipk.APK.VERSION.fullmatch(version)
                   and amd64_sha256 != arm64_sha256, "Invalid version, revision or product pair")
    pins = [(signing_key, stage.input_stamp(signing_key.lstat()))]
    public = stage.read_input(public_key, 4096, observed=pins)
    native.require(hashlib.sha256(public).hexdigest() == public_key_sha256, "Public key differs")
    hosts = {"amd64": amd64_host, "arm64": arm64_host}
    approved = {"amd64": amd64_sha256, "arm64": arm64_sha256}
    programs = {}
    for arch, host in hosts.items():
        tool = ipk.host_usign(host)
        native.require(output.parent != host and host not in output.parents and tool.resolve(strict=True) == tool,
                       "Use a separate output area and canonical usign")
        pins.append((tool, stage.input_stamp(tool.lstat())))
        product = native.verified_program(ROOT, native_version, arch, "product", source)
        native.require(product["sha256"] == approved[arch], "Unapproved native product")
        ipk.APK.approved_payload(Path(product["path"]), approved[arch], "linux-" + arch)
        programs[arch] = product

    def unchanged():
        return all(path.resolve(strict=True) == path and stage.input_stamp(path.lstat()) == stamp
                   for path, stamp in pins)

    with tempfile.TemporaryDirectory(prefix=".happy-ipks-", dir=output.parent) as tmp:
        work = Path(tmp)
        pinned = work/"operator.pub"
        pinned.write_bytes(public)
        pins.append((pinned, stage.input_stamp(pinned.lstat())))
        pair = work/"pair"
        pair.mkdir(mode=0o700)
        hashes = {}
        for arch, host in hosts.items():
            target = "linux-" + arch
            feed = pair/ipk.opkg_arch(target)
            native.require(unchanged(), "Signing inputs changed")
            hashes[arch] = ipk.build(Path(programs[arch]["path"]), approved[arch], version, host, signing_key,
                                     pinned, feed, target)
            native.require(feed.resolve(strict=True) == feed, "Unexpected feed path")
            pins.append((feed, stage.input_stamp(feed.lstat())))
            for path in feed.iterdir():
                info = path.lstat()
                native.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                               stat.S_IMODE(info.st_mode) == 0o600, "Unexpected feed file")
                pins.append((path, stage.input_stamp(info)))

        feeds = {}
        for arch, host in hosts.items():
            target = "linux-" + arch
            feeds[arch] = checked_feed(pair/ipk.opkg_arch(target), host, public_key, public_key_sha256,
                                       target, version, approved[arch], hashes[arch], pins)
        receipt = native.json_bytes(dict(format="happy-openwrt-24.10-ipk-pair-v1", version=version,
                                         source=revision, tree=source["sourceTree"], feeds=feeds,
                                         deviceQualification="not-run"))
        record = pair/"openwrt-ipk-pair.json"
        with record.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(receipt)
            stream.flush()
            os.fsync(stream.fileno())
        pins.append((pair, stage.input_stamp(pair.lstat())))
        native.require({p.name for p in pair.iterdir()} == {record.name, "x86_64", "aarch64_generic"} and
                       stage.read_input(record, 8192, observed=pins) == receipt, "Unexpected pair contents")
        for arch, product in programs.items():
            native.require(native.verified_program(ROOT, native_version, arch, "product", source) == product,
                           "Native evidence changed")
        native.require(native.source_identity(ROOT) == source, "Source changed")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(pair, flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        fd = os.open(output.parent, flags)
        try:
            current, _ = ipk.publication_target(output)
            native.require(os.path.samestat(parent, current) and os.path.samestat(parent, os.fstat(fd)) and
                           unchanged(), "Pair or inputs changed")
            if rename(fd, os.fsencode(pair.relative_to(output.parent)), fd, os.fsencode(output.name), 1):
                raise OSError(ctypes.get_errno(), "Cannot publish IPK pair")
            os.fsync(fd)
        finally:
            os.close(fd)
    return hashlib.sha256(receipt).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("native-version", "version", "revision", "amd64-sha256", "arm64-sha256", "public-key-sha256"):
        parser.add_argument("--" + name, action="append", required=True)
    for name in ("amd64-host", "arm64-host", "signing-key", "public-key", "output"):
        parser.add_argument("--" + name, action="append", required=True, type=Path)
    args = vars(parser.parse_args())
    if any(len(values) != 1 for values in args.values()):
        parser.error("provide each input exactly once")
    try:
        print("openwrt_ipk_pair_sha256", build(**{key: values[0] for key, values in args.items()}))
    except (ValueError, OSError, EOFError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"OpenWrt IPK pair refused ({type(exc).__name__}); inspect output before retrying.\n")


if __name__ == "__main__":
    main()
