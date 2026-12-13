#!/usr/bin/env python3
"""Build both OpenWrt 25.12 APKs and optionally the 24.10 x86-64 or ARM64 feed from one verified Linux pair."""
import argparse
import ctypes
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


def publish(ready, output, parent, members, pins, rename):
    """The caller has verified both packages. Expose no intermediate directory."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(output.parent, flags)
    try:
        now = os.fstat(fd)
        native.require(os.path.samestat(parent, now) and stat.S_IMODE(now.st_mode) == 0o700
                       and now.st_uid == os.geteuid() and output.parent.resolve(strict=True) == output.parent,
                       "Output parent changed")
        for folder, names in members.items():
            info = folder.lstat()
            pins[folder] = apk.STAGE.input_stamp(info)
            native.require(folder.resolve(strict=True) == folder and stat.S_ISDIR(info.st_mode)
                           and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid()
                           and {p.name for p in folder.iterdir()} == names, "Unexpected pair directory")
            for name in names:
                path = folder / name
                if path not in members:
                    entry = path.lstat()
                    native.require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1
                                   and entry.st_uid == os.geteuid(), "Unexpected pair file")
            directory = os.open(folder, flags)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        native.require(os.path.samestat(parent, output.parent.stat()) and
                       all(apk.STAGE.input_stamp(path.lstat()) == stamp for path, stamp in pins.items()),
                       "Output parent or staged pair changed")
        if rename(fd, os.fsencode(ready.relative_to(output.parent)), fd, os.fsencode(output.name), 1):
            raise OSError(ctypes.get_errno(), "Cannot publish APK pair")
        os.fsync(fd)
    finally:
        os.close(fd)


def build(*, native_version, version, revision, amd64_host, arm64_host, amd64_sha256, arm64_sha256,
          signing_key, public_key, public_key_sha256, output, ipk_host=None,
          ipk_signing_key=None, ipk_public_key=None, ipk_public_key_sha256=None, ipk_target=None):
    if os.path.lexists(output):
        raise FileExistsError("Output already exists")
    info = output.parent.stat()
    native.require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and
                   stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid(),
                   "Use a new output directory under a private canonical 0700 parent")
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    native.require(sys.platform == "linux" and rename is not None, "Linux atomic no-replace rename required")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    native.require(apk.VERSION.fullmatch(version), "Expected OpenWrt package version X.Y.Z-rN")
    approved = {"amd64": amd64_sha256, "arm64": arm64_sha256}
    native.require(all(apk.STAGE.SHA256.fullmatch(pin) for pin in approved.values())
                   and amd64_sha256 != arm64_sha256, "Expected distinct approved native ELF SHA-256 values")
    source = native.source_identity(ROOT)
    native.require(source["sourceCommit"] == revision, "Checkout differs from the approved revision")
    hosts = {"amd64": amd64_host, "arm64": arm64_host}
    # Require both matching product records before either signing request.
    products = {arch: native.verified_program(ROOT, native_version, arch, "product", source)
                for arch in hosts}
    for arch, product in products.items():
        native.require(product["sha256"] == approved[arch], arch + " product differs from approved ELF digest")
    # Go provenance alone does not establish a static OpenWrt load image.
    # Check both targets before opening a signer. Each build checks its own
    # tools and exact payload again, rather than reusing this earlier read.
    for arch, host in hosts.items():
        apk.packaging_tools(host)
        apk.approved_payload(Path(products[arch]["path"]), approved[arch], "linux-" + arch)
    public = trusted_public(public_key, public_key_sha256)
    feed_inputs = (ipk_host, ipk_signing_key, ipk_public_key, ipk_public_key_sha256)
    ipk = None
    if ipk_target is not None or any(value is not None for value in feed_inputs):
        native.require(all(feed_inputs), "Provide all four IPK feed options together")
        ipk = load("openwrt_opkg", HERE / "build-signed-ipk-feed.py")
        if ipk_target is None:
            ipk_target = ipk.TARGET
        label = ipk.opkg_arch(ipk_target)
        feed_arch = ipk_target.removeprefix("linux-")
        ipk.host_usign(ipk_host)
        feed_public = ipk.STAGE.read_input(ipk_public_key, 4096)
        native.require(hashlib.sha256(feed_public).hexdigest() == ipk_public_key_sha256,
                       "IPK operator public key digest differs")
    rows, pins = [], {}
    native.require(os.path.samestat(info, output.parent.stat()), "Output parent changed")
    with tempfile.TemporaryDirectory(prefix=".happy-apks-", dir=output.parent) as tmp:
        work = Path(tmp)
        ready = work / "pair"
        ready.mkdir(mode=0o700)
        pinned = work / "operator.pem"
        pinned.write_bytes(public)
        for arch, host in hosts.items():
            product = products[arch]
            name = f"happy-{version}-{apk.APK_ARCH['linux-' + arch]}.apk"
            digest = apk.build(Path(product["path"]), approved[arch], version, host,
                               signing_key, pinned, ready / name, "linux-" + arch)
            pins[ready / name] = apk.STAGE.input_stamp((ready / name).lstat())
            rows.append(dict(platform="openwrt", architecture=arch, path=str(output / name),
                             sha256=digest, key=str(public_key), key_sha256=public_key_sha256))
        if ipk:
            program = products[feed_arch]
            feed = ready / "opkg-24.10"
            opkg_pub = work / "opkg.pub"
            opkg_pub.write_bytes(feed_public)
            package_hash = ipk.build(Path(program["path"]), approved[feed_arch], version,
                                     ipk_host, ipk_signing_key, opkg_pub, feed, ipk_target)
            for entry in feed.iterdir():
                pins[entry] = apk.STAGE.input_stamp(entry.lstat())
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
            native.require(native.digest(ready / Path(row["path"]).name) == row["sha256"],
                           "APK changed during pair assembly")
        if ipk:
            checked = ipk.verify(feed, ipk_host, ipk_public_key, ipk_public_key_sha256, target=ipk_target)
            filename = f"happy_{version}_{label}.ipk"
            native.require(checked["package"] == filename and checked["packageSha256"] == package_hash
                           and checked["binarySha256"] == program["sha256"],
                           "Signed IPK selection differs from the selected native product")
        record = ready / "openwrt-pair.json"
        data = native.json_bytes(receipt)
        with record.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            pins[record] = apk.STAGE.input_stamp(os.fstat(stream.fileno()))
        native.require(record.read_bytes() == data, "Staged pair receipt differs")
        names = {Path(row["path"]).name for row in rows} | {record.name}
        members = {}
        if ipk:
            names.add(feed.name)
            members[feed] = {filename, "Packages.gz", "Packages.sig", "manifest.json"}
        members[ready] = names
        publish(ready, output, info, members, pins, rename)
    return receipt


def nonempty(value):
    if not value:
        raise argparse.ArgumentTypeError("expected a nonempty input")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)

    def option(name, *, path=False, **kwargs):
        parser.add_argument("--" + name, action=apk.STAGE.SingleInput,
                            type=(lambda value: Path(nonempty(value))) if path else nonempty, **kwargs)

    for name in ("native-version", "version", "revision", "public-key-sha256"):
        option(name, required=True)
    for arch in ("amd64", "arm64"):
        option(arch + "-sha256", required=True, help="independently approved Linux Happy ELF SHA-256")
    for name in ("amd64-host", "arm64-host", "signing-key", "public-key", "output"):
        option(name, required=True, path=True)
    for name in ("ipk-host", "ipk-signing-key", "ipk-public-key"):
        option(name, path=True)
    option("ipk-public-key-sha256")
    option("ipk-target", choices=("linux-amd64", "linux-arm64"),
           help="Select one optional 24.10 feed (default linux-amd64); requires all IPK options")
    args = parser.parse_args()
    try:
        build(**vars(args))
        print("openwrt_pair_sha256", native.digest(args.output / "openwrt-pair.json"))
    except (OSError, EOFError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenWrt pair rejected ({type(error).__name__}); inspect output before retrying.\n")


if __name__ == "__main__":
    main()
