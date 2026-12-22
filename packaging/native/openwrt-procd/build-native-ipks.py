#!/usr/bin/env python3
"""Build two OpenWrt 24.10 signed feeds from one verified native pair. No APK tools or installation."""
import argparse
from contextlib import ExitStack
import ctypes
import hashlib
import importlib.util
import json
import os
import re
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


def source_root():
    """The checkout whose identity and products are built: this one, or the one the append pipeline
    names. Tools stay one reviewed set; only the source identity and the products come from there."""
    if not os.environ.get("HAPPY_OPENWRT_SOURCE_ROOT"):
        return ROOT
    source = Path(os.environ["HAPPY_OPENWRT_SOURCE_ROOT"])
    try:
        canonical = source.is_absolute() and source.resolve(strict=True) == source
    except OSError:
        canonical = False
    if not canonical:
        raise SystemExit("OpenWrt IPK tools refused: the named source root is not a canonical absolute directory")
    return source


staged = load("openwrt_staged", HERE / "prepare-package-input.py")
native = load("openwrt_native", ROOT / "scripts/native-packages.py")
ipk = load("openwrt_opkg", HERE / "build-signed-ipk-feed.py")
stage = ipk.STAGE
archives = load("openwrt_archives", HERE / "build-native-apks.py")


def checked_feed(feed, host, public_key, pin, target, version, approved, digest, pins, *, verifier=None):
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
    options = {} if verifier is None else {"verifier":verifier}
    checked = ipk.verify(feed, host, public_key, pin, target=target, **options)
    native.require(checked == dict(package=filename, packageSha256=digest, binarySha256=approved,
                                   operatorPublicKeySha256=pin), "Verified IPK selection differs")
    return dict(architecture=label, manifestSha256=hashlib.sha256(manifest).hexdigest(), **checked)


def independent_hosts(amd64, arm64):
    # The same host build may produce byte-identical tools. Compare the
    # selected trees and actual file identities, not executable hashes.
    native.require(not amd64.samefile(arm64) and
                   not ipk.host_usign(amd64).samefile(ipk.host_usign(arm64)),
                   "Use separate 24.10 ImageBuilder hosts and usign files")


def build(*, native_version, version, revision, amd64_host, arm64_host, amd64_sha256, arm64_sha256,
          signing_key, public_key, public_key_sha256, output, relocated_product_pins=None, fresh=None):
    parent, rename = ipk.publication_target(output)
    native.package_request([native_version])
    source = native.source_identity(source_root())
    native.require(source["sourceCommit"] == revision and ipk.APK.VERSION.fullmatch(version)
                   and amd64_sha256 != arm64_sha256, "Invalid version, revision or product pair")
    independent_hosts(amd64_host, arm64_host)
    pins = [(signing_key, stage.input_stamp(signing_key.lstat()))]
    info = public_key.lstat()
    native.require(public_key.resolve(strict=True) == public_key and stat.S_ISREG(info.st_mode)
                   and info.st_nlink == 1, "Expected a canonical single-link operator public key")
    pins.append((public_key, stage.input_stamp(info)))
    public = stage.read_input(public_key, 4096, observed=pins)
    native.require(hashlib.sha256(public).hexdigest() == public_key_sha256, "Public key differs")
    hosts = {"amd64": amd64_host, "arm64": arm64_host}
    approved = {"amd64": amd64_sha256, "arm64": arm64_sha256}
    native.require(fresh is None or fresh.source == source, "Staging checkout differs")
    inputs = fresh or native.OpenWrtProducts(source_root(), native_version, source, relocated_product_pins)
    programs = {}
    for arch, host in hosts.items():
        tool = ipk.host_usign(host)
        info = tool.lstat()
        native.require(output.parent != host and host not in output.parents and tool.resolve(strict=True) == tool
                       and info.st_nlink == 1, "Use a separate output area and canonical single-link usign")
        pins.append((tool, stage.input_stamp(info)))
        product = inputs.product(arch)
        native.require(product["sha256"] == approved[arch], "Unapproved native product")
        ipk.APK.approved_payload(Path(product["path"]), approved[arch], "linux-" + arch)
        programs[arch] = product

    def unchanged():
        return all(path.resolve(strict=True) == path and stage.input_stamp(path.lstat()) == stamp
                   for path, stamp in pins)

    with ipk.APK.source_notices(revision), tempfile.TemporaryDirectory(
            prefix=".happy-ipks-", dir=output.parent) as tmp:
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
            inputs.check()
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
            native.require(inputs.product(arch) == product,
                           "Native evidence changed")
        native.require(native.source_identity(source_root()) == source, "Source changed")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(pair, flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        fd = os.open(output.parent, flags)
        try:
            if fresh is not None:
                fresh.check(final=True)
            current, _ = ipk.publication_target(output)
            native.require(os.path.samestat(parent, current) and os.path.samestat(parent, os.fstat(fd)) and
                           unchanged(), "Pair or inputs changed")
            inputs.check()
            if rename(fd, os.fsencode(pair.relative_to(output.parent)), fd, os.fsencode(output.name), 1):
                raise OSError(ctypes.get_errno(), "Cannot publish IPK pair")
            os.fsync(fd)
        finally:
            os.close(fd)
    return hashlib.sha256(receipt).hexdigest()


def verify(*, pair, receipt_sha256, revision, tree, version, amd64_host, arm64_host,
           amd64_sha256, arm64_sha256, public_key, public_key_sha256, observed=None, usign_pins=None):
    """Read a relocated pair without access to the build checkout, records or signing key."""
    approved = {"amd64": amd64_sha256, "arm64": arm64_sha256}
    hosts = {"amd64": amd64_host, "arm64": arm64_host}
    native.require(all(re.fullmatch("[a-f0-9]{40}", v) for v in (revision, tree)) and
                   all(stage.SHA256.fullmatch(v) for v in (receipt_sha256, public_key_sha256, *approved.values()))
                   and amd64_sha256 != arm64_sha256 and ipk.APK.VERSION.fullmatch(version),
                   "Missing or ambiguous independent approvals")
    pins = []

    def pin(path, directory=False):
        info = path.lstat()
        native.require(path.resolve(strict=True) == path and
                       (stat.S_ISDIR(info.st_mode) if directory else
                        stat.S_ISREG(info.st_mode) and info.st_nlink == 1), "Unexpected path or alias")
        pins.append((path, stage.input_stamp(info)))

    pin(pair, True)
    record = pair/"openwrt-ipk-pair.json"
    native.require({p.name for p in pair.iterdir()} == {record.name, "x86_64", "aarch64_generic"},
                   "Unexpected IPK pair layout")
    pin(record)
    raw = stage.read_input(record, 8192, observed=pins)
    native.require(hashlib.sha256(raw).hexdigest() == receipt_sha256, "Receipt digest differs")
    row = native.parse_closed_json(raw)
    native.require(type(row) is dict and type(row.get("feeds")) is dict, "Invalid pair receipt")
    pin(public_key)
    public = stage.read_input(public_key, 4096, observed=pins)
    native.require(hashlib.sha256(public).hexdigest() == public_key_sha256, "Public key differs")

    independent_hosts(amd64_host, arm64_host)
    # Use no path or command from the receipt. Pin both complete feeds
    # before running either verifier, including the compressed index bytes.
    feeds = {}
    for arch, host in hosts.items():
        label = ipk.opkg_arch("linux-" + arch)
        folder = pair/label
        pin(folder, True)
        tool = ipk.host_usign(host)
        native.require(host not in pair.parents and pair not in tool.parents, "Separate the tools and feeds")
        pin(tool)
        filename = f"happy_{version}_{label}.ipk"
        item = row["feeds"].get(arch)
        native.require(type(item) is dict and type(item.get("packageSha256")) is str and
                       stage.SHA256.fullmatch(item["packageSha256"]), "Expected package SHA-256")
        names = {filename, "Packages.gz", "Packages.sig", "manifest.json"}
        native.require({p.name for p in folder.iterdir()} == names, "Unexpected retained feed layout")
        for name in names:
            pin(folder/name)
        manifest = stage.read_input(folder/"manifest.json", 4096, observed=pins)
        feeds[arch] = dict(architecture=label, manifestSha256=hashlib.sha256(manifest).hexdigest(),
                           package=filename, packageSha256=item["packageSha256"],
                           operatorPublicKeySha256=public_key_sha256, binarySha256=approved[arch])
    expected = dict(format="happy-openwrt-24.10-ipk-pair-v1", version=version, source=revision,
                    tree=tree, feeds=feeds, deviceQualification="not-run")
    native.require(native.json_bytes(expected) == raw, "Pair differs from approved release")
    with ExitStack() as held:
        options = {arch:{} for arch in hosts}
        if usign_pins is not None:
            native.require(set(usign_pins) == set(hosts), "require both host verifier pins")
            for host in hosts.values():
                pin(host, True)
                pin(host/"bin", True)
            for arch, host in hosts.items():
                guard = ipk.approved_verifier(ipk.host_usign(host), usign_pins[arch], pins)
                options[arch]["verifier"] = held.enter_context(guard)
        for arch, host in hosts.items():
            entry = feeds[arch]
            checked = checked_feed(pair/entry["architecture"], host, public_key, public_key_sha256,
                                   "linux-" + arch, version, approved[arch], entry["packageSha256"], pins,
                                   **options[arch])
            native.require(checked == entry, "Verified feed differs from pair receipt")
    native.require(all(path.resolve(strict=True) == path and stage.input_stamp(path.lstat()) == stamp
                       for path, stamp in pins), "Pair or trust inputs changed")
    if observed is not None:
        observed.extend(pins)
    return receipt_sha256


def host_options(parser):
    for name in ("amd64-host", "arm64-host", "amd64-imagebuilder", "arm64-imagebuilder"):
        parser.add_argument("--" + name, action=stage.SingleInput, type=Path)
    parser.add_argument("--imagebuilder-release", choices=("24.10.8",), action=stage.SingleInput,
                        help="use both official --ARCH-imagebuilder archives instead of --ARCH-host "
                             "(Linux x86-64, Python 3.14+ with compression.zstd)")


def verify_main(argv):
    parser = argparse.ArgumentParser(prog="build-native-ipks.py --verify", allow_abbrev=False,
                                     description="Verify two retained 24.10 feeds without building or signing.")
    for name in ("receipt-sha256", "revision", "tree", "version", "amd64-sha256", "arm64-sha256", "public-key-sha256"):
        parser.add_argument("--" + name, action=stage.SingleInput, required=True)
    host_options(parser)
    for name in ("pair", "public-key"):
        parser.add_argument("--" + name, action=stage.SingleInput, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        with ExitStack() as scope:
            archives._official_hosts(vars(args), scope, ipk=ipk)
            print("verified_openwrt_ipk_pair_sha256", verify(**vars(args)))
    except (ValueError, OSError, EOFError, RecursionError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"OpenWrt IPK pair verification refused ({type(exc).__name__}).\n")


def unsigned_packages(args, programs):
    """Produce and read back both IPKs; the caller owns input rechecks and publication."""
    native.require(tuple(programs) == ("amd64", "arm64") and len(args.fresh_pins.split(",")) == 2,
                   "Expected both approved programs in archive order")
    artifacts, copies = {}, {}
    with ipk.APK.source_notices(args.revision):
        for arch, archive_pin in zip(programs, args.fresh_pins.split(",")):
            target = "linux-" + arch
            label = ipk.opkg_arch(target)
            approved = programs[arch]["sha256"]
            source = ipk.APK.FreshArchive(args.fresh_root/target/"happy.tar.gz", archive_pin)
            package, index = ipk.make_ipk(source, approved, args.version, target)
            name, size, digest = ipk.index_selection(index, target)
            native.require(name == f"happy_{args.version}_{label}.ipk" and size == len(package)
                           and digest == hashlib.sha256(package).hexdigest()
                           and ipk.verify_split_reader_member(package, index, target) == approved,
                           "IPK differs from approved inputs")
            copies[label] = (name, package)
            artifacts[arch] = dict(architecture=label, filename=name, size=size, sha256=digest,
                                   binarySha256=approved, archiveSha256=archive_pin,
                                   recordSha256=programs[arch]["verificationSHA256"])
    return artifacts, copies


def stage_unsigned(args):
    """Stage exact package bytes for comparison, not an opkg repository."""
    output = args.output
    native.require(ipk.APK.VERSION.fullmatch(args.version), "Invalid IPK version")
    native.require(source_root() not in output.parents, "Keep unsigned previews outside the checkout")
    ipk.publication_target(output)
    with stage.private_output(output) as destination, ExitStack() as scope:
        inputs = staged.FreshProducts(native, source_root(), vars(args), scope, args.fresh_root, args.fresh_pins)
        native.require(inputs.source["sourceTree"] == args.tree, "Unexpected source tree")
        programs = {}
        for arch in ("amd64", "arm64"):
            inputs.check()
            product = inputs.products.product(arch, offline_metadata=True)
            native.require(product["sha256"] == getattr(args, arch+"_sha256"), "Unapproved program")
            programs[arch] = product
        inputs.check()
        artifacts, copies = unsigned_packages(args, programs)
        receipt = native.json_bytes(dict(format="happy-openwrt-24.10-unsigned-ipks-v1",
            source=args.revision, tree=args.tree, nativeVersion=args.native_version, version=args.version,
            webDistSHA256=next(iter(inputs.products.web_pins)), artifacts=artifacts,
            signed=False, deviceQualification="not-run"))
        copies["review"] = ("UNSIGNED.json", receipt)
        observed = [(path, stage.input_stamp(path.lstat())) for path in inputs.originals]
        observed.extend(inputs.dirs.items())
        native.require(native.source_identity(source_root()) == inputs.source, "Source changed")
        inputs.check(final=True)
        ipk.publication_target(output)
        stage.publish_copies(output, destination, copies, observed, recheck=True)
        inputs.check()
        native.require(native.source_identity(source_root()) == inputs.source, "Source changed")
    return hashlib.sha256(receipt).hexdigest()


def unsigned_main(argv):
    parser = argparse.ArgumentParser(prog="build-native-ipks.py --stage-unsigned", allow_abbrev=False,
        description="Stage two unsigned IPKs from a verified native transfer. No feed, keys or installation.")
    for name in ("native-version", "version", "revision", "tree", "amd64-sha256", "arm64-sha256",
                 "fresh-pins", "relocated-product-pins"):
        parser.add_argument("--"+name, action=stage.SingleInput, required=True)
    for name in ("fresh-root", "output"):
        parser.add_argument("--"+name, type=Path, action=stage.SingleInput, required=True)
    args = parser.parse_args(argv)
    try:
        print("unsigned_openwrt_ipks_sha256", stage_unsigned(args))
    except (ValueError, OSError, EOFError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Unsigned IPK staging unconfirmed ({type(exc).__name__}); inspect output before retrying.\n")


def main():
    if sys.argv[1:2] == ["--stage-unsigned"]:
        return unsigned_main(sys.argv[2:])
    if sys.argv[1:2] == ["--verify"]:
        return verify_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        epilog="For offline comparison only, see --stage-unsigned --help.")
    for name in ("native-version", "version", "revision", "amd64-sha256", "arm64-sha256", "public-key-sha256"):
        parser.add_argument("--" + name, action=stage.SingleInput, required=True)
    host_options(parser)
    for name in ("signing-key", "public-key", "output"):
        parser.add_argument("--" + name, action=stage.SingleInput, required=True, type=Path)
    parser.add_argument("--fresh-root", type=Path, action=stage.SingleInput,
                        help="private dual-archive root instead of loose transferred programs")
    parser.add_argument("--fresh-pins", action=stage.SingleInput,
                        metavar="AMD64_ARCHIVE_SHA,ARM64_ARCHIVE_SHA")
    parser.add_argument("--relocated-product-pins", action=stage.SingleInput,
                        metavar="AMD64_RECORD_SHA,ARM64_RECORD_SHA",
                        help="reuse both approved original product records at this checkout")
    options = vars(parser.parse_args())
    try:
        with ExitStack() as scope:
            archives._official_hosts(options, scope, ipk=ipk)
            staged.select_fresh(native, source_root(), options, scope)
            print("openwrt_ipk_pair_sha256", build(**options))
    except (ValueError, OSError, EOFError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"OpenWrt IPK pair refused ({type(exc).__name__}); inspect output before retrying.\n")


if __name__ == "__main__":
    main()
