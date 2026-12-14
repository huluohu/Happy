#!/usr/bin/env python3
"""Build a local unsigned OpenWrt staging archive from clean Happy source."""
import argparse
import hashlib
import importlib.util
import os
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zlib

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


native = load("happy_native_packages", ROOT / "scripts" / "native-packages.py")
stage = load("happy_openwrt_stage", HERE / "stage-openwrt.py")


def original_archive(archive, expected):
    saved = archive.lstat()
    native.require(os.path.samestat(expected, saved) and saved.st_nlink == 1
                   and (saved.st_mode, saved.st_uid, saved.st_gid) == (expected.st_mode, expected.st_uid, expected.st_gid)
                   and saved.st_size == expected.st_size and saved.st_mtime_ns == expected.st_mtime_ns,
                   "Archive changed before readback")
    return stage.input_stamp(saved)


def verify_fresh(archive, expected, target, approved, pins):
    # Use the same bounded, read-only consumer as the IPK/APK handoff.
    package = load("happy_openwrt_input", HERE / "prepare-package-input.py")
    stamp = original_archive(archive, expected)
    packed = stage.read_input(archive, stage.MAX_ARCHIVE, observed=pins)
    native.require(pins[-1][1] == stamp, "Fresh archive changed during readback")
    try:
        package.binary_from_stage(packed, target, approved)
    except (zlib.error, tarfile.TarError) as exc:
        raise ValueError("Invalid fresh archive") from exc


def check_predecessor(target, approved, copies, pins):
    binary, init, reader = copies
    for path in copies:
        native.require(path.is_absolute() and path.resolve(strict=True) == path,
                       "Use canonical absolute copies of the installed files")
    previous = stage.read_input(binary, stage.MAX_BINARY, observed=pins)
    native.require(hashlib.sha256(previous).hexdigest() == approved, "Installed ELF differs from approval")
    stage.check_elf(previous, target)
    reviewed_init = stage.read_input(HERE / "files/happy.init", stage.MAX_INIT, observed=pins)
    reviewed_reader = stage.split_reader(reviewed_init)
    native.require(stage.read_input(init, stage.MAX_INIT, observed=pins) == reviewed_init and
                   stage.read_input(reader, stage.MAX_UCI_HELPER, observed=pins) == reviewed_reader,
                   "Installed init or UCI reader differs; use a reviewed full package instead")


def build_frontend(web):
    # This is only the source-build path. Existing approved ELFs are never
    # rebuilt and do not require a local Node or npm installation.
    sbom = load("openwrt_web_sbom", HERE.parents[2] / "scripts/web_build_sbom.py")
    node = (ROOT / ".node-version").read_text(encoding="ascii").strip()
    native.require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", node) and
                   subprocess.check_output(["node", "--version"], cwd=web).strip() == ("v" + node).encode(),
                   "Use the Node version in .node-version")
    native.require(subprocess.check_output(["npm", "--offline", "--version"], cwd=web).strip()
                   == sbom.PINNED_NPM.encode(), "Use the project npm version " + sbom.PINNED_NPM)
    lockfile = web / "package-lock.json"
    lock = lockfile.read_bytes()

    def checked():
        native.require(lockfile.read_bytes() == lock, "Frontend lock changed")
        sbom.checked_install(web, lock)
        modules = web / "node_modules"
        relative = sbom.read_json(lock)["packages"]["node_modules/vite"]["bin"]["vite"]
        vite = modules / "vite/bin/vite.js"
        native.require(relative == "bin/vite.js" and vite.is_file() and vite.resolve(strict=True) == vite
                       and os.access(vite, os.X_OK) and (modules / ".bin/vite").resolve(strict=True) == vite,
                       "Expected the project's locked Vite launcher")

    # npm ci otherwise omits the build tools when NODE_ENV=production.
    subprocess.run(["npm", "ci", "--ignore-scripts", "--include=dev"], cwd=web, check=True)
    checked()
    subprocess.run(["npm", "run", "build"], cwd=web, check=True)
    checked()


def build(target, output, *, native_version=None, revision=None, sha256=None,
          transferred_product_sha256=None, upgrade_from=None, installed_binary=None, installed_init=None, installed_split_reader=None):
    copies = installed_binary, installed_init, installed_split_reader
    upgrade = any(value is not None for value in (upgrade_from, *copies))
    if upgrade:
        native.require(native_version and revision and sha256 and all(copies) and upgrade_from
                       and stage.SHA256.fullmatch(upgrade_from) and upgrade_from != sha256,
                       "An upgrade requires the verified native build, distinct old ELF SHA-256 and all three copies")
    pin = transferred_product_sha256
    if pin is not None:
        native.require(stage.SHA256.fullmatch(pin) and pin not in ("0"*64, sha256, upgrade_from),
                       "Expected a separate approved SHA-256 of the transferred product record")
    reuse = any(value is not None for value in (native_version, revision, sha256, pin))
    if reuse:
        native.require(native_version and revision and sha256,
                       "Supply --native-version, --revision and --sha256 together")
        native.package_request([native_version])
        native.require(re.fullmatch("[a-f0-9]{40}", revision) and stage.SHA256.fullmatch(sha256),
                       "Expected full Git revision and approved product SHA-256")
    source = native.source_identity()
    output = output.absolute()
    if os.path.lexists(output):
        raise FileExistsError(f"Archive already exists: {output}")
    web = ROOT / "web"
    arch = target.removeprefix("linux-")
    environment = {**os.environ, **native.target_environment("linux", arch)}
    with tempfile.TemporaryDirectory(prefix=".happy-openwrt-build-", dir=output.parent) as tmp:
        archive = Path(tmp) / "stage.tar.gz"
        pins = []
        if reuse:
            native.require(source["sourceCommit"] == revision, "Checkout differs from approved revision")
            # Ignored bin/ outputs can turn over without changing the Git tree.
            record = native.record_path(ROOT, native_version, arch, "product")
            binary = ROOT / "bin/packages" / f"happy-{native_version}-linux-{arch}" / "happy"
            for path in (record, binary):
                native.require(path.resolve(strict=True) == path, "Expected canonical native inputs")
                pins.append((path, stage.input_stamp(path.lstat())))
            if pin is None:
                product = native.verified_program(ROOT, native_version, arch, "product", source)
            else:
                # As in OpenWrt pair packaging, authenticate the producer's
                # original record but never dereference its historical path.
                for path in (record, binary):
                    native.OpenWrtProducts.stamp(path)
                product = native._verified_program(ROOT, native_version, arch, "product", source, pin)
            native.require(product["sha256"] == sha256, "Native product differs from approved digest")
            native.require(Path(product["path"]) == binary, "Native product path changed")
            approved = sha256
        else:
            binary = Path(tmp) / "happy"
            build_frontend(web)
            entry = native.web_entry_snapshot(ROOT)
            subprocess.run(["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true",
                            "-ldflags", "-s -w", "-o", str(binary), "./cmd/happy"],
                           cwd=ROOT, env=environment, check=True)
            native.require(native.web_entry_snapshot(ROOT) == entry, "Web entry assets changed during compilation")
            approved = native.digest(binary)
            native.build_metadata(binary, "linux", arch, source, "product")
        if upgrade:
            check_predecessor(target, upgrade_from, copies, pins)
            expected = stage.build(binary, approved, target, archive, upgrade_from=upgrade_from)
            # Self-digest for immediate readback only, not independent approval to deploy.
            pins.append((archive, original_archive(archive, expected)))
            result = stage.verify_upgrade(archive, native.digest(archive), target, *copies)
            native.require(result["installedBinarySha256"] == upgrade_from and
                           result["replacementBinarySha256"] == approved,
                           "Upgrade archive differs from the requested program pair")
        else:
            expected = stage.build(binary, approved, target, archive)
            verify_fresh(archive, expected, target, approved, pins)
        native.require(native.source_identity() == source, "Source changed during OpenWrt build")
        if reuse:
            native.require(native.digest(binary) == approved and
                           hashlib.sha256(native.read_build_metadata(record)).hexdigest() == product["verificationSHA256"],
                           "Native product or build verification changed during staging")
        native.require(all(path.resolve(strict=True) == path and stage.input_stamp(path.lstat()) == pin
                           for path, pin in pins), "Staging material changed during verification")
        # The staging command already flushed the archive; never replace a
        # concurrent output pathname or make an unchecked archive visible.
        os.link(archive, output)


class NativeInput(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide each native input only once")
        setattr(namespace, self.dest, values)


def stage_native_pair(argv):
    parser = argparse.ArgumentParser(prog="build-from-source.py --stage-native-pair", allow_abbrev=False,
        description="Stage both transferred Linux products for separate APK/IPK review. No compilation or signing.")
    parser.add_argument("--output", type=Path, required=True, action=NativeInput)
    for flag in ("native-version", "revision", "amd64-sha256", "arm64-sha256", "relocated-product-pins"):
        parser.add_argument("--"+flag, required=True, action=NativeInput)
    args = parser.parse_args(argv)
    try:
        native.package_request([args.native_version])
        source = native.source_identity()
        native.require(source["sourceCommit"] == args.revision, "Checkout differs from approved revision")
        products = native.OpenWrtProducts(ROOT, args.native_version, source, args.relocated_product_pins)
        approved = {"amd64": args.amd64_sha256, "arm64": args.arm64_sha256}
        native.require(len(set(approved.values()) | set(products.pins.values())) == 4,
                       "Expected four distinct approval digests")
        observed = [(p, stage.input_stamp(p.lstat())) for p in products.stamps]
        with stage.private_output(args.output) as destination:
            copies = {}
            with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
                for arch, pin in approved.items():
                    target = "linux-"+arch
                    product = products.product(arch)
                    native.require(product["sha256"] == pin and None not in products.web_pins,
                                   "Expected approved binary and verified web input")
                    archive = Path(tmp)/target
                    expected = stage.build(Path(product["path"]), pin, target, archive)
                    checked = []
                    verify_fresh(archive, expected, target, pin, checked)
                    packed = stage.read_input(archive, stage.MAX_ARCHIVE, observed=checked)
                    native.require(checked[0] == checked[1], "Archive changed after validation")
                    copies[target] = ("happy.tar.gz", packed)
            native.require(native.source_identity() == source, "Source changed during OpenWrt staging")
            products.check()
            stage.publish_copies(args.output, destination, copies, observed, recheck=True)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.CalledProcessError):
        parser.exit(1, "OpenWrt staging pair unconfirmed; inspect inputs and destination before retrying.\n")


def main():
    if sys.argv[1:2] == ["--stage-native-pair"]:
        return stage_native_pair(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     epilog="For two transferred products: --stage-native-pair --help")
    parser.add_argument("--target", choices=sorted(stage.MACHINES), action=NativeInput, required=True)
    parser.add_argument("--output", type=Path, action=NativeInput, required=True)
    group = parser.add_argument_group("Reuse a verified Linux build without compiling (all three required)")
    group.add_argument("--native-version", action=NativeInput, help="Version label passed to scripts/package.sh")
    group.add_argument("--revision", action=NativeInput, help="Independently reviewed full Git commit")
    group.add_argument("--sha256", action=NativeInput, help="Approved SHA-256 of the selected architecture's Happy ELF")
    parser.add_argument("--transferred-product-sha256", action=NativeInput,
                        help="Reuse from another checkout: approved SHA-256 of this target's original product JSON; "
                             "requires --native-version, --revision and --sha256")
    upgrade = parser.add_argument_group(
        "Unsigned program-only upgrade (requires all native options and all four inputs; does not install)")
    upgrade.add_argument("--upgrade-from", action=NativeInput, help="Independently approved installed Happy ELF SHA-256")
    for name in ("binary", "init", "split-reader"):
        upgrade.add_argument("--installed-" + name, type=Path, action=NativeInput,
                             help="Absolute path to the existing installation's copied " + name)
    args = parser.parse_args()
    try:
        build(**vars(args))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"OpenWrt source build rejected: {exc}\n")


if __name__ == "__main__":
    main()
