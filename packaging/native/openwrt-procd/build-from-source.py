#!/usr/bin/env python3
"""Build a local unsigned OpenWrt staging archive from clean Happy source."""
import argparse
import importlib.util
import os
import re
from pathlib import Path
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


native = load("happy_native_packages", ROOT / "scripts" / "native-packages.py")
stage = load("happy_openwrt_stage", HERE / "stage-openwrt.py")


def build(target, output, *, native_version=None, revision=None, sha256=None):
    reuse = any(value is not None for value in (native_version, revision, sha256))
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
        if reuse:
            native.require(source["sourceCommit"] == revision, "Checkout differs from approved revision")
            product = native.verified_program(ROOT, native_version, arch, "product", source)
            native.require(product["sha256"] == sha256, "Native product differs from approved digest")
            binary, approved = Path(product["path"]), sha256
        else:
            binary = Path(tmp) / "happy"
            subprocess.run(["npm", "ci", "--ignore-scripts"], cwd=web, check=True)
            subprocess.run(["npm", "run", "build"], cwd=web, check=True)
            subprocess.run(["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true",
                            "-ldflags", "-s -w", "-o", str(binary), "./cmd/happy"],
                           cwd=ROOT, env=environment, check=True)
            approved = native.digest(binary)
            native.build_metadata(binary, "linux", arch, source, "product")
        stage.build(binary, approved, target, archive)
        native.require(native.source_identity() == source, "Source changed during OpenWrt build")
        # The staging command already flushed the archive; never replace a
        # concurrent output pathname or make an unchecked archive visible.
        os.link(archive, output)


class NativeInput(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide each native input only once")
        setattr(namespace, self.dest, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=sorted(stage.MACHINES), required=True)
    parser.add_argument("--output", type=Path, required=True)
    group = parser.add_argument_group("Reuse a verified Linux build without compiling (all three required)")
    group.add_argument("--native-version", action=NativeInput, help="Version label passed to scripts/package.sh")
    group.add_argument("--revision", action=NativeInput, help="Independently reviewed full Git commit")
    group.add_argument("--sha256", action=NativeInput, help="Approved SHA-256 of the selected architecture's Happy ELF")
    args = parser.parse_args()
    try:
        build(**vars(args))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"OpenWrt source build rejected: {exc}\n")


if __name__ == "__main__":
    main()
