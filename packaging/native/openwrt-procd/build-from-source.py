#!/usr/bin/env python3
"""Build a local unsigned OpenWrt staging archive from clean Happy source."""
import argparse
import importlib.util
import os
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


def build(target, output):
    source = native.source_identity()
    output = output.absolute()
    if os.path.lexists(output):
        raise FileExistsError(f"Archive already exists: {output}")
    web = ROOT / "web"
    arch = target.removeprefix("linux-")
    environment = {**os.environ, **native.target_environment("linux", arch)}
    with tempfile.TemporaryDirectory(prefix=".happy-openwrt-build-", dir=output.parent) as tmp:
        binary, archive = Path(tmp) / "happy", Path(tmp) / "stage.tar.gz"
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=sorted(stage.MACHINES), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        build(args.target, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"OpenWrt source build rejected: {exc}\n")


if __name__ == "__main__":
    main()
