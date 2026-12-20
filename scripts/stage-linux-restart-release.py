#!/usr/bin/env python3
"""Stage fresh-only Linux installers without replacing shared ABI1 build evidence."""
import argparse
from pathlib import Path
import runpy
import shutil
import sys
import tarfile
import tempfile
import zlib

review = runpy.run_path(str(Path(__file__).with_name("review-linux-https-pair.py")))
downloads, build = review["downloads"], review["build"]
require = review["require"]


def stage(tag, handoff_path, output, *, preview_only=False):
    # Ordinary main pushes use a synthetic build label. The same installer
    # build and readback can run locally on the runner without extending
    # the formally published version scope or uploading any preview pair.
    require(preview_only or downloads["core_release"](tag), "Unexpected Linux installer release scope")
    output = output.absolute()
    require(not output.exists() and not output.is_symlink() and output.parent.resolve() == output.parent,
            "Linux restart stage must be a new private folder")
    identity = downloads["source"](tag)
    desktop = build.ROOT / "bin/packages"
    original = downloads["record"](handoff_path)
    with tempfile.TemporaryDirectory(prefix=".linux-restart-", dir=output.parent) as work:
        stage_dir = Path(work) / "staged"
        stage_dir.mkdir(mode=0o700)
        for arch in review["pair"]["ARCHES"]:
            build.restart_bundle_v2([tag, arch])
            built = desktop / f"happy-native-restart-v2-{tag}-linux-{arch}.tar.gz"
            downloads["regular"](built)
            shutil.move(built, stage_dir / f"happy-native-{tag}-linux-{arch}.tar.gz")
        # The compiler tree includes directories and records not sent to the collector.
        # Provide only the exact previously uploaded desktop shape for the readback.
        source_dir = Path(work) / "desktop"
        source_dir.mkdir(mode=0o700)
        base = downloads["record"](desktop / "desktop.json")
        for name in downloads["linux_names"](tag) | {"SHA256SUMS", "desktop.json"}:
            require(name == "desktop.json" or downloads["sha"](desktop / name) == base["files"][name],
                    "Original desktop file differs")
            # Build outputs and runner staging may be on separate devices.
            shutil.copyfile(desktop / name, source_dir / name)
        review["record_plain_restart_pair"](identity, source_dir, stage_dir, original)
        require(downloads["source"](tag) == identity, "Changed source during restart packaging")
        stage_dir.rename(output)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--preview-only", action="store_true")
    p.add_argument("tag")
    p.add_argument("handoff", type=Path)
    p.add_argument("output", type=Path)
    ns = p.parse_args()
    try:
        stage(ns.tag, ns.handoff, ns.output, preview_only=ns.preview_only)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, zlib.error):
        sys.exit("Linux fresh-only installer pair preparation refused")
