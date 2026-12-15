"""Stage only Happy public trust files and one repository. Never install or fetch."""
import argparse
import ctypes
import hashlib
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import tempfile

feed = runpy.run_path(str(Path(__file__).with_name("release-feed.py")))
staging = runpy.run_path(str(Path(__file__).with_name("stage-openwrt.py")))
read_input = staging["read_input"]
require = feed["require"]


def approved(pair):
    path, pin = pair
    data = read_input(Path(path), 65536)
    require(hashlib.sha256(data).hexdigest() == pin, "public key differs from approved SHA-256")
    return data


def files(args):
    channel = args.channel
    require(channel == "stable" or (feed["VERSION"].fullmatch(channel) and len(channel) <= 11
                                     and max(map(int, channel[1:].split("."))) in range(1, 10000)),
            "expected stable or a published vX.Y.Z")
    ref = "openwrt-feed"
    if args.feed_commit is not None:
        require(channel != "stable" and re.fullmatch(r"[0-9a-f]{40}", args.feed_commit)
                and args.feed_commit != "0"*40, "--feed-commit requires a full lowercase feed SHA and explicit version")
        ref = args.feed_commit
    base = f"https://raw.githubusercontent.com/huluohu/Happy/{ref}/{channel}/{args.series}/{args.arch}"
    if args.series == "25.12":
        require(args.apk and args.index and not args.ipk, "25.12 requires only --apk and --index")
        apk, index = approved(args.apk), approved(args.index)
        feed["require_apk_keys"](apk, index)
        return {"etc/apk/repositories.d/happy.list": (base+"/packages.adb\n").encode(),
                "etc/apk/keys/happy-apk.pem": apk, "etc/apk/keys/happy-index.pem": index}
    require(args.ipk and not args.apk and not args.index, "24.10 requires only --ipk")
    key = approved(args.ipk)
    return {"etc/opkg/happy.conf": ("src/gz happy "+base+"\n").encode(),
            "etc/opkg/keys/"+feed["usign_key_id"](key): key}


def stage(target, contents):
    parent = target.parent
    require(os.getuid() == os.geteuid() != 0 and target.is_absolute() and target.resolve() == target
            and not os.path.lexists(target) and not target.is_relative_to("/etc"),
            "use a new absolute output path as a non-root user")
    info = parent.stat()
    require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "use a private 0700 parent directory")
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None, "Linux renameat2 required")
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        for name, data in contents.items():
            path = Path(tmp)/name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(data)
        # RENAME_NOREPLACE also refuses a concurrently created empty directory.
        require(rename(-100, os.fsencode(tmp), -100, os.fsencode(target), 1) == 0,
                "cannot publish a new output directory")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    once = staging["SingleInput"]
    parser.add_argument("--series", action=once, required=True, choices=("25.12", "24.10"))
    parser.add_argument("--arch", action=once, required=True, choices=tuple(feed["ARCH"].values()))
    parser.add_argument("--channel", action=once, required=True, help="stable or a published vX.Y.Z")
    parser.add_argument("--feed-commit", action=once, help="full feed Git commit, only with a versioned --channel")
    for role in ("apk", "index", "ipk"):
        parser.add_argument("--"+role, action=once, nargs=2, metavar=("PUBLIC_KEY", "APPROVED_SHA256"))
    parser.add_argument("--output", action=once, type=Path, required=True)
    args = parser.parse_args()
    try:
        stage(args.output, files(args))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
