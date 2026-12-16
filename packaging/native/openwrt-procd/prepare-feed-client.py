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


def check_device(args):
    # These are operator-supplied observations, not authority or a probe of
    # the live router. Never source openwrt_release as shell input.
    mismatch = "device firmware or package architecture does not match the feed"
    try:
        release, architectures = (read_input(path, 4096).decode("ascii") for path in args.device_facts)
    except (OSError, ValueError):
        raise ValueError("could not read bounded device observations") from None
    fields = {}
    for line in release.splitlines():
        match = re.fullmatch(r"(DISTRIB_[A-Z]+)='([ -&(-~]*)'", line)
        require(match is not None and match[1] not in fields, mismatch)
        fields[match[1]] = match[2]
    target = {"x86_64": "x86/64", "aarch64_generic": "armsr/armv8"}[args.arch]
    require(fields.get("DISTRIB_ID") == "OpenWrt" and fields.get("DISTRIB_TARGET") == target
            and fields.get("DISTRIB_ARCH") == args.arch and re.fullmatch(
                re.escape(args.series)+r"\.(?:0|[1-9][0-9]{0,3})", fields.get("DISTRIB_RELEASE", "")), mismatch)
    if args.series == "25.12":
        require(architectures == args.arch+"\n", mismatch)
    else:
        seen = {}
        for line in architectures.splitlines():
            match = re.fullmatch(r"arch ([a-z0-9_]+) ([1-9][0-9]{0,5})", line)
            require(match is not None and match[1] not in seen, mismatch)
            seen[match[1]] = match[2]
        require(set(seen) - {"all", "noarch"} == {args.arch}, mismatch)


def feed_base(args):
    channel = args.channel
    require(channel == "stable" or (feed["VERSION"].fullmatch(channel) and len(channel) <= 11
                                     and max(map(int, channel[1:].split("."))) in range(1, 10000)),
            "expected stable or a published vX.Y.Z")
    ref = "openwrt-feed"
    if args.feed_commit is not None:
        require(channel != "stable" and re.fullmatch(r"[0-9a-f]{40}", args.feed_commit)
                and args.feed_commit != "0"*40, "--feed-commit requires a full lowercase feed SHA and explicit version")
        ref = args.feed_commit
    return f"https://raw.githubusercontent.com/huluohu/Happy/{ref}/{channel}/{args.series}/{args.arch}"


def files(args, base):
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
    parser.add_argument("--device-facts", action=once, type=Path, nargs=2,
                        metavar=("OPENWRT_RELEASE", "PACKAGE_ARCH_OBSERVATION"))
    parser.add_argument("--output", action=once, type=Path,
                        help="stage client files; omit with --device-facts for a read-only match")
    args = parser.parse_args()
    try:
        base = feed_base(args)
        require(args.output is not None or (args.device_facts and not (args.apk or args.index or args.ipk)),
                "supply --output to stage files, or --device-facts without key arguments")
        if args.device_facts:
            check_device(args)
        if args.output is None:
            print("device-feed-inputs-match no-install-authority")
        else:
            stage(args.output, files(args, base))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
