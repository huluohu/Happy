#!/usr/bin/env python3
"""Check a Linux mounted-media-v1 offline copy, not a running store or a restore.

Supply a private 0700 copy directory containing file-folders-enrolled-v1.json
and media.tgz (one gzip member, ./ then ./private-files-v1; GNU/ustar).
Use independent trusted SHA-256 values for both files and the compatible
Happy reader outside the copy. The original media root is compared as text
only. Does not assess owner authority, freshness, app state or mount identity.
"""
import argparse
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "storage_pair", Path(__file__).resolve().parents[1] / "docker/cold-storage-pair.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
need = pair.need
verify = pair.verify


def registration(raw, root):
    marker = pair.read_json(raw)
    need(isinstance(marker, dict) and set(marker) == {
        "store", "owner", "epoch", "largeMediaProfile", "mediaRoot"})
    need(all(isinstance(value, str) for value in marker.values()))
    need(re.fullmatch(r"fs-[0-9a-f]{32}", marker["store"])
         and pair.IDS.fullmatch(marker["owner"]) and pair.IDS.fullmatch(marker["epoch"])
         and marker["largeMediaProfile"] == pair.MOUNTED_MEDIA and marker["mediaRoot"] == root)
    need(root.startswith("/") and all(part not in ("", ".", "..") for part in root[1:].split("/"))
         and not set(root).intersection("\\\r\n\t\x00"))
    binding = {k: marker[k] for k in ("store", "owner", "epoch", "largeMediaProfile")}
    # Go json.Marshal emits UTF-8 and escapes HTML and the JS line separators.
    canonical = json.dumps(dict(binding, mediaRoot=root), ensure_ascii=False, separators=(",", ":"))
    for char in "<>&\u2028\u2029":
        canonical = canonical.replace(char, "\\u%04x" % ord(char))
    need(raw == canonical.encode())
    return binding


def check(args):
    need(sys.platform == "linux" and os.geteuid() != 0)
    need(all(pair.IDS.fullmatch(pin) for pin in
             (args.registration_sha256, args.media_sha256, args.reader_sha256)))
    root = Path(args.copy)
    need(root.is_absolute() and root.name and str(root) == args.copy and ".." not in root.parts)
    need(root not in Path(args.reader).parents)
    inspect = pair.trusted_catalog_inspector(args.reader, args.reader_sha256)
    with verify.open_parent("/", root.parts[1:]) as parent:
        directory = os.fstat(parent)
        need(directory.st_uid == os.geteuid() and directory.st_mode & 0o7777 == 0o700)

        def identity(name, limit):
            meta = os.stat(name, dir_fd=parent, follow_symlinks=False)
            verify.require_private_regular(meta)
            need(meta.st_size <= limit)
            return verify.fingerprint(meta)

        def snapshot():
            return (verify.fingerprint(os.fstat(parent)), identity(pair.APP_REGISTRATION, 4096),
                    identity("media.tgz", 144 << 20))

        original = snapshot()
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
        with os.fdopen(os.open(pair.APP_REGISTRATION, flags, dir_fd=parent), "rb") as src:
            need(verify.fingerprint(os.fstat(src.fileno())) == original[1])
            raw = src.read(4097)
            need(verify.fingerprint(os.fstat(src.fileno())) == original[1])
        need(hmac.compare_digest(hashlib.sha256(raw).hexdigest(), args.registration_sha256))
        binding = registration(raw, args.original_media_root)
        inventory = {}
        pair.validate_archive(root / "media.tgz", args.media_sha256, "media", frame={},
                              mounted_catalog=inspect, mounted=binding, inventory=inventory)
        with verify.open_parent("/", root.parts[1:]) as current:
            need(verify.fingerprint(os.fstat(current)) == original[0] and snapshot() == original)
    return dict(status="copy_matches_catalog", files=len(inventory),
                bytes=sum(size for size, _ in inventory.values()))


class Options(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid_arguments")


def main(argv=None):
    parser = Options(description=__doc__, allow_abbrev=False)
    for option in ("copy", "original-media-root", "registration-sha256", "media-sha256",
                   "reader", "reader-sha256"):
        parser.add_argument("--" + option, required=True, action="append")
    try:
        args = parser.parse_args(argv)
        for field, values in vars(args).items():
            need(len(values) == 1)
            setattr(args, field, values[0])
        result = check(args)
    except (ValueError, OSError, IndexError, KeyError, TypeError, RecursionError,
            AttributeError, subprocess.SubprocessError):
        print(json.dumps({"status": "not_verified"}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
