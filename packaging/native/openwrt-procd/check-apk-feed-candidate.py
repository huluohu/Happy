#!/usr/bin/env python3
"""Compare a saved APK 3.0.5 candidate query to one approved immutable feed."""
import argparse
import json
from pathlib import Path
import runpy

client = runpy.run_path(str(Path(__file__).with_name("prepare-feed-client.py")))
once = client["contract"]["SingleInput"]


def unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--query", type=Path, action=once, required=True)
    parser.add_argument("--arch", choices=tuple(client["contract"]["ARCH"].values()), action=once, required=True)
    parser.add_argument("--release", dest="channel", action=once, required=True)
    parser.add_argument("--feed-commit", action=once, required=True)
    parser.set_defaults(series="25.12")
    args = parser.parse_args()
    try:
        base = client["feed_base"](args)
        raw = client["read_input"](args.query, 16 << 10).decode("utf-8")
        rows = json.loads(raw, object_pairs_hook=unique)
        expected = {
            "name": "happy", "version": args.channel[1:]+"-r0", "arch": args.arch,
            "repositories": [base+"/packages.adb"],
            "download-url": base+"/"+client["contract"]["package_name"](args.channel, args.arch, "apk"),
        }
        if rows != [expected]:
            raise ValueError("candidate differs")
    except (OSError, ValueError, RecursionError):
        parser.error("expected exactly one cached APK candidate from the approved commit, version and architecture")
    print("apk-index-candidate-matched no-install-authority")


if __name__ == "__main__":
    main()
