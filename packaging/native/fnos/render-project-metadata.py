#!/usr/bin/env python3
"""Render first-install fnOS project metadata; never start or pack Happy."""

import argparse
import json
import re
import sys

VERSION = re.compile(r"(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}")
MEMBERS = ("manifest", "config/privilege", "config/resource")
ACTOR = {
    "defaults": {"run-as": "package"},
    "username": "happy_fnos",
    "groupname": "happy_fnos",
}


def metadata(version):
    if not VERSION.fullmatch(version) or version == "0.0.0":
        raise ValueError("expected an explicit nonzero dotted release version")
    return {
        "manifest": (
            "appname=Happy\n"
            f"version={version}\n"
            "display_name=Happy\n"
            "desc=Happy native network management\n"
            "source=thirdparty\n"
            "platform=x86\n"
            "disable_authorization_path=false\n"
        ),
        "config/privilege": json.dumps(ACTOR, indent=2) + "\n",
        "config/resource": "{}\n",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("version")
    parser.add_argument("member", choices=MEMBERS)
    args = parser.parse_args(argv)
    try:
        data = metadata(args.version)[args.member]
    except ValueError as exc:
        parser.error(str(exc))
    sys.stdout.write(data)


if __name__ == "__main__":
    main()
