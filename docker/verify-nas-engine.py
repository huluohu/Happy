#!/usr/bin/env python3
"""Read the local Engine version and enforce a floor for LAN-connected NAS trials."""

import argparse
import json
import os
import re
import subprocess

STABLE = re.compile(r"(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})", re.ASCII)
DOCKER_SOCKET = "unix:///var/run/docker.sock"
MINIMUM = (28, 0, 0)


def read_version():
    # Do not inherit Docker contexts, remote hosts, TLS files or configuration.
    proc = subprocess.run(
        ["docker", "--host", DOCKER_SOCKET, "version", "--format", "{{.Server.Version}}"],
        env={"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"},
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8,
    )
    raw = proc.stdout
    if not 2 <= len(raw) <= 40 or not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise ValueError("local Docker returned an unrecognized stable version")
    version = raw[:-1].decode("ascii")
    if not STABLE.fullmatch(version):
        raise ValueError("local Docker returned an unrecognized stable version")
    return version


def require_minimum(version):
    match = STABLE.fullmatch(version)
    if match is None:
        raise ValueError("local Docker did not report a recognized stable version")
    if tuple(map(int, match.groups())) < MINIMUM:
        raise ValueError("local Docker Engine is below 28.0.0; use an isolated test network only")


def check():
    version = read_version()
    require_minimum(version)
    return {"status": "version-floor-only", "version": version, "network_isolation_verified": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.parse_args(argv)
    try:
        result = check()
    except (OSError, subprocess.SubprocessError):
        parser.exit(1, "NAS Engine check refused: local Docker unavailable; use an isolated test network only\n")
    except ValueError as err:
        parser.exit(1, f"NAS Engine check refused: {err}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
