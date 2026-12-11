#!/usr/bin/env python3
"""Check the reviewed NAS deployment after startup without modifying Docker."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

MOUNT_SPEC = importlib.util.spec_from_file_location(
    "restore_mount", Path(__file__).with_name("verify-restore-mount.py")
)
MOUNT = importlib.util.module_from_spec(MOUNT_SPEC)
MOUNT_SPEC.loader.exec_module(MOUNT)

# Project only the fields we need; do not print environment or health logs.
CONTAINER_INSPECT = MOUNT.INSPECT[:-1] + (
    ',"privileged":{{json .HostConfig.Privileged}},'
    '"read_only":{{json .HostConfig.ReadonlyRootfs}},'
    '"cap_add":{{json .HostConfig.CapAdd}},"cap_drop":{{json .HostConfig.CapDrop}},'
    '"security":{{json .HostConfig.SecurityOpt}},'
    '"network":{{json .HostConfig.NetworkMode}},"networks":{{json .NetworkSettings.Networks}},"tmpfs":{{json .HostConfig.Tmpfs}}}'
)
CONTAINER_STORAGE_INSPECT = CONTAINER_INSPECT[:-1] + ',"cmd":{{json .Config.Cmd}}}'
IMAGE_INSPECT = (
    '{"id":{{json .Id}},"os":{{json .Os}},"arch":{{json .Architecture}},'
    '"revision":{{json (index .Config.Labels "org.opencontainers.image.revision")}}}'
)
TMP_OPTIONS = {"rw", "nosuid", "nodev", "noexec", "size=16m", "mode=1777"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def inspect(kind, fields, identity):
    process = subprocess.run(
        ["docker", kind, "inspect", "--format", fields, identity],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15,
    )
    data = json.loads(process.stdout)
    require(isinstance(data, dict), "unexpected Docker inspection result")
    return data


def storage_path(value, target):
    if len(value.encode('utf-8')) > 512:
        return False
    if target == 'synology':
        match = re.fullmatch(r'/volume[1-9][0-9]{0,3}/(.+)', value)
        if not match:
            return False
        parts = match[1].split('/')
        if len(parts) < 2:
            return False
        component = r'[\w. -]+'
    else:
        if not value.startswith('/share/'):
            return False
        parts = value.removeprefix('/share/').split('/')
        component = r'[A-Za-z0-9._ -]+'
    # Match render-nas-compose.py's reviewed per-platform path grammar.
    return all(part == part.strip() and part not in ('.', '..')
               and 0 < len(part.encode('utf-8')) <= 255 and re.fullmatch(component, part)
               for part in parts)


def storage_mount(live, args):
    mounts = live.get("mounts")
    require(isinstance(mounts, list), "invalid mount record")
    files = [mount for mount in mounts if mount.get("Destination") == "/var/lib/happy-storage"]
    require(len(files) == 1, "expected exactly one separate files bind")
    entry = files[0]
    require(entry.get("Type") == "bind" and entry.get("Source") == args.storage_dir and
            entry.get("RW") is True and entry.get("Propagation") == "rprivate" and not entry.get("Name"),
            "separate files bind does not match the reviewed source and mode")
    status = {**live, "mounts": [mount for mount in mounts if mount is not entry]}
    port = args.port
    expected = [
        "-data", "/var/lib/happy", "-listen", f"127.0.0.1:{port}",
        "-container-bind", f"0.0.0.0:{port}", "-password-policy",
        "/var/lib/happy/password-policy.json", "-container-management-network", "172.30.92.0/24",
        "-management-origin", f"https://localhost:{port}", "-management-tls-input",
        "/var/lib/happy/management-tls.json",
    ]
    require(live.get("cmd") == expected, "storage management command differs from reviewed private HTTPS")
    return status


def verify(args):
    for pattern, value, field in (
        (MOUNT.CONTAINER, args.container, "container ID"),
        ("sha256:" + MOUNT.CONTAINER, args.image_id, "image ID"),
        (r"[a-f0-9]{40}", args.revision, "revision"),
        (MOUNT.PROJECT, args.project, "project"),
        (MOUNT.VOLUME, args.volume, "volume"),
    ):
        require(re.fullmatch(pattern, value), "invalid " + field)
    require(1024 <= args.port <= 65535, "invalid management port")

    storage = args.storage_dir is not None
    if storage:
        require(storage_path(args.storage_dir, args.target), "invalid dedicated storage directory")
    live = inspect("container", CONTAINER_STORAGE_INSPECT if storage else CONTAINER_INSPECT,
                   args.container)
    expected = {"id": args.container, "image": args.image_id, "project": args.project,
                "service": "happy", "user": "10001:10001",
                "status": "running", "health": "healthy"}
    for field, value in expected.items():
        require(live.get(field) == value, "container " + field + " differs from expectation")
    reviewed_mounts = storage_mount(live, args) if storage else live
    try:
        MOUNT.verify_mount(reviewed_mounts, args.volume)
    except ValueError:
        raise ValueError("unexpected persistent volume or extra mount") from None

    desired = {f"{args.port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(args.port)}]}
    require(live["bindings"] == desired and MOUNT.published_ports(live) == desired,
            "management port is not the only loopback publication")
    expected_network = args.project + ("_happy_storage_management" if storage else "_default")
    require(live.get("network") == expected_network
            and isinstance(live["networks"], dict)
            and set(live["networks"]) == {expected_network}, "unexpected container networks")
    require(live.get("privileged") is False and live.get("read_only") is True
            and live["cap_add"] in (None, []) and live.get("cap_drop") == ["ALL"]
            and live.get("security") in (["no-new-privileges:true"], ["no-new-privileges"]),
            "reviewed container privilege settings differ")
    tmpfs = live["tmpfs"]
    require(set(tmpfs) == {"/tmp"}, "unexpected tmpfs configuration")
    options = tmpfs["/tmp"].split(",")
    require(len(options) == len(TMP_OPTIONS) and set(options) == TMP_OPTIONS,
            "reviewed /tmp options differ")

    image = inspect("image", IMAGE_INSPECT, args.image_id)
    require(image == {"id": args.image_id, "os": "linux", "arch": args.arch,
                      "revision": args.revision}, "image ID, platform or revision differs")
    result = {"status": "runtime-inspection-only", "container_id": args.container,
            "image_id": args.image_id, "platform": "linux/" + args.arch,
            "project": args.project, "volume": args.volume, "revision": args.revision,
            "management": f"127.0.0.1:{args.port}"}
    if storage:
        result["storage_mount"] = "verified-exact-user-files-bind"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("container", "project", "volume", "image-id", "revision"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--port", type=int, default=16666)
    parser.add_argument("--target", choices=("qnap", "synology"), default="qnap",
                        help="match the NAS path convention selected when rendering Compose")
    parser.add_argument("--storage-dir", help="attest the dedicated user-files bind in the opt-in NAS storage profile")
    args = parser.parse_args()
    try:
        result = verify(args)
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError):
        parser.exit(1, "NAS runtime check refused: Docker inspection unavailable or malformed\n")
    except json.JSONDecodeError:
        parser.exit(1, "NAS runtime check refused: malformed Docker inspection\n")
    except ValueError as error:
        parser.exit(1, f"NAS runtime check refused: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
