#!/usr/bin/env python3
"""Read only: attest the intended source/restore container and volume, not application data."""
import argparse
import json
import posixpath
import re
import subprocess
import sys
import time

# Deliberately omit environment, command arguments and health logs.
# The Engine can omit State.Health entirely before the first start.
INSPECT = (
    '{"id":{{json .Id}},"image":{{json .Image}},"user":{{json .Config.User}},'
    '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"mounts":{{json .Mounts}},"status":{{json .State.Status}},'
    '"health":{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}},'
    '"bindings":{{json .HostConfig.PortBindings}},"actual":{{json .NetworkSettings.Ports}}}'
)
# The raw options are needed for recovery only. Older Engines can omit
# HostConfig.Mounts entirely for a container created with legacy Binds.
RESTORE_INSPECT = INSPECT[:-1] + ',"specs":{{json (index .HostConfig "Mounts")}}}'
CONTAINER = r"[a-f0-9]{64}"
VOLUME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}"
PROJECT = r"[a-z0-9][a-z0-9_-]{0,127}"
RESTORE_VOLUME = r"happy-restore-[a-f0-9]{32}"


def inspect(identity):
    proc = subprocess.run(
        ["docker", "container", "inspect", "--format", RESTORE_INSPECT, identity],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15,
    )
    result = restore_record(proc.stdout)
    if (not isinstance(result, dict) or result.get("id") != identity
            or result.get("service") != "happy" or result.get("user") != "10001:10001"
            or not re.fullmatch(PROJECT, result.get("project") or "")):
        raise ValueError
    return result


def restore_record(raw):
    # Docker's resolved mount can report the expected volume name and
    # source even when the container was given only a subdirectory.
    item = json.loads(raw)
    specs = item["specs"]
    if specs is None:
        return item
    if not isinstance(specs, list) or not isinstance(item["mounts"], list):
        raise ValueError
    by_target = {mount["Destination"]: mount for mount in item["mounts"]}
    common = {"Type", "Source", "Target", "ReadOnly", "Consistency"}
    for spec in specs:
        mount = by_target.pop(spec["Target"])
        kind = mount["Type"]
        source = mount["Name"] if kind == "volume" else mount.get("Source", "")
        if (spec["Type"] != kind or spec.get("Source", "") != source
                or spec.get("ReadOnly", False) is not False
                or spec.get("Consistency", "") not in ("", "default", "consistent")):
            raise ValueError
        if kind == "volume":
            opts = spec.get("VolumeOptions", {})
            if (not set(spec) <= common | {"VolumeOptions"} or not isinstance(opts, dict)
                    or not set(opts) <= {"NoCopy", "Subpath", "Labels", "DriverConfig"}
                    or opts.get("Subpath", "") != "" or opts.get("NoCopy", False) is not False):
                raise ValueError
            labels, driver = opts.get("Labels", {}), opts.get("DriverConfig", {})
            if (not isinstance(labels, dict) or not all(isinstance(v, str) for v in labels.values())
                    or not isinstance(driver, dict) or not set(driver) <= {"Name", "Options"}
                    or driver.get("Name", "local") != "local" or driver.get("Options", {}) != {}):
                raise ValueError
        elif kind == "bind":
            opts = spec.get("BindOptions", {})
            if (not set(spec) <= common | {"BindOptions"} or not isinstance(opts, dict)
                    or not set(opts) <= {"Propagation", "CreateMountpoint", "NonRecursive",
                                        "ReadOnlyNonRecursive", "ReadOnlyForceRecursive"}
                    or opts.get("Propagation", "") not in ("", "rprivate")
                    or any(v is not False for k, v in opts.items() if k != "Propagation")):
                raise ValueError
        elif kind != "tmpfs" or not set(spec) <= common | {"TmpfsOptions"}:
            raise ValueError
    return item


def verify_mount(record, volume):
    mounts = record["mounts"]
    if not isinstance(mounts, list):
        raise ValueError
    # /tmp is the only permitted non-data mount (Compose declares a tmpfs).
    data = [
        mount for mount in mounts
        if not (mount.get("Type") == "tmpfs" and mount.get("Destination") == "/tmp"
                and not mount.get("Name") and not mount.get("Source"))
    ]
    if len(data) != 1 or len(mounts) > len(data) + 1:
        raise ValueError
    mount = data[0]
    if (mount.get("Type") != "volume" or mount.get("Destination") != "/var/lib/happy"
            or mount.get("Name") != volume or mount.get("RW") is not True):
        raise ValueError


def docker_path(value):
    if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//")
            or value == "/" or posixpath.normpath(value) != value
            or any(c in value for c in ("\0", "\r", "\n"))):
        raise ValueError
    return value


def verify_split_mount_metadata(record, volume, storage_path):
    mounts = record["mounts"]
    if not isinstance(mounts, list) or not all(isinstance(m, dict) for m in mounts):
        raise ValueError
    matches = [m for m in mounts if m.get("Destination") == "/var/lib/happy-storage"]
    if len(matches) != 1:
        raise ValueError
    files = matches[0]
    if (files.get("Type") != "bind" or files.get("Source") != storage_path
            or files.get("RW") is not True or files.get("Propagation") != "rprivate" or files.get("Name")):
        raise ValueError
    other = [m for m in mounts if m is not files]
    verify_mount({**record, "mounts":other}, volume)
    app = next(m for m in other if m.get("Destination") == "/var/lib/happy")
    if app.get("Driver") != "local":
        raise ValueError
    return docker_path(app.get("Source")), docker_path(storage_path)


def local_volume_identity(name, mountpoint):
    # A local driver can bind another path behind an ordinary-looking
    # Mountpoint. Never emit the option values, which may contain secrets.
    projection = ('[{{json .Name}},{{json .Driver}},{{json .Scope}},{{json .Mountpoint}},'
                  '{{if .Options}}true{{else}}false{{end}},{{json .CreatedAt}}]')
    proc = subprocess.run(
        ["docker", "volume", "inspect", "--format", projection, name],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15,
    )
    if len(proc.stdout) > 8192:
        raise ValueError
    fields = json.loads(proc.stdout)
    if not isinstance(fields, list) or len(fields) != 6:
        raise ValueError
    actual, driver, scope, path, configured, created = fields
    if (actual != name or driver != "local" or scope != "local" or path != mountpoint
            or configured is not False or not isinstance(created, str)
            or not created.strip() or not created.isprintable()):
        raise ValueError
    return created


def await_healthy(probe, *, limit=45):
    """Poll the exact caller-validated container without relying on Compose wait flags."""
    if not 0 < limit <= 45:
        raise ValueError
    deadline = time.monotonic() + limit
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError
        status = probe(min(15, remaining))
        remaining = deadline - time.monotonic()
        if remaining <= 0 or status not in ("starting", "healthy"):
            raise ValueError
        if status == "healthy":
            return
        time.sleep(min(0.5, remaining))


def published_ports(record):
    # An inherited EXPOSE entry is shown as null when no host port is bound.
    # Only missing bindings may be ignored, not empty or malformed bindings.
    return {key: binding for key, binding in record["actual"].items() if binding is not None}


def verify(args):
    for pattern, value in (
        (CONTAINER, args.source_container), (CONTAINER, args.restore_container),
        (VOLUME, args.source_volume), (RESTORE_VOLUME, args.restore_volume),
        ("sha256:" + CONTAINER, args.image), (PROJECT, args.project),
    ):
        if not re.fullmatch(pattern, value):
            raise ValueError
    if (args.source_container == args.restore_container or args.source_volume == args.restore_volume
            or not 1 <= args.port <= 65535):
        raise ValueError
    source_storage = getattr(args, "source_storage_dir", None)
    restore_storage = getattr(args, "restore_storage_dir", None)
    split = source_storage is not None or restore_storage is not None
    if split:
        source_storage, restore_storage = docker_path(source_storage), docker_path(restore_storage)
        if posixpath.commonpath((source_storage, restore_storage)) in (source_storage, restore_storage):
            raise ValueError
    original = inspect(args.source_container)
    restored = inspect(args.restore_container)
    if split:
        origins = (*verify_split_mount_metadata(original, args.source_volume, source_storage),
                   *verify_split_mount_metadata(restored, args.restore_volume, restore_storage))
        for index, left in enumerate(origins):
            for right in origins[index+1:]:
                if posixpath.commonpath((left, right)) in (left, right):
                    raise ValueError

        def volumes():
            return (local_volume_identity(args.source_volume, origins[0]),
                    local_volume_identity(args.restore_volume, origins[2]))

        before = volumes()
    else:
        verify_mount(original, args.source_volume)
        verify_mount(restored, args.restore_volume)
    if (original["project"] == args.project or restored["project"] != args.project
            or restored["image"] != args.image):
        raise ValueError
    desired = {f"{args.port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(args.port)}]}
    if restored["bindings"] != desired:
        raise ValueError
    if args.phase == "created":
        if restored["status"] != "created":
            raise ValueError
    elif (restored["status"] != "running" or restored["health"] != "healthy"
          or published_ports(restored) != desired):
        raise ValueError
    # For either mount layout, refuse observable changes while collecting
    # the two records. This is not a lock or a claim of physical independence.
    if original != inspect(args.source_container) or restored != inspect(args.restore_container):
        raise ValueError
    if split and before != volumes():
        raise ValueError
    return split


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("source-container", "source-volume", "restore-container", "restore-volume", "image", "project"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--phase", choices=("created", "healthy"), required=True)
    parser.add_argument("--source-storage-dir", help="expected original Docker bind source; sets split mode with the restore path")
    parser.add_argument("--restore-storage-dir",
                        help="expected restore bind source; checks Docker metadata, not physical backing or file contents")
    args = parser.parse_args()
    try:
        split = verify(args)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        print("restore_mount_refused", file=sys.stderr)
        return 1
    result = "restore_split_mount_metadata_verified" if split else "restore_mount_verified"
    print(f"{result} phase={args.phase}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
