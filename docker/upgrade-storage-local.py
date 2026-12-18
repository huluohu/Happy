#!/usr/bin/env python3
"""Upgrade an enrolled two-mount, local Linux Happy Compose installation."""
import argparse
from contextlib import contextmanager
from datetime import datetime
import fcntl
import hashlib
import importlib.util
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
PREVIEW_SCOPE = "Topology only; state compatibility was not checked. Do not apply based on this preview."
ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("happy_pair", ROOT / "docker/cold-storage-pair.py")
PAIR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PAIR)
PIN_SPEC = importlib.util.spec_from_file_location("happy_pin", ROOT / "docker/local-image-pin.py")
PIN = importlib.util.module_from_spec(PIN_SPEC)
PIN_SPEC.loader.exec_module(PIN)
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,58}")
MODE = "happy-storage-template"
STATE, MEDIA, UID = PAIR.STATE, PAIR.MEDIA, PAIR.UID


class BackupMetadataRefusal(ValueError):
    """A read-only Engine metadata command completed unsuccessfully before capture."""


def need(ok, name):
    if not ok:
        raise ValueError(name)


def run(argv, env, timeout, *, output_limit=None, input_bytes=None):
    if input_bytes is not None:
        need(type(input_bytes) is bytes and 0 < len(input_bytes) <= 65536 and output_limit is None,
             "invalid_compose_stdin")
        return subprocess.run(argv, env=env, input=input_bytes, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True, timeout=timeout).stdout
    if output_limit is not None:
        out = io.BytesIO()
        PAIR.restore.copy_bounded_readback(argv, env, out, output_limit, subprocess.Popen, timeout=timeout)
        return out.getvalue()
    return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True, timeout=timeout).stdout


def singular(raw):
    records = PAIR.read_json(raw)
    need(isinstance(records, list) and len(records) == 1, "expected_one_docker_record")
    return records[0]


def host_identity(path):
    s = os.stat(path, follow_symlinks=False)
    need(path == os.path.realpath(path) and stat.S_ISDIR(s.st_mode)
         and (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) == (10001, 10001, 0o700), "unsafe_storage_directory")
    return s.st_dev, s.st_ino


@contextmanager
def storage_lock(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        s = os.fstat(fd)
        need((s.st_dev, s.st_ino) == expected and host_identity(path) == expected, "storage_directory_changed")
        yield
    finally:
        os.close(fd)


def flag_value(command, key):
    need(isinstance(command, list) and command.count(key) == 1, "unexpected_management_command")
    return command[command.index(key) + 1]


def check_volume_root(record):
    # Engine .Mounts can identify a named volume without showing its
    # selected subdirectory. Check explicit host options when present too.
    mounts = record.get("HostConfig", {}).get("Mounts")
    if mounts is None:
        return
    need(isinstance(mounts, list), "unexpected_storage_mount")
    for mount in mounts:
        # The approved split topology has only one named volume.
        if mount.get("Type") == "volume":
            options = mount.get("VolumeOptions")
            need(options is None or isinstance(options, dict) and options.get("Subpath", "") == "",
                 "unexpected_storage_subpath")


def management_subnet_allowed(subnet):
    # Match core.PrivateNetworkPrefix at first install and before stopping
    # the old service. is_private also includes non-RFC1918 address ranges.
    net = ipaddress.IPv4Network(subnet, strict=True)
    return str(net) == subnet and any(net.subnet_of(ipaddress.IPv4Network(block))
                                      for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def topology(record, cid, status, *, require_healthy=True):
    cfg, state, host = record["Config"], record["State"], record["HostConfig"]
    labels = cfg["Labels"]
    project = labels["com.docker.compose.project"]
    need(record["Id"] == cid and PAIR.IDS.fullmatch(cid) and PAIR.IMAGES.fullmatch(record["Image"])
         and state["Status"] == status and not state["Restarting"]
         and (status != "exited" or state["ExitCode"] == 0 and not state["Running"] and state["Pid"] == 0)
         and labels["com.docker.compose.service"] == "happy" and PROJECT.fullmatch(project)
         and labels["com.docker.compose.oneoff"].lower() == "false" and cfg["User"] == UID
         and cfg["Entrypoint"] == ["/usr/local/bin/happy"] and host["Privileged"] is False
         and host["ReadonlyRootfs"] is True and record["State"]["Running"] == (status == "running"),
         "unexpected_source_or_container_state")
    check_volume_root(record)
    app, media = PAIR.fs_record(record)
    need(app["Name"] == project + "_happy_data" and media["Propagation"] == "rprivate", "unexpected_storage_mount")
    bindings = host["PortBindings"]
    command = cfg["Cmd"]
    origin = flag_value(command, "-management-origin")
    match = re.fullmatch(r"https://localhost:([1-9][0-9]{0,4})", origin)
    need(match and 1024 <= int(match[1]) <= 65535, "expected_loopback_https")
    port = match[1]
    subnet = flag_value(command, "-container-management-network")
    need(management_subnet_allowed(subnet), "unexpected_management_subnet")
    need(bindings == {port + "/tcp": [{"HostIp": "127.0.0.1", "HostPort": port}]}
         and flag_value(command, "-data") == STATE and flag_value(command, "-listen") == "127.0.0.1:" + port
         and flag_value(command, "-container-bind") == "0.0.0.0:" + port
         and flag_value(command, "-management-tls-input") == STATE + "/management-tls.json"
         and cfg["Healthcheck"]["Test"] == ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen",
             "127.0.0.1:" + port, "-management-origin", origin, "-management-ca", STATE + "/management-ca.pem"],
         "unexpected_management_configuration")
    if status == "running":
        ports = record["NetworkSettings"]["Ports"]
        exposed = cfg.get("ExposedPorts") or {}
        # Docker retains image EXPOSE entries with null values even when they
        # do not have a host binding, e.g. the default port on a custom-port install.
        need(isinstance(ports, dict) and isinstance(exposed, dict)
             and all(value is not None or key in exposed for key, value in ports.items())
             and {key: value for key, value in ports.items() if value is not None} == bindings
             and list(record["NetworkSettings"]["Networks"]) == [project + "_happy_storage_management"]
             and (not require_healthy or state["Health"]["Status"] == "healthy"), "management_not_healthy")
    return project, port, subnet, app, media


def ambient_matches(values):
    for name, value in values.items():
        supplied = os.environ.get(name)
        need(supplied is None or supplied == value, "conflicting_" + name)


def validate_render(render, project, port, subnet, source, command, health):
    svc = render["services"]["happy"]
    mounts = svc["volumes"]
    need(render["name"] == project and set(render["services"]) == {"happy"}
         and svc["user"] == UID and svc["read_only"] is True
         and svc["command"] == command and svc["healthcheck"]["test"] == health
         and render["volumes"]["happy_data"]["name"] == project + "_happy_data"
         and set(render["volumes"]) == {"happy_data"}
         and set(svc["networks"]) == {"happy_storage_management"}
         and render["networks"]["happy_storage_management"]["name"] == project + "_happy_storage_management"
         and render["networks"]["happy_storage_management"]["ipam"]["config"] == [{"subnet": subnet}]
         and len(svc["ports"]) == 1 and svc["ports"][0]["host_ip"] == "127.0.0.1"
         and str(svc["ports"][0]["target"]) == str(svc["ports"][0]["published"]) == port
         and svc["ports"][0]["protocol"] == "tcp"
         and len(mounts) == 2, "render_changed_deployment")
    app, media = mounts
    # Even a correctly named volume can be a second bind of the file disk.
    # Accept only the normal project-local, whole-volume state mount.
    state_volume = render["volumes"]["happy_data"]
    need(set(state_volume) <= {"name", "driver", "external"}
         and state_volume.get("driver", "local") == "local" and state_volume.get("external", False) is False
         and set(app) <= {"type", "source", "target", "read_only", "volume"}
         and app.get("volume", {}) in ({}, {"nocopy": False}), "unexpected_application_volume_options")
    need((app["type"], app["source"], app["target"]) == ("volume", "happy_data", STATE)
         and not app.get("read_only")
         and (media["type"], media["source"], media["target"]) == ("bind", source, MEDIA)
         and not media.get("read_only") and media["bind"].get("create_host_path") is not True
         and media["bind"].get("propagation", "rprivate") == "rprivate", "render_changed_mounts")


def overlap(p, q):
    return os.path.commonpath((p, q)) in (os.fspath(p), os.fspath(q))


RECEIPT_NAMES = re.compile(r"happy-storage-upgrade\.[A-Za-z0-9_-]{8}")
PAIR_NAMES = re.compile(r"happy-pair\.[A-Za-z0-9_-]{8}")
ZERO_STARTED = "0001-01-01T00:00:00Z"
RECEIPT_LIMIT = 16384


def record_bytes(payload):
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()


def save_record(directory, name, payload):
    data = record_bytes(payload)
    need(len(data) <= RECEIPT_LIMIT, "upgrade_receipt_too_large")
    fd, tmp = tempfile.mkstemp(prefix=".record.", dir=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.link(tmp, directory / name, follow_symlinks=False)
    finally:
        os.unlink(tmp)
    PAIR.sync_dir(directory)


def docker_connection(execute):
    need(sys.platform == "linux" and not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"),
         "local_docker_context_required")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "DOCKER_", "HAPPY_"))}
    endpoint = PAIR.read_json(execute(["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"], env, 10))
    need(endpoint in ("unix:///var/run/docker.sock", f"unix:///run/user/{os.getuid()}/docker.sock"),
         "local_docker_context_required")
    return ["docker", "--host", endpoint], env


def engine_identity(call):
    value = call("info", "--format", "{{.ID}}").decode().strip()
    need(re.fullmatch(r"[A-Za-z0-9:_-]{8,128}", value), "unrecognized_docker_engine")
    return value


def recovery_peer_snapshot(call, target, project, app, media):
    ids = call("container", "ls", "-aq", "--no-trunc").decode().splitlines()
    need(len(ids) <= 256 and target in ids and len(ids) == len(set(ids))
         and all(PAIR.IDS.fullmatch(cid) for cid in ids), "cannot_check_recovery_mounts")
    peers = sorted(cid for cid in ids if cid != target)
    if not peers:
        return ()
    fields = ('[{{json .Id}},{{json (index .Config.Labels "com.docker.compose.project")}},'
              '{{json (index .Config.Labels "com.docker.compose.service")}},{{json .Mounts}}]')
    raw = call("container", "inspect", "--format", fields, *peers)
    need(len(raw) <= (1 << 20), "cannot_check_recovery_mounts")
    records = [PAIR.read_json(row) for row in raw.splitlines()]
    need(len(records) == len(peers), "cannot_check_recovery_mounts")
    for cid, record in zip(peers, records):
        need(isinstance(record, list) and len(record) == 4 and record[0] == cid, "cannot_check_recovery_mounts")
        _, peer_project, peer_service, mounts = record
        need(all(x is None or isinstance(x, str) for x in (peer_project, peer_service))
             and (peer_project, peer_service) != (project, "happy"), "other_project_container")
        if mounts is None:
            mounts = []
        need(isinstance(mounts, list) and all(isinstance(m, dict) for m in mounts),
             "cannot_check_recovery_mounts")
        for m in mounts:
            where = m.get("Source")
            if m.get("Type") == "tmpfs" and where in (None, "") and not m.get("Name"):
                continue
            need(m.get("Type") in ("bind", "volume") and isinstance(where, str) and os.path.isabs(where)
                 and (m.get("Type") != "volume" or isinstance(m.get("Name"), str) and m["Name"]),
                 "cannot_check_recovery_mounts")
            need(m.get("Name") != app["Name"] and not any(
                overlap(os.path.realpath(where), record["Source"]) for record in (app, media)),
                "recovery_storage_in_use")
    return records


def recovery_pristine(obj):
    state = obj["State"]
    return (state["Status"] == "created" and type(state.get("Pid")) is int and state["Pid"] == 0
            and type(state.get("ExitCode")) is int and state["ExitCode"] == 0
            and type(obj.get("RestartCount")) is int and obj["RestartCount"] == 0
            and all(state.get(key) is False for key in ("Running", "Restarting", "Paused", "Dead", "OOMKilled"))
            and state.get("Error") == "" and state["StartedAt"] == ZERO_STARTED
            and state.get("FinishedAt") == ZERO_STARTED)


def verify_application_volume(call, app):
    volume = singular(call("volume", "inspect", app["Name"]))
    # Standard Compose creates a plain local data volume. Local driver
    # options can redirect its backing store despite a matching mountpoint.
    need(isinstance(volume, dict) and volume.get("Name") == app["Name"]
         and volume.get("Driver") == volume.get("Scope") == "local"
         and volume.get("Mountpoint") == app["Source"]
         and "Options" in volume and volume["Options"] in (None, {}),
         "application_volume_changed")
    return volume


def upgrade_volume_generation(call, app, project):
    # Only a live upgrade binds a creation stamp; existing read-only recovery
    # receipts do not contain it and are never used to authorize a start.
    volume = verify_application_volume(call, app)
    labels, created = volume.get("Labels"), volume.get("CreatedAt")
    need(isinstance(labels, dict) and labels.get("com.docker.compose.project") == project
         and labels.get("com.docker.compose.volume") == "happy_data"
         and isinstance(created, str) and re.fullmatch(
             r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
             created), "application_volume_changed")
    try:
        stamp = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("application_volume_changed") from None
    need(stamp.year >= 1970, "application_volume_changed")
    # Keep even sub-microsecond differences. Same-tick recreation may still
    # be invisible, so this never substitutes for the in-container root stat.
    return created


def engine_timestamp(stamp):
    # Parse whole seconds only: datetime cannot preserve Docker's nanoseconds.
    shape = r"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z"
    need(isinstance(stamp, str) and re.fullmatch(shape, stamp), "source_epoch_unavailable")
    whole, _, fraction = stamp[:-1].partition(".")
    return datetime.fromisoformat(whole), fraction.ljust(9, "0")


def check_stop_epoch(start, finish):
    need(engine_timestamp(start) <= engine_timestamp(finish), "source_epoch_unavailable")


def hub_matches(plan, key, obj):
    ref = plan["hub"][key]
    return (isinstance(ref, str) and re.fullmatch(r"docker\.io/[a-z0-9_-]+/[a-z0-9._-]+@sha256:[0-9a-f]{64}", ref)
            and obj["Config"]["Image"] in (ref, ref[10:])
            and obj.get("ImageManifestDescriptor") == plan["hub"][key + "Descriptor"])


def observe_stopped_source(plan, location, execute):
    """An absent pending record says nothing about a replacement or the safety of retrying."""
    source, app, media = plan["source"], plan["app"], plan["media"]
    start, finish = plan["sourceStartedAt"], plan["sourceFinishedAt"]
    check_stop_epoch(start, finish)
    docker, env = docker_connection(execute)

    def call(*argv):
        return execute(docker + list(argv), env, 15)

    def observe():
        need(engine_identity(call) == plan["engine"], "different_docker_engine")
        obj = singular(call("container", "inspect", source))
        project, port, _, av, mv = topology(obj, source, "exited")
        reference = obj["Config"]["Image"]
        state = obj["State"]
        need(project == plan["project"] and "https://localhost:" + port == plan["origin"]
             and obj["Image"] == plan["originalImage"]
             and (hub_matches(plan, "source", obj) if "hub" in plan else
                  reference in (obj["Image"], project + "-happy", project + "-happy:latest"))
             and state["StartedAt"] == start and state["FinishedAt"] == finish
             and all(state.get(k) is False for k in ("Dead", "Paused", "OOMKilled", "Running", "Restarting"))
             and type(state["Pid"]) is int and type(state["ExitCode"]) is int
             and state.get("Error") == "" and av == app and mv == media
             and list(host_identity(mv["Source"])) == plan["storageIdentity"], "source_observation_changed")
        verify_application_volume(call, av)
        return reference, recovery_peer_snapshot(call, source, project, av, mv)

    need(observe() == observe(), "source_observation_changed")
    try:
        PAIR.small_file(location / "start-pending.json", RECEIPT_LIMIT)
    except FileNotFoundError:
        need(PAIR.read_json(PAIR.small_file(location / "intent.json", RECEIPT_LIMIT)) == plan,
             "recovery_observation_changed")
        return {"container": source, "status": "exited_same_epoch"}
    raise ValueError("recovery_observation_changed")


def catalog_options(executable, digest, parent, app, media):
    if executable is None and digest is None:
        return {}
    need(executable and digest and PAIR.IDS.fullmatch(digest), "expected_catalog_verifier_pair")
    path = Path(executable)
    need(path.is_absolute() and all(not overlap(path, root) for root in
         (parent, Path(app["Source"]), Path(media["Source"]))), "catalog_verifier_overlaps_storage")
    # The executable and its independent pin come only from this invocation.
    # Reuse the cold-pair verifier; every catalog read checks and seals it again.
    return {"mounted_catalog": PAIR.trusted_catalog_inspector(executable, digest, preflight=True)}


# The split upgrade only handles already-enrolled stores. Read exactly the
# producer's existing non-secret registration, not state.json, credentials,
# catalog contents, or a caller-supplied path. The cold backup remains the
# authoritative check after stop.
REGISTRATION_PROBE = """test -f "$1" && test ! -L "$1" || exit 1
exec /usr/bin/dd if="$1" iflag=nofollow,nonblock,fullblock bs=4097 count=1 status=none
"""


def running_storage_registration(call, cid):
    try:
        raw = call("container", "exec", cid, "/bin/sh", "-c", REGISTRATION_PROBE, "--",
                   STATE + "/" + PAIR.APP_REGISTRATION, timeout=5, output_limit=4096)
        need(isinstance(raw, bytes) and 0 < len(raw) <= 4096, "invalid_registration")
        binding = PAIR.app_registration(raw, allow_mounted=True)
        return binding.get("largeMediaProfile") == PAIR.MOUNTED_MEDIA, hashlib.sha256(raw).digest()
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
        raise ValueError("running_storage_registration_unverified") from None


def inspect_recovery(path, *, execute=run, verifier=None, verifier_sha=None, approved=None, hub_successor=None):
    """Reconcile without starting, stopping, retagging or changing any mount."""
    location = PAIR.private_parent(path)
    need(RECEIPT_NAMES.fullmatch(location.name), "unexpected_upgrade_receipt")
    PAIR.private_parent(str(location.parent))
    intent = PAIR.small_file(location / "intent.json", RECEIPT_LIMIT)
    plan = PAIR.read_json(intent)
    version = plan["version"]
    need(type(version) is int and version in (1, 2) and PAIR_NAMES.fullmatch(plan["pair"])
         and PAIR.IDS.fullmatch(plan["manifestSHA256"]) and PROJECT.fullmatch(plan["project"])
         and PAIR.IMAGES.fullmatch(plan["originalImage"]) and PAIR.IMAGES.fullmatch(plan["image"])
         and plan["image"] != plan["originalImage"] and PAIR.IDS.fullmatch(plan["source"]),
         "unexpected_upgrade_receipt")
    if version == 2:
        for key in ("applicationIdentity", "storageIdentity"):
            root = plan[key]
            need(type(root) is list and len(root) == 2 and all(type(v) is int and 0 <= v < 1 << 64 for v in root)
                 and root[1] and plan["applicationIdentity"] != plan["storageIdentity"], "invalid_mount_identity")
        check_stop_epoch(plan["sourceStartedAt"], plan["sourceFinishedAt"])
    if approved is not None:
        need(version == 2 and approved[1] == plan["image"], "approved_v2_target_required")
    pair = str(location.parent / plan["pair"])
    need(plan.get("mountedCatalogSHA256") == verifier_sha, "catalog_pin_required_or_changed")
    options = (catalog_options(verifier, verifier_sha, location.parent, plan["app"], plan["media"])
               if verifier is not None or verifier_sha is not None else {})
    prove_successor = hub_successor is not None and "hub" in plan
    verified_pair = PAIR.validate_pair(pair, plan["manifestSHA256"], include_registration=prove_successor, **options)
    result = {"status": "storage_recovery_state_unknown", "path": pair,
              "manifestSHA256": plan["manifestSHA256"], "originalImage": plan["originalImage"]}
    try:
        try:
            pending_bytes = PAIR.small_file(location / "start-pending.json", RECEIPT_LIMIT)
        except FileNotFoundError:
            need(approved is None, "missing_start_receipt")
            if "sourceFinishedAt" in plan:
                result["sourceObservation"] = observe_stopped_source(plan, location, execute)
            return result
        pending = PAIR.read_json(pending_bytes)
        target = pending["target"]
        need(type(pending["version"]) is int and pending["version"] == version
             and (version == 1 or pending["intentSHA256"] == hashlib.sha256(intent).hexdigest())
             and (approved is None or approved[0] == target) and pending["phase"] == "start_pending"
             and PAIR.IDS.fullmatch(target) and target != plan["source"]
             and pending["manifestSHA256"] == plan["manifestSHA256"], "unexpected_upgrade_receipt")
        docker, env = docker_connection(execute)

        def call(*argv):
            return execute(docker + list(argv), env, 15)

        need(engine_identity(call) == plan["engine"], "different_docker_engine")

        def checked_target():
            obj = singular(call("container", "inspect", target))
            cfg = obj["Config"]
            check_volume_root(obj)
            av, mv = PAIR.fs_record(obj)
            need(obj["Id"] == target and obj["Image"] == plan["image"]
                 and ("hub" not in plan or hub_matches(plan, "target", obj))
                 and cfg["Labels"]["com.docker.compose.project"] == plan["project"]
                 and cfg["Labels"]["com.docker.compose.service"] == "happy"
                 and flag_value(cfg["Cmd"], "-management-origin") == plan["origin"]
                 and av == plan["app"] and mv == plan["media"]
                 and list(host_identity(mv["Source"])) == plan["storageIdentity"], "replacement_identity_changed")
            return obj

        if approved is not None:
            def snapshot():
                need(engine_identity(call) == plan["engine"], "different_docker_engine")
                live = checked_target()
                project, _, _, app, media = topology(live, target, "running")
                state = live["State"]
                started, pid, count = state["StartedAt"], state["Pid"], live["RestartCount"]
                check_stop_epoch(plan["sourceFinishedAt"], started)
                need(type(pid) is int and pid > 0 and type(count) is int and count >= 0
                     and all(state[k] is False for k in ("Paused", "Dead", "OOMKilled"))
                     and state["Error"] == "", "unexpected_live_target")
                verify_application_volume(call, app)
                return started, pid, count, recovery_peer_snapshot(call, target, project, app, media)

            first = snapshot()
            expected = tuple(plan["applicationIdentity"]), tuple(plan["storageIdentity"])
            for _ in range(2):
                need(observe_live_bind(call, target, plan["media"]["Source"], expected[1]) == expected
                     and snapshot() == first, "running_mount_identity_unverified")
            need(PAIR.small_file(location / "intent.json", RECEIPT_LIMIT) == intent
                 and PAIR.small_file(location / "start-pending.json", RECEIPT_LIMIT) == pending_bytes,
                 "recovery_observation_changed")
            result = dict(status="storage_recovery_target_has_run", container=target,
                          liveRoots={"status": "both_roots_observed", "startedAt": first[0]})
            if prove_successor:
                try:
                    probe = runpy.run_path(str(ROOT / "docker/upgrade-hub.py"))["verify_successor"]
                    observed = probe(plan, target, *hub_successor, execute=execute,
                                     original_registration=verified_pair[2])
                    need(snapshot() == first
                         and PAIR.small_file(location / "intent.json", RECEIPT_LIMIT) == intent
                         and PAIR.small_file(location / "start-pending.json", RECEIPT_LIMIT) == pending_bytes,
                         "recovery_observation_changed")
                    if observed == "successor_verified":
                        result["hubSuccessorVerified"] = True
                    elif observed == "running_installation_verified":
                        result["hubRunningInstallationVerified"] = True
                except (OSError, ValueError, KeyError, AttributeError, TypeError, IndexError,
                        RecursionError, subprocess.SubprocessError):
                    # An optional proof failure does not negate an observed start.
                    pass
            return result

        obj = checked_target()
        result["container"] = target
        started = obj["State"]["StartedAt"]
        if isinstance(started, str) and not started.startswith("0001-") and re.fullmatch(r"20[0-9]{2}-[0-9TZ:.+-]+", started):
            result["status"] = "storage_recovery_target_has_run"
        elif recovery_pristine(obj):
            peers = recovery_peer_snapshot(call, target, plan["project"], plan["app"], plan["media"])
            need(engine_identity(call) == plan["engine"]
                 and recovery_peer_snapshot(call, target, plan["project"], plan["app"], plan["media"]) == peers
                 and recovery_pristine(checked_target()), "recovery_observation_changed")
            # This is a bounded observation, not permission to roll back in place.
            result["status"] = "storage_recovery_target_not_started"
    except (OSError, ValueError, KeyError, AttributeError, TypeError, IndexError, subprocess.SubprocessError):
        if approved is not None:
            raise ValueError("running_mount_identity_unverified") from None
    return result


def observe_live_bind(call, cid, media_path, host_stamp):
    raw = call("container", "exec", cid, "/usr/bin/stat", "-c", "%d:%i", "--", STATE, MEDIA)
    # One namespace observation of both roots. This does not establish
    # physical separation of nested mounts or their descendants.
    need(isinstance(raw, bytes) and len(raw) <= 86
         and re.fullmatch(rb"[0-9]{1,20}:[1-9][0-9]{0,19}\n[0-9]{1,20}:[1-9][0-9]{0,19}\n", raw),
         "running_mount_identity_unverified")
    state_root, media_root = (tuple(map(int, line.split(b":"))) for line in raw.splitlines())
    need(state_root != media_root, "application_and_storage_share_root")
    need(media_root == host_stamp and host_identity(media_path) == host_stamp,
         "running_bind_differs_from_host_directory")
    return state_root, media_root


# Do not request Config.Env, health logs, or unrelated labels for a mode probe.
OWNER_FIELDS = (
    '{"Id":{{json .Id}},"Image":{{json .Image}},"RestartCount":{{json .RestartCount}},'
    '"Mounts":{{json .Mounts}},"State":{"Status":{{json .State.Status}},"Running":{{json .State.Running}},'
    '"Restarting":{{json .State.Restarting}},"StartedAt":{{json .State.StartedAt}},"Pid":{{json .State.Pid}},'
    '"Health":{"Status":{{json .State.Health.Status}}}},'
    '"Config":{"User":{{json .Config.User}},"Entrypoint":{{json .Config.Entrypoint}},'
    '"Cmd":{{json .Config.Cmd}},"Healthcheck":{"Test":{{json .Config.Healthcheck.Test}}},'
    '"ExposedPorts":{{json .Config.ExposedPorts}},"Labels":{'
    '"com.docker.compose.project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"com.docker.compose.service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"com.docker.compose.oneoff":{{json (index .Config.Labels "com.docker.compose.oneoff")}}}},'
    '"HostConfig":{"Privileged":{{json .HostConfig.Privileged}},"ReadonlyRootfs":{{json .HostConfig.ReadonlyRootfs}},'
    '"PortBindings":{{json .HostConfig.PortBindings}}},"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}},'
    '"Networks":{{json .NetworkSettings.Networks}}}}'
)


def check_owner_status(cid, image, *, execute=None, installation=None):
    need(PAIR.IDS.fullmatch(cid) and PAIR.IMAGES.fullmatch(image), "use_full_local_ids")
    if execute is None:
        execute = run
    docker, env = docker_connection(execute)

    def call(*argv, timeout=10):
        return execute(docker + list(argv), env, timeout)

    def inspect_owner():
        raw = call("container", "inspect", "--format", OWNER_FIELDS, cid)
        need(len(raw) <= 1 << 20, "invalid_container_status")
        item = PAIR.read_json(raw)
        # Engine derives Mounts from a destination-keyed map. Only canonicalize
        # the order after validating the full split pair (and optional tmpfs);
        # compare all original fields across all four observations.
        PAIR.fs_record(item)
        mounts = item["Mounts"]
        need(all(isinstance(value, bool if key == "RW" else str)
                 for mount in mounts for key, value in mount.items()), "invalid_owner_mount")
        item["Mounts"] = sorted(mounts, key=lambda mount: mount["Destination"])
        return item

    def observe():
        engine = engine_identity(call)
        item = inspect_owner()
        project, port, subnet, app, media = topology(item, cid, "running")
        state = item["State"]
        engine_timestamp(state["StartedAt"])
        need(item["Image"] == image and type(state["Pid"]) is int and state["Pid"] > 0
             and type(item["RestartCount"]) is int and item["RestartCount"] >= 0, "unexpected_owner_target")
        need(item["Config"]["Cmd"] == [
            "-data", STATE, "-listen", "127.0.0.1:" + port, "-container-bind", "0.0.0.0:" + port,
            "-password-policy", STATE + "/password-policy.json", "-container-management-network", subnet,
            "-management-origin", "https://localhost:" + port, "-management-tls-input", STATE + "/management-tls.json"
        ], "unexpected_management_command")
        if installation is not None:
            need((engine, project, media["Source"], port, subnet) == installation["service"],
                 "unexpected_installed_service")
        verify_application_volume(call, app)
        peers = recovery_peer_snapshot(call, cid, project, app, media)
        path = media["Source"]
        roots = observe_live_bind(call, cid, path, host_identity(path))
        if installation is not None:
            installation["verify_roots_and_tls"](roots)
        need(inspect_owner() == item and engine_identity(call) == engine, "owner_target_changed")
        return port, engine, item, peers, roots

    before = observe()
    port = before[0]
    reply = call("container", "exec", cid, "/usr/local/bin/happy", "owner-enrollment-status",
                 "--listen", "127.0.0.1:" + port, "--management-origin", "https://localhost:" + port,
                 "--management-ca", STATE + "/management-ca.pem", timeout=5)
    need(reply in (b"owner_enrolled_login_not_checked\n", b"owner_enrollment_required\n",
                   b"owner_recovery_required\n"), "invalid_owner_status")
    need(observe() == before, "owner_target_changed")
    return {"status": reply[:-1].decode("ascii"), "container": cid, "image": image}


def upgrade(args, *, execute=run, hub=None):
    need(sys.platform == "linux" and PAIR.IDS.fullmatch(args.source_container)
         and PAIR.IMAGES.fullmatch(args.image), "use_full_local_ids")
    parent = PAIR.private_parent(args.private_parent)
    docker, env = docker_connection(execute)

    def call(*argv, timeout=35, **limits):
        return execute(docker + list(argv), env, timeout, **limits)

    def inspect(cid):
        return singular(call("container", "inspect", cid))

    source = args.source_container
    old = inspect(source)
    expected = topology(old, source, "running")
    project, port, subnet, app, media = expected
    media_path = media["Source"]
    need(not any(overlap(parent, Path(x["Source"])) for x in (app, media)), "backup_path_overlaps_deployment")
    for path in (media_path, str(ROOT)):
        need(not any(c in path for c in "\x00\n\r$"), "unsupported_compose_path")
    wanted = {"HAPPY_COMPOSE_MODE": MODE, "HAPPY_STORAGE_DIR": media_path,
              "HAPPY_STORAGE_SUBNET": subnet, "HAPPY_PORT": port}
    ambient_matches(wanted)
    env.update(wanted, COMPOSE_DISABLE_ENV_FILE="1", COMPOSE_PROJECT_NAME=project)
    compose = ["compose", "--project-directory", str(ROOT), "-p", project, "-f", str(ROOT / "docker/compose/source.yml")]
    tag = project + "-happy:latest"
    old_image = old["Image"]
    source_pin, target_pin = getattr(args, "source_pin", None), getattr(args, "target_pin", None)
    file_pins = source_pin is not None or target_pin is not None
    pinned = file_pins or hub is not None
    if hub is not None:
        need(not file_pins and docker == hub.docker and (project, media_path, old_image) == hub.source,
             "unexpected_hub_installation")
    elif file_pins:
        need(source_pin and target_pin and source_pin != target_pin, "both_distinct_pins_required")
        need(old["Config"]["Image"] == old_image, "expected_immutable_source")
    else:
        need(old["Config"]["Image"] in (tag, tag.removesuffix(":latest")), "not_a_standard_compose_source")

    def image_info(ref):
        if hub is not None:
            return hub.image_info(ref)
        img = singular(call("image", "inspect", ref))
        need(img["Os"] == "linux" and img["Architecture"] in ("amd64", "arm64")
             and img["Config"]["User"] == UID and img["Config"]["Entrypoint"] == ["/usr/local/bin/happy"],
             "unexpected_local_image")
        return img["Id"], img["Architecture"]

    old_info = image_info(old_image)
    need(old_info[0] == old_image, "source_image_changed")
    if not pinned:
        need(image_info(tag) == old_info, "project_image_tag_changed")
    image, arch = image_info(args.image)
    need(image == args.image and image != old_image and arch == old_info[1], "unexpected_replacement_image")
    # Keep both operator files intact. Never translate an ID pin to a project tag.
    pins = {}

    def snapshot(path):
        need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent
             and not path.parent.stat().st_mode & 0o022
             and not any(overlap(path, Path(m["Source"])) for m in (app, media)), "unsafe_image_pin")
        return PIN.snapshot(path)

    if file_pins:
        for iid, path in ((old_image, source_pin), (image, target_pin)):
            saved = snapshot(path)
            need(saved is not None and saved[1] == PIN.service(iid, arch), "unexpected_image_pin")
            pins[iid] = (path, saved)

    def compose_for(iid):
        if hub is not None:
            cmd, settings = hub.choices[iid]
            env.update(settings)
            return cmd
        if not pinned:
            return compose
        for path, saved in pins.values():
            need(snapshot(path) == saved, "image_pin_changed")
        return compose + ["-f", str(pins[iid][0])]

    def images_match():
        return image_info(old_image) == old_info and image_info(image) == (image, arch)

    host_stamp = host_identity(media_path)
    original_created = upgrade_volume_generation(call, app, project)

    def verify_app_volume():
        need(upgrade_volume_generation(call, app, project) == original_created,
             "application_volume_changed")

    def verify_network():
        network = singular(call("network", "inspect", project + "_happy_storage_management"))
        labels = network["Labels"]
        need(network["Driver"] == "bridge"
             and labels["com.docker.compose.project"] == project
             and labels["com.docker.compose.network"] == "happy_storage_management"
             and [c["Subnet"] for c in network["IPAM"]["Config"]] == [subnet],
             "management_network_changed")
        return network["Id"]

    def selected(iid):
        cid = call(*compose_for(iid), "ps", "--all", "--quiet", "happy").decode().strip()
        need(PAIR.IDS.fullmatch(cid), "expected_one_project_service")
        return cid

    def reference(iid):
        return hub.refs[iid] if hub is not None else iid

    def render(iid):
        model = PAIR.read_json(call(*compose_for(iid), "config", "--format", "json"))
        validate_render(model, project, port, subnet, media_path, old["Config"]["Cmd"], old["Config"]["Healthcheck"]["Test"])
        if pinned:
            svc = model["services"]["happy"]
            need("build" not in svc and svc["image"] == reference(iid) and svc["platform"] == "linux/" + arch
                 and svc["pull_policy"] == "never", "unexpected_pinned_render")
        if hub is not None:
            hub.check_model(model, iid)
        return model

    def rendered():
        target_model = render(image)
        if pinned:
            source_model = render(old_image)
            source_model["services"]["happy"]["image"] = reference(image)
            need(source_model == target_model and images_match(), "pinned_deployment_changed")
        return target_model

    def exclusive(cid):
        ids = call("container", "ls", "-aq", "--no-trunc").decode().splitlines()
        need(len(ids) <= 256 and cid in ids and len(set(ids)) == len(ids)
             and all(PAIR.IDS.fullmatch(x) for x in ids), "cannot_check_exclusive_mounts")
        others = [x for x in ids if x != cid]
        if others:
            records = PAIR.read_json(call("container", "inspect", *others))
            need({r["Id"] for r in records} == set(others), "cannot_check_exclusive_mounts")
            for r in records:
                for m in r["Mounts"]:
                    where = m.get("Source")
                    need(m.get("Name") != app["Name"] and not (where and os.path.isabs(where)
                         and any(overlap(os.path.realpath(where), Path(x["Source"])) for x in (app, media))),
                         "deployment_mount_used_elsewhere")

    live_roots = None

    def check(cid, image_id, status, *, require_healthy=True):
        nonlocal live_roots
        live = inspect(cid)
        if hub is not None:
            hub.check_container(live, image_id, app, media)
        need(live["Image"] == image_id and topology(live, cid, status, require_healthy=require_healthy) == expected
             and host_identity(media_path) == host_stamp
             and (not pinned or ((hub is not None or live["Config"]["Image"] == image_id)
                 and live["Config"]["Cmd"] == old["Config"]["Cmd"]))
             and selected(image_id) == cid, "deployment_changed")
        if status == "running":
            roots = observe_live_bind(call, cid, media_path, host_stamp)
            # The same volume name and mountpoint can resolve to a new root.
            if live_roots is None:
                live_roots = roots
            need(roots == live_roots, "application_volume_identity_changed")
        return live

    def wait_healthy(cid, expected_image, deployment_network):
        deadline = time.monotonic() + 75
        while True:
            healthy = check(cid, expected_image, "running", require_healthy=False)["State"]["Health"]["Status"]
            if healthy == "healthy":
                break
            need(healthy == "starting" and time.monotonic() < deadline, "deployment_unhealthy")
            time.sleep(1)
        exclusive(cid)
        verify_app_volume()
        need(verify_network() == deployment_network, "management_network_changed")

    with storage_lock(media_path, host_stamp):
        model = rendered()
        network = verify_network()
        engine = engine_identity(call)
        current = check(source, old_image, "running")
        exclusive(source)
        started = old["State"]["StartedAt"]
        need(current["State"]["StartedAt"] == started, "source_restarted")
        verifier = getattr(args, "mounted_catalog_verifier", None)
        verifier_sha = getattr(args, "mounted_catalog_verifier_sha256", None)
        registration = running_storage_registration(call, source)
        if registration[0]:
            need(verifier and verifier_sha, "mounted_catalog_verifier_required")
        if not args.apply:
            catalog_options(verifier, verifier_sha, parent, app, media)
            need(check(source, old_image, "running")["State"]["StartedAt"] == started, "source_restarted")
            print(PREVIEW_SCOPE, file=sys.stderr, flush=True)
            return {"status": "storage_upgrade_ready", "project": project, "port": port, "container": source}

        def unchanged(expected_tag=old_info):
            need(model == rendered() and verify_network() == network and engine_identity(call) == engine
                 and (pinned or image_info(tag) == expected_tag), "upgrade_preflight_changed")
            verify_app_volume()

        unchanged()
        need(check(source, old_image, "running")["State"]["StartedAt"] == started, "source_restarted")
        exclusive(source)
        if pinned:
            need(images_match(), "pinned_deployment_changed")
            compose_for(old_image)
        engine_timestamp(started)
        need(running_storage_registration(call, source) == registration, "running_storage_registration_changed")
        options = catalog_options(verifier, verifier_sha, parent, app, media)
        need(check(source, old_image, "running")["State"]["StartedAt"] == started, "source_restarted")
        verify_app_volume()
        if hub is not None:
            compose_for(image)
            hub.create_frozen(model, env, apply=False)
            compose_for(old_image)
            hub.before_stop(live_roots, engine, started, original_created)
        call("container", "stop", "--time", "15", source)
        stopped = check(source, old_image, "exited")["State"]
        need(stopped["StartedAt"] == started, "source_restarted")
        check_stop_epoch(started, stopped["FinishedAt"])

        verify_app_volume()
        archive_capture_started = False

        def capture(argv, out, limit):
            nonlocal archive_capture_started
            archive_capture_started = True
            return PAIR.restore.copy_bounded_readback(docker + argv, env, out, limit,
                                                       subprocess.Popen, timeout=900)

        def backup_metadata(argv):
            # Only completed, nonzero read-only metadata commands qualify.
            need(tuple(argv[:2]) in (("container", "inspect"), ("container", "ls")),
                 "unexpected_backup_metadata_command")
            try:
                return call(*argv)
            except subprocess.CalledProcessError as exc:
                if archive_capture_started:
                    raise
                raise BackupMetadataRefusal("storage_backup_metadata_unavailable") from exc

        try:
            pair, digest = PAIR.backup(source, str(parent), execute=backup_metadata, capture=capture, **options)
            # The cold pair can be internally consistent but belong to a new
            # enrollment committed while the original container was stopping.
            # Keep the archive; do not use it to authorize this upgrade.
            PAIR.validate_pair(str(pair), digest, expected_app_registration_sha256=registration[1], **options)
        except BackupMetadataRefusal:
            if args.resume_on_backup_refusal:
                # The read-only probe completed before any archive helper
                # was started. Stream or cleanup failures are not evidence
                # that the stopped source can safely be resumed.
                unchanged()
                now = check(source, old_image, "exited")["State"]
                need(now["StartedAt"] == started and now["FinishedAt"] == stopped["FinishedAt"],
                     "source_epoch_changed")
                exclusive(source)
                verify_app_volume()
                call("container", "start", source, timeout=60)
                wait_healthy(source, old_image, network)
                print(json.dumps({"status": "storage_upgrade_refused_source_resumed",
                                  "container": source}), flush=True)
            raise
        location = PAIR.make_private(parent, "happy-storage-upgrade.")
        plan = {"version": 2, "applicationIdentity": list(live_roots[0]),
                "engine": engine, "project": project, "source": source, "sourceStartedAt": started,
                "sourceFinishedAt": stopped["FinishedAt"],
                "originalImage": old_image, "image": image, "app": app, "media": media,
                "storageIdentity": list(host_stamp), "origin": "https://localhost:" + port,
                "pair": pair.name, "manifestSHA256": digest}
        if options:
            plan["mountedCatalogSHA256"] = verifier_sha
        if hub is not None:
            plan["hub"] = hub.recovery
        save_record(location, "intent.json", plan)
        PAIR.sync_dir(parent)
        print(json.dumps({"status": "storage_upgrade_backup_verified", "path": str(pair), "receipt": str(location),
                          "manifestSHA256": digest, "originalImage": old_image}), flush=True)

        def require_cold_source(expected_tag):
            # A restart followed by a clean exit may leave the same container
            # and mounts but a newer generation than the cold backup.
            PAIR.validate_pair(str(pair), digest, **options)
            unchanged(expected_tag)
            exclusive(source)
            now = check(source, old_image, "exited")["State"]
            need(started and stopped["FinishedAt"] and now["StartedAt"] == started
                 and now["FinishedAt"] == stopped["FinishedAt"], "source_epoch_changed")

        require_cold_source(old_info)
        if not pinned:
            call("image", "tag", image, tag)
            # Retagging is a separate effect. On a late refusal, leave the
            # stopped container and the recovery record for operator review.
            require_cold_source((image, arch))
            need(image_info(tag) == (image, arch), "project_image_tag_changed")
        if hub is not None:
            compose_for(image)
            hub.create_frozen(model, env)
        else:
            call(*compose_for(image), "create", "--no-build", "--pull", "never", "--force-recreate", "happy", timeout=75)
        target = selected(image)
        need(target != source, "replacement_not_created")
        new = check(target, image, "created")["State"]
        need(new["StartedAt"] == ZERO_STARTED and new["Pid"] == 0, "replacement_already_started")
        exclusive(target)
        need(model == rendered() and verify_network() == network
             and (pinned or image_info(tag) == (image, arch)), "upgrade_preflight_changed")
        save_record(location, "start-pending.json",
                    {"version": 2, "phase": "start_pending", "target": target, "manifestSHA256": digest,
                     "intentSHA256": hashlib.sha256(record_bytes(plan)).hexdigest()})
        if hub is not None:
            # The replacement may exist, but never start it if the backup
            # ceased to match while Compose was recreating the service.
            PAIR.validate_pair(str(pair), digest, expected_app_registration_sha256=registration[1], **options)
        pending = check(target, image, "created")
        new = pending["State"]
        need(new["StartedAt"] == ZERO_STARTED and new["Pid"] == 0, "replacement_already_started")
        exclusive(target)
        if pinned:
            need(images_match() and engine_identity(call) == engine and verify_network() == network,
                 "pinned_deployment_changed")
            compose_for(image)
        else:
            # check() bound the immutable image ID. Also bind the command
            # and the project reference that a future recreate would use.
            # Keep both recovery records on drift; never retag back or retry.
            config = pending["Config"]
            need(config["Image"] in (tag, tag.removesuffix(":latest"))
                 and config["Cmd"] == old["Config"]["Cmd"], "deployment_changed")
            need(engine_identity(call) == engine and verify_network() == network
                 and image_info(tag) == (image, arch), "upgrade_preflight_changed")
        verify_app_volume()
        call("container", "start", target, timeout=60)
        wait_healthy(target, image, network)
        if hub is not None:
            need(running_storage_registration(call, target) == registration, "target_registration_changed")
            unchanged()
            hub.finish(target, registration)
            return {"status": "hub_upgrade_healthy", "project": project, "port": port, "container": target,
                    "receipt": str(location), "loginChecked": False, "userFileChecked": False}
        return {"status": "storage_upgrade_healthy", "project": project, "port": port, "container": target}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, epilog=PREVIEW_SCOPE, allow_abbrev=False)
    parser.add_argument("--source-container")
    parser.add_argument("--image", help="Exact local replacement image ID, or approved current ID for --check-owner-status")
    parser.add_argument("--check-owner-status", metavar="RUNNING_CONTAINER_ID",
                        help="On an approved split-storage instance, use only with --image CURRENT_IMAGE_ID. "
                             "Read the local HTTPS owner mode; no login, file check, backup or upgrade. "
                             "Exit zero means mode observed, not necessarily enrolled.")
    parser.add_argument("--source-pin", type=Path, help="Original absolute pin-docker-native.py override")
    parser.add_argument("--target-pin", type=Path, help="Separate approved override for the replacement image")
    parser.add_argument("--private-parent", help="Existing private directory for the matched backup pair")
    parser.add_argument("--apply", action="store_true", help="Stop, back up, and recreate after preflight")
    parser.add_argument("--resume-on-backup-refusal", action="store_true",
                        help="Resume only the proven original after a completed read-only check fails before archive capture")
    parser.add_argument("--inspect-recovery", metavar="RECEIPT",
                        help="Read-only inspection of a saved upgrade and its matching cold pair")
    parser.add_argument("--mounted-catalog-verifier", metavar="/absolute/happy",
                        help="For mounted-media-v1: independently approved local Happy outside both mounts and backup")
    parser.add_argument("--mounted-catalog-verifier-sha256", metavar="SHA256")
    parser.add_argument("--check-running-roots", metavar=("TARGET_ID", "IMAGE_ID"), nargs=2,
                        help="With --inspect-recovery v2 only: run stat twice in the approved live target")
    parser.add_argument("--check-hub-successor", metavar=("PRIVATE_DIR", "ARCH"), nargs=2,
                        help="Verify the live Hub installation and any existing next-hop receipt; never create or repair it")
    args = parser.parse_args()
    if args.check_hub_successor is not None:
        directory, arch = args.check_hub_successor
        if (not args.check_running_roots or not Path(directory).is_absolute()
                or arch not in ("amd64", "arm64")
                or sum(a.split("=", 1)[0] == "--check-hub-successor" for a in sys.argv[1:]) != 1):
            parser.error("--check-hub-successor requires --check-running-roots, an absolute private directory and amd64/arm64")
        args.check_hub_successor = Path(directory), arch
    if args.check_running_roots is not None:
        if (not args.inspect_recovery or not PAIR.IDS.fullmatch(args.check_running_roots[0])
                or not PAIR.IMAGES.fullmatch(args.check_running_roots[1])
                or any(sum(a.split("=",1)[0] == flag for a in sys.argv[1:]) != 1
                       for flag in ("--check-running-roots", "--inspect-recovery"))):
            parser.error("supply exactly one recovery directory and approved target and image IDs")
    verifier = args.mounted_catalog_verifier
    digest = args.mounted_catalog_verifier_sha256
    if verifier is not None or digest is not None:
        if (args.check_owner_status is not None or not verifier or not digest or not PAIR.IDS.fullmatch(digest)
                or any(sum(a.split("=", 1)[0] == key for a in sys.argv[1:]) != 1 for key in
                       ("--mounted-catalog-verifier", "--mounted-catalog-verifier-sha256"))):
            parser.error("supply exactly one catalog verifier and independent SHA256 for upgrade or recovery")
    if args.check_owner_status is not None:
        if (not args.image or not args.check_owner_status or args.inspect_recovery is not None
                or args.source_container is not None or args.private_parent is not None or args.apply
                or args.resume_on_backup_refusal or args.source_pin or args.target_pin
                or any(sum(arg.split("=", 1)[0] == key for arg in sys.argv[1:]) != 1
                       for key in ("--check-owner-status", "--image"))):
            parser.error("--check-owner-status requires only --image CURRENT_IMAGE_ID")
    elif args.inspect_recovery:
        if (args.source_container or args.image or args.private_parent or args.apply or args.resume_on_backup_refusal
                or args.source_pin or args.target_pin):
            parser.error("--inspect-recovery cannot be combined with upgrade options")
    elif bool(args.source_pin) != bool(args.target_pin):
        parser.error("--source-pin and --target-pin are required together")
    elif not all((args.source_container, args.image, args.private_parent)) or args.resume_on_backup_refusal and not args.apply:
        parser.error("source, image and private parent required; resumption requires --apply")
    try:
        if args.check_owner_status is not None:
            result = check_owner_status(args.check_owner_status, args.image)
        else:
            result = (inspect_recovery(args.inspect_recovery, execute=run, verifier=verifier, verifier_sha=digest,
                                       approved=args.check_running_roots, hub_successor=args.check_hub_successor)
                      if args.inspect_recovery else upgrade(args))
        print(json.dumps(result), flush=True)
    except (OSError, ValueError, KeyError, IndexError, AttributeError, TypeError, subprocess.SubprocessError) as exc:
        reason = exc.args[0] if type(exc) in (ValueError, BackupMetadataRefusal) and exc.args else ""
        safe = reason if isinstance(reason, str) and re.fullmatch(r"[A-Za-z0-9_]+", reason) else "check_failed"
        print("storage_upgrade_refused_or_unverified: " + safe, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
