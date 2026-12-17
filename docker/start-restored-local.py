#!/usr/bin/env python3
"""Preview or start a recovered Happy volume in a separate default Compose project."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("happy_install", ROOT / "docker/install-local.py")
INSTALL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALL)
RESTORE_SPEC = importlib.util.spec_from_file_location("happy_restore_volume", ROOT / "docker/restore-cold-volume.py")
RESTORE = importlib.util.module_from_spec(RESTORE_SPEC)
RESTORE_SPEC.loader.exec_module(RESTORE)
MOUNT = INSTALL.MOUNT
require = INSTALL.require
RESTORE_VOLUME_FIELDS = INSTALL.VOLUME_FIELDS[:-1] + ',{{json .Options}},{{json .CreatedAt}}]'
RESTORE_INSPECT = (MOUNT.RESTORE_INSPECT[:-1] + ',"started_at":{{json .State.StartedAt}}'
                   ',"entrypoint":{{json .Config.Entrypoint}},"command":{{json .Config.Cmd}}'
                   ',"healthcheck_test":{{with .Config.Healthcheck}}{{json .Test}}{{else}}null{{end}}}')
STARTED_AT = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z"
ATTACHMENTS = '[{{json .Id}},{{json .Mounts}}]'


def docker_mount_path(value):
    require(isinstance(value, str) and value.startswith("/") and not value.startswith("//")
            and not any(c in value for c in ("\0", "\n", "\r")) and posixpath.normpath(value) == value)
    return value


def paths_overlap(first, second):
    return posixpath.commonpath((first, second)) in (first, second)


def prompt_owner():
    return INSTALL.prompt_owner("Original Happy administrator")


run_owner_login = INSTALL.run_owner_login


def start_restored(root, args, *, apply=False, resume_start=False, check_owner_status=False,
                   check_owner_login=False, execute=INSTALL.run, read_credentials=prompt_owner,
                   execute_owner_login=run_owner_login):
    require(not (check_owner_status or check_owner_login) or
            (not apply and not resume_start and not (check_owner_status and check_owner_login)))
    archive, checksum = getattr(args, "archive", None), getattr(args, "sha256", None)
    rule_path = getattr(args, "expect_tcp_rule", None)
    require(not rule_path or check_owner_login)
    require((archive is None and checksum is None) or
            (bool(archive) and isinstance(checksum, str) and RESTORE.DIGEST.fullmatch(checksum)))
    if checksum is not None:
        checksum = checksum.lower()
    for pattern, value in (
        (MOUNT.CONTAINER, args.source_container), (MOUNT.VOLUME, args.source_volume),
        (MOUNT.RESTORE_VOLUME, args.restore_volume), (INSTALL.IMAGE, args.image),
        (MOUNT.PROJECT, args.project),
    ):
        require(re.fullmatch(pattern, value))
    require(1 <= args.port <= 65535 and args.source_volume != args.restore_volume)
    require(not check_owner_login or args.port >= 1024)
    base = root / "docker/compose/source.yml"
    restore = root / "docker/compose/compat/restore.yml"
    env = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
    env.update(COMPOSE_PROJECT_NAME=args.project, COMPOSE_DISABLE_ENV_FILE="1", HAPPY_PORT=str(args.port),
               HAPPY_RESTORE_VOLUME=args.restore_volume, HAPPY_RESTORE_IMAGE=args.image)
    compose = ["docker", "compose", "--project-directory", str(root), "-p", args.project,
               "-f", str(base), "-f", str(restore)]
    expected_binding = {f"{args.port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(args.port)}]}

    # Owner probes must identify the same local daemon as their readbacks.
    # Resolve the context once before reading a receipt or querying an image.
    owner_socket = None
    if check_owner_status or check_owner_login:
        require(not env.get("DOCKER_HOST") and not env.get("DOCKER_CONTEXT"))
        owner_socket = json.loads(execute(["docker", "context", "inspect",
                                           "--format", "{{json .Endpoints.docker.Host}}"], env=env, timeout=5))
        require(owner_socket in ("unix:///var/run/docker.sock", f"unix:///run/user/{os.getuid()}/docker.sock"))

    def call(command, timeout=15):
        if owner_socket is not None:
            command = [command[0], "--host", owner_socket, *command[1:]]
        return execute(command, env=env, timeout=timeout)

    def inspect(container, volume, timeout=15):
        item = MOUNT.restore_record(call(["docker", "container", "inspect", "--format", RESTORE_INSPECT, container], timeout))
        require(item["id"] == container and item["service"] == "happy" and item["user"] == "10001:10001"
                and re.fullmatch(MOUNT.PROJECT, item["project"]))
        MOUNT.verify_mount(item, volume)
        data = next(m for m in item["mounts"] if m["Destination"] == "/var/lib/happy")
        path = docker_mount_path(data["Source"])
        require(data["Driver"] == "local" and path != "/")
        return item, path

    def read_volume(timeout=15):
        name, driver, scope, labels, path, options, created = json.loads(call(
            ["docker", "volume", "inspect", "--format", RESTORE_VOLUME_FIELDS, args.restore_volume], timeout))
        require(name == args.restore_volume and driver == scope == "local"
                and labels.get("org.happy.restore-run") == args.restore_volume.removeprefix("happy-restore-")
                and docker_mount_path(path) != "/" and options in (None, {})
                and isinstance(created, str) and bool(created))
        return path, created

    def selected(timeout=15):
        return call(compose + ["ps", "--all", "--quiet"], timeout).split()

    def consumers():
        # Do not assume the CLI volume filter covers stopped containers.
        # Enumerate IDs only, then inspect mount metadata in one bounded call.
        ids = call(["docker", "container", "ls", "--all", "--quiet", "--no-trunc"]).split()
        require(1 <= len(ids) <= 256 and len(ids) == len(set(ids)) and args.source_container in ids
                and all(re.fullmatch(MOUNT.CONTAINER, cid) for cid in ids))
        raw = call(["docker", "container", "inspect", "--format", ATTACHMENTS, *ids])
        require(len(raw) <= 1024 ** 2)
        records = [json.loads(line) for line in raw.splitlines()]
        require(len(records) == len(ids) and all(isinstance(row, list) and len(row) == 2 for row in records)
                and [row[0] for row in records] == ids)
        mounted = []
        for cid, entries in records:
            if entries is None:
                entries = []
            require(isinstance(entries, list) and len(entries) <= 256)
            for mount in entries:
                require(isinstance(mount, dict))
                kind, name, path = mount.get("Type"), mount.get("Name"), mount.get("Source")
                if kind == "tmpfs" and path in (None, "") and not name:
                    continue
                require(kind in ("bind", "volume") and
                        (kind != "volume" or (isinstance(name, str) and bool(name))))
                path = docker_mount_path(path)
                if (kind == "volume" and name == args.restore_volume) or paths_overlap(path, restore_mount):
                    require(kind == "volume" and name == args.restore_volume and path == restore_mount
                            and mount.get("Destination") == "/var/lib/happy")
                    mounted.append(cid)
        return mounted

    witness_image = json.loads(call(["docker", "image", "inspect", "--format", INSTALL.IMAGE_FIELDS, args.image]))
    require(witness_image in [[args.image, "10001:10001", "linux", a, ["/usr/local/bin/happy"]]
                              for a in ("amd64", "arm64")])
    def read_config():
        config = json.loads(call(compose + ["config", "--format", "json"]))
        INSTALL.validate_config(config, args.image, None, args.port, args.restore_volume)
        svc = config["services"]["happy"]
        runtime = (witness_image[4], svc["command"], svc["healthcheck"]["test"])
        return hashlib.sha256(INSTALL.encode_receipt(config)).hexdigest(), runtime

    config_hash, expected_runtime = read_config()
    original, source_mount = inspect(args.source_container, args.source_volume)
    restore_identity = read_volume()
    restore_mount, restore_created = restore_identity
    require(original["project"] != args.project and not paths_overlap(restore_mount, source_mount))
    receipt = root / f"docker-restore-start.local-{args.project}.json"
    frozen = INSTALL.PIN.snapshot(receipt)
    fields = {"version": 1, "project": args.project, "port": args.port, "image": args.image,
              "config_sha256": config_hash, "source_container": args.source_container,
              "source_project": original["project"], "source_volume": args.source_volume,
              "source_mount": source_mount, "restored_volume": args.restore_volume,
              "restored_mount": restore_mount, "restored_created": restore_created}

    if checksum is not None:
        fields["archive_sha256"] = checksum

    def published(target):
        require(re.fullmatch(MOUNT.CONTAINER, target) and target != args.source_container)
        return INSTALL.encode_receipt({**fields, "container": target})

    def checkpoint(target=None):
        preserved, current_mount = inspect(args.source_container, args.source_volume)
        ids = [target] if target is not None else []
        require(preserved["project"] == original["project"] and current_mount == source_mount
                and INSTALL.PIN.snapshot(receipt) == frozen and (config_hash, expected_runtime) == read_config()
                and restore_identity == read_volume() and selected() == ids and consumers() == ids)

    def bound_target(target, allowed, timeout=15):
        item, actual_mount = inspect(target, args.restore_volume, timeout)
        status = item["status"]
        require(item["project"] == args.project and item["image"] == args.image and status in allowed
                and item["bindings"] == expected_binding and actual_mount == restore_mount)
        # A healthy state is not meaningful if the existing target was
        # started with a different entry point, arguments or health command.
        require((item.get("entrypoint"), item.get("command"), item.get("healthcheck_test")) == expected_runtime)
        if status == "running":
            require(item["health"] in ("starting", "healthy") and MOUNT.published_ports(item) == expected_binding)
        return item

    def witness(target, allowed, timeout=15):
        item = bound_target(target, allowed, timeout)
        return item["status"], item["health"]

    def checked_running_epoch(target):
        item = bound_target(target, ("running",))
        epoch = item["started_at"]
        require(item["health"] == "healthy" and isinstance(epoch, str)
                and re.fullmatch(STARTED_AT, epoch) and not epoch.startswith("0001-"))
        return epoch

    prestart_verified = False

    def start_created(target):
        nonlocal prestart_verified
        if checksum is not None:
            RESTORE.recheck_restored_volume(archive, checksum, args.image, args.restore_volume, env=env)
            checkpoint(target)
            witness(target, ("created",))
            prestart_verified = True
            print("restore_prestart_archive_bytes_verified", flush=True)
        call(["docker", "container", "start", target], timeout=60)

    if resume_start or check_owner_status or check_owner_login:
        require(frozen is not None)
        raw = frozen[1]
        target = json.loads(raw)["container"]
        require(raw == published(target))
        checkpoint(target)
        if check_owner_status or check_owner_login:
            started_at = checked_running_epoch(target)
            result = call(["docker", "container", "exec", target, "/usr/local/bin/happy",
                           "owner-enrollment-status", "--listen", f"127.0.0.1:{args.port}"], timeout=5)
            statuses = {"owner_enrollment_required\n", "owner_enrolled_login_not_checked\n",
                        "owner_recovery_required\n"}
            require(result in statuses)
            checkpoint(target)
            require(checked_running_epoch(target) == started_at)
            if check_owner_status:
                print(result.rstrip("\n"), flush=True)
                return result == "owner_enrolled_login_not_checked\n"
            require(result == "owner_enrolled_login_not_checked\n")
        if check_owner_login:
            rule_path = Path(rule_path) if rule_path else None
            rule_record, rule = INSTALL.expected_tcp_rule(rule_path) if rule_path else (None, None)
            payload = INSTALL.owner_login_payload(read_credentials(), rule)
            checkpoint(target)
            require(checked_running_epoch(target) == started_at
                    and (not rule_path or INSTALL.PIN.snapshot(rule_path) == rule_record))
            result = execute_owner_login(["docker", "--host", owner_socket, "container", "exec", "-i", target, "/usr/local/bin/happy",
                                          "owner-login-check", "--listen", f"127.0.0.1:{args.port}"],
                                         env=env, timeout=20, payload=payload)
            del payload
            checkpoint(target)
            expected = (b"owner_login_and_tcp_rule_verified_and_signed_out\n" if rule_path
                        else b"owner_login_verified_and_signed_out\n")
            require(checked_running_epoch(target) == started_at
                    and (not rule_path or INSTALL.PIN.snapshot(rule_path) == rule_record) and result == expected)
            print(("restored_owner_login_and_one_tcp_rule_verified_and_signed_out; other_configuration_not_checked"
                  if rule_path else
                  "restored_owner_login_verified_and_signed_out; business_configuration_not_checked"), flush=True)
            return True
        state, _ = witness(target, ("created", "running"))
        print(f"restore_resume_plan_verified container={target} state={state}", flush=True)
        if not apply:
            return
        checkpoint(target)
        state, _ = witness(target, ("created", "running"))
        if state == "created":
            start_created(target)
    else:
        require(frozen is None and not selected() and not consumers())
        # Container IDs are exactly 64 lowercase hex bytes. The validated
        # source ID gives the same encoded length as any future target ID.
        # Never create a project that cannot save its resume receipt.
        require(len(INSTALL.encode_receipt({**fields, "container": args.source_container})) <= 1024)
        print(f"restore_start_plan_verified project={args.project} volume={args.restore_volume} image={args.image}",
              flush=True)
        if checksum is not None:
            # Verify the selected local input before creating any container,
            # including on preview; volume bytes are checked only before start.
            RESTORE.checked_archive_inventory(archive, checksum)
        if not apply:
            return
        checkpoint()
        call(compose + ["create", "--no-build", "--pull", "never", "happy"], timeout=60)
        ids = selected()
        require(len(ids) == 1 and re.fullmatch(MOUNT.CONTAINER, ids[0]) and ids[0] != args.source_container)
        target = ids[0]
        witness(target, ("created",))
        checkpoint(target)
        raw = published(target)
        require(len(raw) <= 1024)
        INSTALL.save_private(receipt, raw)
        frozen = INSTALL.PIN.snapshot(receipt)
        require(frozen is not None and frozen[1] == raw)
        print(f"restore_start_receipt_saved file={receipt.name}", flush=True)
        checkpoint(target)
        witness(target, ("created",))
        start_created(target)
    MOUNT.await_healthy(lambda timeout: witness(target, ("running",), timeout)[1])
    checkpoint(target)
    require(witness(target, ("running",))[1] == "healthy")
    print(f"restore_container_ready container={target} volume={args.restore_volume} "
          + ("account_login_not_checked" if prestart_verified else "account_login_and_archive_bytes_not_checked"),
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("source-container", "source-volume", "restore-volume", "image", "project"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--archive", help="private cold archive to recheck against the volume before first start")
    parser.add_argument("--sha256", help="independently known checksum of the cold archive")
    parser.add_argument("--apply", action="store_true", help="create and start one container in the new project")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--resume-start", action="store_true", help="verify or resume only a receipted restored container")
    modes.add_argument("--check-owner-status", action="store_true",
                       help="check whether the receipted restored instance retains an enrolled owner; never log in")
    modes.add_argument("--check-owner-login", action="store_true",
                       help="prompt for the original administrator and sign in and out on the running restored instance")
    parser.add_argument("--expect-tcp-rule", help="optional 0600 JSON fixture with one independently recorded TCP rule")
    args = parser.parse_args()
    try:
        result = start_restored(ROOT, args, apply=args.apply, resume_start=args.resume_start,
                                check_owner_status=args.check_owner_status, check_owner_login=args.check_owner_login)
        if (args.check_owner_status or args.check_owner_login) and not result:
            return 1
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError,
            EOFError, KeyboardInterrupt, INSTALL.getpass.GetPassWarning):
        print("restore_start_refused_or_unverified; preserve both volumes and inspect the named project",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
