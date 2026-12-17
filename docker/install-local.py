#!/usr/bin/env python3
"""Preview or apply a fresh default Happy Compose install from a local image ID.

Requires the active Linux system or current user's rootless Docker socket.
Unset DOCKER_HOST, DOCKER_CONTEXT and DOCKER_CONFIG before running.
"""
import argparse
import getpass
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import warnings

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("happy_mount", ROOT / "docker/verify-restore-mount.py")
MOUNT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOUNT)
PIN_SPEC = importlib.util.spec_from_file_location("happy_pin", ROOT / "docker/local-image-pin.py")
PIN = importlib.util.module_from_spec(PIN_SPEC)
PIN_SPEC.loader.exec_module(PIN)
IMAGE = "sha256:" + MOUNT.CONTAINER
VOLUME_LABEL = "org.happy.fresh-install"
IMAGE_FIELDS = '[{{json .Id}},{{json .Config.User}},{{json .Os}},{{json .Architecture}},{{json .Config.Entrypoint}}]'
INSPECT_EPOCH = MOUNT.INSPECT[:-1] + ',"started_at":{{json .State.StartedAt}}}'
STARTED_AT = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z"
VOLUME_FIELDS = '[{{json .Name}},{{json .Driver}},{{json .Scope}},{{json .Labels}},{{json .Mountpoint}},{{json .Options}}]'


def require(valid):
    if not valid:
        raise ValueError


def run(argv, *, env, timeout):
    return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, timeout=timeout, check=True).stdout


def prompt_owner(label="Newly enrolled Happy administrator"):
    # A controlling TTY is mandatory; never accept a password on argv or echoed stdin.
    with (open("/dev/tty", "r", encoding="utf-8") as source,
          open("/dev/tty", "w", encoding="utf-8") as tty, warnings.catch_warnings()):
        require(source.isatty() and tty.isatty())
        warnings.simplefilter("error", getpass.GetPassWarning)
        tty.write(f"{label} username: ")
        tty.flush()
        line = source.readline(257)
        require(line.endswith("\n"))
        username = line.rstrip("\r\n")
        require(0 < len(username) <= 256)
        password = getpass.getpass(f"{label} password: ", stream=tty)
    return json.dumps({"username": username, "password": password}, ensure_ascii=False).encode("utf-8")


def run_owner_login(argv, *, env, timeout, payload):
    return subprocess.run(argv, env=env, input=payload, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=True).stdout


def expected_tcp_rule(path):
    def unique_fields(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj

    frozen = PIN.snapshot(path)
    require(frozen is not None)
    rule = json.loads(frozen[1].decode("utf-8"), object_pairs_hook=unique_fields)
    require(isinstance(rule, dict) and set(rule) == {"kind", "name", "listen", "target", "enabled"}
            and rule["kind"] == "tcp" and type(rule["enabled"]) is bool
            and all(isinstance(rule[key], str) and 0 < len(rule[key].encode("utf-8")) <= limit
                    for key, limit in (("name", 128), ("listen", 256), ("target", 256))))
    return frozen, rule


def owner_login_payload(payload, rule):
    require(isinstance(payload, bytes) and 0 < len(payload) <= 4096)
    if rule is not None:
        credentials = json.loads(payload)
        require(isinstance(credentials, dict) and set(credentials) == {"username", "password"})
        credentials["tcpRule"] = rule
        payload = json.dumps(credentials, ensure_ascii=False).encode("utf-8")
        require(len(payload) <= 4096)
    return payload


def validate_config(config, image, arch, port, volume):
    require(set(config["services"]) == {"happy"})
    svc = config["services"]["happy"]
    require(svc.get("image") == image and not svc.get("build") and svc.get("pull_policy") == "never"
            and svc.get("platform") == (f"linux/{arch}" if arch is not None else None)
            and svc.get("user") == "10001:10001"
            and svc.get("read_only") is True and not svc.get("privileged") and not svc.get("network_mode"))
    loopback = f"127.0.0.1:{port}"
    # A matching image and published port do not prove that Compose still
    # launches Happy's normal command or that the healthy result is meaningful.
    health = svc.get("healthcheck")
    require(svc.get("entrypoint") is None
            and svc.get("command") == ["-data", "/var/lib/happy", "-listen", loopback,
                                       "-container-bind", f"0.0.0.0:{port}",
                                       "-password-policy", "/var/lib/happy/password-policy.json"]
            and isinstance(health, dict) and health.get("disable", False) is False
            and health.get("test") == ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", loopback])
    require(set(config["volumes"]) == {"happy_data"})
    volumes = config["volumes"]["happy_data"]
    require(volumes.get("external") is True and volumes.get("name") == volume)
    mounts, ports = svc["volumes"], svc["ports"]
    require(len(mounts) == 1 and len(ports) == 1)
    mount, binding = mounts[0], ports[0]
    # A name alone cannot identify the whole initialized application volume.
    # Compose can render short syntax with absent or empty volume options.
    options = mount.get("volume", {})
    require(set(mount) <= {"type", "source", "target", "read_only", "volume"}
            and mount.get("type") == "volume" and mount.get("source") == "happy_data"
            and mount.get("target") == "/var/lib/happy" and mount.get("read_only", False) is False
            and isinstance(options, dict) and set(options) <= {"nocopy"}
            and options.get("nocopy", False) is False)
    require(binding.get("host_ip") == "127.0.0.1" and str(binding.get("published")) == str(port)
            and binding.get("target") == port and binding.get("protocol") == "tcp")


def save_private(path, content):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def encode_receipt(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def install(root, project, port, image, *, apply=False, resume_start=False, check_owner_status=False,
            check_owner_login=False, expect_tcp_rule=None, execute=run,
            read_credentials=prompt_owner, execute_owner_login=run_owner_login):
    require(os.getenv("HAPPY_COMPOSE_MODE", "happy-loopback-template") in ("", "happy-loopback-template"))
    require(not (check_owner_status or check_owner_login) or
            (not apply and not resume_start and not (check_owner_status and check_owner_login)))
    require(re.fullmatch(MOUNT.PROJECT, project) and re.fullmatch(IMAGE, image) and 1024 <= port <= 65535)
    require(expect_tcp_rule is None or check_owner_login)
    base = root / "docker/compose/source.yml"
    require(os.pathsep not in str(base) and "\n" not in str(base) and "\r" not in str(base))
    volume = project + "_happy_data"
    require(re.fullmatch(MOUNT.VOLUME, volume))
    require(sys.platform == "linux" and {"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"}.isdisjoint(os.environ))
    env = {key: value for key, value in os.environ.items() if not key.startswith(("COMPOSE_", "DOCKER_"))}
    env.update(COMPOSE_FILE=str(base), COMPOSE_PROJECT_NAME=project,
               COMPOSE_DISABLE_ENV_FILE="1", HAPPY_PORT=str(port))
    compose = ["docker", "compose", "--project-directory", str(root), "-p", project, "-f", str(base)]
    binding = {f"{port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}

    # Resolve the selected context once; never follow a later CLI context switch.
    socket = json.loads(execute(["docker", "context", "inspect", "--format",
                                 "{{json .Endpoints.docker.Host}}"], env=env, timeout=5))
    require(socket in ("unix:///var/run/docker.sock", f"unix:///run/user/{os.getuid()}/docker.sock"))
    docker = ["docker", "--host", socket]

    def call(args, timeout=15):
        return execute([*docker, *args[1:]], env=env, timeout=timeout)

    candidate = json.loads(call(["docker", "image", "inspect", "--format", IMAGE_FIELDS, image]))
    require(candidate in [[image, "10001:10001", "linux", a, ["/usr/local/bin/happy"]] for a in ("amd64", "arm64")])
    arch = candidate[3]

    permanent = root / f"docker-compose.local-{project}.yml"
    receipt = root / f"docker-install.local-{project}.json"
    expected_override = PIN.content(image, arch, volume)
    names = {"version": 1, "project": project, "port": port, "image": image,
             "arch": arch, "volume": volume}

    def mountpoint(nonce):
        name, driver, scope, tags, path, options = json.loads(call(
            ["docker", "volume", "inspect", "--format", VOLUME_FIELDS, volume]))
        # This installer creates a plain local volume with no driver options;
        # a same-name local-driver redirection is not the receipted storage.
        require(name == volume and driver == scope == "local" and options in (None, {})
                and tags.get(VOLUME_LABEL) == nonce
                and isinstance(path, str) and os.path.isabs(path))
        return path

    def check(cid, nonce, phase, path, timeout=15, *, epoch=False):
        fields = INSPECT_EPOCH if epoch else MOUNT.INSPECT
        item = json.loads(call(["docker", "container", "inspect", "--format", fields, cid], timeout))
        status = item["status"]
        require(item["id"] == cid and item["project"] == project and item["service"] == "happy"
                and item["image"] == image and item["user"] == "10001:10001" and status in phase
                and item["bindings"] == binding)
        MOUNT.verify_mount(item, volume)
        attached = next(m for m in item["mounts"] if m["Destination"] == "/var/lib/happy")
        require(attached.get("Driver") == "local" and attached.get("Source") == path == mountpoint(nonce))
        if status == "running":
            require(item["health"] in ("starting", "healthy") and MOUNT.published_ports(item) == binding)
        if epoch:
            started = item["started_at"]
            require(status == "running" and item["health"] == "healthy" and isinstance(started, str)
                    and re.fullmatch(STARTED_AT, started) and not started.startswith("0001-"))
            return started
        return status, item["health"]

    def consumers():
        # Explicitly include stopped containers. Do not rely on the volume
        # filter's implementation or disclose arguments or environment data.
        ids = call(["docker", "container", "ls", "--all", "--quiet", "--no-trunc"]).split()
        require(len(ids) <= 256 and len(set(ids)) == len(ids)
                and all(re.fullmatch(MOUNT.CONTAINER, cid) for cid in ids))
        if not ids:
            return []
        raw = call(["docker", "container", "inspect", "--format", '[{{json .Id}},{{json .Mounts}}]', *ids])
        records = [json.loads(line) for line in raw.splitlines()]
        require(len(records) == len(ids) and [row[0] for row in records] == ids)
        return [cid for cid, mounts in records if any(
            item.get("Type") == "volume" and item.get("Name") == volume for item in mounts)]

    def checkpoint(fixed, container, frozen, override):
        require(PIN.snapshot(receipt) == frozen and PIN.snapshot(permanent) == override
                and call(fixed + ["ps", "--all", "--quiet"]).split() == [container]
                and consumers() == [container])

    if resume_start or check_owner_status or check_owner_login:
        frozen = PIN.snapshot(receipt)
        override = PIN.snapshot(permanent)
        require(frozen is not None and override is not None and override[1] == expected_override)
        raw = frozen[1]
        record = json.loads(raw)
        nonce, container, path = record["nonce"], record["container"], record["mount"]
        require(re.fullmatch("[a-f0-9]{32}", nonce)
                and re.fullmatch(MOUNT.CONTAINER, container)
                and isinstance(path, str) and os.path.isabs(path)
                and raw == encode_receipt({**names, "nonce": nonce, "container": container, "mount": path}))
        fixed = compose + ["-f", str(permanent)]
        validate_config(json.loads(call(fixed + ["config", "--format", "json"])), image, arch, port, volume)

        checkpoint(fixed, container, frozen, override)
        if check_owner_login:
            rule_path = Path(expect_tcp_rule) if expect_tcp_rule is not None else None
            rule_record, rule = expected_tcp_rule(rule_path) if rule_path is not None else (None, None)

            def login_checkpoint():
                checkpoint(fixed, container, frozen, override)
                require(check(container, nonce, ("running",), path, epoch=True) == started)
                require(rule_path is None or PIN.snapshot(rule_path) == rule_record)

            started = check(container, nonce, ("running",), path, epoch=True)
            status = call(["docker", "container", "exec", container, "/usr/local/bin/happy",
                           "owner-enrollment-status", "--listen", f"127.0.0.1:{port}"], timeout=5)
            require(status == "owner_enrolled_login_not_checked\n")
            login_checkpoint()
            payload = owner_login_payload(read_credentials(), rule)
            login_checkpoint()
            result = execute_owner_login([*docker, "container", "exec", "-i", container, "/usr/local/bin/happy",
                                          "owner-login-check", "--listen", f"127.0.0.1:{port}"],
                                         env=env, timeout=20, payload=payload)
            del payload
            login_checkpoint()
            expected = (b"owner_login_and_tcp_rule_verified_and_signed_out\n" if rule is not None
                        else b"owner_login_verified_and_signed_out\n")
            require(result == expected)
            print(("install_owner_login_and_one_tcp_rule_verified_and_signed_out; other_configuration_not_checked"
                   if rule is not None else
                   "install_owner_login_verified_and_signed_out; upgrade_and_restore_not_checked"), flush=True)
            return
        if check_owner_status:
            started = check(container, nonce, ("running",), path, epoch=True)
            result = call(["docker", "container", "exec", container, "/usr/local/bin/happy",
                           "owner-enrollment-status", "--listen", f"127.0.0.1:{port}"], timeout=5)
            statuses = {"owner_enrollment_required\n", "owner_enrolled_login_not_checked\n",
                        "owner_recovery_required\n"}
            require(result in statuses)
            checkpoint(fixed, container, frozen, override)
            require(check(container, nonce, ("running",), path, epoch=True) == started)
            print(result.rstrip("\n"), flush=True)
            return
        status, _ = check(container, nonce, ("created", "running"), path)
        print(f"install_resume_plan_verified container={container} state={status}", flush=True)
        if not apply:
            return
        if status == "created":
            checkpoint(fixed, container, frozen, override)
            # Address the immutable ID, never a mutable Compose service name.
            current, _ = check(container, nonce, ("created", "running"), path)
            if current == "created":
                call(["docker", "container", "start", container], timeout=60)
        MOUNT.await_healthy(lambda timeout: check(container, nonce, ("running",), path, timeout)[1])
        checkpoint(fixed, container, frozen, override)
        require(check(container, nonce, ("running",), path) == ("running", "healthy"))
        print(f"install_container_ready container={container} account_enrollment_and_login_not_checked", flush=True)
        return

    with tempfile.TemporaryDirectory(prefix="happy-install-") as directory:
        override = Path(directory) / "local-image.yml"
        override.write_bytes(expected_override)
        fixed = compose + ["-f", str(override)]
        validate_config(json.loads(call(fixed + ["config", "--format", "json"])), image, arch, port, volume)
        require(not call(fixed + ["ps", "--all", "--quiet"]).strip())
        listings = call(["docker", "volume", "ls", "--quiet", "--filter", "name=" + volume]).splitlines()
        require(all(re.fullmatch(MOUNT.VOLUME, name) for name in listings) and volume not in listings)
        print(f"install_plan_verified project={project} image={image} volume={volume} port={port}", flush=True)
        if not apply:
            return
        require(PIN.snapshot(receipt) is None)
        save_private(permanent, expected_override)
        saved_override = PIN.snapshot(permanent)
        require(saved_override is not None and saved_override[1] == expected_override)
        fixed = compose + ["-f", str(permanent)]
        validate_config(json.loads(call(fixed + ["config", "--format", "json"])), image, arch, port, volume)
        print(f"install_override_saved file={permanent.name}", flush=True)
        nonce = secrets.token_hex(16)

        require(call(["docker", "volume", "create", "--driver", "local", "--label",
                      f"{VOLUME_LABEL}={nonce}", volume]).strip() == volume)
        path = mountpoint(nonce)
        require(not call(fixed + ["ps", "--all", "--quiet"]).strip())
        call(fixed + ["create", "--no-build", "--pull", "never", "happy"], timeout=60)
        container = call(fixed + ["ps", "--all", "--quiet", "happy"]).strip()
        require(re.fullmatch(MOUNT.CONTAINER, container))
        check(container, nonce, ("created",), path)
        raw_receipt = encode_receipt({**names, "nonce": nonce, "container": container, "mount": path})
        require(len(raw_receipt) <= 1024)
        save_private(receipt, raw_receipt)
        print(f"install_start_receipt_saved file={receipt.name}", flush=True)
        frozen = PIN.snapshot(receipt)
        require(frozen is not None and frozen[1] == raw_receipt)
        checkpoint(fixed, container, frozen, saved_override)
        check(container, nonce, ("created",), path)
        call(["docker", "container", "start", container], timeout=60)
        MOUNT.await_healthy(lambda timeout: check(container, nonce, ("running",), path, timeout)[1])
        checkpoint(fixed, container, frozen, saved_override)
        require(check(container, nonce, ("running",), path) == ("running", "healthy"))
        print(f"install_container_ready container={container} account_enrollment_and_login_not_checked", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--project", required=True, help="unused local Compose project name")
    parser.add_argument("--port", type=int, default=16666)
    parser.add_argument("--image", required=True, help="full local sha256 image ID, not a tag")
    parser.add_argument("--apply", action="store_true", help="create one fresh volume and start Happy")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--resume-start", action="store_true",
                      help="verify or resume only a previously receipted container start")
    mode.add_argument("--check-owner-status", action="store_true",
                      help="report account enrollment mode in the receipted running container on the reviewed local Docker socket")
    mode.add_argument("--check-owner-login", action="store_true",
                      help="verify and sign out one real administrator session in the receipted running container")
    parser.add_argument("--expect-tcp-rule", action="append",
                        help="with --check-owner-login, verify one 0600 JSON file: kind=tcp, name, listen, target, enabled (boolean)")
    args = parser.parse_args()
    if args.expect_tcp_rule is not None and (len(args.expect_tcp_rule) != 1 or not args.check_owner_login):
        parser.error("supply one --expect-tcp-rule only with --check-owner-login")
    try:
        install(ROOT, args.project, args.port, args.image, apply=args.apply, resume_start=args.resume_start,
                check_owner_status=args.check_owner_status, check_owner_login=args.check_owner_login,
                expect_tcp_rule=args.expect_tcp_rule[0] if args.expect_tcp_rule else None)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, EOFError, KeyboardInterrupt, getpass.GetPassWarning, subprocess.SubprocessError):
        print("install_refused_or_unverified; inspect the named resources before retrying", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
