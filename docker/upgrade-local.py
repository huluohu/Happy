#!/usr/bin/env python3
"""Preview or apply a local-image upgrade of the default Happy Compose deployment."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
PREVIEW_SCOPE = "Topology only; state compatibility was not checked. Do not apply based on this preview."
ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("happy_mount", ROOT / "docker/verify-restore-mount.py")
MOUNT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOUNT)
PIN_SPEC = importlib.util.spec_from_file_location("happy_pin", ROOT / "docker/local-image-pin.py")
PIN = importlib.util.module_from_spec(PIN_SPEC)
PIN_SPEC.loader.exec_module(PIN)
BACKUP_SPEC = importlib.util.spec_from_file_location("happy_backup", ROOT / "docker/verify-cold-backup.py")
BACKUP = importlib.util.module_from_spec(BACKUP_SPEC)
BACKUP_SPEC.loader.exec_module(BACKUP)
INSTALL_SPEC = importlib.util.spec_from_file_location("happy_install", ROOT / "docker/install-local.py")
INSTALL = importlib.util.module_from_spec(INSTALL_SPEC)
INSTALL_SPEC.loader.exec_module(INSTALL)
ID = r"[a-f0-9]{64}"
IMAGE = "sha256:" + ID
ARCHIVE = r"happy-volume\.[A-Za-z0-9]{6}"


def require(valid):
    if not valid:
        raise ValueError


def run(argv, *, env, timeout):
    return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, timeout=timeout, check=True).stdout


def prompt_owner():
    return INSTALL.prompt_owner("Original Happy administrator")


def allowed_local_socket(socket):
    return socket in ("unix:///var/run/docker.sock", f"unix:///run/user/{os.getuid()}/docker.sock")


def discover_existing_project(source, *, execute=run):
    """Read the existing engine labels; never derive an upgrade name from cwd."""
    require(isinstance(source, str) and re.fullmatch(ID, source))
    env = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
    require(not env.get("DOCKER_HOST") and not env.get("DOCKER_CONTEXT"))
    socket = json.loads(execute(["docker", "context", "inspect", "--format",
                                 "{{json .Endpoints.docker.Host}}"], env=env, timeout=5))
    require(allowed_local_socket(socket))
    record = json.loads(execute(["docker", "--host", socket, "container", "inspect",
                                 "--format", MOUNT.INSPECT, source], env=env, timeout=5))
    project = record["project"]
    require(record["id"] == source and record["service"] == "happy"
            and record["user"] == "10001:10001" and record["status"] == "running"
            and record["health"] == "healthy"
            and isinstance(project, str) and re.fullmatch(MOUNT.PROJECT, project))
    MOUNT.verify_mount(record, project + "_happy_data")
    bindings = record["bindings"]
    require(isinstance(bindings, dict) and len(bindings) == 1)
    target, publish = next(iter(bindings.items()))
    require(isinstance(target, str) and re.fullmatch(r"[1-9][0-9]{0,4}/tcp", target))
    port = int(target.split("/")[0])
    require(port <= 65535 and publish == [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
            and MOUNT.published_ports(record) == bindings)
    return project, port, socket


def upgrade(root, project, port, source, image, *, apply=False, restart_source_on_backup_refusal=False,
            resume_created=None, finalize_running=None, expect_started_at=None,
            check_owner_login=None, expect_tcp_rule=None, execute=run, read_credentials=prompt_owner,
            execute_owner_login=INSTALL.run_owner_login, docker_host=None):
    require(not restart_source_on_backup_refusal or apply)
    require(sum((apply, check_owner_login is not None, resume_created is not None,
                 finalize_running is not None)) <= 1)
    recovery_target = resume_created if resume_created is not None else finalize_running
    require(recovery_target is None or recovery_target != source and re.fullmatch(ID, recovery_target))
    require((finalize_running is None and expect_started_at is None) or
            (finalize_running is not None and isinstance(expect_started_at, str)
             and re.fullmatch(INSTALL.STARTED_AT, expect_started_at)
             and not expect_started_at.startswith("0001-")))
    require(expect_tcp_rule is None or check_owner_login is not None)
    require(check_owner_login is None or not apply and port >= 1024
            and check_owner_login != source and re.fullmatch(ID, check_owner_login))
    require(re.fullmatch(MOUNT.PROJECT, project) and re.fullmatch(ID, source)
            and re.fullmatch(IMAGE, image) and 1 <= port <= 65535)
    # This lifecycle intentionally validates a single persistent mount. An
    # explicit independently mounted library uses paired recovery, not this
    # script's single-volume backup/recreate path.
    require(os.getenv("HAPPY_COMPOSE_MODE", "happy-loopback-template") in ("", "happy-loopback-template"))
    base = root / "docker/compose/source.yml"
    require(os.pathsep not in str(base) and "\n" not in str(base) and "\r" not in str(base))
    volume = project + "_happy_data"
    require(re.fullmatch(MOUNT.VOLUME, volume))
    env = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
    env.update(COMPOSE_FILE=str(base), COMPOSE_PROJECT_NAME=project,
               COMPOSE_DISABLE_ENV_FILE="1", HAPPY_PORT=str(port),
               HAPPY_BACKUP_EXPECT_CONTAINER=source)
    compose = ["docker", "compose", "--project-directory", str(root), "-p", project, "-f", str(base)]
    desired = {f"{port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}

    docker = ["docker"]
    if docker_host is not None:
        require(check_owner_login is None and allowed_local_socket(docker_host))
        require(not env.get("DOCKER_HOST") and not env.get("DOCKER_CONTEXT"))
        # The subprocess entry points (cold-backup.sh and its analyzer) must
        # also use the same local daemon, not a changed context after discovery.
        env.pop("DOCKER_CONTEXT", None)
        env["DOCKER_HOST"] = docker_host
        docker += ["--host", docker_host]
    if check_owner_login is not None:
        require(not env.get("DOCKER_HOST") and not env.get("DOCKER_CONTEXT"))
        socket = json.loads(execute(["docker", "context", "inspect", "--format",
                                     "{{json .Endpoints.docker.Host}}"], env=env, timeout=5))
        require(allowed_local_socket(socket))
        docker += ["--host", socket]

    def call(args, timeout=15):
        command = [*docker, *args[1:]] if args[:1] == ["docker"] else args
        return execute(command, env=env, timeout=timeout)

    def require_exclusive(cid, expected_mount):
        require(BACKUP.docker_names_and_mounts(cid, volume, read_docker=call) == expected_mount)

    def selected(prefix):
        cid = call(prefix + ["ps", "--all", "--quiet", "happy"]).strip()
        require(re.fullmatch(ID, cid))
        return cid

    def inspect(cid, expected_image, status, *, allow_starting=False, timeout=15, epoch=False):
        fields = INSTALL.INSPECT_EPOCH if epoch else MOUNT.INSPECT
        record = json.loads(call(["docker", "container", "inspect", "--format", fields, cid], timeout))
        require(record["id"] == cid and record["service"] == "happy"
                and record["project"] == project and record["user"] == "10001:10001"
                and record["status"] == status and re.fullmatch(IMAGE, record["image"])
                and (expected_image is None or record["image"] == expected_image)
                and record["bindings"] == desired)
        if status == "running":
            require((record["health"] == "healthy" or allow_starting and record["health"] == "starting")
                    and MOUNT.published_ports(record) == desired)
        MOUNT.verify_mount(record, volume)
        mount = next(m for m in record["mounts"] if m["Destination"] == "/var/lib/happy")
        require(mount["Driver"] == "local" and isinstance(mount["Source"], str)
                and mount["Source"].startswith("/"))
        if epoch:
            started = record["started_at"]
            require(status == "running" and record["health"] == "healthy" and isinstance(started, str)
                    and re.fullmatch(INSTALL.STARTED_AT, started) and not started.startswith("0001-"))
            return mount["Source"], started
        return record["image"], mount["Source"], record["health"]

    def wait_for_running(cid, expected_image):
        def probe(timeout):
            _, mount, health = inspect(cid, expected_image, "running", allow_starting=True, timeout=timeout)
            require(mount == old_mount)
            return health
        MOUNT.await_healthy(probe)

    permanent = root / f"docker-compose.local-{project}.yml"

    def receipt_path(cid):
        return root / f"docker-upgrade.local-{project}-{cid}.json"

    def record(cid, mount, started, previous_image, saved_pin):
        return {"version": 1, "project": project, "port": port, "source": source, "target": cid,
                "fromImage": previous_image, "toImage": image, "volume": volume, "mount": mount,
                "startedAt": started, "savedPin": saved_pin}

    def created_path(cid):
        return root / f"docker-upgrade-created.local-{project}-{cid}.json"

    def pin_digest(pin):
        return hashlib.sha256(pin[1]).hexdigest() if pin is not None else None

    def created_record(cid, mount, previous_image, pin_sha, arch, archive, digest):
        return {"version": 1, "project": project, "port": port, "source": source, "target": cid,
                "fromImage": previous_image, "toImage": image, "volume": volume, "mount": mount,
                "pinSHA256": pin_sha, "architecture": arch, "archive": archive.name, "sha256": digest}

    def verified_archive(archive, digest, metadata):
        require(archive.parent == root / "backup" and re.fullmatch(ARCHIVE, archive.name)
                and re.fullmatch(ID, digest) and metadata is not None and stat.S_ISREG(metadata.st_mode)
                and stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_uid == os.geteuid()
                and metadata.st_nlink == 1 and metadata.st_size > 0)
        actual, layout = BACKUP.archive_checksum(str(archive), digest)
        require(hmac.compare_digest(actual, digest) and layout is not None
                and " state_entry=present " in layout
                and BACKUP.fingerprint(archive.lstat()) == BACKUP.fingerprint(metadata))

    @contextmanager
    def lock_created(path, frozen):
        require(frozen is not None)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(PIN._identity(os.fstat(fd)) == frozen[0] and PIN.snapshot(path) == frozen)
            yield
        finally:
            os.close(fd)

    if check_owner_login is not None:
        target = check_owner_login
        path = receipt_path(target)
        frozen = PIN.snapshot(path)
        require(frozen is not None)
        saved = json.loads(frozen[1])
        old_image, mount, started, had_pin = (saved[key] for key in ("fromImage", "mount", "startedAt", "savedPin"))
        require(re.fullmatch(IMAGE, old_image) and old_image != image and type(had_pin) is bool
                and isinstance(mount, str) and os.path.isabs(mount)
                and isinstance(started, str) and re.fullmatch(INSTALL.STARTED_AT, started)
                and frozen[1] == INSTALL.encode_receipt(record(target, mount, started, old_image, had_pin)))
        pin = PIN.snapshot(permanent)
        require((pin is not None and pin[1] in {PIN.content(image, a, volume) for a in ("amd64", "arm64")})
                if had_pin else pin is None)
        fixed = compose + (["-f", str(permanent)] if had_pin else [])
        rule_path = Path(expect_tcp_rule) if expect_tcp_rule is not None else None
        rule_record, rule = INSTALL.expected_tcp_rule(rule_path) if rule_path is not None else (None, None)

        def checkpoint():
            require_exclusive(target, mount)
            require((rule_path is None or PIN.snapshot(rule_path) == rule_record)
                    and PIN.snapshot(path) == frozen and PIN.snapshot(permanent) == pin
                    and selected(fixed) == target
                    and inspect(target, image, "running", epoch=True) == (mount, started))

        checkpoint()
        status = call(["docker", "container", "exec", target, "/usr/local/bin/happy",
                       "owner-enrollment-status", "--listen", f"127.0.0.1:{port}"], timeout=5)
        require(status == "owner_enrolled_login_not_checked\n")
        checkpoint()
        payload = INSTALL.owner_login_payload(read_credentials(), rule)
        checkpoint()
        result = execute_owner_login([*docker, "container", "exec", "-i", target, "/usr/local/bin/happy",
                                      "owner-login-check", "--listen", f"127.0.0.1:{port}"],
                                     env=env, timeout=20, payload=payload)
        del payload
        checkpoint()
        expected = (b"owner_login_and_tcp_rule_verified_and_signed_out\n" if rule is not None
                    else b"owner_login_verified_and_signed_out\n")
        require(result == expected)
        print(("upgrade_owner_login_and_one_tcp_rule_verified_and_signed_out; other_configuration_not_checked"
               if rule is not None else
               "upgrade_owner_login_verified_and_signed_out; business_configuration_not_checked"), flush=True)
        return

    original_pin = PIN.snapshot(permanent)
    if recovery_target is not None:
        intent = created_path(recovery_target)
        frozen = PIN.snapshot(intent)
        require(frozen is not None and PIN.snapshot(receipt_path(recovery_target)) is None)
        data = json.loads(frozen[1])
        old_image, old_mount = data["fromImage"], data["mount"]
        archive, digest = root / "backup" / data["archive"], data["sha256"]
        previous_pin_sha = data["pinSHA256"]
        require(re.fullmatch(IMAGE, old_image) and old_image != image
                and isinstance(old_mount, str) and os.path.isabs(old_mount))
        require(previous_pin_sha is None or previous_pin_sha in {
            hashlib.sha256(PIN.content(old_image, a, volume)).hexdigest() for a in ("amd64", "arm64")})
    else:
        require(selected(compose) == source)
        old_image, old_mount, _ = inspect(source, None, "running")
        require(old_image != image)
        require_exclusive(source, old_mount)
    if recovery_target is None:
        if original_pin is not None:
            require(original_pin[1] in {PIN.content(old_image, a, volume) for a in ("amd64", "arm64")})
        previous_pin_sha = pin_digest(original_pin)

    def require_same_pin():
        require(PIN.snapshot(permanent) == original_pin)

    candidate = call(["docker", "image", "inspect", "--format",
                      "{{.Id}}|{{.Config.User}}|{{.Os}}|{{.Architecture}}", image]).strip()
    require(candidate in {image + "|10001:10001|linux|amd64", image + "|10001:10001|linux|arm64"})
    architecture = candidate.rsplit("|", 1)[1]
    replacement_pin = PIN.content(image, architecture, volume)
    already_pinned = (finalize_running is not None and previous_pin_sha is not None
                      and original_pin is not None and original_pin[1] == replacement_pin)
    if recovery_target is not None:
        require((already_pinned or pin_digest(original_pin) == previous_pin_sha)
                and frozen[1] == INSTALL.encode_receipt(created_record(
                    recovery_target, old_mount, old_image, previous_pin_sha, architecture, archive, digest)))

    managed_pin = previous_pin_sha is not None and (apply or recovery_target is not None)

    def pin_is_final():
        pin = PIN.snapshot(permanent)
        return ((pin is not None and pin[1] == replacement_pin) if managed_pin else pin is None)

    def finish(target, fixed, override, expected_epoch=None, verify=lambda: None):
        require(selected(fixed) == target)
        if expected_epoch is None:
            wait_for_running(target, image)
        else:
            require(inspect(target, image, "running", epoch=True) == (old_mount, expected_epoch))
        require_exclusive(target, old_mount)
        require(selected(fixed) == target)
        require_same_pin()
        verify()
        if expected_epoch is not None:
            require(inspect(target, image, "running", epoch=True) == (old_mount, expected_epoch))
        if managed_pin and not already_pinned:
            staged = PIN.snapshot(override)
            require(staged is not None and staged[1] == replacement_pin)
            os.replace(override, permanent)
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            saved = PIN.snapshot(permanent)
            require(saved is not None and saved[1] == replacement_pin)
            print(f"upgrade_override_saved file={permanent.name}", flush=True)
        current_mount, started = inspect(target, image, "running", epoch=True)
        require(current_mount == old_mount and (expected_epoch is None or started == expected_epoch))
        verify()
        if expected_epoch is not None:
            require(selected(fixed) == target and pin_is_final())
        receipt = receipt_path(target)
        ready = INSTALL.encode_receipt(record(target, old_mount, started, old_image, managed_pin))
        require(len(ready) <= 1024)
        INSTALL.save_private(receipt, ready)
        print(f"upgrade_login_receipt_saved file={receipt.name}", flush=True)
        print(f"upgrade_container_ready container={target} image={image} account_login_not_checked", flush=True)

    # Keep an applied replacement on the same filesystem for an atomic rename.
    with tempfile.TemporaryDirectory(prefix=".happy-upgrade-pin-" if managed_pin else "happy-upgrade-",
                                     dir=root if managed_pin else None) as folder:
        override = Path(folder) / "local-image.yml"
        # External + named prevents Compose creating an empty replacement volume.
        with os.fdopen(os.open(override, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
            handle.write(replacement_pin)
            handle.flush()
            if managed_pin:
                os.fsync(handle.fileno())
        fixed = compose + ["-f", str(override)]
        call(fixed + ["config", "-q"])
        if recovery_target is not None:
            target = recovery_target
            with lock_created(intent, frozen):
                require(PIN.snapshot(receipt_path(target)) is None)
                metadata = archive.lstat()
                verified_archive(archive, digest, metadata)

                def evidence_still_matches():
                    require(PIN.snapshot(intent) == frozen and
                            BACKUP.fingerprint(archive.lstat()) == BACKUP.fingerprint(metadata))

                if finalize_running is not None:
                    require(selected(fixed) == target
                            and inspect(target, image, "running", epoch=True) == (old_mount, expect_started_at))
                    finish(target, fixed, override, expect_started_at, evidence_still_matches)
                else:
                    require(selected(fixed) == target and inspect(target, image, "created")[1] == old_mount)
                    require_exclusive(target, old_mount)
                    require_same_pin()
                    evidence_still_matches()
                    call(["docker", "container", "start", target], timeout=60)
                    finish(target, fixed, override)
            return
        print(f"upgrade_plan_verified project={project} source={source} from={old_image} to={image}", flush=True)
        if not apply:
            print(PREVIEW_SCOPE, file=sys.stderr, flush=True)
            return

        require_same_pin()
        require_exclusive(source, old_mount)
        backup = call(["sh", str(root / "docker/cold-backup.sh")], timeout=900)
        proof = re.fullmatch(r"Private cold archive: ([^\n]+)\nSHA-256: (" + ID
                             + r")\nCaptured instance remains stopped\.\n", backup)
        require(proof is not None)
        archive = Path(proof[1])
        require(archive.parent == root / "backup" and re.fullmatch(ARCHIVE, archive.name))
        try:
            metadata = archive.lstat()
        except OSError:
            metadata = None
        # Reopen the actual on-disk artifact, not just the backup script's
        # console receipt, after checking the stopped source. An invalid or
        # replaced archive must not permit container recreation.
        source_unchanged = selected(fixed) == source
        if source_unchanged:
            try:
                source_unchanged = inspect(source, old_image, "exited")[1] == old_mount
            except ValueError:
                source_unchanged = False
        try:
            verified_archive(archive, proof[2], metadata)
        except (OSError, ValueError):
            if restart_source_on_backup_refusal and source_unchanged:
                # Never let the restart touch a replacement or a changed
                # selector, mount, image, management port, or running state.
                require(selected(fixed) == source and inspect(source, old_image, "exited")[1] == old_mount)
                require_exclusive(source, old_mount)
                call(["docker", "container", "start", source], timeout=60)
                wait_for_running(source, old_image)
                require_exclusive(source, old_mount)
                require(selected(fixed) == source)
                print(f"upgrade_refused_source_resumed container={source} image={old_image} "
                      "account_login_not_checked", flush=True)
            # Resuming service is not a successful upgrade.
            raise
        print(f"upgrade_backup_verified archive={archive}\nSHA-256: {proof[2]}", flush=True)
        require(source_unchanged)
        require_exclusive(source, old_mount)
        require_same_pin()
        call(fixed + ["create", "--no-build", "--pull", "never", "--force-recreate", "happy"], timeout=60)
        target = selected(fixed)
        require(target != source and inspect(target, image, "created")[1] == old_mount)
        require_exclusive(target, old_mount)
        intent = created_path(target)
        record_bytes = INSTALL.encode_receipt(created_record(
            target, old_mount, old_image, previous_pin_sha, architecture, archive, proof[2]))
        require(len(record_bytes) <= 1024)
        INSTALL.save_private(intent, record_bytes)
        print(f"upgrade_created_receipt_saved file={intent.name} container={target}", flush=True)
        frozen = PIN.snapshot(intent)
        require(frozen is not None and frozen[1] == record_bytes)
        with lock_created(intent, frozen):
            require(PIN.snapshot(receipt_path(target)) is None and selected(fixed) == target
                    and inspect(target, image, "created")[1] == old_mount)
            require_exclusive(target, old_mount)
            require_same_pin()
            require(PIN.snapshot(intent) == frozen)
            require(BACKUP.fingerprint(archive.lstat()) == BACKUP.fingerprint(metadata))
            call(fixed + ["start", "happy"], timeout=60)
            finish(target, fixed, override)


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=PREVIEW_SCOPE, allow_abbrev=False)
    parser.add_argument("--project", help="existing Compose project; initial preview/apply can discover it from the full source container ID")
    parser.add_argument("--port", type=int, help="original port; inferred with project discovery, otherwise defaults to 16666")
    parser.add_argument("--source-container", required=True)
    parser.add_argument("--image", required=True, help="full local sha256 image ID, not a tag")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="stop and back up the selected container, then recreate")
    mode.add_argument("--resume-created", metavar="TARGET_CONTAINER",
                      help="start only the previously receipted replacement still in created state")
    mode.add_argument("--finalize-running", metavar="TARGET_CONTAINER",
                      help="record the exact healthy replacement without starting or restarting it")
    parser.add_argument("--expect-started-at", help="exact Docker StartedAt, required for --finalize-running")
    mode.add_argument("--check-owner-login", metavar="TARGET_CONTAINER",
                      help="verify the original administrator in the exact receipted upgraded container")
    parser.add_argument("--expect-tcp-rule", type=Path,
                        help="with --check-owner-login, verify one independently recorded private TCP rule")
    parser.add_argument("--restart-source-on-backup-refusal", action="store_true",
                        help="with --apply, resume only the unchanged original container if archive validation refuses replacement")
    args = parser.parse_args()
    try:
        project, port, socket = args.project, args.port, None
        if project is None:
            require(args.resume_created is None and args.finalize_running is None and args.check_owner_login is None)
            require(re.fullmatch(IMAGE, args.image))
            project, actual_port, socket = discover_existing_project(args.source_container)
            require(port is None or port == actual_port)
            port = actual_port
        elif port is None:
            port = 16666
        upgrade(ROOT, project, port, args.source_container, args.image, apply=args.apply, docker_host=socket,
                restart_source_on_backup_refusal=args.restart_source_on_backup_refusal,
                check_owner_login=args.check_owner_login, expect_tcp_rule=args.expect_tcp_rule,
                resume_created=args.resume_created, finalize_running=args.finalize_running,
                expect_started_at=args.expect_started_at)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, EOFError, KeyboardInterrupt,
            INSTALL.getpass.GetPassWarning, subprocess.SubprocessError):
        print("upgrade_refused_or_unverified; inspect actual container before retrying", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
