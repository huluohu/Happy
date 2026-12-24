#!/usr/bin/env python3
"""Preview a fresh split-storage install; --apply pulls one approved Docker Hub index, imports the private inputs and starts in setup mode."""
import argparse
import hashlib
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import re
import runpy
import socket
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
fresh = runpy.run_path(str(ROOT / "docker/check-fresh-storage.py"))
storage = fresh["storage"]
ca = runpy.run_path(str(ROOT / "docker/initial-ca-receipt.py"))
render = runpy.run_path(str(ROOT / "scripts/pin-docker-native.py"))["fresh_storage"]
need = storage["need"]
FIELDS = ('[{{json .Id}},{{json .RepoDigests}},{{json .Config.User}},{{json .Os}},'
          '{{json .Architecture}},{{json .Config.Entrypoint}},'
          '{{json (index .Config.Labels "org.opencontainers.image.source")}},'
          '{{json (index .Config.Labels "org.opencontainers.image.version")}},'
          '{{json (index .Config.Labels "org.opencontainers.image.revision")}}]')
# The optional OCI target descriptor is absent on classic Engine stores.
INSTALL_FIELDS = FIELDS[:-1] + ',{{json (index . "Descriptor")}}]'
EMPTY = r"""
set -eu
root=/var/lib/happy-storage
test "$(stat -c %u:%g:%a "$root")" = 10001:10001:700
test "$(stat -c %d:%i "$root")" = "$1"
entries=$(LC_ALL=C ls -1Ab "$root")
test -z "$entries"
shift
"""
POLICY = r"""
set -eu
umask 077
tmp=$(mktemp /var/lib/happy/.initial-policy.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT
head -c 4194305 > "$tmp"
actual=$(sha256sum < "$tmp")
test "${actual%% *}" = "$1"
ln -T -- "$tmp" /var/lib/happy/password-policy.json
"""

POLICY_CHECK = r"""
set -eu
umask 077
scratch=$(mktemp -d /tmp/happy-policy.XXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
file="$scratch/password-policy.json"
head -c 4194305 > "$file"
actual=$(sha256sum < "$file")
test "${actual%% *}" = "$1"
/usr/local/bin/happy password-policy-check --file "$file"
"""


TLS_CHECK = r"""
set -eu
set +x
umask 077
scratch=$(mktemp -d /tmp/happy-tls.XXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
bundle="$scratch/management-tls.json"
ca="$scratch/management-ca.pem"
# Read exactly the framed sizes without buffering bytes of the following file.
dd iflag=fullblock bs="$1" count=1 status=none > "$bundle"
dd iflag=fullblock bs="$2" count=1 status=none > "$ca"
test "$(head -c 1 | wc -c)" -eq 0
bundle_sha=$(sha256sum < "$bundle")
ca_sha=$(sha256sum < "$ca")
test "${bundle_sha%% *}" = "$3"
test "${ca_sha%% *}" = "$4"
/usr/local/bin/happy management-tls-check --listen=localhost:16666 --data="$scratch"
"""


def selection(image, arch, project, media):
    repository = image.removeprefix("docker.io/").partition("@")[0]
    # Match the registry path component accepted by the release publisher.
    need(len(repository) <= 255 and re.fullmatch(
         r"docker\.io/[a-z0-9]+(?:[-_][a-z0-9]+)*/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*@sha256:[0-9a-f]{64}", image)
         and arch in ("amd64", "arm64") and storage["PROJECT"].fullmatch(project), "invalid_selection")
    need(media.startswith("/") and not media.startswith("//") and media not in ("/", "/dev/null")
         and os.path.normpath(media) == media and not any(c in media for c in ',":\n\r\0'), "invalid_directory")
    return (["compose", "-p", project, "-f", str(ROOT / "docker-compose.yml")],
            dict(COMPOSE_DISABLE_ENV_FILE="1", HAPPY_STORAGE_DIR=media,
                 HAPPY_HUB_REPOSITORY=image.split("@", 1)[0], HAPPY_HUB_INDEX=image.rsplit(":", 1)[1],
                 HAPPY_HUB_ARCH=arch))


class HostMediaUnreadable(PermissionError):
    pass


class InitialPasswordPolicyUnavailable(ValueError):
    pass


class InitialManagementTLSUnavailable(ValueError):
    pass


class ManagementSubnetOccupied(ValueError):
    pass


def check_management_subnet(call, expected):
    # Diagnose known conflicts only. Engine still arbitrates allocations
    # (including a network created after this read) at Compose execution.
    try:
        ids = call("network", "ls", "--quiet", "--no-trunc", "--filter", "scope=local").splitlines()
        if not 0 < len(ids) <= 256 or any(not re.fullmatch(rb"[0-9a-f]{64}", item) for item in ids):
            return
        subnet = expected["networks"]["happy_storage_management"]["ipam"]["config"][0]["subnet"]
        selected = IPv4Network(subnet)
        values = call("network", "inspect", "--format",
                      "[{{json .ConfigOnly}},{{json .IPAM.Driver}},{{json .IPAM.Config}}]",
                      *(item.decode("ascii") for item in ids)).splitlines()
    except (OSError, ValueError, subprocess.SubprocessError):
        return
    for value in values:
        try:
            config_only, driver, configs = json.loads(value)
        except (ValueError, TypeError):
            continue
        # A config-only template and custom address allocator do not prove
        # that the default local allocator has reserved this range.
        if config_only is not False or driver != "default" or not isinstance(configs, list):
            continue
        for block in configs:
            if not isinstance(block, dict) or not isinstance(block.get("Subnet"), str):
                continue
            try:
                assigned = IPv4Network(block["Subnet"])
            except ValueError:
                continue
            if assigned.overlaps(selected):
                raise ManagementSubnetOccupied("the Docker management subnet overlaps a local network")


def empty_media(media):
    try:
        expected = storage["host_identity"](media)
        fd = os.open(media, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            info = os.fstat(fd)
            with os.scandir(fd) as entries:
                need((info.st_dev, info.st_ino) == expected and next(entries, None) is None
                     and storage["host_identity"](media) == expected, "media_not_empty_or_changed")
        finally:
            os.close(fd)
    except PermissionError as exc:
        raise HostMediaUnreadable() from exc


class ManagementPortUnavailable(ValueError):
    pass


def check_management_port(port=16666):
    # Observe the same IPv4 loopback port as the rendered service. Do not
    # listen, connect to the current occupant, or keep a reservation.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))
    except OSError as error:
        raise ManagementPortUnavailable("local management port unavailable") from error


def verify_index(raw, digest):
    # Buildx --raw writes the original bytes; never trim even a trailing newline.
    need(0 < len(raw) <= 4 << 20 and "sha256:" + hashlib.sha256(raw).hexdigest() == digest,
         "index_digest_mismatch")
    index = storage["PAIR"].read_json(raw)
    need(index["schemaVersion"] == 2 and index["mediaType"] == "application/vnd.oci.image.index.v1+json"
         and len(index["manifests"]) == 2, "expected_two_platform_index")
    platforms = {}
    baseline_variants = {"amd64": ("", "v1"), "arm64": ("", "v8", "v8.0")}
    for row in index["manifests"]:
        platform = row["platform"]
        arch = platform["architecture"]
        need(row["mediaType"] == "application/vnd.oci.image.manifest.v1+json" and platform["os"] == "linux"
             and arch in ("amd64", "arm64") and storage["PAIR"].IMAGES.fullmatch(row["digest"])
             and type(row["size"]) is int and 0 < row["size"] <= 4 << 20, "unexpected_platform")
        # A valid digest can still select a variant unsupported by the
        # generic linux/amd64 and linux/arm64 installs. Match the release gate.
        need(platform.get("variant", "") in baseline_variants[arch]
             and platform.get("os.version", "") == ""
             and platform.get("os.features", []) == []
             and platform.get("features", []) == [], "unexpected_platform")
        platforms[arch] = row
    need(len({row["digest"] for row in platforms.values()}) == 2, "missing_platform")
    return platforms


def verify_child_manifest(raw, descriptor, index):
    need(len(raw) == descriptor["size"] and "sha256:" + hashlib.sha256(raw).hexdigest() == descriptor["digest"],
         "platform_manifest_digest_mismatch")
    manifest = storage["PAIR"].read_json(raw)
    config = manifest["config"]
    need(manifest["schemaVersion"] == 2 and manifest["mediaType"] == descriptor["mediaType"]
         and config["mediaType"] == "application/vnd.oci.image.config.v1+json"
         and storage["PAIR"].IMAGES.fullmatch(config["digest"])
         and config["digest"] not in (index, descriptor["digest"])
         and type(config["size"]) is int and 0 < config["size"] <= 4 << 20, "unexpected_platform_config")
    return config["digest"]


def loaded(raw, reference, arch, version):
    image, repos, user, system, actual, entry, source, tag, revision = storage["PAIR"].read_json(raw)
    need(storage["PAIR"].IMAGES.fullmatch(image) and isinstance(repos, list)
         and (reference in repos or reference.removeprefix("docker.io/") in repos)
         and (user, system, actual, entry) == ("10001:10001", "linux", arch, ["/usr/local/bin/happy"])
         and source == "https://github.com/huluohu/Happy" and tag == version
         and re.fullmatch("[0-9a-f]{40}", revision), "unexpected_image")
    return image


def loaded_for_install(raw, reference, arch, version, config, index_bytes):
    row = storage["PAIR"].read_json(raw)
    need(isinstance(row, list) and len(row) == 10, "unexpected_image")
    image = loaded(json.dumps(row[:-1], allow_nan=False).encode(), reference, arch, version)
    descriptor = row[-1]
    if descriptor is None:
        need(image == config, "pulled_image_config_not_approved")
    else:
        # Engine 28 containerd stores report the target index as Id and
        # derive OS/arch/config from the inspected platform. Our index has
        # exactly one Linux descriptor for that arch. Classic stores use
        # the config digest as Id. Do not rely on the image-list DISPLAY ID.
        index = reference.split("@", 1)[1]
        need(image == index and isinstance(descriptor, dict)
             and descriptor.get("digest") == index
             and descriptor.get("mediaType") == "application/vnd.oci.image.index.v1+json"
             and type(descriptor.get("size")) is int and descriptor["size"] == index_bytes
             and "platform" not in descriptor, "pulled_image_target_not_approved")
    return image


def private_file(path, limit):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
         and info.st_uid == os.geteuid() and 0 < info.st_size <= limit, "unsafe_private_file")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    need(len(raw) == info.st_size and os.path.samestat(info, after) and after.st_ctime_ns == info.st_ctime_ns
         and os.path.samestat(after, path.lstat()), "changed_private_file")
    return raw
class PreparedNotStarted(ManagementPortUnavailable):
    pass


def install(reference, arch, project, media, version, private, apply, execute=storage["run"], *,
            check_owner_status=False, check_library=False, resume_start=False):
    need(not check_library or check_owner_status, "library_check_requires_status")
    need(sum((apply, check_owner_status, resume_start)) <= 1
         and (private is not None or not (apply or check_owner_status or resume_start)), "invalid_install_action")
    compose, settings = selection(reference, arch, project, media)
    need(re.fullmatch(r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", version)
         and len(version) <= 11 and version != "v0.0.0", "invalid_version")
    need({"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"}.isdisjoint(os.environ), "context_override")
    docker, env = storage["docker_connection"](execute)
    env = {k: v for k, v in env.items() if not k.startswith(('BUILDX_', 'BUILDKIT_'))}
    env.update(settings)
    index = reference.split("@")[1]
    key = index[7:]
    approved_image = None

    def call(*args, timeout=15, **limits):
        return execute([*docker, *args], env, timeout, **limits)

    def fixed(cmd, options, timeout):
        if cmd[1] == "context":
            return execute(cmd, options, timeout)
        need(cmd[:3] == docker, "different_engine_endpoint")
        return execute(cmd, options, timeout)

    def guard(phase, session, image=None):
        result = fresh["verify"](project, phase, session, fixed,
                                 selection=(media, image or index, key), arch=arch if image else None)
        need(result.split()[0] == docker[-1], "different_engine_endpoint")
        return result

    def model():
        raw = call(*compose, "config", "--format", "json")
        render(raw, project, media, reference, arch)
        return storage["PAIR"].read_json(raw)

    def inspect():
        if approved_image is None:
            return loaded(call("image", "inspect", "--format", FIELDS, reference), reference, arch, version)
        return loaded_for_install(call("image", "inspect", "--format", INSTALL_FIELDS, reference),
                                  reference, arch, version, *approved_image)

    def verify_service(expected, phase, proof, image):
        need(model() == expected and inspect() == image, "service_changed")
        guard(phase, proof, image)

    def verify(phase, proof):
        verify_service(expected, phase, proof, image)

    def shell(phase, proof, script, *args, data=None):
        # Compose run does not universally accept --pull. Recheck the actual
        # service's pull_policy: never, absence of build and local ID before each run.
        verify(phase, proof)
        argv = [*docker, *compose, "run", "--rm", "--no-deps", "-T",
                "--entrypoint", "/bin/sh", "happy", "-c", script, "--", *args]
        return subprocess.run(argv, env=env, input=data if data is not None else b"",
                              capture_output=True, timeout=90, check=True).stdout.decode().strip()

    checker = (ROOT / "docker/inspect-initial-tls.sh").read_text()

    def receipt_path():
        need(not storage["overlap"](private, media) and not storage["overlap"](private, ROOT), "input_overlap")
        return private / (".happy-hub-initial-" + project + ".json")

    def selected(expected, phase, proof, image):
        # The one container of this project, once it is proven to be the selected service.
        verify_service(expected, phase, proof, image)
        ids = call(*compose, "ps", "--all", "--quiet", "happy").decode().splitlines()
        need(len(ids) == 1 and storage["PAIR"].IDS.fullmatch(ids[0]), "unexpected_project_container")
        return ids[0]

    def running_mode(expected, proof, image, tls, authority, stamp, media_id, *, app=None):
        # Health is not the account mode. Re-prove both roots and the imported
        # TLS inside the running container, then read its public account mode.
        cid = selected(expected, "next", proof, image)
        engine = proof.split()[1].rsplit(":", 1)[0]
        subnet = storage["flag_value"](expected["services"]["happy"]["command"], "-container-management-network")
        registrations = []

        def verify_roots_and_tls(roots):
            live_ref = storage["PAIR"].read_json(call("container", "inspect", "--format", "{{json .Config.Image}}", cid))
            need(live_ref in (reference, reference.removeprefix("docker.io/")), "live_reference_not_approved")
            observed_app, media_root = (":".join(map(str, root)) for root in roots)
            need(media_root == media_id and (app is None or observed_app == app), "installed_roots_changed")
            # The receipt's fingerprint binds both root identities and the original
            # TLS file metadata. Compare the app root from this same observation.
            script = 'set -eu\ntest "$(stat -c %d:%i /var/lib/happy)" = "$1"\nshift\n' + checker
            need(call("container", "exec", cid, "/bin/sh", "-c", script, "--",
                      observed_app, "verify-next", tls, authority, stamp, media_id) == b"", "initial_roots_not_confirmed")
            if check_library:
                registrations.append(storage["running_storage_registration"](call, cid))
                need(registrations[0] == registrations[-1], "library_registration_changed")

        installation = {
            "service": (engine, project, media, "16666", subnet),
            "verify_roots_and_tls": verify_roots_and_tls,
        }
        status = storage["check_owner_status"](cid, image, execute=fixed, installation=installation)
        need(selected(expected, "next", proof, image) == cid, "installation_changed")
        if check_library:
            need(len(registrations) == 2, "library_registration_not_repeated")
            return status["status"], registrations[0][1].hex()
        return status["status"], None

    def start(expected, proof, image, tls, authority, stamp, media_id, *, app=None):
        call(*compose, "up", "-d", "--wait", "--no-recreate", "--no-build", "--pull", "never", "happy", timeout=180)
        mode, _ = running_mode(expected, proof, image, tls, authority, stamp, media_id, app=app)
        # The first administrator is created in the browser on the address this
        # run announces, so an instance started here can only be waiting for them.
        need(mode == "owner_enrollment_required", "setup_mode_not_confirmed")
        print("The service is running and waiting for its first administrator. Open https://localhost:16666 in a "
              "browser on this machine and create the account; the file directory becomes that administrator's "
              "folder library. Sign-in is not tested.")

    if check_owner_status or resume_start:
        receipt = receipt_path()
        tls, authority = ca["inputs"](receipt, False).split()
        image = inspect()
        original_receipt = ca["snapshot"](receipt)
        need(original_receipt is not None, "initial_receipt_missing")
        proof, stamp = ca["receipt"]("read", receipt, "", "", project, image, key, media, tls, authority).rsplit(" ", 1)
        media_id = proof.split()[2].split(":", 1)[1]
        expected = model()
        if check_owner_status:
            mode, registration = running_mode(expected, proof, image, tls, authority, stamp, media_id)
            need(mode != "owner_recovery_required", "owner_not_confirmed")
            need(ca["snapshot"](receipt) == original_receipt
                 and ca["inputs"](receipt, False) == tls + " " + authority, "initial_receipt_changed")
            if check_library:
                print("Original two roots and library registration only: sha256:" + registration
                      + " (library contents not tested).")
            if mode == "owner_enrollment_required":
                print("The service is running and waiting for its first administrator. Open https://localhost:16666 "
                      "in a browser on this machine to create the account.")
            else:
                print("Local account mode confirmed. Sign in at https://localhost:16666 (login not tested).")
            return
        # --resume-start: the original volume with exactly the imported inputs, and
        # nothing started for this project yet. No import, pull or setup is repeated.
        policy = private_file(private / "password-policy.json", 4 << 20)
        verify_policy = 'actual=$(sha256sum < /var/lib/happy/password-policy.json)\ntest "${actual%% *}" = ' + hashlib.sha256(policy).hexdigest()
        shell("reconcile", proof, "set -eu\n" + verify_policy + "\n" + checker, "verify-next", tls, authority, stamp, media_id)
        try:
            check_management_port()
        except ManagementPortUnavailable:
            raise PreparedNotStarted("management port unavailable") from None
        start(expected, proof, image, tls, authority, stamp, media_id)
        return

    # No credentials, image pull, temporary container or volume during planning.
    plan = guard("probe", "")
    def unused():
        empty_media(media)
        label = "label=com.docker.compose.project=" + project
        need(not call("network", "ls", "--quiet", "--filter", "name=^" + project + "_happy_storage_management$")
             and not call("network", "ls", "--quiet", "--filter", label)
             and not call("volume", "ls", "--quiet", "--filter", label), "existing_project_resources")

    unused()
    expected = model()
    check_management_subnet(call, expected)
    check_management_port()
    if not apply:
        print("Fresh project, split configuration and local management port checked; no image pulled or files imported.")
        return

    receipt = receipt_path()
    tls, authority = ca["inputs"](receipt, True).split()
    policy = private_file(private / "password-policy.json", 4 << 20)
    policy_sha = hashlib.sha256(policy).hexdigest()
    receiver = (ROOT / "docker/receive-private-file.sh").read_text()
    need(guard("probe", "") == plan, "plan_changed")
    def inspect_manifest(ref):
        return call("buildx", "--builder", "default", "imagetools", "inspect", "--raw", ref, timeout=120)

    raw_index = inspect_manifest(reference)
    descriptor = verify_index(raw_index, index)[arch]
    child = reference.split("@", 1)[0] + "@" + descriptor["digest"]
    approved_image = (verify_child_manifest(inspect_manifest(child), descriptor, index), len(raw_index))
    unused()
    need(guard("probe", "") == plan, "plan_changed")
    check_management_port()
    call("image", "pull", "--platform", "linux/" + arch, reference, timeout=900)
    need(guard("probe", "") == plan, "plan_changed")

    image = inspect()
    session = guard("probe", "", image)
    need(guard("probe", "") == plan, "plan_changed")
    media_id = session.split()[-1].split(":", 1)[1]
    # Refuse an occupied file directory before Compose can create any application volume.
    call("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
         "--security-opt", "no-new-privileges:true", "--user", "10001:10001", "--platform", "linux/" + arch,
         "--mount", "type=bind,src=" + media + ",dst=/var/lib/happy-storage,readonly",
         "--entrypoint", "/bin/sh", reference, "-c", EMPTY, "--", media_id)

    def material(name, limit, digest):
        raw = private_file(private / name, limit)
        need(hashlib.sha256(raw).hexdigest() == digest, "input_changed")
        return raw

    def disposable_check(script, arguments, payload):
        subprocess.run([*docker, "run", "--rm", "-i", "--pull", "never", "--network", "none", "--read-only",
                        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--no-healthcheck",
                        "--user", "10001:10001", "--platform", "linux/" + arch, "--log-driver", "none",
                        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=8m,mode=1777",
                        "--entrypoint", "/bin/sh", reference, "-c", script, "--", *arguments],
                       input=payload, env=env, capture_output=True, timeout=60, check=True)

    # Validate the exact material against checks in the selected image before
    # creating a persistent project volume or receipt. No app/file mounts.
    try:
        disposable_check(POLICY_CHECK, [policy_sha], policy)
    except (OSError, subprocess.SubprocessError):
        raise InitialPasswordPolicyUnavailable("initial_password_policy_unavailable") from None

    try:
        bundle = material("management-tls.json", 98304, tls)
        ca_pem = material("management-ca.pem", 1 << 20, authority)
        disposable_check(TLS_CHECK, [str(len(bundle)), str(len(ca_pem)), tls, authority], bundle + ca_pem)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise InitialManagementTLSUnavailable("initial_management_tls_unavailable") from None

    check_management_subnet(call, expected)

    unused()
    app = shell("first", session, EMPTY + checker + "\n" + receiver, media_id, "management-tls.json",
                tls, "", "", media_id, data=material("management-tls.json", 98304, tls))
    need(re.fullmatch("[0-9]+:[0-9]+", app) and app != media_id, "app_volume_identity")
    proof = guard("record", session, image)
    state = shell("reconcile", proof, checker, "inspect", tls, authority, app, media_id)
    need(re.fullmatch("missing [a-f0-9]{64}", state), "tls_not_confirmed")
    stamp = state.split()[1]
    ca["receipt"]("save", receipt, proof, stamp, project, image, key, media, tls, authority)
    roots = (tls, authority, stamp, media_id)
    shell("reconcile", proof, checker + "\n" + receiver, "complete", *roots,
          data=material("management-ca.pem", 1 << 20, authority))
    need(shell("reconcile", proof, checker, "inspect", tls, authority, "", media_id) == "present " + stamp,
         "ca_not_confirmed")
    shell("reconcile", proof, checker, "verify-policy", *roots)
    shell("reconcile", proof, POLICY, policy_sha, data=policy)
    verify_policy = 'actual=$(sha256sum < /var/lib/happy/password-policy.json)\ntest "${actual%% *}" = ' + policy_sha
    # The application volume holds exactly the certificate, the CA and the policy.
    shell("reconcile", proof, "set -eu\n" + verify_policy + "\n" + checker, "verify-next", *roots)
    verify("reconcile", proof)
    try:
        check_management_port()
    except ManagementPortUnavailable:
        raise PreparedNotStarted("management port unavailable") from None
    start(expected, proof, image, *roots, app=app)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("image", "arch", "project", "storage-dir", "version"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--private-dir", type=Path, help="0700 directory; required for apply, start or status")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--apply", action="store_true")
    actions.add_argument("--resume-start", action="store_true",
                         help="start an imported installation whose service is not running; never imports, pulls or sets up")
    actions.add_argument("--check-owner-status", action="store_true",
                         help="only recheck the original running installation and private receipt; never starts or sets up")
    parser.add_argument("--check-library-registration", action="store_true",
                        help="With --check-owner-status, report the folder library registration digest; no file access")
    args = parser.parse_args()
    if args.check_library_registration and not args.check_owner_status:
        parser.error("--check-library-registration requires --check-owner-status")
    if (args.apply or args.check_owner_status or args.resume_start) and args.private_dir is None:
        parser.error("apply, start or status requires --private-dir")
    try:
        install(args.image, args.arch, args.project, args.storage_dir, args.version, args.private_dir, args.apply,
                check_owner_status=args.check_owner_status, check_library=args.check_library_registration,
                resume_start=args.resume_start)
    except PreparedNotStarted:
        sys.exit("The application volume and the file directory are imported, but the management port is unavailable. "
                 "The service was not started. Retain both roots and the install receipt. After freeing the port, use "
                 "--resume-start with the same installation arguments; do not rerun --apply or delete either root.")
    except ManagementSubnetOccupied:
        sys.exit("An existing local Docker network overlaps this installation's management subnet. "
                 "Choose a Docker host with a free subnet or resolve the conflict with its network owner. "
                 "No Happy application volume or install receipt was created.")
    except InitialManagementTLSUnavailable:
        sys.exit("Cannot validate management-tls.json with management-ca.pem for https://localhost:16666. "
                 "No Happy application volume or install receipt was created. Check the certificate and CA before retrying installation.")
    except InitialPasswordPolicyUnavailable:
        sys.exit("Cannot validate password-policy.json with the selected image. No Happy application volume "
                 "or install receipt was created. Check the policy before retrying installation.")
    except HostMediaUnreadable:
        sys.exit("Cannot read the file directory on the host. Docker access alone is not enough. "
                 "Use an authorized local account that can inspect the directory and its own private inputs. "
                 "Keep the directory at 10001:10001 and 0700. If the import has already started, "
                 "keep the existing volumes and receipts; do not import again.")
    except ManagementPortUnavailable:
        sys.exit("Local management port 127.0.0.1:16666 is unavailable. Free the port before starting "
                 "a fresh installation. Keep any existing volumes and original receipt.")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, subprocess.SubprocessError):
        sys.exit("Setup was not confirmed. The service may be running or waiting for its first administrator. "
                 "Verify the approved image, local Engine, project and both directories, then use --check-owner-status. "
                 "Do not rerun --apply or remove existing volumes after a partial import.")


if __name__ == "__main__":
    main()
