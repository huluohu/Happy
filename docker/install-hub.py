#!/usr/bin/env python3
"""Preview a fresh split-storage install; --apply pulls one approved Docker Hub index and enrolls the first owner."""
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
import time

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


PRESTART_OBSERVE = r"""
set -eu
set +x
cd /var/lib/happy
observe() {
    for name in state.json state.json.identity-required password-policy.json; do
        [ ! -L "$name" ] && [ -f "$name" ] &&
            [ "$(stat -c %u:%g:%a:%h "$name")" = 10001:10001:600:1 ] || exit 1
    done
    [ "$(stat -c %s state.json)" -le 16777216 ] &&
        [ "$(stat -c %s password-policy.json)" -le 4194304 ] || exit 1
    sha256sum -- state.json state.json.identity-required password-policy.json
}
before=$(observe) || exit 1
report=$(/usr/local/bin/happy --native-restart-inspect-v2) || exit 1
after=$(observe) || exit 1
[ "$before" = "$after" ] || exit 1
printf '%s\n%s\n' "$before" "$report"
"""


def prestart_evidence(raw, policy_sha):
    need(0 < len(raw) <= 16384, "missing_prestart_evidence")
    lines = raw.splitlines()
    need(len(lines) == 4, "unexpected_prestart_evidence")
    digests = []
    for line, name in zip(lines, ("state.json", "state.json.identity-required", "password-policy.json")):
        digest = line.removesuffix("  " + name)
        need(re.fullmatch("[a-f0-9]{64}", digest) and line == digest + "  " + name,
             "invalid_prestart_digest")
        digests.append(digest)
    need(digests[1] == hashlib.sha256(b"happy-identity-required-v1\n").hexdigest() and digests[2] == policy_sha,
         "prestart_policy_or_owner_marker_changed")
    report = storage["PAIR"].read_json(lines[3])
    observed = report["result"]["inspection"]
    state = observed["source"]
    need(report["profile"] == "happy-native-restart-v2" and re.fullmatch("[a-f0-9]{40}", report["sourceCommit"])
         and observed["mode"] == "read-only" and observed["enrolledFence"] is True
         and observed["pendingJournal"] is False and observed["grantIssued"] is False
         and observed["applyAvailable"] is False and state == observed["candidate"]
         and state["format"] == "enrolled" and state["services"] == state["enabledServices"] == state["unresolvedJobs"] == 0,
         "not_closed_first_enrollment")
    return report["sourceCommit"], digests[0]


def save_prestart(path, initial, saved, evidence):
    # A separate exclusive no-overwrite record. Its mere presence or an
    # interrupted write is not authority to start; exact durable readback is.
    ca["private_parent"](path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.parent, flags)
    try:
        opened = os.fstat(directory)
        def check():
            ca["private_parent"](path)
            need(os.path.samestat(opened, path.parent.lstat()) and os.fstat(directory).st_uid == os.geteuid()
                 and stat.S_IMODE(os.fstat(directory).st_mode) == 0o700
                 and ca["snapshot"](initial, directory=directory) == saved,
                 "prestart_receipt_parent_or_initial_changed")
        check()
        data = storage["record_bytes"](evidence)
        need(0 < len(data) <= 1024, "prestart_record_too_large")
        fd = os.open(path.name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.fsync(directory)
        snapshot = ca["snapshot"](path, directory=directory)
        need(snapshot is not None and snapshot[1] == data, "prestart_record_unconfirmed")
        check()
        return snapshot
    finally:
        os.close(directory)


class ManagementPortUnavailable(ValueError):
    pass

class EnrolledManagementPortUnavailable(ManagementPortUnavailable):
    pass


class ResumePriorOperation(ValueError):
    pass


class ResumeEnrollmentEvidence(ValueError):
    pass


class ResumeForeignMount(ValueError):
    pass


class ResumePostCreatePort(ValueError):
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


def install(reference, arch, project, media, version, private, apply, execute=storage["run"], *,
            check_owner_status=False, check_library=False, resume_first_start=False, prepare_first_start_resume=False,
            check_first_start_record=False):
    need(not check_library or check_owner_status, "library_check_requires_status")
    active = sum((apply, check_owner_status, resume_first_start, check_first_start_record))
    need(active <= 1 and (private is not None or not active)
         and (not prepare_first_start_resume or apply), "invalid_install_action")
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

    def confirm_owner(expected, proof, image, checker, tls, authority, stamp, media_id, *, initial_app=None,
                      required_container=None):
        # Health is not enrollment. Verify only the selected running service.
        def selected():
            verify_service(expected, "next", proof, image)
            ids = call(*compose, "ps", "--all", "--quiet", "happy").decode().splitlines()
            need(len(ids) == 1 and storage["PAIR"].IDS.fullmatch(ids[0])
                 and (required_container is None or ids[0] == required_container), "unexpected_project_container")
            return ids[0]

        cid = selected()
        engine = proof.split()[1].rsplit(":", 1)[0]
        subnet = storage["flag_value"](expected["services"]["happy"]["command"], "-container-management-network")

        registrations = []

        def verify_roots_and_tls(roots):
            live_ref = storage["PAIR"].read_json(call("container", "inspect", "--format", "{{json .Config.Image}}", cid))
            need(live_ref in (reference, reference.removeprefix("docker.io/")), "live_reference_not_approved")
            app, media_root = (":".join(map(str, root)) for root in roots)
            need(media_root == media_id and (initial_app is None or app == initial_app), "installed_roots_changed")
            # The receipt's fingerprint binds both root identities and the original
            # TLS file metadata. Compare the app root from this same observation.
            script = 'set -eu\ntest "$(stat -c %d:%i /var/lib/happy)" = "$1"\nshift\n' + checker
            need(call("container", "exec", cid, "/bin/sh", "-c", script, "--", app,
                      "verify-next", tls, authority, stamp, media_id) == b"", "initial_roots_not_confirmed")
            if check_library:
                registrations.append(storage["running_storage_registration"](call, cid))
                need(registrations[0] == registrations[-1], "library_registration_changed")

        installation = {
            "service": (engine, project, media, "16666", subnet),
            "verify_roots_and_tls": verify_roots_and_tls,
        }
        status = storage["check_owner_status"](cid, image, execute=fixed, installation=installation)
        need(status["status"] == "owner_enrolled_login_not_checked" and selected() == cid, "owner_not_confirmed")
        if check_library:
            need(len(registrations) == 2, "library_registration_not_repeated")
            return registrations[0][1].hex()

    def receipt_path():
        need(not storage["overlap"](private, media) and not storage["overlap"](private, ROOT), "input_overlap")
        return private / (".happy-hub-initial-" + project + ".json")

    def network_for(expected):
        name = project + "_happy_storage_management"
        network = storage["singular"](call("network", "inspect", name))
        label = network["Labels"]
        subnet = storage["flag_value"](expected["services"]["happy"]["command"], "-container-management-network")
        need(storage["PAIR"].IDS.fullmatch(network["Id"]) and network["Name"] == name
             and network["Driver"] == "bridge" and network["Scope"] == "local"
             and label["com.docker.compose.project"] == project
             and label["com.docker.compose.network"] == "happy_storage_management"
             and [row["Subnet"] for row in network["IPAM"]["Config"]] == [subnet],
             "prestart_network_unconfirmed")
        return network["Id"]

    def frozen_model_bytes(expected):
        # Compose interprets $ in stdin config, including strings already
        # resolved from the trusted original environment. Quote it literally.
        def escape(value):
            if isinstance(value, str):
                return value.replace("$", "$$")
            if isinstance(value, list):
                return [escape(item) for item in value]
            if isinstance(value, dict):
                return {key: escape(item) for key, item in value.items()}
            return value
        payload = storage["record_bytes"](escape(expected))
        need(0 < len(payload) <= 1 << 20, "prestart_compose_model_too_large")
        return payload

    if resume_first_start or check_first_start_record:
        receipt = receipt_path()
        prestart = private / (".happy-hub-prestart-" + project + ".json")
        starting = private / (".happy-hub-starting-" + project + ".json")
        creating = private / (".happy-hub-creating-" + project + ".json")
        created = private / (".happy-hub-created-" + project + ".json")
        # Validate directory before reading either receipt. Every opened
        # private artifact stays relative to the same proved directory FD.
        ca["private_parent"](receipt)
        info = private.lstat()
        directory = os.open(private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            metadata = os.fstat(directory)
            need(os.path.samestat(info, metadata) and metadata.st_uid == os.geteuid()
                 and stat.S_IMODE(metadata.st_mode) == 0o700, "prestart_private_directory_changed")

            def same_private():
                ca["private_parent"](receipt)
                now = private.lstat()
                need(os.path.samestat(metadata, now) and now.st_uid == os.geteuid()
                     and stat.S_IMODE(now.st_mode) == 0o700, "prestart_private_directory_changed")

            def record(path):
                same_private()
                value = ca["snapshot"](path, directory=directory)
                same_private()
                return value

            if not check_first_start_record:
                if record(starting) is not None:
                    raise ResumePriorOperation("first_start_may_already_have_dispatched")
                if record(creating) is not None or record(created) is not None:
                    raise ResumePriorOperation("first_create_may_already_have_dispatched")
            stage = record(prestart)
            initial = record(receipt)
            if stage is None or initial is None:
                raise ResumeEnrollmentEvidence("closed_prestart_receipt_required")
            selected = storage["PAIR"].read_json(stage[1])
            keys = ("version", "phase", "project", "image", "referenceSHA256", "architecture", "release",
                    "sourceCommit", "initialSHA256", "composeSHA256", "appIdentity", "storageIdentity",
                    "policySHA256", "stateSHA256", "networkId")
            if not (set(selected) == set(keys) and type(selected["version"]) is int and selected["version"] == 1
                 and selected["phase"] == "owner_enrolled_before_first_start"
                 and (selected["project"], selected["referenceSHA256"], selected["architecture"], selected["release"])
                     == (project, hashlib.sha256(reference.encode("ascii")).hexdigest(), arch, version)
                 and storage["PAIR"].IMAGES.fullmatch(selected["image"])
                 and re.fullmatch("[a-f0-9]{40}", selected["sourceCommit"])
                 and all(storage["PAIR"].IDS.fullmatch(selected[name]) for name in
                         ("initialSHA256", "composeSHA256", "policySHA256", "stateSHA256", "networkId"))
                 and all(re.fullmatch(r"[0-9]{1,20}:[1-9][0-9]{0,19}", selected[name])
                         for name in ("appIdentity", "storageIdentity"))
                 and selected["appIdentity"] != selected["storageIdentity"]
                 and selected["initialSHA256"] == hashlib.sha256(initial[1]).hexdigest()
                 and stage[1] == storage["record_bytes"](selected)):
                raise ResumeEnrollmentEvidence("closed_prestart_receipt_mismatch")
            image, app, media_id = (selected[name] for name in ("image", "appIdentity", "storageIdentity"))
            same_private()
            private_inputs = ca["inputs"](receipt, False, directory=directory)
            tls, authority = private_inputs.split()
            proof, stamp = ca["receipt"]("read", receipt, "", "", project, image, key, media, tls, authority,
                                         directory=directory).rsplit(" ", 1)
            need(proof.split()[2] == project + ":" + media_id, "prestart_media_not_original")
            checker = (ROOT / "docker/inspect-initial-tls.sh").read_text()
            expected = model()
            need(hashlib.sha256(storage["record_bytes"](expected)).hexdigest() == selected["composeSHA256"],
                 "prestart_compose_changed")
            payload = frozen_model_bytes(expected)
            exact_compose = [*docker, "compose", "--project-directory", str(ROOT), "-p", project, "-f", "-"]

            def frozen_compose(*op, timeout=15):
                return subprocess.run([*exact_compose, *op], env=env, input=payload,
                                      capture_output=True, timeout=timeout, check=True).stdout

            def no_foreign_persistent_mounts(selected_id):
                raw = call("container", "ls", "-aq", "--no-trunc")
                need(len(raw) <= 256 * 65, "first_start_foreign_mounts_unverifiable")
                ids = raw.decode("ascii").splitlines()
                need(len(ids) <= 256 and len(set(ids)) == len(ids)
                     and all(storage["PAIR"].IDS.fullmatch(cid) for cid in ids),
                     "first_start_foreign_mounts_unverifiable")
                if selected_id is not None:
                    need(selected_id in ids, "first_created_container_disappeared")
                    ids.remove(selected_id)
                if not ids:
                    return
                template = '[{{json .Id}},{{json .Mounts}}]'
                rows = call("container", "inspect", "--format", template, *ids)
                need(len(rows) <= 1 << 20, "first_start_foreign_mounts_unverifiable")
                lines = rows.splitlines()
                need(len(lines) == len(ids), "first_start_foreign_mounts_unverifiable")
                for cid, line in zip(ids, lines):
                    observed, mounts = storage["PAIR"].read_json(line)
                    need(observed == cid and type(mounts) is list, "first_start_foreign_persistent_mount")
                    if any(m["Type"] in ("bind", "volume", "cluster") for m in mounts):
                        raise ResumeForeignMount("first_start_foreign_persistent_mount")
                    need(all(m["Type"] == "tmpfs" and m["Source"] == "" for m in mounts),
                         "first_start_foreign_persistent_mount")

            def checkpoint(intent=None, *, create_intent=None, created_record=None, selected_id=None):
                need(record(prestart) == stage and record(receipt) == initial and record(starting) == intent
                     and record(creating) == create_intent and record(created) == created_record
                     and ca["inputs"](receipt, False, directory=directory) == private_inputs,
                     "closed_prestart_receipt_changed")
                same_private()
                # Do not assume a host bind alias is distinct just because
                # its inspected source has a different spelling.
                no_foreign_persistent_mounts(selected_id)
                verify_service(expected, "reconcile" if selected_id is None else "next", proof, image)
                row = call("image", "inspect", "--format", FIELDS, reference)
                need(loaded(row, reference, arch, version) == image
                     and storage["PAIR"].read_json(row)[-1] == selected["sourceCommit"]
                     and network_for(expected) == selected["networkId"], "prestart_runtime_changed")

            volume = project + "_happy_data"
            def volume_path():
                # Bind the already-existing storage directory, never name it
                # as a volume source (which could allocate a replacement).
                info = storage["singular"](call("volume", "inspect", volume))
                path = info["Mountpoint"]
                need(info["Name"] == volume and info["Driver"] == info["Scope"] == "local"
                     and info["Options"] in (None, {}) and os.path.isabs(path)
                     and os.path.normpath(path) == path and path.endswith("/volumes/" + volume + "/_data")
                     and not any(c in path for c in ',":\n\r\0')
                     and info["Labels"]["com.docker.compose.project"] == project
                     and info["Labels"]["com.docker.compose.volume"] == "happy_data"
                     and info["CreatedAt"] == proof.split()[3], "prestart_volume_path_changed")
                return path

            def projection():
                roundtrip = frozen_compose("config", "--format", "json")
                render(roundtrip, project, media, reference, arch)
                need(storage["PAIR"].read_json(roundtrip) == expected, "prestart_compose_stdin_differs")

            def service_hash():
                result = frozen_compose("config", "--hash", "happy").decode("ascii").split()
                need(len(result) == 2 and result[0] == "happy"
                     and storage["PAIR"].IDS.fullmatch(result[1]), "compose_service_hash_unconfirmed")
                return result

            def selected_project():
                service_ids = frozen_compose("ps", "--all", "--no-trunc", "--quiet", "happy").decode("ascii").splitlines()
                project_ids = call("ps", "--all", "--quiet", "--no-trunc", "--filter",
                                   "label=com.docker.compose.project=" + project).decode("ascii").splitlines()
                need(service_ids == project_ids and len(service_ids) == 1
                     and storage["PAIR"].IDS.fullmatch(service_ids[0]), "first_created_project_not_unique")
                return service_ids[0]

            def inspect_created_or_running(status):
                need(selected_project() == cid, "first_created_container_changed")
                obj = storage["singular"](call("container", "inspect", cid))
                name, _, _, app_mount, file_mount = storage["topology"](obj, cid, status, require_healthy=False)
                cfg, host = obj["Config"], obj["HostConfig"]
                service = expected["services"]["happy"]
                network_name = project + "_happy_storage_management"
                net = obj["NetworkSettings"]["Networks"]
                valid_network_ids = ("", selected["networkId"]) if status == "created" else (selected["networkId"],)
                raw_nets = call("network", "ls", "--no-trunc", "--filter", "name=" + network_name,
                                "--format", '[{{json .ID}},{{json .Name}}]')
                need(len(raw_nets) <= 65536, "created_networks_unverifiable")
                listed = [storage["PAIR"].read_json(row) for row in raw_nets.splitlines()]
                need([row for row in listed if row[1] == network_name] == [[selected["networkId"], network_name]]
                     and name == project and obj["Image"] == image
                     and cfg["Image"] in (reference, reference.removeprefix("docker.io/"))
                     and cfg["Cmd"] == service["command"]
                     and cfg["Labels"]["com.docker.compose.config-hash"] == expected_hash[1]
                     and app_mount["Source"] == original_mountpoint and file_mount["Source"] == media
                     and volume_path() == original_mountpoint and list(net) == [network_name]
                     and net[network_name]["NetworkID"] in valid_network_ids
                     and host["NetworkMode"] == network_name
                     and host["CapDrop"] == ["ALL"] and not host.get("CapAdd")
                     and host["SecurityOpt"] in (["no-new-privileges:true"], ["no-new-privileges=true"])
                     and host["Init"] is True and host["Memory"] == int(service["mem_limit"])
                     and host["PidsLimit"] == service["pids_limit"], "created_target_not_reviewed")
                storage["engine_timestamp"](obj["Created"])
                if status == "created":
                    need(storage["recovery_pristine"](obj), "first_created_target_already_started")
                return obj

            if check_first_start_record:
                # Metadata only. No access to mounted contents or start authority.
                began, held, started = record(creating), record(created), record(starting)
                need(began is not None and held is not None, "first_creation_not_recorded")
                stage_hash = hashlib.sha256(stage[1]).hexdigest()
                creation = storage["PAIR"].read_json(held[1])
                cid = creation["container"]
                need(storage["PAIR"].IDS.fullmatch(cid), "first_record_container_invalid")
                created_at = storage["engine_timestamp"](creation["createdAt"])
                need(began[1] == storage["record_bytes"]({
                    "version": 1, "phase": "first_create_may_have_dispatched", "prestartSHA256": stage_hash,
                }), "first_create_intent_changed")
                projection()
                expected_hash = service_hash()
                need(held[1] == storage["record_bytes"]({
                    "version": 1, "phase": "exact_container_created_not_started", "container": cid,
                    "createdAt": creation["createdAt"], "image": image, "networkId": selected["networkId"],
                    "composeServiceHash": expected_hash[1], "createIntentSHA256": hashlib.sha256(began[1]).hexdigest(),
                    "initialSHA256": selected["initialSHA256"], "appIdentity": app, "storageIdentity": media_id,
                }), "first_created_record_changed")
                if started is not None:
                    need(started[1] == storage["record_bytes"]({
                        "version": 1, "phase": "first_start_may_have_dispatched", "container": cid,
                        "prestartSHA256": stage_hash, "createdSHA256": hashlib.sha256(held[1]).hexdigest(),
                    }), "first_start_intent_changed")
                original_mountpoint = volume_path()

                def check_record():
                    verify_service(expected, "next", proof, image)
                    row = call("image", "inspect", "--format", FIELDS, reference)
                    need(loaded(row, reference, arch, version) == image
                         and storage["PAIR"].read_json(row)[-1] == selected["sourceCommit"]
                         and network_for(expected) == selected["networkId"], "first_record_runtime_changed")
                    need(record(prestart) == stage and record(receipt) == initial and record(creating) == began
                         and record(created) == held and record(starting) == started
                         and ca["inputs"](receipt, False, directory=directory) == private_inputs,
                         "first_record_changed")
                    same_private()

                check_record()
                # Read one full-ID observation. Confirm it again around the
                # receipt and Engine checks, including selected project inventory.
                need(selected_project() == cid, "first_record_project_changed")
                initial_obj = storage["singular"](call("container", "inspect", cid))
                status = initial_obj["State"]["Status"]
                need(status == "created" or (status == "exited" and started is not None),
                     "first_record_not_confirmed_stopped")
                observed = inspect_created_or_running(status)
                need(observed == initial_obj and storage["engine_timestamp"](observed["Created"]) == created_at
                     and observed["Created"] == creation["createdAt"], "first_record_container_changed")
                check_record()
                need(inspect_created_or_running(status) == observed, "first_record_container_changed")
                check_record()
                return "journal_container_not_running"

            checkpoint(None)
            projection()
            original_mountpoint = volume_path()
            script = EMPTY + 'test "$(stat -c %d:%i /var/lib/happy)" = "$1"\nshift\n(\n' + checker + "\n) || exit 1\n" + PRESTART_OBSERVE
            def observe():
                need(volume_path() == original_mountpoint, "prestart_volume_path_changed")
                raw = call("run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--no-healthcheck",
                           "--user", "10001:10001", "--platform", "linux/" + arch,
                           "--mount", "type=bind,src=" + original_mountpoint + ",dst=/var/lib/happy,readonly",
                           "--mount", "type=bind,src=" + media + ",dst=/var/lib/happy-storage,readonly",
                           "--entrypoint", "/bin/sh", reference, "-c", script, "--",
                           media_id, app, "verify-next", tls, authority, stamp, media_id)
                need(prestart_evidence(raw.decode("ascii"), selected["policySHA256"])
                     == (selected["sourceCommit"], selected["stateSHA256"])
                     and volume_path() == original_mountpoint, "enrolled_prestart_state_changed")

            observe()
            checkpoint(None)
            try:
                check_management_port()
            except ManagementPortUnavailable:
                raise EnrolledManagementPortUnavailable("management port still unavailable") from None
            expected_hash = service_hash()
            # A create that may have reached Docker but did not return
            # success cannot authorize an identified CID later.
            create_intent = save_prestart(creating, receipt, initial, {
                "version": 1, "phase": "first_create_may_have_dispatched",
                "prestartSHA256": hashlib.sha256(stage[1]).hexdigest(),
            })
            checkpoint(create_intent=create_intent)
            frozen_compose("create", "--no-build", "--pull", "never", "--no-recreate", "happy", timeout=180)

            cid = selected_project()
            checkpoint(create_intent=create_intent, selected_id=cid)
            first = inspect_created_or_running("created")
            observe()
            checkpoint(create_intent=create_intent, selected_id=cid)
            need(inspect_created_or_running("created") == first, "first_created_target_changed")
            created_record = save_prestart(created, receipt, initial, {
                "version": 1, "phase": "exact_container_created_not_started", "container": cid,
                "createdAt": first["Created"], "image": image, "networkId": selected["networkId"],
                "composeServiceHash": expected_hash[1], "createIntentSHA256": hashlib.sha256(create_intent[1]).hexdigest(),
                "initialSHA256": selected["initialSHA256"], "appIdentity": app, "storageIdentity": media_id,
            })
            # A late port clash after create is not the no-create state.
            # Do not use the no-create retry advice or ever start another CID.
            try:
                check_management_port()
            except ManagementPortUnavailable:
                raise ResumePostCreatePort("management_port_changed_after_create") from None
            intent = save_prestart(starting, receipt, initial, {
                "version": 1, "phase": "first_start_may_have_dispatched", "container": cid,
                "prestartSHA256": hashlib.sha256(stage[1]).hexdigest(),
                "createdSHA256": hashlib.sha256(created_record[1]).hexdigest(),
            })
            checkpoint(intent, create_intent=create_intent, created_record=created_record, selected_id=cid)
            observe()
            checkpoint(intent, create_intent=create_intent, created_record=created_record, selected_id=cid)
            need(inspect_created_or_running("created") == first, "first_created_target_changed")
            call("container", "start", cid, timeout=60)

            deadline = time.monotonic() + 75
            while True:
                checkpoint(intent, create_intent=create_intent, created_record=created_record, selected_id=cid)
                running = inspect_created_or_running("running")
                need(running["Created"] == first["Created"] and running["RestartCount"] == 0,
                     "first_started_target_changed")
                healthy = running["State"]["Health"]["Status"]
                if healthy == "healthy":
                    break
                need(healthy == "starting" and time.monotonic() < deadline, "first_started_target_unhealthy")
                time.sleep(1)
            confirm_owner(expected, proof, image, checker, tls, authority, stamp, media_id,
                          initial_app=app, required_container=cid)
            checkpoint(intent, create_intent=create_intent, created_record=created_record, selected_id=cid)
            final = inspect_created_or_running("running")
            need(final["Created"] == first["Created"] and final["RestartCount"] == 0
                 and final["State"]["StartedAt"] == running["State"]["StartedAt"]
                 and final["State"]["Health"]["Status"] == "healthy", "first_started_target_changed")
        finally:
            os.close(directory)
        print("Local account mode confirmed. Sign in at https://localhost:16666 (login not tested).")
        return

    if check_owner_status:
        receipt = receipt_path()
        tls, authority = ca["inputs"](receipt, False).split()
        image = inspect()
        original_receipt = ca["snapshot"](receipt)
        need(original_receipt is not None, "initial_receipt_missing")

        def read_original():
            return ca["receipt"]("read", receipt, "", "", project, image, key, media, tls, authority)

        proof, stamp = read_original().rsplit(" ", 1)
        media_id = proof.split()[2].split(":", 1)[1]
        checker = (ROOT / "docker/inspect-initial-tls.sh").read_text()
        registration = confirm_owner(model(), proof, image, checker, tls, authority, stamp, media_id)
        need(ca["snapshot"](receipt) == original_receipt
             and ca["inputs"](receipt, False) == tls + " " + authority, "initial_receipt_changed")
        if check_library:
            print("Original two roots and library registration only: sha256:" + registration
                  + " (library contents not tested).")
        print("Local account mode confirmed. Sign in at https://localhost:16666 (login not tested).")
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

    need(sys.stdin.isatty() and sys.stdout.isatty(), "local_terminal_required")
    receipt = receipt_path()
    tls, authority = ca["inputs"](receipt, True).split()
    policy = private_file(private / "password-policy.json", 4 << 20)
    policy_sha = hashlib.sha256(policy).hexdigest()
    checker = (ROOT / "docker/inspect-initial-tls.sh").read_text()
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

    # Compose run does not universally accept --pull. Recheck the actual
    # service's pull_policy: never, absence of build and local ID before each run.
    def verify(phase, proof):
        verify_service(expected, phase, proof, image)

    def shell(phase, proof, script, *args, data=None):
        verify(phase, proof)
        argv = [*docker, *compose, "run", "--rm", "--no-deps", "-T",
                "--entrypoint", "/bin/sh", "happy", "-c", script, "--", *args]
        return subprocess.run(argv, env=env, input=data if data is not None else b"",
                              capture_output=True, timeout=90, check=True).stdout.decode().strip()

    unused()
    app = shell("first", session, EMPTY + checker + "\n" + receiver, media_id, "management-tls.json",
                tls, "", "", media_id, data=material("management-tls.json", 98304, tls))
    need(re.fullmatch("[0-9]+:[0-9]+", app) and app != media_id, "app_volume_identity")
    proof = guard("record", session, image)
    state = shell("reconcile", proof, checker, "inspect", tls, authority, app, media_id)
    need(re.fullmatch("missing [a-f0-9]{64}", state), "tls_not_confirmed")
    stamp = state.split()[1]
    ca["receipt"]("save", receipt, proof, stamp, project, image, key, media, tls, authority)
    initial = ca["snapshot"](receipt) if prepare_first_start_resume else None
    if prepare_first_start_resume:
        need(initial is not None, "initial_receipt_unconfirmed")
    roots = (tls, authority, stamp, media_id)
    shell("reconcile", proof, checker + "\n" + receiver, "complete", *roots,
          data=material("management-ca.pem", 1 << 20, authority))
    need(shell("reconcile", proof, checker, "inspect", tls, authority, "", media_id) == "present " + stamp,
         "ca_not_confirmed")
    shell("reconcile", proof, checker, "verify-policy", *roots)
    shell("reconcile", proof, POLICY, policy_sha, data=policy)
    verify_policy = 'actual=$(sha256sum < /var/lib/happy/password-policy.json)\ntest "${actual%% *}" = ' + policy_sha
    shell("reconcile", proof, "set -eu\n" + verify_policy + "\n" + checker, "verify-owner", *roots)
    verify("reconcile", proof)
    subprocess.run([*docker, *compose, "run", "--rm", "--no-deps", "-it", "happy",
                    "-data", storage["STATE"], "-identity-action", "initialize-interactive",
                    "-password-policy", storage["STATE"] + "/password-policy.json"], env=env, check=True)
    if not prepare_first_start_resume:
        # Keep the original supported startup invariant. No offline bundled
        # inspector, phase record, or resume-only Engine restrictions here.
        shell("reconcile", proof, checker, "verify-next", *roots)
        verify("reconcile", proof)
    else:
        closed = shell("reconcile", proof, "(\n" + checker + "\n) || exit 1\n" + PRESTART_OBSERVE,
                       "verify-next", *roots)
        source, state_sha = prestart_evidence(closed, policy_sha)
        local_meta = call("image", "inspect", "--format", FIELDS, reference)
        need(loaded(local_meta, reference, arch, version) == image
             and storage["PAIR"].read_json(local_meta)[-1] == source, "prestart_product_source_changed")
        verify("reconcile", proof)
        need(ca["inputs"](receipt, False) == tls + " " + authority, "prestart_tls_inputs_changed")
        prestart = private / (".happy-hub-prestart-" + project + ".json")
        closed_stage = save_prestart(prestart, receipt, initial, {
            "version": 1, "phase": "owner_enrolled_before_first_start", "project": project, "image": image,
            "referenceSHA256": hashlib.sha256(reference.encode("ascii")).hexdigest(),
            "architecture": arch, "release": version, "sourceCommit": source,
            "initialSHA256": hashlib.sha256(initial[1]).hexdigest(), "composeSHA256": hashlib.sha256(
                storage["record_bytes"](expected)).hexdigest(),
            "appIdentity": app, "storageIdentity": media_id, "policySHA256": policy_sha, "stateSHA256": state_sha,
            "networkId": network_for(expected),
        })
        verify("reconcile", proof)
        try:
            check_management_port()
        except ManagementPortUnavailable:
            raise EnrolledManagementPortUnavailable("management port changed after enrollment") from None
        need(ca["snapshot"](prestart) == closed_stage, "prestart_record_changed")
        save_prestart(private / (".happy-hub-starting-" + project + ".json"), receipt, initial, {
            "version": 1, "phase": "first_start_may_have_dispatched",
            "prestartSHA256": hashlib.sha256(closed_stage[1]).hexdigest(),
        })
        verify("reconcile", proof)
        need(ca["snapshot"](prestart) == closed_stage, "prestart_record_changed")
    call(*compose, "up", "-d", "--wait", "--no-recreate", "--no-build", "--pull", "never", "happy", timeout=180)

    confirm_owner(expected, proof, image, checker, *roots, initial_app=app)
    print("Local account mode confirmed. Sign in at https://localhost:16666 (login not tested).")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("image", "arch", "project", "storage-dir", "version"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--private-dir", type=Path, help="0700 directory; required for apply or status")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--apply", action="store_true")
    actions.add_argument("--resume-first-start", action="store_true",
                         help="only start a proven enrolled first install with no recorded start attempt")
    parser.add_argument("--prepare-first-start-resume", action="store_true",
                        help="with --apply, require evidence for a later start without repeating enrollment")
    actions.add_argument("--check-owner-status", action="store_true",
                         help="only recheck the original running installation and private receipt; never retry setup")
    actions.add_argument("--check-first-start-record", action="store_true",
                         help="inspect only the saved container and Docker metadata, never start or confirm owner")
    parser.add_argument("--check-library-registration", action="store_true",
                        help="With --check-owner-status, report the split file library registration digest; no file access")
    args = parser.parse_args()
    if args.prepare_first_start_resume and not args.apply:
        parser.error("--prepare-first-start-resume requires --apply")
    if args.check_library_registration and not args.check_owner_status:
        parser.error("--check-library-registration requires --check-owner-status")
    if (args.apply or args.check_owner_status or args.resume_first_start or args.check_first_start_record) and args.private_dir is None:
        parser.error("apply or status requires --private-dir")
    try:
        result = install(args.image, args.arch, args.project, args.storage_dir, args.version, args.private_dir, args.apply,
                check_owner_status=args.check_owner_status, check_library=args.check_library_registration,
                resume_first_start=args.resume_first_start,
                prepare_first_start_resume=args.prepare_first_start_resume,
                check_first_start_record=args.check_first_start_record)
        if args.check_first_start_record:
            need(result == "journal_container_not_running", "first_record_unknown")
            sys.exit("The previously recorded container was observed not running. "
                     "Mount contents, TLS and owner access were not reverified. "
                     "This does not show whether a start was attempted. Do not replay resume or apply.")
    except EnrolledManagementPortUnavailable:
        sys.exit("Initial enrollment completed, but the management port became unavailable. "
                 "The service start was not attempted. Retain the application volume, file directory and receipts. "
                 "After freeing the port, use --resume-first-start with the same installation arguments; "
                 "do not rerun --apply or delete either root.")
    except ResumePriorOperation:
        sys.exit("A previous first-start operation may have reached Docker. Do not replay resume or apply. "
                 "Keep both storage roots and all receipts. Use --check-owner-status only to check "
                 "whether the original installation is now healthy.")
    except ResumeEnrollmentEvidence:
        if args.check_first_start_record:
            sys.exit("First-start record status is unknown. Keep both storage roots and receipts. "
                     "Do not replay resume or apply.")
        sys.exit("Enrollment receipts are missing or do not match. Verify the original installation arguments and receipts. "
                 "Do not rerun apply, recreate receipts or remove either storage root.")
    except ResumeForeignMount:
        sys.exit("Another container uses a persistent mount. This resume mode cannot verify mount isolation. "
                 "Do not stop or remove other containers to bypass this check. Keep both storage roots and all receipts.")
    except ResumePostCreatePort:
        sys.exit("Management port became unavailable after container creation. Freeing it is not enough to resume. "
                 "Do not replay resume or apply. Keep both storage roots and all receipts.")
    except ManagementSubnetOccupied:
        sys.exit("An existing local Docker network overlaps this installation's management subnet. "
                 "Choose a Docker host with a free subnet or resolve the conflict with its network owner. "
                 "No Happy application volume or install receipt was created.")
    except InitialManagementTLSUnavailable:
        sys.exit("Cannot validate management-tls.json with management-ca.pem for https://localhost:16666. "
                 "No Happy application volume or install receipt was created. Check the certificate and CA before retrying.")
    except InitialPasswordPolicyUnavailable:
        sys.exit("Cannot validate password-policy.json with the selected image. No Happy application volume "
                 "or install receipt was created. Check the policy before retrying installation.")
    except HostMediaUnreadable:
        sys.exit("Cannot read the file directory on the host. Docker access alone is not enough. "
                 "Use an authorized local account that can inspect the directory and its own private inputs. "
                 "Keep the directory at 10001:10001 and 0700. If setup has already started, "
                 "keep the existing volumes and receipts; do not initialize again.")
    except ManagementPortUnavailable:
        sys.exit("Local management port 127.0.0.1:16666 is unavailable. Free the port before starting "
                 "a fresh installation. Keep any existing volumes and original receipt.")
    except RecursionError:
        if not args.check_first_start_record:
            raise
        sys.exit("First-start record status is unknown. Keep both storage roots and receipts. "
                 "Do not replay resume or apply.")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, subprocess.SubprocessError):
        if args.check_first_start_record:
            sys.exit("First-start record status is unknown. Keep both storage roots and receipts. "
                     "Do not replay resume or apply.")
        if args.resume_first_start:
            sys.exit("First-start resume could not be confirmed. Verify the original installation arguments "
                     "and receipts. Do not replay resume or apply while the prior outcome is unknown. "
                     "Keep both storage roots and all receipts.")
        sys.exit("Setup or local account mode not confirmed. The service may be running. "
                 "Verify the approved image, local Engine, project and both directories. "
                 "Do not initialize again or remove existing volumes after a partial import.")


if __name__ == "__main__":
    main()
