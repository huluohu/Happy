#!/usr/bin/env python3
"""Preview a fresh split-storage install; --apply pulls one approved Docker Hub index and enrolls the first owner."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import runpy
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


def selection(image, arch, project, media):
    need(re.fullmatch(r"docker\.io/[a-z0-9]+(?:[-_][a-z0-9]+)*/[a-z0-9]+(?:[._-][a-z0-9]+)*@sha256:[0-9a-f]{64}", image)
         and arch in ("amd64", "arm64") and storage["PROJECT"].fullmatch(project), "invalid_selection")
    need(media.startswith("/") and not media.startswith("//") and media not in ("/", "/dev/null")
         and os.path.normpath(media) == media and not any(c in media for c in ',":\n\r\0'), "invalid_directory")
    return (["compose", "-p", project, "-f", str(ROOT / "docker-compose.yml"),
             "-f", str(ROOT / "docker-compose.hub.yml")],
            dict(COMPOSE_DISABLE_ENV_FILE="1", HAPPY_COMPOSE_MODE=storage["MODE"], HAPPY_STORAGE_DIR=media,
                 HAPPY_HUB_IMAGE=image, HAPPY_HUB_ARCH=arch))


def empty_media(media):
    expected = storage["host_identity"](media)
    fd = os.open(media, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        info = os.fstat(fd)
        with os.scandir(fd) as entries:
            need((info.st_dev, info.st_ino) == expected and next(entries, None) is None
                 and storage["host_identity"](media) == expected, "media_not_empty_or_changed")
    finally:
        os.close(fd)


def verify_index(raw, digest):
    # Buildx --raw writes the original bytes; never trim even a trailing newline.
    need(0 < len(raw) <= 4 << 20 and "sha256:" + hashlib.sha256(raw).hexdigest() == digest,
         "index_digest_mismatch")
    index = storage["PAIR"].read_json(raw)
    need(index["schemaVersion"] == 2 and index["mediaType"] == "application/vnd.oci.image.index.v1+json"
         and len(index["manifests"]) == 2, "expected_two_platform_index")
    platforms = {}
    for row in index["manifests"]:
        arch = row["platform"]["architecture"]
        need(row["mediaType"] == "application/vnd.oci.image.manifest.v1+json" and row["platform"]["os"] == "linux"
             and arch in ("amd64", "arm64") and storage["PAIR"].IMAGES.fullmatch(row["digest"])
             and type(row["size"]) is int and 0 < row["size"] <= 4 << 20, "unexpected_platform")
        platforms[arch] = row["digest"]
    need(len(set(platforms.values())) == 2, "missing_platform")


def loaded(raw, reference, arch, version):
    image, repos, user, system, actual, entry, source, tag, revision = storage["PAIR"].read_json(raw)
    need(storage["PAIR"].IMAGES.fullmatch(image) and isinstance(repos, list)
         and (reference in repos or reference.removeprefix("docker.io/") in repos)
         and (user, system, actual, entry) == ("10001:10001", "linux", arch, ["/usr/local/bin/happy"])
         and source == "https://github.com/huluohu/Happy" and tag == version
         and re.fullmatch("[0-9a-f]{40}", revision), "unexpected_image")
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


def install(reference, arch, project, media, version, private, apply, execute=storage["run"]):
    compose, settings = selection(reference, arch, project, media)
    need(re.fullmatch(r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", version)
         and len(version) <= 11 and version != "v0.0.0", "invalid_version")
    need({"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"}.isdisjoint(os.environ), "context_override")
    docker, env = storage["docker_connection"](execute)
    env = {k: v for k, v in env.items() if not k.startswith(('BUILDX_', 'BUILDKIT_'))}
    env.update(settings)
    index = reference.split("@")[1]
    key = index[7:]

    def call(*args, timeout=15):
        return execute([*docker, *args], env, timeout)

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
    if not apply:
        print("Fresh project and split configuration checked; no image pulled or files imported.")
        return

    need(sys.stdin.isatty() and sys.stdout.isatty(), "local_terminal_required")
    receipt = private / (".happy-hub-initial-" + project + ".json")
    need(not storage["overlap"](private, media) and not storage["overlap"](private, ROOT), "input_overlap")
    tls, authority = ca["inputs"](receipt, True).split()
    policy = private_file(private / "password-policy.json", 4 << 20)
    policy_sha = hashlib.sha256(policy).hexdigest()
    checker = (ROOT / "docker/inspect-initial-tls.sh").read_text()
    receiver = (ROOT / "docker/receive-private-file.sh").read_text()
    need(guard("probe", "") == plan, "plan_changed")
    verify_index(call("buildx", "--builder", "default", "imagetools", "inspect", "--raw", reference,
                      timeout=120), index)
    unused()
    need(guard("probe", "") == plan, "plan_changed")
    call("image", "pull", "--platform", "linux/" + arch, reference, timeout=900)
    need(guard("probe", "") == plan, "plan_changed")

    def inspect():
        return loaded(call("image", "inspect", "--format", FIELDS, reference), reference, arch, version)

    image = inspect()
    session = guard("probe", "", image)
    need(guard("probe", "") == plan, "plan_changed")
    media_id = session.split()[-1].split(":", 1)[1]
    # Refuse an occupied file directory before Compose can create any application volume.
    call("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
         "--security-opt", "no-new-privileges:true", "--user", "10001:10001", "--platform", "linux/" + arch,
         "--mount", "type=bind,src=" + media + ",dst=/var/lib/happy-storage,readonly",
         "--entrypoint", "/bin/sh", reference, "-c", EMPTY, "--", media_id)

    # Compose run does not universally accept --pull. Recheck the actual
    # service's pull_policy: never, absence of build and local ID before each run.
    def verify(phase, proof):
        need(model() == expected and inspect() == image, "service_changed")
        guard(phase, proof, image)

    def shell(phase, proof, script, *args, data=None):
        verify(phase, proof)
        argv = [*docker, *compose, "run", "--rm", "--no-deps", "-T",
                "--entrypoint", "/bin/sh", "happy", "-c", script, "--", *args]
        return subprocess.run(argv, env=env, input=data if data is not None else b"",
                              capture_output=True, timeout=90, check=True).stdout.decode().strip()

    def material(name, limit, digest):
        raw = private_file(private / name, limit)
        need(hashlib.sha256(raw).hexdigest() == digest, "input_changed")
        return raw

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
    shell("reconcile", proof, "set -eu\n" + verify_policy + "\n" + checker, "verify-owner", *roots)
    verify("reconcile", proof)
    subprocess.run([*docker, *compose, "run", "--rm", "--no-deps", "-it", "happy",
                    "-data", storage["STATE"], "-identity-action", "initialize-interactive",
                    "-password-policy", storage["STATE"] + "/password-policy.json"], env=env, check=True)
    shell("reconcile", proof, checker, "verify-next", *roots)
    verify("reconcile", proof)
    call(*compose, "up", "-d", "--wait", "--no-recreate", "--no-build", "--pull", "never", "happy", timeout=180)

    # Health is not enrollment. Bind the read-only HTTPS mode check to the
    # same local service, volume generation and roots that received the setup.
    def selected():
        verify("next", proof)
        ids = call(*compose, "ps", "--all", "--quiet", "happy").decode().splitlines()
        need(len(ids) == 1 and storage["PAIR"].IDS.fullmatch(ids[0]), "unexpected_project_container")
        return ids[0]

    cid = selected()
    engine = proof.split()[1].rsplit(":", 1)[0]
    service = expected["services"]["happy"]
    subnet = storage["flag_value"](service["command"], "-container-management-network")

    def verify_tls():
        # The existing verify-next branch exits without invoking a receiver.
        need(call("container", "exec", cid, "/bin/sh", "-c", checker, "--", "verify-next", *roots) == b"",
             "initial_roots_not_confirmed")

    installation = {
        "service": (engine, project, media, "16666", subnet),
        "roots": tuple(tuple(map(int, root.split(":"))) for root in (app, media_id)),
        "verify_tls": verify_tls,
    }
    status = storage["check_owner_status"](cid, image, execute=fixed, installation=installation)
    need(status["status"] == "owner_enrolled_login_not_checked" and selected() == cid, "owner_not_confirmed")
    print("Local account mode confirmed. Sign in at https://localhost:16666 (login not tested).")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("image", "arch", "project", "storage-dir", "version"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--private-dir", type=Path, help="0700 directory; required for --apply")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.apply and args.private_dir is None:
        parser.error("--apply requires --private-dir")
    try:
        install(args.image, args.arch, args.project, args.storage_dir, args.version, args.private_dir, args.apply)
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, subprocess.SubprocessError):
        sys.exit("Setup or local account mode not confirmed. The service may be running. "
                 "Verify the approved image, local Engine, project and both directories. "
                 "Do not initialize again or remove existing volumes after a partial import.")


if __name__ == "__main__":
    main()
