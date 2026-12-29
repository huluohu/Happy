#!/usr/bin/env python3
"""Build handoff for the Happy multi-platform Docker Hub release."""
from contextlib import ExitStack
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
PART = r"(?:0|[1-9][0-9]{0,3})"
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
TAR = "application/vnd.oci.image.layer.v1.tar"
MAX_EXPANDED = 2 << 30  # Both Linux images, including repeated/shared layers.
BASELINE_VARIANTS = {"amd64": ("", "v1"), "arm64": ("", "v8", "v8.0")}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def repository(target):
    # Distribution name components allow one dot, one or two underscores, or a run of dashes.
    need(len(target) <= 255 and re.fullmatch(
         r"[a-z0-9]+(?:[-_][a-z0-9]+)*/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*", target),
         "set DOCKERHUB_REPOSITORY to a Docker Hub namespace/repository")
    return target


def validate(env):
    version = env["VERSION"]
    need(re.fullmatch(fr"v{PART}\.{PART}\.{PART}", version) and len(version) <= 11
         and version != "v0.0.0", "invalid release version")
    need(re.fullmatch("[0-9a-f]{40}", env["GITHUB_SHA"]), "invalid revision")
    if env["PUBLISH"] == "false":
        need(not env.get("INDEX_DIGEST") and not env.get("OCI_ARTIFACT_ID"), "unexpected prepared input")
        return ""
    need(env["PUBLISH"] == "true" and env["GITHUB_REPOSITORY"] == "huluohu/Happy"
         and (env["GITHUB_EVENT_NAME"] == "push" or (env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env.get("GITHUB_ACTOR") == "github-actions[bot]")) and env.get("NEW_RELEASE_TAG") == "true"
         and env["GITHUB_REF"] == "refs/tags/" + version, "new version tag push required")
    need(env.get("HAPPY_RELEASE_ENABLED") == "true", "enable the happy-release environment")
    # download-artifact parses IDs as JavaScript numbers and accepts comma-separated lists.
    artifact = env.get("OCI_ARTIFACT_ID", "")
    need(re.fullmatch(r"[1-9][0-9]{0,15}", artifact) and int(artifact) < 2**53,
         "one exact prepared OCI artifact ID required")
    need(DIGEST.fullmatch(env["INDEX_DIGEST"]), "prepared digest required")
    target = repository(env["HUB_REPOSITORY"])
    need(env.get("PLANNED_HUB") == target, "Docker Hub target changed since the release plan")
    return "docker.io/" + target + ":" + version


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class RegistryRepositoryNotFound(ValueError):
    pass


def skopeo(*args, stdin=b""):
    result = subprocess.run(["skopeo", *args], input=stdin, capture_output=True, timeout=900)
    # containers/image wraps the Distribution NAME_UNKNOWN error with this
    # operation-specific prefix. An HTTP status or free-text fragment alone
    # must not turn an authorization, proxy or transport failure into a write.
    if (result.returncode == 1 and args[0] == "list-tags" and not result.stdout
            and re.fullmatch(
                rb'time="[^"\r\n]+" level=fatal msg="Error listing repository tags: '
                rb'fetching tags list: name unknown(?:: [^"\\\r\n]+)?"\n?',
                result.stderr)):
        raise RegistryRepositoryNotFound("Docker Hub repository is not yet present")
    need(result.returncode == 0, "skopeo " + args[0] + " failed; check repository access and registry state")
    return result.stdout


def verify_layer(archive, entry, layer, remaining):
    # OCI descriptors hash the transferred bytes. The ordered rootfs DiffIDs
    # instead hash complete uncompressed tar streams, without extracting files.
    media = layer["mediaType"]
    need(media in (TAR, TAR + "+gzip"), "unsupported OCI layer encoding")
    budget = min(remaining, 768 << 20)
    need(entry.size <= 768 << 20, "oversized stored layer")
    wire = hashlib.sha256()
    with archive.extractfile(entry) as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            wire.update(block)
    need("sha256:" + wire.hexdigest() == layer["digest"], "layer digest mismatch")
    if media == TAR:
        need(entry.size <= budget, "oversized expanded image")
        return layer["digest"], entry.size

    plain, size = hashlib.sha256(), 0
    try:
        with archive.extractfile(entry) as raw, gzip.GzipFile(fileobj=raw, mode="rb") as stream:
            while block := stream.read(min(1 << 20, budget - size + 1)):
                size += len(block)
                need(size <= budget, "oversized expanded image")
                plain.update(block)
    except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise ValueError("invalid gzip layer") from exc
    need(size > 0, "empty expanded layer")
    return "sha256:" + plain.hexdigest(), size


def verify_runtime(archive, layers, arch, runtime):
    # Same fixed Dockerfile contract as the native Docker-save cohort. Only
    # inspect the local release archive, never files from a running container.
    startup = runpy.run_path(str(Path(__file__).with_name("verify-platform-cohort.py")))
    startup["verify_docker_startup"](runtime)
    helpers = {"usr/local/libexec/happy/" + name for name in ("frpc", "frps")}
    programs = helpers | {"usr/local/bin/happy"}
    roots = {"var/lib/happy", "var/lib/happy-storage"}
    required = programs | roots | {name + ".sha256" for name in helpers}
    # Like build-docker-native.verify_frp_payload, require one unmasked
    # installation per path rather than guessing which overlay entry wins.
    parents = {str(parent) for name in required for parent in Path(name).parents}
    masks = {str(Path(name).with_name(".wh." + Path(name).name))
             for name in required | parents if name != "."}
    masks.update(str(Path(name) / ".wh..wh..opq") for name in parents)
    seen = {}
    for layer, encoding in layers:
        # verify_layer already bounded and hashed these complete streams.
        # gzip.GzipFile limits expansion per read even for highly compressed data.
        with ExitStack() as stack:
            raw = stack.enter_context(archive.extractfile(layer))
            if encoding == TAR + "+gzip":
                raw = stack.enter_context(gzip.GzipFile(fileobj=raw, mode="rb"))
            items = stack.enter_context(tarfile.open(fileobj=raw, mode="r|"))
            for i, item in enumerate(items):
                path = Path(item.name)
                name = str(path)
                need(i < 200000 and not path.is_absolute() and ".." not in path.parts
                     and name not in masks, "masked or ambiguous image content")
                if name in parents:
                    need(item.isdir() and item.mode & 1, "non-traversable runtime directory")
                if name not in required:
                    continue
                # BuildKit can repeat a parent directory in a later layer.
                # Every occurrence must still have precisely the same owner/mode.
                if name in roots:
                    need(item.isdir() and item.mode == 0o700 and item.uid == item.gid == 10001,
                         "unexpected runtime data directory")
                    seen[name] = None
                    continue
                need(name not in seen, "overwritten runtime entry")
                need(item.isreg() and not item.issparse() and item.uid == item.gid == 0,
                     "invalid runtime file")
                with items.extractfile(item) as stream:
                    if name in programs:
                        need(item.mode == 0o755 and 64 <= item.size <= 128 << 20, "invalid executable")
                        header = stream.read(64)
                        need(header[:7] == b"\x7fELF\x02\x01\x01"
                             and int.from_bytes(header[16:18], "little") in (2, 3)
                             and int.from_bytes(header[18:20], "little") == {"amd64": 62, "arm64": 183}[arch],
                             "wrong runtime ELF architecture")
                        digest = hashlib.sha256(header)
                        for chunk in iter(lambda: stream.read(1 << 20), b""):
                            digest.update(chunk)
                        seen[name] = digest.hexdigest().encode("ascii") + b"\n"
                    else:
                        need(item.mode == 0o644 and item.size == 65, "invalid FRP digest file")
                        seen[name] = stream.read(65)
    need(seen.keys() == required, "incomplete runtime payload")
    need(all(seen[name] == seen[name + ".sha256"] for name in helpers), "FRP digest differs")
    return seen["usr/local/bin/happy"][:-1].decode("ascii")


def baseline_oci_selectors(platform, arch):
    # Scope is the stock generic Linux images (GOAMD64=v1, GOARM64=v8.0).
    # OCI variant is optional; containerd normalizes the spelling v8.0 to
    # baseline v8. A higher variant can hide even byte-identical ELF payloads
    # from the intended host. Neither stock architecture carries OS gates.
    return (platform.get("variant", "") in BASELINE_VARIANTS[arch]
            and platform.get("os.version", "") == ""
            and platform.get("os.features", []) == []
            and platform.get("features", []) == [])


def verify(path, env, run=skopeo, *, expected_products=None):
    # An explicit pair is independent native build evidence, not OCI labels.
    # Omitting it retains the standalone digest/runtime-only check.
    if expected_products is not None:
        need(type(expected_products) is dict and set(expected_products) == {"amd64", "arm64"}
             and all(isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{64}", pin) and pin != "0"*64
                     for pin in expected_products.values())
             and len(set(expected_products.values())) == 2, "invalid native Happy product pins")
        expected_products = expected_products.copy()
    # BuildKit exports one outer descriptor for our single unnamed OCI image.
    # Do not silently select an entry if another exporter supplies multiple names.
    platforms = {}
    with tarfile.open(path, "r:") as archive:
        checked_layers = {}
        remaining = MAX_EXPANDED
        members = archive.getmembers()
        need(len({m.name for m in members}) == len(members), "duplicate OCI member")
        outer = archive.getmember("index.json")
        need(outer.isfile() and 0 < outer.size <= 4 << 20, "invalid OCI directory index")
        layout = json.load(archive.extractfile(outer))
        need(layout["schemaVersion"] == 2 and len(layout["manifests"]) == 1, "ambiguous OCI image")
        selected = layout["manifests"][0]
        need(selected["mediaType"] == INDEX, "expected image index")

        def blob(desc):
            need(DIGEST.fullmatch(desc["digest"]), "invalid descriptor")
            entry = archive.getmember("blobs/sha256/" + desc["digest"][7:])
            need(entry.isfile() and entry.size == desc["size"] and entry.size > 0, "invalid blob size or type")
            return entry

        def read(desc):
            entry = blob(desc)
            need(entry.size <= 4 << 20, "oversized manifest or config")
            data = archive.extractfile(entry).read()
            need(sha(data) == desc["digest"], "blob digest mismatch")
            return json.loads(data)

        index = read(selected)
        digest = selected["digest"]
        need(not env.get("INDEX_DIGEST") or env["INDEX_DIGEST"] == digest, "prepared image changed")
        need(index["mediaType"] == INDEX and index["schemaVersion"] == 2 and len(index["manifests"]) == 2,
             "expected one two-platform OCI index")
        for row in index["manifests"]:
            platform = row["platform"]
            arch = platform["architecture"]
            need(row["mediaType"] == MANIFEST and platform["os"] == "linux"
                 and arch in ("amd64", "arm64") and arch not in platforms, "invalid platform pair")
            need(baseline_oci_selectors(platform, arch), "index is not a baseline OCI platform: " + arch)
            manifest = read(row)
            config = read(manifest["config"])
            need(baseline_oci_selectors(config, arch), "configuration is not a baseline OCI platform: " + arch)
            labels = config["config"]["Labels"]
            need(manifest["layers"] and config["architecture"] == arch and config["os"] == "linux"
                 and config["config"]["Entrypoint"] == ["/usr/local/bin/happy"]
                 and labels["org.opencontainers.image.version"] == env["VERSION"]
                 and labels["org.opencontainers.image.revision"] == env["GITHUB_SHA"]
                 and labels["org.opencontainers.image.source"] == "https://github.com/" + env["GITHUB_REPOSITORY"],
                 "image platform, application or revision differs")
            root = config["rootfs"]
            diffs = root["diff_ids"]
            need(root["type"] == "layers" and isinstance(diffs, list) and isinstance(manifest["layers"], list)
                 and len(diffs) == len(manifest["layers"]), "invalid OCI layer chain")
            layers = []
            for layer, expected in zip(manifest["layers"], diffs):
                entry = blob(layer)
                key = (layer["digest"], layer["mediaType"])
                if key not in checked_layers:
                    checked_layers[key] = verify_layer(archive, entry, layer, remaining)
                actual, size = checked_layers[key]
                need(actual == expected, "uncompressed layer digest mismatch")
                remaining -= size
                need(remaining >= 0, "oversized expanded image")
                layers.append((entry, layer["mediaType"]))
            product = verify_runtime(archive, layers, arch, config["config"])
            if expected_products is not None:
                need(product == expected_products[arch], "native Happy bytes differ: " + arch)
            platforms[arch] = row["digest"]
    raw = run("inspect", "--raw", "oci-archive:" + str(path))
    need(len(raw) == selected["size"] and sha(raw) == digest, "OCI transport selected a different image")
    return digest, platforms


def publish_input_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def snapshot_publish_input(source, directory):
    # Keep the formal upload and its own verifier on a private copy; the
    # Actions artifact path is reused elsewhere and is never passed to copy.
    # This protects against wrong/changed inputs on the trusted release
    # runner, not arbitrary execution as the runner account.
    target = directory / "verified.oci.tar"
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as original:
        st = os.fstat(original.fileno())
        before = publish_input_stamp(st)
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size > 0
             and publish_input_stamp(source.lstat()) == before, "Invalid prepared OCI archive")
        need(shutil.disk_usage(directory).free >= st.st_size + (1 << 20),
             "Not enough staging space for the private OCI publication input")
        with target.open("xb") as frozen:
            remaining = st.st_size
            while remaining:
                block = original.read(min(remaining, 1 << 20))
                need(block and frozen.write(block) == len(block), "Prepared OCI changed during staging")
                remaining -= len(block)
            need(original.read(1) == b"" and publish_input_stamp(os.fstat(original.fileno())) == before
                 and publish_input_stamp(source.lstat()) == before, "Prepared OCI changed during staging")
            frozen.flush()
            os.fchmod(frozen.fileno(), 0o400)
            os.fsync(frozen.fileno())
    return target


def publish(path, env, run=skopeo, *, expected_products=None):
    image = validate(env)
    need(image, "publication not requested")
    return publish_verified_plan(path, env, image, run, expected_products=expected_products)


def publish_verified_plan(path, env, image, run=skopeo, *, expected_products=None):
    # Callers first verify their own trusted release trigger and intended
    # target. This common transport still verifies the exact OCI and readback.
    username, token = env.get("DOCKERHUB_USERNAME"), env.get("DOCKERHUB_TOKEN")
    need(username and token, "missing DOCKERHUB_USERNAME or DOCKERHUB_TOKEN")
    repo = "docker://" + image.split(":")[0]
    upload_timed_out = False
    with tempfile.TemporaryDirectory(prefix=".happy-oci-release-", dir=path.parent) as tmp:
        snapshot = snapshot_publish_input(path, Path(tmp))
        stamp = publish_input_stamp(snapshot.lstat())
        digest, platforms = verify(snapshot, env, run, expected_products=expected_products)
        need(stamp == publish_input_stamp(snapshot.lstat()), "Private OCI publication input changed")
        auth = ("--authfile", str(Path(tmp) / "auth.json"))
        run("login", *auth, "--username", username, "--password-stdin", "docker.io", stdin=token.encode())
        try:
            tags = json.loads(run("list-tags", *auth, repo))["Tags"]
        except RegistryRepositoryNotFound:
            # A first authorized push can create a missing repository with
            # the namespace's default visibility. Public readback below is
            # still required; this step never edits repository visibility.
            tags = []
        need(isinstance(tags, list) and all(isinstance(tag, str) for tag in tags), "cannot confirm existing tags")
        # An identical retry may read back the existing tag, never replace it.
        if env["VERSION"] not in tags:
            need(stamp == publish_input_stamp(snapshot.lstat()), "Private OCI publication input changed")
            try:
                run("copy", *auth, "--all", "--preserve-digests", "oci-archive:" + str(snapshot), "docker://" + image)
            except subprocess.TimeoutExpired:
                # The copy subprocess was started; Docker Hub may have
                # committed the immutable version before its reply was lost.
                # Never retry the write or infer success from the timeout.
                upload_timed_out = True
            need(stamp == publish_input_stamp(snapshot.lstat()), "Private OCI publication input changed during upload")
    try:
        confirm_public_image(image, repo, digest, platforms, env, run, expected_products=expected_products)
    except ValueError:
        if upload_timed_out:
            raise ValueError("Docker Hub upload outcome unconfirmed. No rollback performed. "
                             "Retry only with the original prepared artifacts.") from None
        raise
    print("Verified Docker Hub OCI index, configurations and layers for both Linux platforms without credentials:", digest)
    ref = repo.removeprefix("docker://") + "@" + digest
    return hashlib.sha256(ref.encode("ascii")).hexdigest(), digest


def tag_latest(env, digest, run=skopeo):
    # "latest" is the only moving tag. It is written only after a publication
    # verified the index by digest, and it names that exact digest, so the
    # README never carries a version and never outpaces a verified release.
    username, token = env.get("DOCKERHUB_USERNAME"), env.get("DOCKERHUB_TOKEN")
    need(username and token, "missing DOCKERHUB_USERNAME or DOCKERHUB_TOKEN")
    need(DIGEST.fullmatch(digest), "published digest required")
    repo = "docker://docker.io/" + repository(env["HUB_REPOSITORY"])
    with tempfile.TemporaryDirectory(prefix=".happy-oci-latest-") as tmp:
        auth = ("--authfile", str(Path(tmp) / "auth.json"))
        run("login", *auth, "--username", username, "--password-stdin", "docker.io", stdin=token.encode())
        run("copy", *auth, "--all", "--preserve-digests", repo + "@" + digest, repo + ":latest")
    need(sha(run("inspect", "--no-creds", "--raw", repo + ":latest")) == digest, "latest tag differs from the published index")
    print("Docker Hub latest names", digest)


def confirm_public_image(image, repo, digest, platforms, env, run, *, expected_products):
    # The release advertises a public pull reference. An authenticated read
    # through the publishing account does not prove that an installer can see it.
    def anonymous_manifest(reference):
        try:
            return run("inspect", "--no-creds", "--raw", reference)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ValueError("Docker Hub anonymous manifest readback unconfirmed. No rollback performed. "
                             "Retry only with the original prepared artifacts.") from exc

    need(sha(anonymous_manifest("docker://" + image)) == digest, "registry index differs")
    need(sha(anonymous_manifest(repo + "@" + digest)) == digest,
         "Docker Hub index is not readable by its planned digest")
    for arch, expected in platforms.items():
        need(sha(anonymous_manifest(repo + "@" + expected)) == expected,
             "registry manifest differs: " + arch)
    # Registry manifest readback does not show whether a fresh anonymous
    # client can fetch the config and layers (including storage redirects).
    # Reread the exact immutable digest into empty local custody, not the
    # runner's prepared archive or registry login. This does not run Docker.
    try:
        with tempfile.TemporaryDirectory() as tmp:
            received = Path(tmp) / "received.oci.tar"
            run("copy", "--src-no-creds", "--all", "--preserve-digests",
                repo + "@" + digest, "oci-archive:" + str(received))
            checked, children = verify(received, env, run, expected_products=expected_products)
            need(checked == digest and children == platforms, "anonymous OCI differs from prepared image")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError,
            EOFError, subprocess.SubprocessError) as exc:
        raise ValueError("Docker Hub anonymous OCI pull/readback unconfirmed. No rollback performed. "
                         "Retry only with the original prepared artifacts.") from exc
    need(sha(anonymous_manifest("docker://" + image)) == digest, "registry index changed during anonymous pull")


def native_product_pin_map(token, *, required=False):
    if not token:
        need(not required, "Missing approved native Happy pair")
        return None
    parts = token.split(":")
    need(len(parts) == 2 and len(set(parts)) == 2
         and all(re.fullmatch(r"[0-9a-f]{64}", pin) and pin != "0"*64 for pin in parts),
         "Invalid approved native Happy pair")
    return dict(zip(("amd64", "arm64"), parts))


def main():
    env = dict(os.environ)
    for name in ("DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME"):
        os.environ.pop(name, None)
    validate(env)
    products = native_product_pin_map(env.get("NATIVE_PRODUCT_PINS"), required=env["PUBLISH"] == "true")
    path = Path(env["RUNNER_TEMP"]) / "happy.oci.tar"
    if sys.argv[1:] == ["publish"]:
        ref_sha256, digest = publish(path, env, expected_products=products)
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("ref_sha256=" + ref_sha256, "digest=" + digest,
                  "products_sha256=" + ":".join(products[arch] for arch in ("amd64", "arm64")), sep="\n", file=output)
    elif sys.argv[1:] == ["verify"]:
        digest, platforms = verify(path, env, expected_products=products)
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("digest=" + digest, file=output)
        print("Local OCI index:", digest, platforms)
    elif sys.argv[1:] == ["latest"]:
        tag_latest(env, env["INDEX_DIGEST"])
    else:
        need(sys.argv[1:] == ["check"], "expected check, verify, publish or latest")


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(str(exc))
    except (OSError, KeyError, TypeError, AttributeError, tarfile.TarError, subprocess.SubprocessError):
        sys.exit("Docker Hub release could not be verified")
