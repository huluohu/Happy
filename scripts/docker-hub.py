#!/usr/bin/env python3
"""Build handoff for the Happy multi-platform Docker Hub release."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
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


def need(ok, message):
    if not ok:
        raise ValueError(message)


def repository(target):
    need(len(target) <= 255 and re.fullmatch(r"[a-z0-9]+(?:[-_][a-z0-9]+)*/[a-z0-9]+(?:[._-][a-z0-9]+)*", target),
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
         and env["GITHUB_EVENT_NAME"] == "push" and env["REF_PROTECTED"] == "true"
         and env["GITHUB_REF"] == "refs/tags/" + version, "protected version tag required")
    need(env.get("HAPPY_RELEASE_ENABLED") == "true", "enable the protected happy-release environment")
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


def skopeo(*args, stdin=b""):
    result = subprocess.run(["skopeo", *args], input=stdin, capture_output=True, timeout=900)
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


def verify(path, env, run=skopeo):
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
            arch = row["platform"]["architecture"]
            need(row["mediaType"] == MANIFEST and row["platform"]["os"] == "linux"
                 and arch in ("amd64", "arm64") and arch not in platforms, "invalid platform pair")
            manifest = read(row)
            config = read(manifest["config"])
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
            for layer, expected in zip(manifest["layers"], diffs):
                entry = blob(layer)
                key = (layer["digest"], layer["mediaType"])
                if key not in checked_layers:
                    checked_layers[key] = verify_layer(archive, entry, layer, remaining)
                actual, size = checked_layers[key]
                need(actual == expected, "uncompressed layer digest mismatch")
                remaining -= size
                need(remaining >= 0, "oversized expanded image")
            platforms[arch] = row["digest"]
    raw = run("inspect", "--raw", "oci-archive:" + str(path))
    need(len(raw) == selected["size"] and sha(raw) == digest, "OCI transport selected a different image")
    return digest, platforms


def publish(path, env, run=skopeo):
    image = validate(env)
    need(image, "publication not requested")
    username, token = env.get("DOCKERHUB_USERNAME"), env.get("DOCKERHUB_TOKEN")
    need(username and token, "missing DOCKERHUB_USERNAME or DOCKERHUB_TOKEN")
    digest, platforms = verify(path, env, run)
    repo = "docker://" + image.split(":")[0]
    with tempfile.TemporaryDirectory() as tmp:
        auth = ("--authfile", str(Path(tmp) / "auth.json"))
        run("login", *auth, "--username", username, "--password-stdin", "docker.io", stdin=token.encode())
        tags = json.loads(run("list-tags", *auth, repo))["Tags"]
        need(isinstance(tags, list) and all(isinstance(tag, str) for tag in tags), "cannot confirm existing tags")
        # An identical retry may read back the existing tag, never replace it.
        if env["VERSION"] not in tags:
            run("copy", *auth, "--all", "--preserve-digests", "oci-archive:" + str(path), "docker://" + image)
        need(sha(run("inspect", *auth, "--raw", "docker://" + image)) == digest, "registry index differs")
        need(sha(run("inspect", *auth, "--raw", repo + "@" + digest)) == digest,
             "Docker Hub index is not readable by its planned digest")
        for arch, expected in platforms.items():
            need(sha(run("inspect", *auth, "--raw", repo + "@" + expected)) == expected,
                 "registry manifest differs: " + arch)
        print("Verified Docker Hub index and both Linux manifests:", digest)
        ref = repo.removeprefix("docker://") + "@" + digest
        return hashlib.sha256(ref.encode("ascii")).hexdigest(), digest


def main():
    env = dict(os.environ)
    for name in ("DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME"):
        os.environ.pop(name, None)
    validate(env)
    path = Path(env["RUNNER_TEMP"]) / "happy.oci.tar"
    if sys.argv[1:] == ["publish"]:
        ref_sha256, digest = publish(path, env)
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("ref_sha256=" + ref_sha256, "digest=" + digest, sep="\n", file=output)
    elif sys.argv[1:] == ["verify"]:
        digest, platforms = verify(path, env)
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("digest=" + digest, file=output)
        print("Local OCI index:", digest, platforms)
    else:
        need(sys.argv[1:] == ["check"], "expected check, verify or publish")


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(str(exc))
    except (OSError, KeyError, TypeError, AttributeError, tarfile.TarError, subprocess.SubprocessError):
        sys.exit("Docker Hub release could not be verified")
