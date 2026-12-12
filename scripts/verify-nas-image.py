"""Read-only preflight for a trusted, single-image Happy Docker save tar."""
import argparse
import gzip
import hashlib
import json
import os
import re
import stat
import tarfile
import zlib
from pathlib import Path

HEX64 = r"[a-f0-9]{64}"
IMAGE_ID = "sha256:" + HEX64
MAX_MEMBERS = 4096
MAX_METADATA_BYTES = 1024 * 1024
MAX_LAYER_BYTES = 2 * 1024**3
MAX_IMAGE_UNPACKED_BYTES = 4 * 1024**3
MAX_ARCHIVE_BYTES = 8 * 1024**3
LAYER_CHUNK = 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def member_path(name):
    require(isinstance(name, str) and 0 < len(name) <= 512 and
            all(re.fullmatch(r"[A-Za-z0-9_.-]+", part) and part not in (".", "..")
                for part in name.split("/")), "invalid archive member path")
    return name


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def json_object(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)


OCI = "application/vnd.oci.image."
DOCKER = "application/vnd.docker.distribution.manifest."
INDEX_TYPES = {OCI + "index.v1+json", DOCKER + "list.v2+json"}
MANIFEST_TYPES = {OCI + "manifest.v1+json", DOCKER + "v2+json"}
CONFIG_TYPES = {OCI + "config.v1+json", "application/vnd.docker.container.image.v1+json"}
LAYER_TYPES = {OCI + "layer.v1.tar", OCI + "layer.v1.tar+gzip",
               "application/vnd.docker.image.rootfs.diff.tar.gzip"}


def distribution_tag(reference):
    require(isinstance(reference, str) and 0 < len(reference) <= 256, "invalid Docker distribution tag")
    repository, sep, tag = reference.rpartition(":")
    require(sep and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag),
            "invalid Docker distribution tag")
    first, slash, rest = repository.partition("/")
    if slash and (first in {"localhost", "docker.io", "index.docker.io"}
                  or any(marker in first for marker in (".", ":", "["))):
        registry, path = first, rest
    else:
        registry, path = "docker.io", repository
    require(re.fullmatch(r"(?:[a-z0-9.-]+|\[[0-9a-f:]+\])(?::[0-9]+)?", registry)
            and all(re.fullmatch(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*", part) for part in path.split("/")),
            "invalid Docker distribution tag")
    if registry in {"docker.io", "index.docker.io"}:
        registry = "docker.io"
        if "/" not in path:
            path = "library/" + path
    return registry + "/" + path + ":" + tag, tag


def verify_oci_view(members, regular, metadata, config_id, config_name, layers, arch, tags, revision,
                    *, distribution_tags=False):
    markers = {"oci-layout", "index.json"} & members.keys()
    if not markers:
        return  # Classic Docker save has no alternate image graph.
    require(len(markers) == 2, "incomplete OCI layout")
    layout = json_object(metadata("oci-layout", "OCI layout"))
    require(isinstance(layout, dict) and layout.get("imageLayoutVersion") == "1.0.0",
            "unsupported OCI layout")
    if distribution_tags:
        require(tags is None or (isinstance(tags, list) and len(tags) <= 32), "invalid Docker RepoTags")
        approved = {distribution_tag(value)[0] for value in tags or []}

        def bound_tag(value):
            canonical, tag = distribution_tag(value)
            require(canonical in approved, "OCI tag disagrees with Docker RepoTags")
            return canonical, tag
    else:
        tag = tags[0] if tags else None
        names = (tag, "docker.io/library/" + tag) if tag else ()

    def annotations(row):
        values = row.get("annotations", {})
        require(isinstance(values, dict), "invalid OCI annotations")
        image_name = values.get("io.containerd.image.name")
        if distribution_tags:
            image = bound_tag(image_name) if "io.containerd.image.name" in values else None
            if "org.opencontainers.image.ref.name" in values:
                ref = values["org.opencontainers.image.ref.name"]
                if image is None or ref != image[1]:
                    named_ref = bound_tag(ref)
                    require(image is None or named_ref == image, "OCI tag disagrees with Docker RepoTags")
            return

        if "io.containerd.image.name" in values:
            require(image_name in names, "OCI tag disagrees with Docker RepoTags")
        if "org.opencontainers.image.ref.name" in values:
            ref_name = values["org.opencontainers.image.ref.name"]
            # containerd uses ref.name as the image name if image.name is absent.
            # A bare revision is just a tag component, not the same image name.
            require(ref_name in names or (tag and image_name == names[1] and ref_name == revision),
                    "OCI tag disagrees with Docker RepoTags")

    def descriptor(row, types, role):
        require(isinstance(row, dict) and isinstance(row.get("mediaType"), str)
                and row["mediaType"] in types and isinstance(row.get("digest"), str)
                and re.fullmatch(IMAGE_ID, row["digest"]) and type(row.get("size")) is int
                and "urls" not in row and "data" not in row, f"invalid {role} descriptor")
        annotations(row)
        name = "blobs/sha256/" + row["digest"][7:]
        require(regular(name, role).size == row["size"], f"{role} descriptor size disagrees")
        return name

    index = json_object(metadata("index.json", "OCI index"))
    require(isinstance(index, dict) and type(index.get("schemaVersion")) is int and index["schemaVersion"] == 2
            and index.get("mediaType", OCI + "index.v1+json") in INDEX_TYPES,
            "invalid OCI index")
    annotations(index)
    choices = index.get("manifests")
    require(isinstance(choices, list) and 0 < len(choices) <= (32 if distribution_tags else 1),
            "archive must contain exactly one OCI image")
    selected = choices[0]
    child_name = descriptor(selected, MANIFEST_TYPES, "OCI manifest")
    for choice in choices:
        require(descriptor(choice, MANIFEST_TYPES, "OCI manifest") == child_name
                and choice["mediaType"] == selected["mediaType"], "OCI aliases resolve to different images")
        if "platform" in choice:
            platform = choice["platform"]
            require(isinstance(platform, dict) and platform.get("os") == "linux"
                    and platform.get("architecture") == arch, "OCI platform disagrees with Docker config")
    child_data = metadata(child_name, "OCI image manifest")
    require("sha256:" + hashlib.sha256(child_data).hexdigest() == selected["digest"],
            "OCI manifest does not match its descriptor digest")
    child = json_object(child_data)
    require(isinstance(child, dict) and type(child.get("schemaVersion")) is int and child["schemaVersion"] == 2
            and child.get("mediaType", selected["mediaType"]) == selected["mediaType"],
            "invalid OCI image manifest")
    annotations(child)
    config = child.get("config")
    require(descriptor(config, CONFIG_TYPES, "OCI config") == config_name
            and config["digest"] == config_id, "OCI config disagrees with Docker config")
    oci_layers = child.get("layers")
    require(isinstance(oci_layers, list) and len(oci_layers) == len(layers)
            and all(descriptor(row, LAYER_TYPES, "OCI layer") == layer
                    for row, layer in zip(oci_layers, layers)),
            "OCI layers disagree with Docker layer order")
    # verify_layer already verifies each shared blob's path digest and diff ID.


def verify_layer(archive, member, expected, total):
    remaining = min(MAX_LAYER_BYTES, MAX_IMAGE_UNPACKED_BYTES - total)
    require(remaining > 0 and member.size <= MAX_LAYER_BYTES, "layer exceeds verification limit")
    with archive.extractfile(member) as wire:
        signature = wire.read(4)
        wire.seek(0)
        require(signature != bytes.fromhex("28b52ffd"), "unsupported layer compression")
        if re.fullmatch("blobs/sha256/" + HEX64, member.name):
            wire_digest = hashlib.file_digest(wire, "sha256").hexdigest()
            require(wire_digest == member.name.rsplit("/", 1)[-1], "layer blob does not match its path digest")
            wire.seek(0)
        gzip_layer = signature.startswith(b"\x1f\x8b")
        content = gzip.GzipFile(fileobj=wire, mode="rb") if gzip_layer else wire
        count, digest = 0, hashlib.sha256()
        try:
            while chunk := content.read(min(LAYER_CHUNK, remaining - count + 1)):
                count += len(chunk)
                require(count <= remaining, "layer exceeds verification limit")
                digest.update(chunk)
        except (OSError, EOFError, zlib.error) as error:
            raise ValueError("invalid layer compression or truncated layer") from error
        finally:
            if gzip_layer:
                content.close()
        require(count > 0 and "sha256:" + digest.hexdigest() == expected,
                "layer does not match the image config diff ID")
        return total + count


def verify(args):
    require(re.fullmatch(HEX64, args.sha256), "expected archive SHA-256 must be lowercase hex")
    require(re.fullmatch(IMAGE_ID, args.image_id), "expected image ID must be sha256:<64 lowercase hex>")
    require(re.fullmatch(r"[a-f0-9]{40}", args.revision), "revision must be a full commit SHA")
    expected_tag = "happy-private:" + args.revision
    fd = os.open(args.archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_ARCHIVE_BYTES,
                "archive must be a regular nonempty file within the size limit")
        archive_hash = hashlib.file_digest(stream, "sha256").hexdigest()
        require(archive_hash == args.sha256, "archive SHA-256 does not match the trusted manifest")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            members = {}
            for count, member in enumerate(archive, start=1):
                require(count <= MAX_MEMBERS, "too many archive entries")
                name = member_path(member.name)
                require(name not in members, "duplicate archive member")
                require(member.isdir() or (member.isreg() and not member.issparse()),
                        "archive member must be regular or a directory")
                require(member.offset_data + member.size <= before.st_size, "archive member data is truncated")
                members[name] = member

            def regular(name, role):
                member = members.get(member_path(name))
                require(member is not None and member.isreg() and member.size > 0,
                        f"missing nonempty regular {role}")
                return member

            def metadata(name, role):
                member = regular(name, role)
                require(member.size <= MAX_METADATA_BYTES, f"{role} exceeds metadata limit")
                with archive.extractfile(member) as item:
                    return item.read(member.size)

            manifest = json_object(metadata("manifest.json", "Docker manifest.json (not OCI-only)"))
            require(isinstance(manifest, list) and len(manifest) == 1 and
                    isinstance(manifest[0], dict), "the Docker manifest must contain exactly one image")
            entry = manifest[0]
            tags = entry.get("RepoTags")
            require(tags is None or tags == [] or tags == [expected_tag],
                    "archive contains a tag other than the intended Happy revision tag")
            layers = entry.get("Layers")
            require(isinstance(layers, list) and 0 < len(layers) <= MAX_MEMBERS, "invalid layer list")
            config_name = member_path(entry.get("Config"))
            require(config_name not in ("manifest.json", "oci-layout", "index.json"),
                    "invalid image config path")
            config_data = metadata(config_name, "image config")
            require("sha256:" + hashlib.sha256(config_data).hexdigest() == args.image_id,
                    "image ID does not match the expected config digest")
            config = json_object(config_data)
            require(config["os"] == "linux" and config["architecture"] == args.arch,
                    "archive image platform does not match the intended NAS")
            require(config["config"]["Labels"]["org.opencontainers.image.revision"] == args.revision,
                    "archive image revision label does not match")
            rootfs = config["rootfs"]
            diffs = rootfs["diff_ids"]
            require(rootfs["type"] == "layers" and isinstance(diffs, list) and len(diffs) == len(layers)
                    and all(isinstance(x, str) and re.fullmatch(IMAGE_ID, x) for x in diffs),
                    "image config rootfs and manifest layers do not agree")
            reserved = {"manifest.json", "oci-layout", "index.json", config_name}
            uncompressed = 0
            for layer, diff in zip(layers, diffs):
                name = member_path(layer)
                require(name not in reserved, "layer references image metadata")
                uncompressed = verify_layer(archive, regular(name, "layer"), diff, uncompressed)
            verify_oci_view(members, regular, metadata, args.image_id, config_name, layers,
                            args.arch, tags, args.revision)
        after = os.fstat(stream.fileno())
        require((before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                "archive changed during verification")
    return {"status": "archive-preflight-only", "platform": "linux/" + args.arch,
            "image_id": args.image_id, "revision": args.revision, "repo_tags": tags or [],
            "archive_sha256": archive_hash}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--arch", required=True, choices=("amd64", "arm64"))
    args = parser.parse_args()
    try:
        result = verify(args)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, RecursionError) as error:
        parser.exit(1, f"archive preflight failed: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
