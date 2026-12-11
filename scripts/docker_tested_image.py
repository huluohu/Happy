"""Image binding for the disposable Docker test, not a release receipt."""
import json
import os
import re
import tempfile

IMAGE_ID = r"sha256:[a-f0-9]{64}"
CONTAINER_ID = r"[a-f0-9]{64}"


def capture(execute, reference):
    rows = json.loads(execute(["docker", "image", "inspect", reference]))
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise ValueError("expected exactly one owned candidate image")
    image = rows[0]
    candidate, arch = image.get("Id"), image.get("Architecture")
    if (not isinstance(candidate, str) or not re.fullmatch(IMAGE_ID, candidate)
            or image.get("Os") != "linux" or arch not in ("amd64", "arm64")):
        raise ValueError("invalid owned candidate identity or platform")
    return candidate, arch


def bind(details, container, image, *, previous=None):
    if (not re.fullmatch(CONTAINER_ID, container) or container == previous
            or details.get("Id") != container or details.get("Image") != image):
        raise ValueError("owned container did not use the exact tested image or was not recreated")


def _read_container(execute, container):
    if not re.fullmatch(CONTAINER_ID, container):
        raise ValueError("expected one exact tested image container ID before inspect")
    rows = json.loads(execute(["docker", "inspect", container]))
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise ValueError("expected one exact tested image container inspect result")
    return rows[0]


def inspect_container(execute, container, image, *, previous=None):
    item = _read_container(execute, container)
    bind(item, container, image, previous=previous)
    return item


def capture_built_container(execute, container):
    """Bind a default Compose build from its actual service, not a mutable tag."""
    item = _read_container(execute, container)
    image = item.get("Image")
    if not isinstance(image, str) or not re.fullmatch(IMAGE_ID, image):
        raise ValueError("default Compose built service lacks an immutable image ID")
    bind(item, container, image)
    return image, item


def write_receipt(path, image):
    if not re.fullmatch(IMAGE_ID, image):
        raise ValueError("invalid tested image ID")
    # Publish a complete 0600 file atomically; an existing file or symlink wins.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".tested-image-") as tmp:
        tmp.write((image + "\n").encode("ascii"))
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path, follow_symlinks=False)
