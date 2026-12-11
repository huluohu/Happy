#!/usr/bin/env python3
"""Check one explicitly selected candidate against the existing checksum manifest."""
import hashlib
import hmac
import importlib.util
import os
import pathlib
import re
import stat
import sys

MANIFEST_CAP = 64 << 10
ARTIFACT_CAP = 1 << 30
CHUNK = 1 << 20
SHA256 = re.compile(r"[0-9a-f]{64}")
ROW = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)")
PACKAGE = re.compile(r"happy-([A-Za-z0-9._-]+)-(linux|darwin)-(amd64|arm64)\.tar\.gz")
USAGE = (
    "usage: verify-release-artifact.py SHA256SUMS --name EXPECTED_BASENAME --file SELECTED_ARCHIVE\n"
    "   or: verify-release-artifact.py SHA256SUMS --version VERSION --target OS/ARCH "
    "--flavor portable|systemd --file SELECTED_ARCHIVE\n"
    "Append --manifest-sha256 TRUSTED_SHA256 to either form to pin the manifest."
)

sys.dont_write_bytecode = True
DIRECTORY = pathlib.Path(__file__).parent


def load_helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PACKAGES = load_helper("native_packages", DIRECTORY / "native-packages.py")
SAFE_OPEN = load_helper("cold_backup_open", DIRECTORY.parent / "docker" / "verify-cold-backup.py")


def read_explicit(path, limit, consume):
    if sys.platform != "linux" or not hasattr(os, "O_PATH") or not path or path.endswith(("/", "/.")):
        raise ValueError
    components = [p for p in path.split("/") if p not in ("", ".")]
    if not components or ".." in components:
        raise ValueError
    *parents, leaf = components
    root = "/" if path.startswith("/") else "."
    with SAFE_OPEN.open_parent(root, parents) as parent:
        def inspect(directory):
            return os.stat(leaf, dir_fd=directory, follow_symlinks=False)

        # Inspect the named inode without opening it for data. Only the
        # kernel link to this held, known regular descriptor is followed.
        path_fd = os.open(leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            before = os.fstat(path_fd)
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
                raise ValueError
            expected = SAFE_OPEN.fingerprint(before)
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
            with os.fdopen(os.open(f"/proc/self/fd/{path_fd}", flags), "rb", buffering=0) as file:
                if SAFE_OPEN.fingerprint(os.fstat(file.fileno())) != expected:
                    raise ValueError
                value = consume(file, before.st_size)
                if SAFE_OPEN.fingerprint(os.fstat(file.fileno())) != expected:
                    raise ValueError
            with SAFE_OPEN.open_parent(root, parents) as current:
                if SAFE_OPEN.fingerprint(inspect(current)) != expected:
                    raise ValueError
            return value
        finally:
            os.close(path_fd)


def manifest_digest(raw, selected, exact_version=None):
    candidate = PACKAGE.fullmatch(selected)
    if not candidate or not raw.endswith(b"\n"):
        raise ValueError
    lines = raw[:-1].decode("ascii").split("\n")
    entries = {}
    for line in lines:
        row = ROW.fullmatch(line)
        if not row or row[2] in entries:
            raise ValueError
        entries[row[2]] = row[1]
    # Reuse the current producer's package family; do not treat arbitrary
    # manifest fields as paths or let a subset masquerade as the producer file.
    version = candidate[1]
    versions = [version]
    if candidate[2] == "linux" and version.startswith("native-") and version[7:]:
        versions.append(version[7:])
    if exact_version is not None:
        versions = [exact_version]
    profiles = [sorted(sum(PACKAGES.archive_names(v), [])) for v in versions]
    if list(entries) not in profiles or selected not in entries:
        raise ValueError
    return entries[selected]


def digest_file(file, size):
    checksum = hashlib.sha256()
    remaining = size
    while remaining:
        part = file.read(min(remaining, CHUNK))
        if not part:
            raise ValueError
        checksum.update(part)
        remaining -= len(part)
    return checksum.hexdigest()


def read_manifest(file, size):
    content = bytearray()
    while len(content) < size:
        part = file.read(size - len(content))
        if not part:
            raise ValueError
        content.extend(part)
    if file.read(1):
        raise ValueError
    return bytes(content)


def selected_name(version, target, flavor):
    portable, native = PACKAGES.archive_names(version)
    targets = ["/".join(pair) for pair in PACKAGES.TARGETS]
    if flavor == "portable":
        return portable[targets.index(target)]
    if flavor == "systemd":
        linux_targets = [value for value in targets if value.startswith("linux/")]
        return native[linux_targets.index(target)]
    raise ValueError


def main(args):
    exact_version = None
    manifest_pin = None
    try:
        if len(args) in (7, 11) and args[-2] == "--manifest-sha256":
            manifest_pin = args[-1]
            if not SHA256.fullmatch(manifest_pin):
                raise ValueError
            args = args[:-2]
        if len(args) == 5 and args[1::2] == ["--name", "--file"]:
            manifest, _, want, _, selected = args
        elif len(args) == 9 and args[1::2] == ["--version", "--target", "--flavor", "--file"]:
            manifest, _, exact_version, _, target, _, flavor, _, selected = args
            want = selected_name(exact_version, target, flavor)
        else:
            print(USAGE, file=sys.stderr)
            return 2
        if want != os.path.basename(selected) or not PACKAGE.fullmatch(want):
            raise ValueError
        raw_manifest = read_explicit(manifest, MANIFEST_CAP, read_manifest)
        if manifest_pin is not None and not hmac.compare_digest(
            manifest_pin, hashlib.sha256(raw_manifest).hexdigest()
        ):
            print("manifest_checksum_mismatch", file=sys.stderr)
            return 1
        expected = manifest_digest(raw_manifest, want, exact_version)
        actual = read_explicit(selected, ARTIFACT_CAP, digest_file)
    except (OSError, ValueError):
        print("candidate_checksum_unavailable", file=sys.stderr)
        return 2
    if not hmac.compare_digest(expected, actual):
        print("candidate_checksum_mismatch", file=sys.stderr)
        return 1
    print("candidate_checksum_match_unsigned")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
