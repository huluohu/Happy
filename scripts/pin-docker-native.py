#!/usr/bin/env python3
"""Verify a reviewed native Docker pair before loading or write a service-only override. No Docker calls."""
import argparse
import json
import sys
from hashlib import sha256
import os
from pathlib import Path
import re
import runpy
import stat
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
check = runpy.run_path(str(ROOT / "scripts/verify-platform-cohort.py"))
pin = runpy.run_path(str(ROOT / "docker/local-image-pin.py"))
need = check["need"]
ARCHES = ("amd64", "arm64")


def inspect_file(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "not a single regular file")
    return pin["_identity"](info)


def require_untagged(path):
    # A Docker load must not replace a named local image. The cohort reader
    # checks OCI aliases against RepoTags; also reject legacy repositories.
    member_path = runpy.run_path(str(ROOT / "scripts/verify-nas-image.py"))["member_path"]
    with tarfile.open(path, mode="r:") as archive:
        names = set()
        for item in archive:
            need(len(names) < 10000, "too many Docker archive members")
            name = member_path(item.name)
            need(name not in names and (item.isdir() or (item.isreg() and not item.issparse())),
                 "unexpected Docker save member")
            names.add(name)
        manifest, = check["metadata"](archive, "manifest.json")
        need(manifest.get("RepoTags") in (None, []), "Docker save carries a tag")
        if "repositories" in names:
            need(check["metadata"](archive, "repositories") == {}, "legacy Docker tags")


def hold_linux(args, held):
    # Capture both native counterparts before reading even the first Docker
    # archive. An independently pinned digest does not detect inode replacement.
    rows = {}
    versions = set()
    for arch in ARCHES:
        name, digest = getattr(args, "linux_" + arch)
        path = Path(name)
        match = re.fullmatch(r"happy-native-([A-Za-z0-9._-]+)-linux-" + arch + r"\.tar\.gz", path.name)
        need(match and str(path) == name and path.is_absolute() and path.resolve(strict=True) == path
             and check["H"].fullmatch(digest), "invalid native archive selection")
        stamp = inspect_file(path)
        need(all(old[:2] != stamp[:2] for old in held.values()), "duplicate archive")
        held[path] = stamp
        versions.add(match[1])
        rows[arch] = dict(platform="linux", architecture=arch, path=name, sha256=digest)
    need(len(versions) == 1 and len({row["sha256"] for row in rows.values()}) == 2,
         "mixed native archive names or pins")
    return rows


def native_programs(rows, doc, held):
    results = {}
    release = None
    for arch, row in rows.items():
        # Reuse the detached Linux archive verifier. It checks both program
        # records, modes, ELF machines, bytes and the source/tree/arch tuple.
        proof = check["artifact"](row, doc["source"], doc["tree"], doc["binaries"][arch], None)
        path = Path(row["path"])
        stamp = held[path]
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            need(pin["_identity"](os.fstat(stream.fileno())) == stamp, "native archive replaced")
            with tarfile.open(fileobj=stream, mode="r:gz") as bundle:
                manifest = check["metadata"](bundle, "manifest.json")
            need(pin["_identity"](os.fstat(stream.fileno())) == stamp
                 and inspect_file(path) == stamp and path.resolve(strict=True) == path,
                 "native archive changed during manifest read")
        sequence = manifest["releaseSequence"]
        identity = manifest["releaseId"], sequence
        need(manifest["format"] == "happy-native-linux-v1" and type(manifest["adapterABI"]) is int
             and manifest["adapterABI"] == 1 and manifest["os"] == "linux" and manifest["cgoEnabled"] is False
             and manifest["isa"] == {"amd64": "v1", "arm64": "v8.0"}[arch]
             and isinstance(identity[0], str) and identity[0] and type(sequence) is int and sequence > 0
             and (release is None or identity == release), "native target or release differs")
        release = identity
        results[arch] = dict(archiveSHA256=proof["artifactSHA256"], happySHA256=proof["happySHA256"],
                             helperSHA256=proof["helperSHA256"])
    return results


def received_oci(root, approved, doc, rows, repository, held):
    from contextlib import ExitStack

    # Reconstruct the producer's bytes from the already verified pair.
    # No name or descriptor in the transferred OCI layout drives I/O.
    builder = runpy.run_path(str(ROOT / "scripts/build-docker-native.py"))
    stamp = pin["_identity"]
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with ExitStack() as stack:
        def anchor():
            fd = os.open("/", os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_PATH", os.O_RDONLY))
            try:
                for part in root.parts[1:]:
                    child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_PATH", os.O_RDONLY),
                                    dir_fd=fd)
                    os.close(fd)
                    fd = child
                stack.callback(os.close, fd)
                return fd
            except BaseException:
                os.close(fd)
                raise

        parent = anchor()
        original = stamp(os.fstat(parent))
        directories = {}
        files = {}

        def directory(base, name, names):
            before = stamp(os.stat(name, dir_fd=base, follow_symlinks=False))
            fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=base)
            stack.callback(os.close, fd)
            need(stamp(os.fstat(fd)) == before, "OCI directory replaced")
            directories[base, name] = (fd, before)
            pending = set(names)
            with os.scandir(fd) as entries:
                for entry in entries:
                    need(entry.name in pending, "unexpected OCI entry")
                    pending.remove(entry.name)
            need(not pending, "missing OCI entry")
            return fd

        def member(base, name, size, digest):
            info = os.stat(name, dir_fd=base, follow_symlinks=False)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size,
                 "unexpected OCI member")
            before = stamp(info)
            fd = os.open(name, flags, dir_fd=base)
            try:
                need(stamp(os.fstat(fd)) == before, "OCI member replaced")
                remaining, actual = size, sha256()
                while remaining:
                    chunk = os.read(fd, min(remaining, 1 << 20))
                    need(chunk, "short OCI member")
                    remaining -= len(chunk)
                    actual.update(chunk)
                need(not os.read(fd, 1) and actual.hexdigest() == digest
                     and stamp(os.fstat(fd)) == before, "OCI member differs")
            finally:
                os.close(fd)
            files[base, name] = before

        def archive(row):
            path = Path(row["path"])
            stream = os.fdopen(os.open(path.name, flags, dir_fd=parent), "rb")
            if stamp(os.fstat(stream.fileno())) != held[path]:
                stream.close()
                raise ValueError("Docker archive replaced")
            return stream

        source = dict(sourceCommit=doc["source"], sourceTree=doc["tree"])
        products = {arch: dict(sha256=doc["binaries"][arch]) for arch in ARCHES}
        index, inventory, _, expected = builder["layout_material"](
            rows, source, products, "https://github.com/" + repository, open_archive=archive)
        need(sha256(expected).hexdigest() == approved, "OCI receipt pin differs")
        member(parent, "oci-receipt.json", len(expected), approved)
        layout = directory(parent, "oci", ("oci-layout", "index.json", "blobs"))
        blobs = directory(layout, "blobs", ("sha256",))
        store = directory(blobs, "sha256", inventory)
        version = builder["encoded"]({"imageLayoutVersion": "1.0.0"})
        member(layout, "oci-layout", len(version), sha256(version).hexdigest())
        member(layout, "index.json", len(index), sha256(index).hexdigest())
        for name, size in inventory.items():
            member(store, name, size, name)
        for (base, name), before in files.items():
            need(stamp(os.stat(name, dir_fd=base, follow_symlinks=False)) == before, "OCI file changed")
        for (base, name), (fd, before) in reversed(directories.items()):
            need(stamp(os.fstat(fd)) == before == stamp(os.stat(name, dir_fd=base, follow_symlinks=False)),
                 "OCI directory changed")
        need(stamp(os.fstat(parent)) == original == stamp(os.fstat(anchor())), "OCI parent changed")
        return "sha256:" + sha256(index).hexdigest()


def verified_pair(args, *, before_load=False):
    receipt = args.pair
    need(receipt.name == "docker-pair.json" and receipt.is_absolute()
         and receipt.resolve(strict=True) == receipt and receipt.is_file(), "invalid receipt")
    held = {}
    if before_load:
        for path in (receipt, *(receipt.with_name("happy-linux-" + arch + ".tar") for arch in ARCHES)):
            held[path] = inspect_file(path)
    linux = hold_linux(args, held) if before_load and getattr(args, "linux_amd64", None) else None
    with receipt.open("rb") as stream:
        raw = stream.read((64 << 10) + 1)
    need(0 < len(raw) <= 64 << 10 and sha256(raw).hexdigest() == args.pair_sha256, "pair pin differs")
    doc = check["obj"](raw)
    need(set(doc) == {"source", "tree", "artifacts", "binaries"} and check["REV"].fullmatch(args.revision)
         and args.revision == doc["source"] and check["REV"].fullmatch(doc["tree"])
         and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*", args.repository),
         "unexpected release")
    rows, binaries = doc["artifacts"], doc["binaries"]
    need(type(binaries) is dict and set(binaries) == set(ARCHES)
         and all(check["H"].fullmatch(value) for value in binaries.values())
         and len(set(binaries.values())) == 2 and type(rows) is list and len(rows) == 2
         and {r["architecture"] for r in rows} == set(ARCHES), "invalid architecture pair")
    images = {}
    local_rows = []
    for row in rows:
        arch = row["architecture"]
        name = "happy-linux-" + arch + ".tar"
        # The receipt may have been transported. Never open a producer-supplied
        # absolute path on this host. Read only fixed siblings of the pinned JSON.
        need(row["platform"] == "docker" and Path(row["path"]).name == name, "unexpected archive")
        local = dict(row, path=str(receipt.with_name(name)))
        local_rows.append(local)
        proof = check["artifact"](local, args.revision, doc["tree"], binaries[arch], None,
                                  docker_source="https://github.com/" + args.repository)
        if before_load:
            require_untagged(receipt.with_name(name))
        images[arch] = dict(archive=name, archiveSHA256=row["sha256"], imageID=proof["imageID"])
    approved = getattr(args, "oci_receipt_sha256", None)
    if approved is not None:
        need(before_load and check["H"].fullmatch(approved), "invalid OCI receipt selection")
        images[args.arch]["ociIndexDigest"] = received_oci(
            receipt.parent, approved, doc, local_rows, args.repository, held)
    if linux:
        images[args.arch]["nativePrograms"] = native_programs(linux, doc, held)
    need(all(inspect_file(path) == stamp and path.resolve(strict=True) == path for path, stamp in held.items()),
         "pair changed during inspection")
    return images[args.arch]


def render(args):
    image = verified_pair(args)["imageID"]
    need(args.image == image, "image ID differs from selected archive configuration")
    return pin["service"](image, args.arch)


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(option_string + " supplied twice")
        setattr(namespace, self.dest, value)


def fresh_storage(raw, project, directory, image, arch):
    # Read only the Compose model on stdin. No Engine, credentials or host
    # storage access. Align the startup command with managementBindAddress
    # and core.PrivateNetworkPrefix, not ipaddress.is_private (also true
    # for loopback and documentation ranges).
    need(0 < len(raw) <= 65536, "invalid Compose model length")
    model = check["obj"](raw)
    need(set(model) == {"name", "services", "volumes", "networks"}, "unexpected Compose project")
    upgrade = runpy.run_path(str(ROOT / "docker/upgrade-storage-local.py"))
    need(upgrade["PROJECT"].fullmatch(project) and directory.startswith("/")
         and not directory.startswith("//") and directory not in ("/", "/dev/null")
         and os.path.normpath(directory) == directory, "invalid storage selection")
    service = model["services"]["happy"]
    need(service.get("image") == image and service.get("platform") == "linux/" + arch
         and service.get("pull_policy") == "never"
         # Compose may render the inherited image entrypoint as JSON null.
         # An empty string or list clears it and must still be refused.
         and service.get("entrypoint") is None
         and not set(service).intersection({"build", "environment", "env_file",
                                            "secrets", "configs", "volumes_from", "network_mode"})
         and not service.get("privileged") and not service["healthcheck"].get("disable"),
         "unexpected storage service")
    command = service["command"]
    listen = upgrade["flag_value"](command, "-listen")
    match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{3,4})", listen)
    need(match and 1024 <= int(match[1]) <= 65535, "invalid management port")
    port = match[1]
    subnet = upgrade["flag_value"](command, "-container-management-network")
    need(upgrade["management_subnet_allowed"](subnet), "invalid management subnet")
    state = upgrade["STATE"]
    origin = "https://localhost:" + port
    expected = ["-data", state, "-listen", listen, "-container-bind", "0.0.0.0:" + port,
                "-password-policy", state + "/password-policy.json",
                "-container-management-network", subnet, "-management-origin", origin,
                "-management-tls-input", state + "/management-tls.json"]
    health = ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", listen,
              "-management-origin", origin, "-management-ca", state + "/management-ca.pem"]
    upgrade["validate_render"](model, project, port, subnet, directory, expected, health)


def check_service_pin(args):
    # Default to the service-only override. Only an explicitly selected
    # local install/upgrade project can identify its external volume.
    # Pin the original file on both sides of the potentially slow archive checks.
    path = args.check_output
    def snapshot():
        need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent
             and not path.parent.stat().st_mode & 0o022, "unsafe pin directory")
        return pin["snapshot"](path)

    if args.fresh_storage_project is not None:
        fresh_storage(sys.stdin.buffer.read(65537), args.fresh_storage_project, args.storage_dir,
                      args.image, args.arch)
    saved = snapshot()
    need(saved is not None and check["H"].fullmatch(args.archive_sha256), "missing pin or digest")
    selected = verified_pair(args, before_load=True)
    expected = pin["service"](selected["imageID"], args.arch)
    if args.installed_project is not None:
        project = args.installed_project
        mount = runpy.run_path(str(ROOT / "docker/verify-restore-mount.py"))
        volume = project + "_happy_data"
        need(re.fullmatch(mount["PROJECT"], project) and re.fullmatch(mount["VOLUME"], volume)
             and path.name == f"docker-compose.local-{project}.yml", "unexpected local project")
        expected = pin["content"](selected["imageID"], args.arch, volume)
    need(selected["archiveSHA256"] == args.archive_sha256 and selected["imageID"] == args.image
         and saved[1] == expected and snapshot() == saved, "service override differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--pair", action=Once, type=Path, required=True, help="absolute path to docker-pair.json")
    parser.add_argument("--oci-receipt-sha256", action=Once,
                        help="with --inspect-before-load, verify both transferred OCI platforms against "
                             "the adjacent oci-receipt.json, its independent SHA-256 and both Docker archives")
    parser.add_argument("--pair-sha256", action=Once, required=True, help="independently reviewed receipt SHA-256")
    parser.add_argument("--revision", action=Once, required=True, help="full release Git SHA")
    parser.add_argument("--repository", action=Once, required=True, help="GitHub owner/repository")
    parser.add_argument("--arch", action=Once, choices=ARCHES, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inspect-before-load", action="store_true",
                      help="verify both untagged archives and print the selected archive and expected ID only")
    mode.add_argument("--image", action=Once, help="full sha256:… config ID from local image inspect")
    dest = parser.add_mutually_exclusive_group()
    dest.add_argument("--output", action=Once, type=Path, help="new absolute override YAML path")
    dest.add_argument("--check-output", action=Once, type=Path,
                      help="only verify an existing private service override against both untagged archives "
                           "and --image; no Docker call, no writes, exit 0 on exact match")
    parser.add_argument("--archive-sha256", action=Once,
                        help="independently approved SHA-256 of the selected tar; required only with --check-output")
    parser.add_argument("--installed-project", action=Once, metavar="PROJECT",
                        help="only with --check-output: verify docker-compose.local-PROJECT.yml "
                             "from install-local or upgrade-local, including PROJECT_happy_data; "
                             "checks the file, not the running installation or volume")
    parser.add_argument("--fresh-storage-project", action=Once, metavar="PROJECT",
                        help="check fresh split Compose config JSON from stdin before importing private files")
    parser.add_argument("--storage-dir", action=Once, help="independently expected absolute file mount source")
    for arch in ARCHES:
        parser.add_argument("--linux-" + arch, nargs=2, action=Once, metavar=("NATIVE_TAR", "SHA256"),
                            help="compare both independently approved Linux archives before load (ABI1)")
    args = parser.parse_args()
    if args.oci_receipt_sha256 is not None and not args.inspect_before_load:
        parser.error("--oci-receipt-sha256 requires --inspect-before-load")
    if args.linux_amd64 or args.linux_arm64:
        if not (args.inspect_before_load and args.linux_amd64 and args.linux_arm64):
            parser.error("supply both --linux-amd64 and --linux-arm64 only with --inspect-before-load")
    if args.fresh_storage_project is not None or args.storage_dir is not None:
        if not (args.fresh_storage_project and args.storage_dir and args.check_output
                and args.installed_project is None):
            parser.error("fresh storage requires --fresh-storage-project, --storage-dir and a service-only --check-output")
    if args.installed_project is not None and args.check_output is None:
        parser.error("--installed-project requires --check-output")
    if (args.check_output is not None) != (args.archive_sha256 is not None):
        parser.error("supply --check-output and --archive-sha256 together")
    if args.inspect_before_load == (args.output is not None or args.check_output is not None):
        parser.error("choose --output or --check-output only with --image")
    try:
        if args.inspect_before_load:
            selected = verified_pair(args, before_load=True)
            print(json.dumps(dict(status="archive-verified-not-loaded", architecture=args.arch,
                                  revision=args.revision, **selected), sort_keys=True))
            return
        if args.check_output is not None:
            check_service_pin(args)
            return
        target = args.output
        need(target.is_absolute() and target.parent.resolve(strict=True) == target.parent
             and not target.parent.stat().st_mode & 0o022 and not os.path.lexists(target), "unsafe output")
        content = render(args)
        with tempfile.TemporaryDirectory(dir=target.parent) as work:
            stage = Path(work) / "pin"
            with stage.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(content)
            need(stage.read_bytes() == content, "override changed")
            os.link(stage, target, follow_symlinks=False)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, EOFError, RecursionError,
            tarfile.TarError, zlib.error):
        if args.inspect_before_load:
            if args.oci_receipt_sha256 is not None:
                parser.exit(1, "Refused: verify the approved pair, OCI layout, receipt pins and source.\n")
            if args.linux_amd64:
                parser.exit(1, "Refused: verify both Linux native archives and pins, Docker pair and source.\n")
            parser.exit(1, "Refused: verify the approved pair, untagged archives, repository and revision.\n")
        if args.fresh_storage_project is not None:
            parser.exit(1, "Refused: verify split project, mounts, HTTPS port, private subnet, image and pin.\n")
        if args.check_output is not None:
            parser.exit(1, "Refused: verify the approved pair, archive digest, image ID and private service override.\n")
        parser.exit(1, "Refused: verify the approved pair, repository, revision, local image ID and new output.\n")


if __name__ == "__main__":
    main()
