#!/usr/bin/env python3
"""Build one offline, signed OpenWrt 24.10 x86-64 or ARM64 opkg feed. Never installs."""
import argparse
from contextlib import contextmanager
import ctypes
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("happy_openwrt_apk", ROOT / "build-signed-apk.py")
APK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(APK)
STAGE = APK.STAGE
TARGET = "linux-amd64"
IPK_ARCH = {"linux-amd64": "x86_64", "linux-arm64": "aarch64_generic"}
PAYLOAD_FORMAT = "happy-openwrt-24.10-ipk-payload-v1"


DIRECTORY_MODE = 0o755


def archive_bytes(entries):
    result = io.BytesIO()
    with gzip.GzipFile(fileobj=result, filename="", mode="wb", compresslevel=9, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as out:
            for name, perms, data in entries:
                # data is None for a directory.
                member = STAGE.archive_member("./" + name, perms, 0 if data is None else len(data))
                if data is None:
                    member.type = tarfile.DIRTYPE
                out.addfile(member, None if data is None else io.BytesIO(data))
    return result.getvalue()


def tar_bytes(rows):
    return archive_bytes(rows)


def payload_layout(paths):
    """The exact member order of an installed payload: every directory before the first
    file below it. opkg extracts listed entries only and never creates a missing parent
    directory; a file below an absent directory is lost with
    "wfopen: ...: No such file or directory"."""
    directories = {"/".join(parts[:cut]) for path in paths
                   for parts in (path.split("/"),) for cut in range(1, len(parts))}
    return sorted(directories | set(paths))


def payload_bytes(rows):
    files = {name: (perms, data) for name, perms, data in rows}
    entries = []
    for path in payload_layout(files):
        if path in files:
            entries.append((path, *files[path]))
        else:
            # OpenWrt's own packages carry directories as "dir/".
            entries.append((path + "/", DIRECTORY_MODE, None))
    return archive_bytes(entries)


def opkg_arch(target):
    if target not in IPK_ARCH:
        raise ValueError("unsupported OpenWrt 24.10 target")
    return IPK_ARCH[target]


def make_ipk(binary, approved, version, target=TARGET):
    arch = opkg_arch(target)
    if not APK.VERSION.fullmatch(version) or not STAGE.SHA256.fullmatch(approved):
        raise ValueError("invalid version or independently approved digest")
    rows = APK.approved_rows(binary, approved, target, PAYLOAD_FORMAT)
    data_archive = payload_bytes(sorted(rows))
    size = sum(len(data) for _, _, data in rows)
    control = (
        "Package: happy\n"
        f"Version: {version}\n"
        f"Depends: {', '.join(STAGE.RUNTIME_DEPENDS)}\n"
        f"Architecture: {arch}\n"
        "License: LicenseRef-Happy\n"
        "Section: net\n"
        f"Installed-Size: {size}\n"
        "Description: Happy native private network management\n"
    ).encode()
    metadata = tar_bytes([("control", 0o644, control), ("conffiles", 0o644, b"/etc/config/happy\n")])
    package = tar_bytes([("debian-binary", 0o644, b"2.0\n"), ("control.tar.gz", 0o644, metadata),
                         ("data.tar.gz", 0o644, data_archive)])
    index = control + (
        f"Filename: happy_{version}_{arch}.ipk\n"
        f"Size: {len(package)}\n"
        f"SHA256sum: {hashlib.sha256(package).hexdigest()}\n\n"
    ).encode()
    return package, index


def host_usign(host):
    if not APK.TOOL_PATH.fullmatch(str(host)) or host.resolve(strict=True) != host:
        raise ValueError("use the canonical staging_dir/host of a verified OpenWrt 24.10 ImageBuilder")
    usign = host / "bin/usign"
    if not usign.is_file() or not os.access(usign, os.X_OK):
        raise ValueError("verified usign unavailable")
    return usign


def index_selection(index, target=TARGET):
    arch = opkg_arch(target)
    keys = ("Package", "Version", "Depends", "Architecture", "License", "Section",
            "Installed-Size", "Description", "Filename", "Size", "SHA256sum")
    if len(index) > 8192 or not index.endswith(b"\n\n"):
        raise ValueError("invalid feed index size")
    lines = index[:-2].decode("ascii").split("\n")
    records = [line.partition(": ") for line in lines]
    if tuple(x[0] for x in records) != keys or any(not sep or not v for _, sep, v in records):
        raise ValueError("only one canonical Happy package is supported")
    f = {k: v for k, _, v in records}
    version = f["Version"]
    if (f["Package"] != "happy" or not APK.VERSION.fullmatch(version)
            or f["Depends"] != ", ".join(STAGE.RUNTIME_DEPENDS) or f["Architecture"] != arch
            or f["License"] != "LicenseRef-Happy" or f["Section"] != "net"
            or f["Description"] != "Happy native private network management"
            or f["Filename"] != f"happy_{version}_{arch}.ipk"
            or not STAGE.SHA256.fullmatch(f["SHA256sum"])):
        raise ValueError("feed index does not match the supported package")
    for key in ("Installed-Size", "Size"):
        if not re.fullmatch(r"[1-9][0-9]{0,7}", f[key]) or int(f[key]) > 80 << 20:
            raise ValueError("package size out of range")
    return f["Filename"], int(f["Size"]), f["SHA256sum"]


def verify_control_archive(compressed, index):
    # index_selection has already required the closed canonical signed index.
    # Match the exact uncompressed USTAR layout emitted by make_ipk. Limit
    # gzip expansion before inspecting bytes; do not parse arbitrary headers
    # or accept alternate names, metadata, padding or duplicate members.
    control = index.split(b"\nFilename: ", 1)[0] + b"\n"
    expected = gzip.decompress(tar_bytes([("control", 0o644, control),
                                         ("conffiles", 0o644, b"/etc/config/happy\n")]))
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as reader:
            actual = reader.read(len(expected) + 1)
    except (OSError, EOFError, zlib.error) as error:
        raise ValueError("invalid IPK control archive") from error
    if actual != expected:
        raise ValueError("IPK control archive differs from the signed index or canonical layout")


def verified_payload(package, index, target=TARGET):
    """Bind the index to the installed native files and their manifest without extracting."""
    index_selection(index, target)
    data_name = "./data.tar.gz"
    installed = {}
    order = []
    executable = None
    installed_init = None
    try:
        with tarfile.open(fileobj=io.BytesIO(package), mode="r|gz") as outer:
            seen = set()
            for member in outer:
                if (not member.isfile() or member.name not in
                        {"./debian-binary", "./control.tar.gz", data_name} or member.name in seen
                        or not 0 < member.size <= 80 << 20):
                    raise ValueError("invalid IPK envelope")
                seen.add(member.name)
                if member.name != data_name:
                    if member.size > 8192:
                        raise ValueError("invalid IPK metadata size")
                    if member.name == "./debian-binary" and outer.extractfile(member).read(5) != b"2.0\n":
                        raise ValueError("invalid IPK format marker")
                    if member.name == "./control.tar.gz":
                        verify_control_archive(outer.extractfile(member).read(member.size), index)
                    continue
                with tarfile.open(fileobj=outer.extractfile(member), mode="r|gz") as data:
                    for entry in data:
                        path = entry.name[2:]
                        if (not (entry.isfile() or entry.isdir()) or not entry.name.startswith("./") or
                                any(p in {"", ".", ".."} for p in path.split("/")) or
                                entry.name in order or entry.uid or entry.gid):
                            raise ValueError("invalid or duplicate IPK payload entry")
                        order.append(entry.name)
                        if entry.isdir():
                            # The header carries "dir/" like OpenWrt's own packages; tarfile hides that slash.
                            if entry.size or entry.mode != DIRECTORY_MODE:
                                raise ValueError("invalid IPK payload directory")
                            continue
                        if path in installed:
                            raise ValueError("invalid or duplicate IPK payload entry")
                        limit = STAGE.MAX_BINARY if path == "usr/sbin/happy" else 1 << 20
                        if not 0 < entry.size <= limit or entry.offset_data + entry.size > STAGE.MAX_BINARY + (16 << 20):
                            raise ValueError("IPK payload exceeds verification bound")
                        raw = data.extractfile(entry).read(entry.size + 1)
                        if len(raw) != entry.size:
                            raise ValueError("truncated IPK payload entry")
                        installed[path] = (entry.mode, len(raw), hashlib.sha256(raw).hexdigest())
                        if path == "etc/init.d/happy":
                            installed_init = raw
                        if path == "usr/sbin/happy":
                            executable = raw
        if len(seen) != 3 or not installed_init or not executable:
            raise ValueError("missing IPK native files")
        if order != ["./" + name for name in payload_layout(installed)]:
            raise ValueError("IPK payload directories are missing, unexpected or out of order")
        STAGE.check_elf(executable, target)
        expected = {name: (mode, len(raw), hashlib.sha256(raw).hexdigest())
                    for name, mode, raw in APK.package_rows(executable, target, PAYLOAD_FORMAT)}
        helper = expected[STAGE.UCI_HELPER]
        if installed.get(STAGE.UCI_HELPER) != helper:
            raise ValueError("missing or invalid package-owned UCI helper")
        STAGE.require_split_reader_pin(installed_init, helper[2])
        if installed != expected:
            raise ValueError("IPK installed payload differs from the native package profile")
        size = sum(length for _, length, _ in installed.values())
        if f"Installed-Size: {size}".encode() not in index.splitlines():
            raise ValueError("IPK installed size does not match its payload")
        return installed
    except (tarfile.TarError, EOFError) as error:
        raise ValueError("invalid IPK archive") from error


def verify_split_reader_member(package, index, target=TARGET):
    return verified_payload(package, index, target)["usr/sbin/happy"][2]


def feed_manifest(arch, version, approved, public_digest, digests):
    return (json.dumps({
        "format": "happy-openwrt-24.10-signed-opkg-feed-v1", "architecture": arch, "version": version,
        "binarySha256": approved, "operatorPublicKeySha256": public_digest,
        "deviceQualification": "not-run", "artifacts": digests,
    }, sort_keys=True, indent=2) + "\n").encode()


@contextmanager
def approved_verifier(tool, digest, inputs):
    """Hold a separately reviewed, kernel-protected ImageBuilder executable.
    Linux x86_64 UAPI linux/fsverity.h: _IOWR('f', 134, struct fsverity_digest).
    Measuring proves immutable storage, not signer identity or a whole-file SHA.
    """
    if sys.platform != "linux" or os.uname().machine != "x86_64" or not STAGE.SHA256.fullmatch(digest):
        raise ValueError("require reviewed Linux x86_64 usign")
    import fcntl
    import struct
    if struct.calcsize("P") != 8:
        raise ValueError("require a 64-bit host process")

    for directory in (tool.parent.parent, tool.parent):
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o022 or os.access(directory, os.W_OK, effective_ids=True)):
            raise ValueError("require protected ImageBuilder host directories")

    descriptor = os.open(tool, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o6222
                or info.st_uid not in (0, os.geteuid()) or not 0 < info.st_size <= 16 << 20):
            raise ValueError("require a read-only ImageBuilder verifier")
        measured = bytearray(struct.pack("<HH", 0, 64) + bytes(64))
        if fcntl.ioctl(descriptor, 0xc0046686, measured, True) or struct.unpack_from("<HH", measured) not in (
                (1, 32), (2, 64)):
            raise ValueError("expected fs-verity on the reviewed executable")
        header = stream.read(20)
        if (header[:7] != b"\x7fELF\x02\x01\x01" or header[16:18] not in (b"\x02\0", b"\x03\0")
                or header[18:] != b"\x3e\0"):
            raise ValueError("require the approved host ELF, not a script or target executable")
        stream.seek(0)
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("ImageBuilder verifier differs from independent approval")
        stream.seek(0)
        executable = f"/proc/self/fd/{descriptor}"

        def checked_fd(selected):
            if (selected != tool or os.readlink(executable) != str(tool)
                    or STAGE.input_stamp(os.fstat(descriptor)) != STAGE.input_stamp(info)
                    or not os.path.samestat(os.stat(executable), info)
                    or not os.path.samestat(tool.lstat(), info)
                    or any(p.resolve(strict=True) != p or STAGE.input_stamp(p.lstat()) != stamp
                           for p, stamp in inputs)):
                raise ValueError("changed OpenWrt inputs or verifier")
            return descriptor

        checked_fd(tool)
        yield checked_fd
        checked_fd(tool)


def verify(feed, host, pub, public_digest, *, target=TARGET, retained=None, restore_to=None, verifier=None):
    arch = opkg_arch(target)
    if restore_to is not None and retained is None:
        raise ValueError("approved original required")
    usign = host_usign(host)
    observed = []
    if retained is not None:
        if (not retained.ipk.is_absolute() or retained.ipk.suffix != ".ipk"
                or retained.ipk.resolve(strict=True) != retained.ipk
                or not APK.VERSION.fullmatch(retained.version)
                or not STAGE.SHA256.fullmatch(retained.ipk_sha256)
                or not STAGE.SHA256.fullmatch(retained.binary_sha256)):
            raise ValueError("canonical retained IPK, package version and independent digests required")
        observed.append((retained.ipk, STAGE.input_stamp(retained.ipk.lstat())))
    if (not feed.is_absolute() or feed.resolve(strict=True) != feed or not feed.is_dir()
            or not STAGE.SHA256.fullmatch(public_digest)):
        raise ValueError("absolute canonical feed and independent public key digest required")
    public = STAGE.read_input(pub, 4096, observed=observed)
    if hashlib.sha256(public).hexdigest() != public_digest:
        raise ValueError("public key fingerprint mismatch")
    compressed = STAGE.read_input(feed / "Packages.gz", 16 << 10, observed=observed)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as reader:
        index = reader.read(8193)
    signed = STAGE.read_input(feed / "Packages.sig", 4096, observed=observed)
    filename, size, digest = index_selection(index, target)
    with tempfile.TemporaryDirectory(prefix="happy-opkg-verify-") as name:
        scratch = Path(name)
        index_file, key_file, signature = (scratch / x for x in ("Packages", "operator.pub", "Packages.sig"))
        for path, data in ((index_file, index), (key_file, public), (signature, signed)):
            path.write_bytes(data)
        options = {}
        if verifier is not None:
            fd = verifier(usign)
            options = {"executable":f"/proc/self/fd/{fd}", "pass_fds":(fd,)}
        subprocess.run([str(usign), "-V", "-m", str(index_file), "-p", str(key_file), "-x", str(signature)],
                       env={"PATH": str(host / "bin") + ":/usr/bin:/bin", "HOME": name, "LANG": "C"},
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=25, check=True, **options)
        if verifier is not None:
            verifier(usign)
    if retained is not None and (filename != f"happy_{retained.version}_{arch}.ipk"
                                 or digest != retained.ipk_sha256):
        raise ValueError("signed selection differs from the approved prior release")
    # The original copy can live away from its index and have a different name.
    # No fallback to a newer or republished package in the feed directory.
    selected = feed / filename if retained is None else retained.ipk
    package = STAGE.read_input(selected, 80 << 20, observed=observed)
    if len(package) != size or hashlib.sha256(package).hexdigest() != digest:
        raise ValueError("package disagrees with the signed index")
    installed = verified_payload(package, index, target)
    binary_digest = installed["usr/sbin/happy"][2]
    receipt = {"package": filename, "packageSha256": digest, "operatorPublicKeySha256": public_digest,
               "binarySha256": binary_digest}
    if retained is not None:
        if binary_digest != retained.binary_sha256:
            raise ValueError("retained native binary does not match the approved program")
        receipt.update(signedIndexSha256=hashlib.sha256(index).hexdigest(),
                       initSha256=installed["etc/init.d/happy"][2], version=retained.version,
                       readerSha256=installed[STAGE.UCI_HELPER][2],
                       installedManifestSha256=installed["usr/share/doc/happy/manifest.json"][2],
                       target=target)
    if any(STAGE.input_stamp(path.lstat()) != stamp for path, stamp in observed):
        raise ValueError("IPK verification material changed during readback")
    if restore_to is not None:
        if feed in restore_to.parents or host in restore_to.parents:
            raise ValueError("use an output area outside the source feed and ImageBuilder")
        artifacts = {filename: package, "Packages.gz": compressed, "Packages.sig": signed}
        pin = getattr(retained, "manifest_sha256", None)
        if pin is not None:
            if not STAGE.SHA256.fullmatch(pin):
                raise ValueError("independent original build manifest SHA-256 required")
            original = STAGE.read_input(feed / "manifest.json", 4096, observed=observed)
            # Only replay the original bytes. A valid signed index by itself
            # cannot establish the compressed bytes used by a historical feed.
            digests = {name: hashlib.sha256(data).hexdigest() for name, data in artifacts.items()}
            if ((feed / "manifest.json").lstat().st_nlink != 1 or hashlib.sha256(original).hexdigest() != pin
                    or original != feed_manifest(arch, retained.version, binary_digest, public_digest, digests)):
                raise ValueError("original feed manifest does not match the retained release")
            artifacts["manifest.json"] = original
        publish_feed(restore_to, artifacts, receipt, observed, host, pub, public_digest, target=target)
    return receipt


def retained_root(parent):
    # The pair receiver requires exactly two feeds and the receipt. Adding a
    # fresh directory inside either footprint would invalidate that release.
    # Recognize the layout by names/types only, not as evidence of approval.
    def matches(name, kind):
        try:
            return kind((parent / name).lstat().st_mode)
        except FileNotFoundError:
            return False

    if matches("openwrt-ipk-pair.json", stat.S_ISREG) and all(
            matches(label, stat.S_ISDIR) for label in IPK_ARCH.values()):
        return True
    if not all(matches(name, stat.S_ISREG) for name in ("Packages.gz", "Packages.sig")):
        return False
    # Restored standalone feeds can omit manifest.json.
    with os.scandir(parent) as entries:
        for entry in entries:
            for label in IPK_ARCH.values():
                suffix = f"_{label}.ipk"
                if (entry.name.startswith("happy_") and entry.name.endswith(suffix)
                        and APK.VERSION.fullmatch(entry.name[6:-len(suffix)])
                        and entry.is_file(follow_symlinks=False)):
                    return True
    return False


def publication_target(output):
    parent = output.parent
    if (sys.platform != "linux" or not output.is_absolute() or output.name in ("", ".", "..")
            or parent.resolve(strict=True) != parent or os.path.lexists(output)):
        raise ValueError("expected a new absolute feed path on Linux")
    info = parent.stat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("private output parent required")
    if any(retained_root(parent) for parent in output.parents):
        raise ValueError("choose an output outside existing Happy IPK feeds and pairs")
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise ValueError("atomic no-replace rename unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    return info, rename


def publish_feed(output, artifacts, receipt, observed, host, pub, public_digest, *, target, original_parent=None):
    """Publish a checked new or retained feed without replacing any existing directory."""
    parent = output.parent
    info, rename = publication_target(output)
    if original_parent is not None and not os.path.samestat(original_parent, info):
        raise ValueError("feed parent changed during signing")
    with tempfile.TemporaryDirectory(prefix=".happy-opkg-", dir=parent) as scratch:
        staged = Path(scratch) / "feed"
        staged.mkdir(mode=0o700)
        pins = list(observed)
        for name, data in artifacts.items():
            path = staged / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as entry:
                entry.write(data)
                entry.flush()
                os.fsync(fd)
                file_info = os.fstat(fd)
                if stat.S_IMODE(file_info.st_mode) != 0o600 or file_info.st_nlink != 1:
                    raise ValueError("unexpected staged file")
                pins.append((path, STAGE.input_stamp(file_info)))
        if stat.S_IMODE(staged.lstat().st_mode) != 0o700 or {p.name for p in staged.iterdir()} != set(artifacts):
            raise ValueError("unexpected staged directory")
        pins.append((staged, STAGE.input_stamp(staged.lstat())))
        # verify() checks the selected IPK digest and signed, decompressed
        # index. Also compare the exact metadata bytes, including the
        # optional build manifest which opkg itself does not consume.
        for name, data in artifacts.items():
            if name != receipt["package"] and STAGE.read_input(staged/name, len(data)) != data:
                raise ValueError("staged feed metadata differs")
        checked = verify(staged, host, pub, public_digest, target=target)
        if checked != {key: receipt[key] for key in
                       ("package", "packageSha256", "operatorPublicKeySha256", "binarySha256")}:
            raise ValueError("staged feed does not match the approved package")
        directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(staged, directory)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        fd = os.open(parent, directory)
        try:
            current, _ = publication_target(output)
            if (not os.path.samestat(info, current) or not os.path.samestat(info, os.fstat(fd))
                    or stat.S_IMODE(os.fstat(fd).st_mode) != 0o700
                    or any(STAGE.input_stamp(path.lstat()) != stamp for path, stamp in pins)):
                raise ValueError("source or staged feed changed")
            # Both names are relative to the same verified parent; RENAME_NOREPLACE.
            if rename(fd, os.fsencode(staged.relative_to(parent)), fd, os.fsencode(output.name), 1):
                raise OSError(ctypes.get_errno(), "cannot publish staged feed")
            os.fsync(fd)
        finally:
            os.close(fd)


def build(binary, approved, version, host, key, pub, output, target=TARGET):
    arch = opkg_arch(target)
    usign = host_usign(host)
    parent = output.parent
    info, _ = publication_target(output)
    package, index = make_ipk(binary, approved, version, target)
    if verify_split_reader_member(package, index, target) != approved:
        raise ValueError("IPK embedded binary differs from the approved input")
    observed = []
    public = STAGE.read_input(pub, 4096, observed=observed)
    filename = f"happy_{version}_{arch}.ipk"
    with tempfile.TemporaryDirectory(prefix=".happy-ipk-", dir=parent) as scratch_name:
        scratch = Path(scratch_name)
        private, approved_public = scratch / "signing.sec", scratch / "operator.pub"
        private.touch(mode=0o600, exist_ok=False)
        private.write_bytes(APK.read_signing_key(key))
        approved_public.write_bytes(public)
        index_path, signature = scratch / "Packages", scratch / "Packages.sig"
        index_path.write_bytes(index)
        env = {"PATH": str(host / "bin") + ":/usr/bin:/bin", "HOME": str(scratch), "LANG": "C"}
        def call(*args):
            subprocess.run([str(usign), *map(str, args)], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=25, check=True)
        call("-S", "-m", index_path, "-s", private, "-x", signature)
        call("-V", "-m", index_path, "-p", approved_public, "-x", signature)
        private.unlink()
        # The feed does not import a key or connect to a target. The operator
        # must verify and provision the public key through a separate channel.
        # gzip.compress(mtime=0) on Python 3.11/3.12 can embed the host OS.
        compressed = io.BytesIO()
        with gzip.GzipFile(fileobj=compressed, filename="", mode="wb", compresslevel=9, mtime=0) as stream:
            stream.write(index)
        artifacts = {
            filename: package,
            "Packages.gz": compressed.getvalue(),
            "Packages.sig": STAGE.read_input(signature, 4096),
        }
        digests = {name: hashlib.sha256(data).hexdigest() for name, data in artifacts.items()}
        artifacts["manifest.json"] = feed_manifest(arch, version, approved, hashlib.sha256(public).hexdigest(), digests)
    public_digest = hashlib.sha256(public).hexdigest()
    receipt = {"package": filename, "packageSha256": digests[filename],
               "operatorPublicKeySha256": public_digest, "binarySha256": approved}
    publish_feed(output, artifacts, receipt, observed, host, pub, public_digest, target=target, original_parent=info)
    return digests[filename]


def selected_target(parser, opts):
    if opts.target is None:
        return TARGET
    if len(opts.target) != 1:
        parser.error("provide --target only once")
    return opts.target[0]


def verify_main(argv, *, retained=False, restore=False):
    parser = argparse.ArgumentParser(
        description=("Restore original signed index, signature and approved IPK into a new private "
                     "Linux feed directory. No signing, installation, key import or device access."
                     if restore else "Verify a copied Happy IPK feed without installing or accessing a network."),
        allow_abbrev=False)
    single = {"action": STAGE.SingleInput}
    if restore:
        parser.add_argument("--output", type=Path, required=True, **single,
                            help="New absolute directory under a private 0700 parent; no overwrite.")
        parser.add_argument("--manifest-sha256", **single,
                            help="Also replay the original manifest.json beside Packages.gz using its independent "
                                 "SHA-256. Original pair receipt and independent approvals still required "
                                 "for native pair verification.")
    if retained:
        parser.add_argument("--ipk", type=Path, required=True, **single)
        for name in ("ipk-sha256", "binary-sha256", "version"):
            parser.add_argument("--" + name, required=True, **single)
    for name in ("feed", "imagebuilder-host", "public-key"):
        parser.add_argument("--" + name, required=True, type=Path, **single)
    parser.add_argument("--public-key-sha256", required=True, **single)
    parser.add_argument("--target", choices=sorted(IPK_ARCH), action="append",
                        help="OpenWrt package target (default linux-amd64)")
    opts = parser.parse_args(argv)
    target = selected_target(parser, opts)
    del opts.target
    try:
        result = verify(opts.feed, opts.imagebuilder_host, opts.public_key, opts.public_key_sha256,
                        target=target, retained=opts if retained else None, restore_to=opts.output if restore else None)
    except (OSError, ValueError, EOFError, zlib.error, subprocess.SubprocessError) as error:
        if restore:
            parser.exit(1, f"Restoration refused or unconfirmed ({type(error).__name__}); verify output separately.\n")
        parser.exit(1, f"OpenWrt IPK feed verification refused ({type(error).__name__}).\n")
    print(json.dumps(result, sort_keys=True))


def main():
    if sys.argv[1:2] == ["--restore-retained-feed"]:
        return verify_main(sys.argv[2:], retained=True, restore=True)
    if sys.argv[1:2] == ["--verify-retained-ipk"]:
        return verify_main(sys.argv[2:], retained=True)
    if sys.argv[1:2] == ["--verify"]:
        return verify_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--target", choices=sorted(IPK_ARCH), action="append",
                        help="OpenWrt package target (default linux-amd64)")
    APK.add_build_source(parser)
    for name in ("imagebuilder-host", "signing-key", "public-key", "output"):
        parser.add_argument("--" + name, type=Path, required=True, action=STAGE.SingleInput)
    parser.add_argument("--sha256", required=True, action=STAGE.SingleInput)
    parser.add_argument("--version", required=True, action=STAGE.SingleInput)
    args = parser.parse_args()
    try:
        digest = build(APK.build_source(parser, args), args.sha256, args.version, args.imagebuilder_host,
                       args.signing_key, args.public_key, args.output, selected_target(parser, args))
    except (OSError, ValueError, EOFError, zlib.error, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenWrt IPK feed build refused or unconfirmed ({type(error).__name__}); verify output.\n")
    print(f"verified_ipk_sha256 {digest}")


if __name__ == "__main__":
    main()
